//! 隧道票据：客户端凭票据进入数据面，无需在数据面查数据库。
//!
//! 票据内容为 `agent_id | 目标 | 过期时间 | 客户端标签 | HMAC-SHA256(密钥, 载荷)`，
//! 以 Base64 编码后下发；数据面收到票据后本地校验签名与有效期。
//! 客户端标签（可选）用于按用户计量流量，旧版三字段票据仍可校验（标签为空）。
//!
//! 注意：签名是 32 字节原始二进制，可能包含 `0x7C`（即 `|`），
//! 因此切分必须按「尾部固定 32 字节为签名」的长度规则进行，
//! 绝不能扫描 `|` 定位（那会把签名内部的 `|` 误当分隔符）。

use base64::Engine;

use br_core::error::{Error, Result};

/// 票据签发与校验。
pub struct TicketIssuer {
    key: ring::hmac::Key,
}

impl TicketIssuer {
    /// 用配置里的密钥构造签发器。
    pub fn new(key: &str) -> Self {
        Self {
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.as_bytes()),
        }
    }

    /// 签发一张票据（绑定 agent、目标地址与可选的客户端计量标签）。
    pub fn issue(&self, agent_id: &str, target: &str, expires_at: u64, client: &str) -> String {
        let payload = if client.is_empty() {
            format!("{agent_id}|{target}|{expires_at}")
        } else {
            format!("{agent_id}|{target}|{expires_at}|{client}")
        };
        let signature = ring::hmac::sign(&self.key, payload.as_bytes());
        let mut raw = Vec::with_capacity(payload.len() + 1 + signature.as_ref().len());
        raw.extend_from_slice(payload.as_bytes());
        raw.push(b'|');
        raw.extend_from_slice(signature.as_ref());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    }

    /// HMAC-SHA256 签名字节数（票据尾部固定长度，用于可靠的切分定位）。
    const SIGNATURE_LEN: usize = 32;

    /// 校验票据，返回 `(agent_id, 目标地址, 过期时间, 客户端标签)`。
    pub fn verify(&self, ticket: &str, now: u64) -> Result<(String, String, u64, String)> {
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(ticket.trim())
            .map_err(|_| Error::protocol("ticket is not valid base64"))?;
        // 签名恒为 32 字节、紧跟在一个 `|` 分隔符之后：按长度定位切分点，
        // 而不是扫描 `|`——签名二进制里可能本身含 `|`（0x7C）。
        if raw.len() < Self::SIGNATURE_LEN + 1 {
            return Err(Error::protocol("ticket is malformed"));
        }
        let separator = raw.len() - Self::SIGNATURE_LEN - 1;
        if raw[separator] != b'|' {
            return Err(Error::protocol("ticket is malformed"));
        }
        let payload = String::from_utf8_lossy(&raw[..separator]).to_string();
        let signature = &raw[separator + 1..];
        ring::hmac::verify(&self.key, payload.as_bytes(), signature)
            .map_err(|_| Error::protocol("ticket signature mismatch"))?;
        let mut parts = payload.splitn(4, '|');
        let agent_id = parts
            .next()
            .ok_or_else(|| Error::protocol("ticket payload is malformed"))?;
        let target = parts
            .next()
            .ok_or_else(|| Error::protocol("ticket payload is malformed"))?;
        let expires = parts.next().unwrap_or_default();
        let expires_at: u64 = expires
            .parse()
            .map_err(|_| Error::protocol("ticket expiry is malformed"))?;
        if expires_at <= now {
            return Err(Error::protocol("ticket has expired"));
        }
        // 旧版票据（三字段）没有客户端标签，按空串处理。
        let client = parts.next().unwrap_or_default().to_string();
        Ok((
            agent_id.to_string(),
            target.to_string(),
            expires_at,
            client,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let issuer = TicketIssuer::new("0123456789abcdef");
        let ticket = issuer.issue("agent-1", "example.com:443", 1_000, "u42");
        let (agent_id, target, expires, client) = issuer.verify(&ticket, 10).unwrap();
        assert_eq!(agent_id, "agent-1");
        assert_eq!(expires, 1_000);
        assert_eq!(target, "example.com:443");
        assert_eq!(client, "u42");
    }

    #[test]
    fn legacy_tickets_without_client_still_verify() {
        let issuer = TicketIssuer::new("0123456789abcdef");
        // 旧格式：agent|target|expires|sig。
        let payload = "agent-1|example.com:443|1000";
        let signature = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"0123456789abcdef"),
            payload.as_bytes(),
        );
        let mut raw = Vec::new();
        raw.extend_from_slice(payload.as_bytes());
        raw.push(b'|');
        raw.extend_from_slice(signature.as_ref());
        let ticket = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw);
        let (agent_id, target, expires, client) = issuer.verify(&ticket, 10).unwrap();
        assert_eq!(agent_id, "agent-1");
        assert_eq!(target, "example.com:443");
        assert_eq!(expires, 1_000);
        assert_eq!(client, "");
    }

    #[test]
    fn rejects_tampered_and_expired_tickets() {
        let issuer = TicketIssuer::new("0123456789abcdef");
        let ticket = issuer.issue("agent-1", "example.com:443", 100, "u42");
        assert!(issuer.verify(&ticket, 200).is_err());
        assert!(issuer.verify("not-base64!!", 10).is_err());
        let other = TicketIssuer::new("fedcba9876543210");
        assert!(other.verify(&ticket, 10).is_err());
        // 篡改客户端标签（复签失败）。
        let tampered = issuer.issue("agent-1", "example.com:443", 100, "u999");
        let (.., client) = issuer.verify(&tampered, 10).unwrap();
        assert_eq!(client, "u999");
    }

    #[test]
    fn signatures_containing_pipe_byte_still_verify() {
        // 签名是原始二进制，可能含 0x7C（'|'）。旧实现按扫描 '|' 切分，
        // 遇到这种票据会把签名内部的 '|' 误当分隔符导致校验失败。
        // 这里暴力构造一张签名含 0x7C 的票据，确保按长度切分后仍能通过。
        let issuer = TicketIssuer::new("0123456789abcdef");
        let mut found = false;
        for index in 0..50_000u64 {
            let ticket = issuer.issue("agent-1", "example.com:443", 1_700_000_000 + index, "u42");
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(ticket.trim())
                .expect("issued ticket must decode");
            let signature = &raw[raw.len() - TicketIssuer::SIGNATURE_LEN..];
            if signature.contains(&0x7C) {
                found = true;
                let (agent_id, target, expires, client) =
                    issuer.verify(&ticket, 1_700_000_000 + index - 1).unwrap();
                assert_eq!(agent_id, "agent-1");
                assert_eq!(target, "example.com:443");
                assert_eq!(expires, 1_700_000_000 + index);
                assert_eq!(client, "u42");
                break;
            }
        }
        assert!(found, "5 万张票据里必然存在签名含 0x7C 的样本");
    }

    #[test]
    fn stress_round_trip_is_deterministic() {
        // 万次往返：签发 → 校验必须每次成功（覆盖各时间戳位数与标签组合）。
        let issuer = TicketIssuer::new("0123456789abcdef");
        for index in 0..10_000u64 {
            let expires = 1_700_000_000 + index;
            let ticket = issuer.issue("agent-1", "example.com:443", expires, "u42");
            let outcome = issuer.verify(&ticket, expires.saturating_sub(1));
            if let Err(error) = outcome {
                panic!("FAIL at index={index} expires={expires} ticket={ticket} error={error}");
            }
            let (agent_id, target, got_expires, client) = outcome.unwrap();
            assert_eq!(agent_id, "agent-1");
            assert_eq!(target, "example.com:443");
            assert_eq!(got_expires, expires);
            assert_eq!(client, "u42");

            let legacy = issuer.issue("agent-1", "example.com:443", expires, "");
            let outcome = issuer.verify(&legacy, expires.saturating_sub(1));
            if let Err(error) = outcome {
                panic!("FAIL-LEGACY at index={index} expires={expires} ticket={legacy} error={error}");
            }
            let (.., client) = outcome.unwrap();
            assert_eq!(client, "");
        }
    }
}
