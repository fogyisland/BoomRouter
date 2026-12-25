//! 隧道票据：客户端凭票据进入数据面，无需在数据面查数据库。
//!
//! 票据内容为 `agent_id | 过期时间（Unix 秒） | HMAC-SHA256(密钥, agent_id|过期时间)`，
//! 以 Base64 编码后下发；数据面收到票据后本地校验签名与有效期。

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

    /// 签发一张票据（绑定 agent 与目标地址）。
    pub fn issue(&self, agent_id: &str, target: &str, expires_at: u64) -> String {
        let payload = format!("{agent_id}|{target}|{expires_at}");
        let signature = ring::hmac::sign(&self.key, payload.as_bytes());
        let mut raw = Vec::with_capacity(payload.len() + 1 + signature.as_ref().len());
        raw.extend_from_slice(payload.as_bytes());
        raw.push(b'|');
        raw.extend_from_slice(signature.as_ref());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    }

    /// 校验票据，返回 `(agent_id, 目标地址, 过期时间)`。
    pub fn verify(&self, ticket: &str, now: u64) -> Result<(String, String, u64)> {
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(ticket.trim())
            .map_err(|_| Error::protocol("ticket is not valid base64"))?;
        // 载荷里本身含有 '|'（agent|目标|过期时间），因此从**最后一个**分隔符切出签名。
        let separator = raw
            .iter()
            .rposition(|byte| *byte == b'|')
            .ok_or_else(|| Error::protocol("ticket is malformed"))?;
        let payload = String::from_utf8_lossy(&raw[..separator]).to_string();
        let signature = &raw[separator + 1..];
        ring::hmac::verify(&self.key, payload.as_bytes(), signature)
            .map_err(|_| Error::protocol("ticket signature mismatch"))?;
        let mut parts = payload.splitn(3, '|');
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
        Ok((agent_id.to_string(), target.to_string(), expires_at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let issuer = TicketIssuer::new("0123456789abcdef");
        let ticket = issuer.issue("agent-1", "example.com:443", 1_000);
        let (agent_id, target, expires) = issuer.verify(&ticket, 10).unwrap();
        assert_eq!(agent_id, "agent-1");
        assert_eq!(expires, 1_000);
        assert_eq!(target, "example.com:443");
    }

    #[test]
    fn rejects_tampered_and_expired_tickets() {
        let issuer = TicketIssuer::new("0123456789abcdef");
        let ticket = issuer.issue("agent-1", "example.com:443", 100);
        assert!(issuer.verify(&ticket, 200).is_err());
        assert!(issuer.verify("not-base64!!", 10).is_err());
        let other = TicketIssuer::new("fedcba9876543210");
        assert!(other.verify(&ticket, 10).is_err());
    }
}
