//! 目标地址的表示与线格式编解码（VLESS / SOCKS5 共用同一套 ATYP 编码）。

use std::fmt;
use std::net::IpAddr;

use crate::error::{Error, Result};
use crate::tls::wire::Reader;

pub const ATYP_IPV4: u8 = 1;
pub const ATYP_DOMAIN: u8 = 2;
pub const ATYP_IPV6: u8 = 3;

/// 代理目标地址：IP 或域名。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    Ip(IpAddr),
    Domain(String),
}

impl Address {
    /// 从用户输入解析地址。IP 字面量按 IP 处理，其余按域名校验。
    pub fn parse(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(Error::config("address must not be empty"));
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Address::Ip(ip));
        }
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(trimmed);
        if let Ok(ip) = inner.parse::<IpAddr>() {
            return Ok(Address::Ip(ip));
        }
        if inner.is_empty() || inner.len() > 255 {
            return Err(Error::config(format!(
                "domain length out of range: {} bytes",
                inner.len()
            )));
        }
        if inner.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return Err(Error::config(format!(
                "domain contains invalid characters: {inner:?}"
            )));
        }
        Ok(Address::Domain(inner.to_string()))
    }

    /// 写入 ATYP + 地址本体（不含端口）。
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Address::Ip(IpAddr::V4(ip)) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
            }
            Address::Ip(IpAddr::V6(ip)) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
            }
            Address::Domain(domain) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(Error::config("domain length out of range"));
                }
                out.push(ATYP_DOMAIN);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
        }
        Ok(())
    }

    /// 从读取器解出 ATYP + 地址本体。
    pub fn decode(rd: &mut Reader<'_>) -> Result<Self> {
        let atyp = rd.u8()?;
        match atyp {
            ATYP_IPV4 => {
                let bytes = rd.take(4)?;
                let octets = [bytes[0], bytes[1], bytes[2], bytes[3]];
                Ok(Address::Ip(IpAddr::from(octets)))
            }
            ATYP_IPV6 => {
                let bytes = rd.take(16)?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                Ok(Address::Ip(IpAddr::from(octets)))
            }
            ATYP_DOMAIN => {
                let bytes = rd.bytes_u8()?;
                if bytes.is_empty() {
                    return Err(Error::protocol("empty domain in address"));
                }
                let domain = std::str::from_utf8(bytes)
                    .map_err(|_| Error::protocol("domain is not valid UTF-8"))?;
                Ok(Address::Domain(domain.to_string()))
            }
            other => Err(Error::protocol(format!(
                "unsupported address type {other:#04x}"
            ))),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
            Address::Ip(ip) => write!(f, "{ip}"),
            Address::Domain(domain) => write!(f, "{domain}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_ipv4_domain_ipv6() {
        let cases = [
            Address::Ip("1.2.3.4".parse().unwrap()),
            Address::Domain("example.com".to_string()),
            Address::Ip("2001:db8::1".parse().unwrap()),
        ];
        for case in cases {
            let mut buf = Vec::new();
            case.encode(&mut buf).unwrap();
            let mut rd = Reader::new(&buf);
            let decoded = Address::decode(&mut rd).unwrap();
            rd.expect_end().unwrap();
            assert_eq!(decoded, case);
        }
    }

    #[test]
    fn parse_handles_brackets_and_rejects_bad_input() {
        assert_eq!(
            Address::parse("[::1]").unwrap(),
            Address::Ip("::1".parse().unwrap())
        );
        assert_eq!(
            Address::parse("www.example.com").unwrap(),
            Address::Domain("www.example.com".to_string())
        );
        assert!(Address::parse("").is_err());
        assert!(Address::parse("bad host").is_err());
        assert!(Address::parse(&"a".repeat(256)).is_err());
    }

    #[test]
    fn decode_rejects_unknown_atyp_and_truncation() {
        let mut rd = Reader::new(&[0x09, 0x00]);
        assert!(Address::decode(&mut rd).is_err());
        let mut rd = Reader::new(&[ATYP_IPV4, 1, 2]);
        assert!(Address::decode(&mut rd).is_err());
        let mut rd = Reader::new(&[ATYP_DOMAIN, 0]);
        assert!(Address::decode(&mut rd).is_err());
    }
}
