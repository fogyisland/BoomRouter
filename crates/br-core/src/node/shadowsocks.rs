//! Shadowsocks 链接解析与生成。
//!
//! 支持两种形态：
//! - SIP002：`ss://<base64(method:password)>@host:port#name`（userinfo 也允许明文 `method:password`）
//! - 旧版：`ss://<base64(method:password@host:port)>#name`
//!
//! 加密方式覆盖 `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`（旧 AEAD）与
//! `2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305`（2022 版）。

use base64::Engine;

use crate::error::{Error, Result};

use super::params::Security;
use super::uri::{percent_decode, percent_encode, preview};
use super::{NodeConfig, ProtocolAuth, ProtocolKind};

/// 支持的加密方式。
pub const SUPPORTED_METHODS: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// 解析 `ss://` 链接。
pub fn parse(uri: &str) -> Result<NodeConfig> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("ss://")
        .ok_or_else(|| Error::config(format!("not an ss:// link: {}", preview(uri))))?;
    let (body, fragment) = match rest.split_once('#') {
        Some((body, fragment)) => (body, Some(fragment.to_string())),
        None => (rest, None),
    };
    let (body, _query) = match body.split_once('?') {
        Some((body, query)) => (body, Some(query.to_string())),
        None => (body, None),
    };

    let (method, password, server, port) = if let Some((userinfo, host_port)) = body.rsplit_once('@') {
        // SIP002：userinfo 是 base64(method:password) 或明文 method:password
        let decoded = decode_userinfo(userinfo)?;
        let (method, password) = decoded
            .split_once(':')
            .ok_or_else(|| Error::config("ss link userinfo must be method:password"))?;
        let (server, port) = parse_host_port(host_port)?;
        (method.to_string(), password.to_string(), server, port)
    } else {
        // 旧版：整体 base64(method:password@host:port)
        let decoded = decode_base64_text(body)?;
        let (userinfo, host_port) = decoded
            .rsplit_once('@')
            .ok_or_else(|| Error::config("ss link must contain method:password@host:port"))?;
        let (method, password) = userinfo
            .split_once(':')
            .ok_or_else(|| Error::config("ss link userinfo must be method:password"))?;
        let (server, port) = parse_host_port(host_port)?;
        (method.to_string(), password.to_string(), server, port)
    };

    let method = method.trim().to_ascii_lowercase();
    if !SUPPORTED_METHODS.contains(&method.as_str()) {
        return Err(Error::unsupported(format!(
            "shadowsocks method {method:?} is not supported"
        )));
    }
    if password.is_empty() {
        return Err(Error::config("shadowsocks link requires a non-empty password"));
    }

    let name = match fragment {
        Some(text) => {
            let decoded = percent_decode(&text)?;
            if decoded.is_empty() {
                format!("{server}:{port}")
            } else {
                decoded
            }
        }
        None => format!("{server}:{port}"),
    };

    let node = NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::Shadowsocks,
        auth: ProtocolAuth::Shadowsocks { method, password },
        // Shadowsocks 自带加密，外层不再叠加 TLS。
        transport: super::params::Transport::Tcp,
        security: Security::None,
        mux: None,
    };
    node.validate()?;
    Ok(node)
}

/// 还原为 SIP002 形态的 `ss://` 链接。
pub fn to_uri(node: &NodeConfig) -> String {
    let ProtocolAuth::Shadowsocks { method, password } = &node.auth else {
        return String::new();
    };
    let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(format!("{method}:{password}"));
    let mut uri = String::from("ss://");
    uri.push_str(&userinfo);
    uri.push('@');
    super::vless::push_host_port(&mut uri, &node.server, node.port);
    uri.push('#');
    uri.push_str(&percent_encode(&node.name));
    uri
}

/// 解析 userinfo：先按明文尝试，失败再按 base64 尝试。
fn decode_userinfo(userinfo: &str) -> Result<String> {
    if userinfo.contains(':') && !is_base64ish(userinfo) {
        return percent_decode(userinfo);
    }
    match decode_base64_text(userinfo) {
        Ok(text) => Ok(text),
        Err(_) => percent_decode(userinfo),
    }
}

/// Base64 解码（标准与 URL 安全两种字符集，允许缺省填充）。
fn decode_base64_text(text: &str) -> Result<String> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let engines: [&base64::engine::general_purpose::GeneralPurpose; 4] = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Ok(text);
            }
        }
    }
    Err(Error::config(format!(
        "ss link payload is not valid base64: {}",
        preview(text)
    )))
}

/// 判断字符串是否像 base64（不含 `:` 等 URL 保留字符）。
fn is_base64ish(text: &str) -> bool {
    text.chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '+' || ch == '/')
        && !text.contains(':')
}

/// 解析 `host:port`。
fn parse_host_port(text: &str) -> Result<(String, u16)> {
    super::uri::parse_host_port(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sip002_link() {
        let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("aes-256-gcm:secret");
        let uri = format!("ss://{userinfo}@example.com:8388#%E9%A6%99%E6%B8%AF");
        let node = parse(&uri).unwrap();
        assert_eq!(node.server, "example.com");
        assert_eq!(node.port, 8388);
        assert_eq!(node.name, "香港");
        assert_eq!(
            node.auth,
            ProtocolAuth::Shadowsocks {
                method: "aes-256-gcm".to_string(),
                password: "secret".to_string()
            }
        );
        let reparsed = parse(&to_uri(&node)).unwrap();
        assert_eq!(reparsed, node);
    }

    #[test]
    fn parses_legacy_link() {
        let payload = base64::engine::general_purpose::STANDARD
            .encode("chacha20-poly1305:pw@1.2.3.4:1234");
        let uri = format!("ss://{payload}#old");
        let node = parse(&uri).unwrap();
        assert_eq!(node.server, "1.2.3.4");
        assert_eq!(node.port, 1234);
        assert_eq!(node.name, "old");
    }

    #[test]
    fn rejects_unknown_method() {
        let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("rc4-md5:pw");
        let uri = format!("ss://{userinfo}@example.com:8388#x");
        assert!(parse(&uri).is_err());
    }
}
