//! SOCKS5 / HTTP 出站链接解析与生成。
//!
//! - `socks5://[user:pass@]host:port#name`（`socks://` 等价）
//! - `http://[user:pass@]host:port#name`、`https://` 表示与代理之间再走 TLS

use crate::error::{Error, Result};

use super::params::Security;
use super::uri::{percent_decode, percent_encode, preview, UriParts};
use super::{NodeConfig, ProtocolAuth, ProtocolKind};

/// 解析 `socks5://` 链接。
pub fn parse_socks(uri: &str) -> Result<NodeConfig> {
    let parts = UriParts::split(uri)?;
    if !matches!(parts.scheme.as_str(), "socks" | "socks5" | "socks5h") {
        return Err(Error::config(format!(
            "not a socks5:// link: {}",
            preview(uri)
        )));
    }
    let (username, password) = split_credentials(parts.userinfo.as_deref())?;
    let port = parts
        .port
        .ok_or_else(|| Error::config(format!("invalid socks5 link: missing port: {}", preview(uri))))?;
    let server = parts.host.clone();
    let name = match parts.fragment_text()? {
        Some(text) if !text.is_empty() => text,
        _ => format!("{server}:{port}"),
    };
    let node = NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::Socks5,
        auth: ProtocolAuth::Socks5 { username, password },
        transport: super::params::Transport::Tcp,
        security: Security::None,
        mux: None,
    };
    node.validate()?;
    Ok(node)
}

/// 解析 `http://` / `https://` 代理链接。
pub fn parse_http(uri: &str) -> Result<NodeConfig> {
    let parts = UriParts::split(uri)?;
    if !matches!(parts.scheme.as_str(), "http" | "https") {
        return Err(Error::config(format!(
            "not an http:// link: {}",
            preview(uri)
        )));
    }
    let (username, password) = split_credentials(parts.userinfo.as_deref())?;
    let port = parts.port.unwrap_or(if parts.scheme == "https" { 443 } else { 80 });
    let server = parts.host.clone();
    let name = match parts.fragment_text()? {
        Some(text) if !text.is_empty() => text,
        _ => format!("{server}:{port}"),
    };
    let security = if parts.scheme == "https" {
        Security::Tls {
            sni: server.clone(),
            alpn: Vec::new(),
            allow_insecure: false,
            fingerprint: "chrome".to_string(),
        }
    } else {
        Security::None
    };
    let node = NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::Http,
        auth: ProtocolAuth::Http { username, password },
        transport: super::params::Transport::Tcp,
        security,
        mux: None,
    };
    node.validate()?;
    Ok(node)
}

/// 还原 `socks5://` 链接。
pub fn to_uri(node: &NodeConfig) -> String {
    match &node.auth {
        ProtocolAuth::Socks5 { username, password } => {
            let mut uri = String::from("socks5://");
            push_credentials(&mut uri, username, password);
            super::vless::push_host_port(&mut uri, &node.server, node.port);
            uri.push('#');
            uri.push_str(&percent_encode(&node.name));
            uri
        }
        ProtocolAuth::Http { username, password } => {
            let scheme = if matches!(node.security, Security::Tls { .. }) {
                "https"
            } else {
                "http"
            };
            let mut uri = String::from(scheme);
            uri.push_str("://");
            push_credentials(&mut uri, username, password);
            super::vless::push_host_port(&mut uri, &node.server, node.port);
            uri.push('#');
            uri.push_str(&percent_encode(&node.name));
            uri
        }
        _ => String::new(),
    }
}

/// 拆分 `user:password`（整体百分号解码）。
fn split_credentials(userinfo: Option<&str>) -> Result<(Option<String>, Option<String>)> {
    let Some(userinfo) = userinfo else {
        return Ok((None, None));
    };
    let decoded = percent_decode(userinfo)?;
    match decoded.split_once(':') {
        Some((user, password)) => {
            let user = if user.is_empty() {
                None
            } else {
                Some(user.to_string())
            };
            let password = if password.is_empty() {
                None
            } else {
                Some(password.to_string())
            };
            Ok((user, password))
        }
        None if decoded.is_empty() => Ok((None, None)),
        None => Ok((Some(decoded), None)),
    }
}

/// 追加 `user:password@`。
fn push_credentials(uri: &mut String, username: &Option<String>, password: &Option<String>) {
    let user = username.clone().unwrap_or_default();
    let pass = password.clone().unwrap_or_default();
    if user.is_empty() && pass.is_empty() {
        return;
    }
    uri.push_str(&percent_encode(&user));
    uri.push(':');
    uri.push_str(&percent_encode(&pass));
    uri.push('@');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socks_link_with_credentials() {
        let node = parse_socks("socks5://user:pass@example.com:1080#本地").unwrap();
        assert_eq!(node.server, "example.com");
        assert_eq!(node.port, 1080);
        assert_eq!(node.name, "本地");
        assert_eq!(
            node.auth,
            ProtocolAuth::Socks5 {
                username: Some("user".to_string()),
                password: Some("pass".to_string()),
            }
        );
        let reparsed = parse_socks(&to_uri(&node)).unwrap();
        assert_eq!(reparsed, node);
    }

    #[test]
    fn parses_http_link() {
        let node = parse_http("http://example.com:3128#http").unwrap();
        assert_eq!(node.port, 3128);
        assert!(matches!(node.security, Security::None));
        let node = parse_http("https://example.com#tls").unwrap();
        assert_eq!(node.port, 443);
        assert!(matches!(node.security, Security::Tls { .. }));
    }
}
