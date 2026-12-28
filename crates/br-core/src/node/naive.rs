//! NaïveProxy 出站链接解析与生成。
//!
//! 支持格式：
//! - `naive+https://[user:pass@]host[:port]?sni=...&insecure=1&fp=chrome&padding=true#name`
//! - `naive://[user:pass@]host[:port]?...#name`（等价于 `naive+https://`）
//! - `naive+http://[user:pass@]host[:port]?...#name`（明文 HTTP/2，仅本地测试）

use crate::error::{Error, Result};

use super::params::{Security, Transport};
use super::uri::{percent_decode, percent_encode, preview, UriParts};
use super::{NodeConfig, ProtocolAuth, ProtocolKind};

/// 解析 `naive://` / `naive+https://` / `naive+http://` 链接。
pub fn parse(uri: &str) -> Result<NodeConfig> {
    let parts = UriParts::split(uri)?;
    let is_https = match parts.scheme.as_str() {
        "naive" | "naive+https" => true,
        "naive+http" => false,
        _ => {
            return Err(Error::config(format!(
                "not a naive:// link: {}",
                preview(uri)
            )))
        }
    };
    let (username, password) = match parts.userinfo.as_deref() {
        Some(raw) if !raw.is_empty() => match raw.split_once(':') {
            Some((u, p)) => (Some(percent_decode(u)?), Some(percent_decode(p)?)),
            None => (Some(percent_decode(raw)?), None),
        },
        _ => (None, None),
    };
    let port = parts.port.unwrap_or(if is_https { 443 } else { 80 });
    let server = parts.host.clone();
    let query = parts.query_pairs()?;
    let get = |name: &str| -> Option<String> {
        query
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
    };
    let padding = !matches!(get("padding").as_deref(), Some("0") | Some("false"));
    let security = if is_https {
        let sni = get("sni")
            .or_else(|| get("peer"))
            .unwrap_or_else(|| server.clone());
        let allow_insecure = matches!(get("insecure").as_deref(), Some("1") | Some("true"));
        let fingerprint = get("fp").unwrap_or_else(|| "chrome".to_string());
        Security::Tls {
            sni,
            alpn: vec!["h2".to_string()],
            allow_insecure,
            fingerprint,
        }
    } else {
        Security::None
    };
    let name = match parts.fragment_text()? {
        Some(text) if !text.is_empty() => text,
        _ => format!("{server}:{port}"),
    };
    let node = NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::Naive,
        auth: ProtocolAuth::Naive {
            username,
            password,
            padding,
        },
        transport: Transport::Tcp,
        security,
        mux: None,
    };
    node.validate()?;
    Ok(node)
}

/// 还原为 `naive+https://` / `naive+http://` 链接。
pub fn to_uri(node: &NodeConfig) -> String {
    let ProtocolAuth::Naive {
        username,
        password,
        padding,
    } = &node.auth
    else {
        return String::new();
    };
    let scheme = if matches!(node.security, Security::None) {
        "naive+http"
    } else {
        "naive+https"
    };
    let mut uri = format!("{scheme}://");
    match (username, password) {
        (Some(u), Some(p)) => {
            uri.push_str(&percent_encode(u));
            uri.push(':');
            uri.push_str(&percent_encode(p));
            uri.push('@');
        }
        (Some(u), None) => {
            uri.push_str(&percent_encode(u));
            uri.push('@');
        }
        _ => {}
    }
    super::vless::push_host_port(&mut uri, &node.server, node.port);
    let mut params: Vec<String> = Vec::new();
    if let Security::Tls {
        sni,
        allow_insecure,
        fingerprint,
        ..
    } = &node.security
    {
        if !sni.is_empty() && sni != &node.server {
            params.push(format!("sni={}", percent_encode(sni)));
        }
        if *allow_insecure {
            params.push("insecure=1".to_string());
        }
        if !fingerprint.is_empty() && fingerprint != "chrome" {
            params.push(format!("fp={}", percent_encode(fingerprint)));
        }
    }
    if !*padding {
        params.push("padding=false".to_string());
    }
    if !params.is_empty() {
        uri.push('?');
        uri.push_str(&params.join("&"));
    }
    uri.push('#');
    uri.push_str(&percent_encode(&node.name));
    uri
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_round_trips_naive_https_link() {
        let link = "naive+https://alice:s3cr3t@proxy.example.com:8443?sni=cdn.example.com&fp=firefox&padding=false#NaiveNode";
        let node = parse(link).unwrap();
        assert_eq!(node.protocol, ProtocolKind::Naive);
        assert_eq!(node.server, "proxy.example.com");
        assert_eq!(node.port, 8443);
        assert_eq!(node.name, "NaiveNode");
        assert!(matches!(
            &node.auth,
            ProtocolAuth::Naive {
                username: Some(u),
                password: Some(p),
                padding: false,
            } if u == "alice" && p == "s3cr3t"
        ));
        let back = to_uri(&node);
        let reparsed = parse(&back).unwrap();
        assert_eq!(reparsed.auth, node.auth);
        assert_eq!(reparsed.port, node.port);
    }

    #[test]
    fn defaults_port_and_padding_for_naive_scheme() {
        let node = parse("naive://user:pass@naive.example.com#Default").unwrap();
        assert_eq!(node.port, 443);
        assert!(matches!(
            &node.auth,
            ProtocolAuth::Naive { padding: true, .. }
        ));
        assert!(matches!(
            &node.security,
            Security::Tls { sni, .. } if sni == "naive.example.com"
        ));
    }
}
