//! `anytls://` 节点链接解析与还原。
//!
//! 链接格式：
//!
//! ```text
//! anytls://<password>@<host>:<port>?sni=<sni>&insecure=<0|1>&fp=<fingerprint>#<name>
//! ```
//!
//! ANYTLS 必须跑在 TLS 之上：未显式给出 `security` 时按 TLS 处理，
//! `insecure=1` 表示不校验证书链。

use crate::config::{NodeConfig, ProtocolAuth, ProtocolKind};
use crate::error::{Error, Result};
use crate::node::params::{Security, Transport};
use crate::node::uri::{percent_decode, percent_encode, preview};

/// 解析 `anytls://` 链接。
pub fn parse(uri: &str) -> Result<NodeConfig> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("anytls://")
        .ok_or_else(|| Error::config(format!("not an anytls:// link: {}", preview(uri))))?;
    let (body, fragment) = match rest.split_once('#') {
        Some((body, fragment)) => (body, Some(fragment.to_string())),
        None => (rest, None),
    };
    let (body, query) = match body.split_once('?') {
        Some((body, query)) => (body, Some(query.to_string())),
        None => (body, None),
    };

    let (password, server, port) = if let Some((userinfo, host_port)) = body.rsplit_once('@') {
        let password = percent_decode(userinfo)?;
        if password.is_empty() {
            return Err(Error::config("anytls link without a password"));
        }
        let (server, port) = split_host_port(host_port)?;
        (password, server, port)
    } else {
        return Err(Error::config(format!(
            "anytls link without a password: {}",
            preview(uri)
        )));
    };

    let mut sni: Option<String> = None;
    let mut insecure = false;
    let mut fingerprint: Option<String> = None;
    if let Some(query) = query {
        for pair in query.split('&') {
            let (key, value) = match pair.split_once('=') {
                Some((key, value)) => (key.to_ascii_lowercase(), value.to_string()),
                None => continue,
            };
            match key.as_str() {
                "sni" | "peer" | "host" => sni = Some(percent_decode(&value)?),
                "insecure" | "allowinsecure" | "skip-cert-verify" => {
                    insecure = matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
                }
                "fp" | "fingerprint" => fingerprint = Some(value),
                _ => {}
            }
        }
    }

    let security = Security::Tls {
        sni: sni.clone().unwrap_or_else(|| server.clone()),
        alpn: Vec::new(),
        allow_insecure: insecure,
        fingerprint: fingerprint.unwrap_or_else(|| "chrome".to_string()),
    };

    let name = match fragment {
        Some(value) => {
            let decoded = percent_decode(&value)?;
            if decoded.is_empty() {
                format!("anytls-{server}:{port}")
            } else {
                decoded
            }
        }
        None => format!("anytls-{server}:{port}"),
    };

    Ok(NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::AnyTls,
        auth: ProtocolAuth::AnyTls { password },
        transport: Transport::Tcp,
        security,
        mux: None,
    })
}

/// 还原为 `anytls://` 链接。
pub fn to_uri(node: &NodeConfig) -> String {
    let password = match &node.auth {
        ProtocolAuth::AnyTls { password } => password.as_str(),
        _ => "",
    };
    let mut uri = format!(
        "anytls://{}@{}:{}",
        percent_encode(password),
        node.server,
        node.port
    );
    if let Security::Tls {
        sni,
        allow_insecure,
        fingerprint,
        ..
    } = &node.security
    {
        if !sni.is_empty() && sni != &node.server {
            uri.push_str(&format!("?sni={}", percent_encode(sni)));
        }
        if *allow_insecure {
            let separator = if uri.contains('?') { "&" } else { "?" };
            uri.push_str(separator);
            uri.push_str("insecure=1");
        }
        if !fingerprint.is_empty() && fingerprint != "chrome" {
            let separator = if uri.contains('?') { "&" } else { "?" };
            uri.push_str(separator);
            uri.push_str("fp=");
            uri.push_str(&percent_encode(fingerprint));
        }
    }
    uri.push('#');
    uri.push_str(&percent_encode(&node.name));
    uri
}

/// 拆分 `host:port`（支持 IPv6 字面量）。
fn split_host_port(text: &str) -> Result<(String, u16)> {
    if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| Error::config("anytls link has an unterminated IPv6 literal"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| Error::config("anytls link without a port"))?;
        let port = port
            .parse::<u16>()
            .map_err(|_| Error::config(format!("anytls link has an invalid port {port:?}")))?;
        return Ok((host.to_string(), port));
    }
    let (host, port) = text
        .rsplit_once(':')
        .ok_or_else(|| Error::config("anytls link without a port"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| Error::config(format!("anytls link has an invalid port {port:?}")))?;
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_anytls_link() {
        let node = parse(
            "anytls://78a05dea32cb7f0d@ca01.example.com:8443?sni=edge.example.net&insecure=1&fp=chrome#%E5%8A%A0%E6%8B%BF%E5%A4%A7",
        )
        .unwrap();
        assert_eq!(node.protocol, ProtocolKind::AnyTls);
        assert_eq!(node.server, "ca01.example.com");
        assert_eq!(node.port, 8443);
        assert_eq!(node.name, "加拿大");
        match &node.auth {
            ProtocolAuth::AnyTls { password } => assert_eq!(password, "78a05dea32cb7f0d"),
            other => panic!("unexpected auth {other:?}"),
        }
        match &node.security {
            Security::Tls {
                sni,
                allow_insecure,
                fingerprint,
                ..
            } => {
                assert_eq!(sni, "edge.example.net");
                assert!(allow_insecure);
                assert_eq!(fingerprint, "chrome");
            }
            other => panic!("unexpected security {other:?}"),
        }
    }

    #[test]
    fn defaults_sni_to_server() {
        let node = parse("anytls://pw@example.com:443#n").unwrap();
        match &node.security {
            Security::Tls { sni, .. } => assert_eq!(sni, "example.com"),
            other => panic!("unexpected security {other:?}"),
        }
    }

    #[test]
    fn rejects_link_without_password() {
        assert!(parse("anytls://example.com:443#n").is_err());
    }

    #[test]
    fn round_trips_uri() {
        let node = parse("anytls://pw@example.com:8443?sni=s.example.com#node").unwrap();
        let uri = to_uri(&node);
        assert!(uri.starts_with("anytls://pw@example.com:8443"));
        assert!(uri.contains("sni=s.example.com"));
        let again = parse(&uri).unwrap();
        assert_eq!(again.server, node.server);
        assert_eq!(again.port, node.port);
    }
}
