//! Trojan 链接解析与生成。
//!
//! 形态：`trojan://<password>@<host>:<port>?security=tls&sni=&type=ws&path=#<名称>`
//!
//! Trojan 默认使用 TLS；显式写 `security=none` 时按明文处理（仅用于本地测试）。

use crate::error::{Error, Result};

use super::params::{Params, Security};
use super::uri::{percent_decode, percent_encode, preview, UriParts};
use super::{NodeConfig, ProtocolAuth, ProtocolKind};

/// 解析 `trojan://` 链接。
pub fn parse(uri: &str) -> Result<NodeConfig> {
    let parts = UriParts::split(uri)?;
    if parts.scheme != "trojan" {
        return Err(Error::config(format!(
            "not a trojan:// link: {}",
            preview(uri)
        )));
    }
    let raw_user = parts
        .userinfo
        .as_deref()
        .ok_or_else(|| Error::config(format!("invalid trojan link: missing password: {}", preview(uri))))?;
    let password = percent_decode(raw_user)?;
    if password.is_empty() {
        return Err(Error::config("trojan link requires a non-empty password"));
    }
    let port = parts
        .port
        .ok_or_else(|| Error::config(format!("invalid trojan link: missing port: {}", preview(uri))))?;
    let server = parts.host.clone();

    let params = Params::parse(parts.query.as_deref())?;
    // Trojan 默认走 TLS；只有显式 `security=none` 才使用明文。
    let security = match params.security.as_deref() {
        None | Some("") | Some("tls") => Security::Tls {
            sni: params
                .sni
                .clone()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| server.clone()),
            alpn: params
                .alpn
                .as_deref()
                .map(|text| {
                    text.split(',')
                        .map(|item| item.trim().to_string())
                        .filter(|item| !item.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            allow_insecure: params.allow_insecure,
            fingerprint: super::params::normalize_fingerprint(params.fingerprint.as_deref())?,
        },
        Some("none") => Security::None,
        Some(other) => {
            return Err(Error::unsupported(format!(
                "trojan security {other:?} is not supported"
            )))
        }
    };
    let transport = params.build_transport(&server)?;
    let mux = params.build_mux()?;
    let name = match parts.fragment_text()? {
        Some(text) if !text.is_empty() => text,
        _ => format!("{server}:{port}"),
    };

    let node = NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::Trojan,
        auth: ProtocolAuth::Trojan { password },
        transport,
        security,
        mux,
    };
    node.validate()?;
    Ok(node)
}

/// 还原为 `trojan://` 链接。
pub fn to_uri(node: &NodeConfig) -> String {
    let ProtocolAuth::Trojan { password } = &node.auth else {
        return String::new();
    };
    let mut uri = String::from("trojan://");
    uri.push_str(&percent_encode(password));
    uri.push('@');
    super::vless::push_host_port(&mut uri, &node.server, node.port);
    match &node.security {
        Security::None => uri.push_str("?security=none"),
        Security::Tls {
            sni,
            alpn,
            allow_insecure,
            fingerprint,
        } => {
            uri.push_str("?security=tls");
            if !sni.is_empty() {
                uri.push_str("&sni=");
                uri.push_str(&percent_encode(sni));
            }
            if !alpn.is_empty() {
                uri.push_str("&alpn=");
                uri.push_str(&percent_encode(&alpn.join(",")));
            }
            if fingerprint != "chrome" && !fingerprint.is_empty() {
                uri.push_str("&fp=");
                uri.push_str(&percent_encode(fingerprint));
            }
            if *allow_insecure {
                uri.push_str("&allowInsecure=1");
            }
        }
        Security::Reality { .. } => uri.push_str("?security=reality"),
        Security::ShadowTls { password, sni } => {
            uri.push_str("?security=shadowtls");
            uri.push_str("&sni=");
            uri.push_str(&percent_encode(sni));
            uri.push_str("&stlpass=");
            uri.push_str(&percent_encode(password));
        }
    }
    node.transport.push_query(&mut uri);
    if node.mux.is_some() {
        uri.push_str("&mux=1");
    }
    uri.push('#');
    uri.push_str(&percent_encode(&node.name));
    uri
}
