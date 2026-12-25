//! VLESS 链接解析与生成。
//!
//! 形态：`vless://<uuid>@<host>:<port>?encryption=&security=&sni=&type=&flow=...#<名称>`

use base64::Engine;

use crate::error::{Error, Result};
use crate::protocol::vless::{format_uuid, parse_uuid, FLOW_VISION};
use crate::vless_encryption::EncryptionConfig;

use super::params::{Params, Security};
use super::uri::{percent_decode, percent_encode, preview, UriParts};
use super::{NodeConfig, ProtocolAuth, ProtocolKind};

/// 解析 `vless://` 链接。
pub fn parse(uri: &str) -> Result<NodeConfig> {
    let parts = UriParts::split(uri)?;
    if parts.scheme != "vless" {
        return Err(Error::config(format!(
            "not a vless:// link: {}",
            preview(uri)
        )));
    }
    let userinfo = parts
        .userinfo
        .as_deref()
        .ok_or_else(|| Error::config(format!("invalid vless link: missing uuid@: {}", preview(uri))))?;
    let uuid = parse_uuid(&percent_decode(userinfo)?)?;
    let port = parts
        .port
        .ok_or_else(|| Error::config(format!("invalid vless link: missing port: {}", preview(uri))))?;
    let server = parts.host.clone();

    let params = Params::parse(parts.query.as_deref())?;
    let security = params.build_security(&server)?;
    let transport = params.build_transport(&server)?;
    let encryption = match &params.encryption {
        Some(value) => EncryptionConfig::parse(value)?,
        None => None,
    };
    let mux = params.build_mux()?;
    let flow = match params.flow.as_deref() {
        None | Some("") | Some("none") => None,
        // Xray 把 `xtls-rprx-vision-udp443` 视为 Vision 的别名（TCP 轮次只发送 `xtls-rprx-vision`）。
        Some(FLOW_VISION) | Some("xtls-rprx-vision-udp443") => Some(FLOW_VISION.to_string()),
        Some(value) => Some(value.to_string()),
    };

    let name = match parts.fragment_text()? {
        Some(text) if !text.is_empty() => text,
        _ => format!("{server}:{port}"),
    };

    let node = NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::Vless,
        auth: ProtocolAuth::Vless {
            uuid,
            flow,
            encryption,
        },
        transport,
        security,
        mux,
    };
    node.validate()?;
    Ok(node)
}

/// 还原为 `vless://` 链接（用于写回配置文件）。
pub fn to_uri(node: &NodeConfig) -> String {
    let ProtocolAuth::Vless {
        uuid,
        flow,
        encryption,
    } = &node.auth
    else {
        return String::new();
    };
    let mut uri = String::from("vless://");
    uri.push_str(&format_uuid(uuid));
    uri.push('@');
    push_host_port(&mut uri, &node.server, node.port);
    match encryption {
        Some(encryption) => {
            uri.push_str("?encryption=");
            uri.push_str(&encryption.spec());
        }
        None => uri.push_str("?encryption=none"),
    }

    if let Some(flow) = flow {
        uri.push_str("&flow=");
        uri.push_str(&percent_encode(flow));
    }
    match &node.security {
        Security::None => uri.push_str("&security=none"),
        Security::Tls {
            sni,
            alpn,
            allow_insecure,
            fingerprint,
        } => {
            uri.push_str("&security=tls");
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
        Security::Reality {
            sni,
            public_key,
            short_id,
            fingerprint,
        } => {
            uri.push_str("&security=reality");
            uri.push_str("&sni=");
            uri.push_str(&percent_encode(sni));
            uri.push_str("&fp=");
            uri.push_str(&percent_encode(fingerprint));
            uri.push_str("&pbk=");
            uri.push_str(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_key));
            let short_len = short_id
                .iter()
                .rposition(|byte| *byte != 0)
                .map(|index| index + 1)
                .unwrap_or(0);
            if short_len > 0 {
                uri.push_str("&sid=");
                for byte in &short_id[..short_len] {
                    uri.push_str(&format!("{byte:02x}"));
                }
            }
        }
        Security::ShadowTls { password, sni } => {
            uri.push_str("&security=shadowtls");
            uri.push_str("&sni=");
            uri.push_str(&percent_encode(sni));
            uri.push_str("&stlpass=");
            uri.push_str(&percent_encode(password));
        }
    }
    node.transport.push_query(&mut uri);
    if let Some(mux) = &node.mux {
        uri.push_str("&mux=1");
        let default = crate::mux::MuxConfig::default();
        if mux.concurrency != default.concurrency {
            uri.push_str("&muxConcurrency=");
            uri.push_str(&mux.concurrency.to_string());
        }
        if mux.max_conns != default.max_conns {
            uri.push_str("&muxMaxConns=");
            uri.push_str(&mux.max_conns.to_string());
        }
        if mux.max_reuse != 0 {
            uri.push_str("&muxMaxReuse=");
            uri.push_str(&mux.max_reuse.to_string());
        }
    }
    uri.push('#');
    uri.push_str(&percent_encode(&node.name));
    uri
}

/// 追加 `host:port`（IPv6 加方括号）。
pub(crate) fn push_host_port(uri: &mut String, server: &str, port: u16) {
    if server.contains(':') && !server.starts_with('[') {
        uri.push('[');
        uri.push_str(server);
        uri.push(']');
    } else {
        uri.push_str(server);
    }
    uri.push(':');
    uri.push_str(&port.to_string());
}
