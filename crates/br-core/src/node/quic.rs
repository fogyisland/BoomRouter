//! Hysteria2 / TUIC（QUIC 传输）链接解析与生成。
//!
//! - Hysteria2：`hy2://<auth>@<host>:<port>?insecure=1&sni=&obfs=salamander&obfs-password=&up_mbps=&down_mbps=#<名称>`
//! - TUIC：`tuic://<uuid>:<password>@<host>:<port>?congestion_control=bbr&alpn=h3&sni=#<名称>`

use crate::error::{Error, Result};

use super::params::Security;
use super::uri::{percent_decode, percent_encode, preview, UriParts};
use super::{NodeConfig, ProtocolAuth, ProtocolKind};

/// QUIC 类节点的公共参数。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuicConfig {
    /// 认证串：Hysteria2 为密码，TUIC 为 `uuid:password`
    pub auth: String,
    /// 混淆方式（仅 Hysteria2：`salamander`）
    pub obfs: Option<String>,
    /// 混淆密码（仅 Hysteria2）
    pub obfs_password: Option<String>,
    /// 上行带宽（Mbps，仅 Hysteria2）
    pub up_mbps: Option<u32>,
    /// 下行带宽（Mbps，仅 Hysteria2）
    pub down_mbps: Option<u32>,
    /// 拥塞控制算法（仅 TUIC：`bbr` / `cubic`）
    pub congestion_control: Option<String>,
    /// ALPN（仅 TUIC）
    pub alpn: Vec<String>,
    /// TLS SNI / 服务器名称
    pub sni: Option<String>,
    /// 是否跳过证书校验
    pub allow_insecure: bool,
    /// 端口跳跃列表/范围（仅 Hysteria2：`mport=20000-30000,40000`）
    pub ports: Option<String>,
}

/// 解析 `hy2://` 链接。
pub fn parse_hysteria2(uri: &str) -> Result<NodeConfig> {
    let parts = UriParts::split(uri)?;
    if !matches!(parts.scheme.as_str(), "hy2" | "hysteria2") {
        return Err(Error::config(format!(
            "not a hy2:// link: {}",
            preview(uri)
        )));
    }
    let auth = parts
        .userinfo
        .as_deref()
        .map(percent_decode)
        .transpose()?
        .unwrap_or_default();
    if auth.is_empty() {
        return Err(Error::config("hy2 link requires the authentication string"));
    }
    let port = parts.port.unwrap_or(443);
    let server = parts.host.clone();
    let query = parts.query_pairs()?;
    let get = |name: &str| -> Option<String> {
        query
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
    };
    let sni = get("sni").or_else(|| get("peer"));
    let obfs = get("obfs");
    let obfs_password = get("obfs-password");
    let up_mbps = get("up_mbps").map(|text| parse_mbps(&text)).transpose()?;
    let down_mbps = get("down_mbps").map(|text| parse_mbps(&text)).transpose()?;
    let allow_insecure = matches!(get("insecure").as_deref(), Some("1") | Some("true"));
    let ports = get("mport").or_else(|| get("ports"));

    let name = match parts.fragment_text()? {
        Some(text) if !text.is_empty() => text,
        _ => format!("{server}:{port}"),
    };
    let node = NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::Hysteria2,
        auth: ProtocolAuth::Hysteria2(QuicConfig {
            auth,
            obfs,
            obfs_password,
            up_mbps,
            down_mbps,
            congestion_control: None,
            alpn: Vec::new(),
            sni,
            allow_insecure,
            ports,
        }),
        transport: super::params::Transport::Tcp,
        security: Security::None,
        mux: None,
    };
    node.validate()?;
    Ok(node)
}

/// 解析 `tuic://` 链接。
pub fn parse_tuic(uri: &str) -> Result<NodeConfig> {
    let parts = UriParts::split(uri)?;
    if parts.scheme != "tuic" {
        return Err(Error::config(format!(
            "not a tuic:// link: {}",
            preview(uri)
        )));
    }
    let raw_auth = parts
        .userinfo
        .as_deref()
        .ok_or_else(|| Error::config("tuic link requires uuid:password"))?;
    let auth = percent_decode(raw_auth)?;
    if !auth.contains(':') {
        return Err(Error::config("tuic link requires uuid:password"));
    }
    let port = parts.port.unwrap_or(443);
    let server = parts.host.clone();
    let query = parts.query_pairs()?;
    let get = |name: &str| -> Option<String> {
        query
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
    };
    let congestion_control = get("congestion_control").or_else(|| get("congestion"));
    let alpn = get("alpn")
        .map(|text| {
            text.split(',')
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect::<Vec<String>>()
        })
        .unwrap_or_else(|| vec!["h3".to_string()]);
    let allow_insecure = matches!(get("insecure").as_deref(), Some("1") | Some("true"));

    let name = match parts.fragment_text()? {
        Some(text) if !text.is_empty() => text,
        _ => format!("{server}:{port}"),
    };
    let node = NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::Tuic,
        auth: ProtocolAuth::Tuic(QuicConfig {
            auth,
            obfs: None,
            obfs_password: None,
            up_mbps: None,
            down_mbps: None,
            congestion_control,
            alpn,
            sni: get("sni").or_else(|| get("peer")),
            allow_insecure,
            ports: None,
        }),
        transport: super::params::Transport::Tcp,
        security: Security::None,
        mux: None,
    };
    node.validate()?;
    Ok(node)
}

/// 还原 `hy2://` 链接。
pub fn to_uri(node: &NodeConfig) -> String {
    match &node.auth {
        ProtocolAuth::Hysteria2(config) => {
            let mut uri = String::from("hy2://");
            uri.push_str(&percent_encode(&config.auth));
            uri.push('@');
            super::vless::push_host_port(&mut uri, &node.server, node.port);
            let mut query: Vec<String> = Vec::new();
            if config.allow_insecure {
                query.push("insecure=1".to_string());
            }
            if let Some(obfs) = &config.obfs {
                query.push(format!("obfs={}", percent_encode(obfs)));
            }
            if let Some(password) = &config.obfs_password {
                query.push(format!("obfs-password={}", percent_encode(password)));
            }
            if let Some(up) = config.up_mbps {
                query.push(format!("up_mbps={up}"));
            }
            if let Some(down) = config.down_mbps {
                query.push(format!("down_mbps={down}"));
            }
            if !query.is_empty() {
                uri.push('?');
                uri.push_str(&query.join("&"));
            }
            uri.push('#');
            uri.push_str(&percent_encode(&node.name));
            uri
        }
        ProtocolAuth::Tuic(config) => {
            let mut uri = String::from("tuic://");
            uri.push_str(&percent_encode(&config.auth));
            uri.push('@');
            super::vless::push_host_port(&mut uri, &node.server, node.port);
            let mut query: Vec<String> = Vec::new();
            if let Some(cc) = &config.congestion_control {
                query.push(format!("congestion_control={}", percent_encode(cc)));
            }
            if !config.alpn.is_empty() {
                query.push(format!("alpn={}", percent_encode(&config.alpn.join(","))));
            }
            if config.allow_insecure {
                query.push("insecure=1".to_string());
            }
            if !query.is_empty() {
                uri.push('?');
                uri.push_str(&query.join("&"));
            }
            uri.push('#');
            uri.push_str(&percent_encode(&node.name));
            uri
        }
        _ => String::new(),
    }
}

/// 解析 Mbps 数值。
fn parse_mbps(text: &str) -> Result<u32> {
    text.parse::<u32>()
        .map_err(|_| Error::config(format!("invalid bandwidth value {text:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hysteria2_link() {
        let node = parse_hysteria2("hy2://secret@vpn.example.com:443?insecure=1&obfs=salamander&obfs-password=xyz&up_mbps=50#hy2").unwrap();
        assert_eq!(node.server, "vpn.example.com");
        assert_eq!(node.port, 443);
        assert_eq!(node.name, "hy2");
        match &node.auth {
            ProtocolAuth::Hysteria2(config) => {
                assert_eq!(config.auth, "secret");
                assert_eq!(config.obfs.as_deref(), Some("salamander"));
                assert_eq!(config.up_mbps, Some(50));
                assert!(config.allow_insecure);
            }
            other => panic!("unexpected auth: {other:?}"),
        }
    }

    #[test]
    fn parses_tuic_link() {
        let node = parse_tuic("tuic://uuid:pass@vpn.example.com:443?congestion_control=bbr#tuic").unwrap();
        match &node.auth {
            ProtocolAuth::Tuic(config) => {
                assert_eq!(config.auth, "uuid:pass");
                assert_eq!(config.congestion_control.as_deref(), Some("bbr"));
                assert_eq!(config.alpn, vec!["h3".to_string()]);
            }
            other => panic!("unexpected auth: {other:?}"),
        }
    }
}
