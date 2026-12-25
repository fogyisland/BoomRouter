//! 跳板（relay）节点配置与链接解析。
//!
//! 形态：`relay://<host>:<port>?token=<api_token>&agent_id=<可选>#<名称>`
//!
//! `host:port` 是云端中继的**控制面**地址；拨号时先向它申请隧道票据，
//! 再按票据里下发的数据面地址建立隧道。

use crate::error::{Error, Result};

use super::params::Security;
use super::uri::{percent_encode, preview, UriParts};
use super::{NodeConfig, ProtocolAuth, ProtocolKind};

/// 跳板节点的协议凭据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayAuth {
    /// 控制面协议：`http` 或 `https`
    pub scheme: String,
    /// 控制面令牌（可为空）
    pub api_token: Option<String>,
    /// 首选的中继节点（可为空，由中继按负载挑选）
    pub agent_id: Option<String>,
}

/// 解析 `relay://` 链接。
pub fn parse(uri: &str) -> Result<NodeConfig> {
    let parts = UriParts::split(uri)?;
    if parts.scheme != "relay" {
        return Err(Error::config(format!(
            "not a relay:// link: {}",
            preview(uri)
        )));
    }
    let port = parts
        .port
        .ok_or_else(|| Error::config(format!("invalid relay link: missing port: {}", preview(uri))))?;
    let server = parts.host.clone();
    let query = parts.query_pairs()?;
    let get = |name: &str| -> Option<String> {
        query
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
    };
    let scheme = get("scheme").unwrap_or_else(|| "http".to_string());
    let api_token = get("token");
    let agent_id = get("agent_id");
    let name = match parts.fragment_text()? {
        Some(text) if !text.is_empty() => text,
        _ => format!("{server}:{port}"),
    };
    let node = NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::Relay,
        auth: ProtocolAuth::Relay(RelayAuth {
            scheme,
            api_token,
            agent_id,
        }),
        transport: super::params::Transport::Tcp,
        security: Security::None,
        mux: None,
    };
    node.validate()?;
    Ok(node)
}

/// 还原为 `relay://` 链接。
pub fn to_uri(node: &NodeConfig) -> String {
    let ProtocolAuth::Relay(auth) = &node.auth else {
        return String::new();
    };
    let mut uri = String::from("relay://");
    super::vless::push_host_port(&mut uri, &node.server, node.port);
    let mut query: Vec<String> = Vec::new();
    if auth.scheme != "http" {
        query.push(format!("scheme={}", percent_encode(&auth.scheme)));
    }
    if let Some(token) = &auth.api_token {
        query.push(format!("token={}", percent_encode(token)));
    }
    if let Some(agent_id) = &auth.agent_id {
        query.push(format!("agent_id={}", percent_encode(agent_id)));
    }
    if !query.is_empty() {
        uri.push('?');
        uri.push_str(&query.join("&"));
    }
    uri.push('#');
    uri.push_str(&percent_encode(&node.name));
    uri
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_relay_link() {
        let node = parse("relay://pool.example.com:9090?token=abc&agent_id=agent-1#跳板").unwrap();
        assert_eq!(node.server, "pool.example.com");
        assert_eq!(node.port, 9090);
        assert_eq!(node.name, "跳板");
        assert_eq!(
            node.auth,
            ProtocolAuth::Relay(RelayAuth {
                scheme: "http".to_string(),
                api_token: Some("abc".to_string()),
                agent_id: Some("agent-1".to_string()),
            })
        );
        let reparsed = parse(&to_uri(&node)).unwrap();
        assert_eq!(reparsed, node);
    }

    #[test]
    fn rejects_relay_link_without_port() {
        assert!(parse("relay://pool.example.com").is_err());
    }
}
