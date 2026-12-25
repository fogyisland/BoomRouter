//! WireGuard 隧道配置与链接解析。
//!
//! 链接形态：`wireguard://<私钥>@<host>:<port>?address=10.0.0.2/32&public_key=..&allowed_ips=0.0.0.0/0#<名称>`
//!
//! 说明：BoomingRouter 的 WireGuard 节点依赖**系统 WireGuard 接口**
//! （Linux 的 `wg` / `wg-quick`，Windows 的 WireGuard for Windows）：
//! 内核负责隧道加解密与路由，本实现只负责配置接口并把代理流量送进隧道。

use base64::Engine;

use crate::error::{Error, Result};

use super::params::Security;
use super::uri::{percent_decode, percent_encode, preview, UriParts};
use super::{NodeConfig, ProtocolAuth, ProtocolKind};

/// WireGuard 节点参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardConfig {
    /// 本端私钥（32 字节）
    pub private_key: [u8; 32],
    /// 对端公钥（32 字节）
    pub peer_public_key: [u8; 32],
    /// 预共享密钥（可选，32 字节）
    pub preshared_key: Option<[u8; 32]>,
    /// 本端隧道地址（CIDR，例如 `10.0.0.2/32`）
    pub address: String,
    /// 对端允许的地址列表
    pub allowed_ips: Vec<String>,
    /// 保留字节（3 字节）
    pub reserved: [u8; 3],
    /// MTU
    pub mtu: u16,
    /// 本端监听端口（0 表示由内核随机选择）
    pub listen_port: u16,
}

/// 解析 `wireguard://` 链接。
pub fn parse(uri: &str) -> Result<NodeConfig> {
    let parts = UriParts::split(uri)?;
    if !matches!(parts.scheme.as_str(), "wireguard" | "wg") {
        return Err(Error::config(format!(
            "not a wireguard:// link: {}",
            preview(uri)
        )));
    }
    let raw_key = parts
        .userinfo
        .as_deref()
        .ok_or_else(|| Error::config("wireguard link requires the private key"))?;
    let private_key = decode_key(&percent_decode(raw_key)?)?;
    let port = parts.port.unwrap_or(51820);
    let server = parts.host.clone();

    let query = parts.query_pairs()?;
    let get = |name: &str| -> Option<String> {
        query
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
    };
    let peer_public_key = decode_key(
        &get("public_key")
            .or_else(|| get("peer_public_key"))
            .ok_or_else(|| Error::config("wireguard link requires 'public_key'"))?,
    )?;
    let preshared_key = match get("preshared_key") {
        Some(text) => Some(decode_key(&text)?),
        None => None,
    };
    let address = get("address")
        .ok_or_else(|| Error::config("wireguard link requires 'address'"))?;
    let allowed_ips = get("allowed_ips")
        .map(|text| {
            text.split(',')
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect::<Vec<String>>()
        })
        .unwrap_or_else(|| vec!["0.0.0.0/0".to_string()]);
    let reserved = match get("reserved") {
        Some(text) => {
            let parts: Vec<u8> = text
                .split(',')
                .filter(|item| !item.is_empty())
                .map(|item| item.trim().parse::<u8>())
                .collect::<std::result::Result<Vec<u8>, _>>()
                .map_err(|_| Error::config("wireguard reserved must be 0-255 numbers"))?;
            if parts.len() != 3 {
                return Err(Error::config("wireguard reserved needs exactly 3 bytes"));
            }
            [parts[0], parts[1], parts[2]]
        }
        None => [0, 0, 0],
    };
    let mtu = match get("mtu") {
        Some(text) => text
            .parse::<u16>()
            .map_err(|_| Error::config(format!("invalid wireguard mtu {text:?}")))?,
        None => 1420,
    };
    let listen_port = match get("listen_port") {
        Some(text) => text
            .parse::<u16>()
            .map_err(|_| Error::config(format!("invalid wireguard listen_port {text:?}")))?,
        None => 0,
    };

    let name = match parts.fragment_text()? {
        Some(text) if !text.is_empty() => text,
        _ => format!("{server}:{port}"),
    };

    let node = NodeConfig {
        name,
        server,
        port,
        protocol: ProtocolKind::WireGuard,
        auth: ProtocolAuth::WireGuard(WireGuardConfig {
            private_key,
            peer_public_key,
            preshared_key,
            address,
            allowed_ips,
            reserved,
            mtu,
            listen_port,
        }),
        transport: super::params::Transport::Tcp,
        security: Security::None,
        mux: None,
    };
    node.validate()?;
    Ok(node)
}

/// 还原为 `wireguard://` 链接。
pub fn to_uri(node: &NodeConfig) -> String {
    let ProtocolAuth::WireGuard(config) = &node.auth else {
        return String::new();
    };
    let mut uri = String::from("wireguard://");
    uri.push_str(&base64::engine::general_purpose::STANDARD.encode(config.private_key));
    uri.push('@');
    super::vless::push_host_port(&mut uri, &node.server, node.port);
    uri.push_str("?public_key=");
    uri.push_str(&base64::engine::general_purpose::STANDARD.encode(config.peer_public_key));
    if let Some(psk) = &config.preshared_key {
        uri.push_str("&preshared_key=");
        uri.push_str(&base64::engine::general_purpose::STANDARD.encode(psk));
    }
    uri.push_str("&address=");
    uri.push_str(&percent_encode(&config.address));
    uri.push_str("&allowed_ips=");
    uri.push_str(&percent_encode(&config.allowed_ips.join(",")));
    uri.push_str("&mtu=");
    uri.push_str(&config.mtu.to_string());
    if config.listen_port != 0 {
        uri.push_str("&listen_port=");
        uri.push_str(&config.listen_port.to_string());
    }
    uri.push('#');
    uri.push_str(&percent_encode(&node.name));
    uri
}

/// 解析 32 字节密钥（base64）。
pub fn decode_key(text: &str) -> Result<[u8; 32]> {
    let engines: [&base64::engine::general_purpose::GeneralPurpose; 4] = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(text) {
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                return Ok(key);
            }
        }
    }
    Err(Error::config(
        "wireguard key must be 32 bytes encoded in base64",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wireguard_link() {
        use base64::Engine;
        let private = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        let public = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
        let uri = format!(
            "wireguard://{private}@vpn.example.com:51820?public_key={public}&address=10.0.0.2/32&mtu=1280#wg"
        );
        let node = parse(&uri).unwrap();
        assert_eq!(node.server, "vpn.example.com");
        assert_eq!(node.port, 51820);
        assert_eq!(node.name, "wg");
        match &node.auth {
            ProtocolAuth::WireGuard(config) => {
                assert_eq!(config.private_key, [1u8; 32]);
                assert_eq!(config.peer_public_key, [2u8; 32]);
                assert_eq!(config.address, "10.0.0.2/32");
                assert_eq!(config.mtu, 1280);
            }
            other => panic!("unexpected auth: {other:?}"),
        }
    }

    #[test]
    fn rejects_missing_fields() {
        assert!(parse("wireguard://@vpn.example.com:51820?address=10.0.0.2/32").is_err());
        assert!(parse("wireguard://abc@vpn.example.com:51820").is_err());
    }
}
