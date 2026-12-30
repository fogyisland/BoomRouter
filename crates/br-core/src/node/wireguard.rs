//! WireGuard 隧道配置与链接解析。
//!
//! 链接形态：`wireguard://<私钥>@<host>:<port>?address=10.0.0.2/32&public_key=..&allowed_ips=0.0.0.0/0#<名称>`
//!
//! 说明：BOOMRouter 的 WireGuard 节点依赖**系统 WireGuard 接口**
//! （Linux 的 `wg` / `wg-quick`，Windows 的 WireGuard for Windows）：
//! 内核负责隧道加解密与路由，本实现只负责配置接口并把代理流量送进隧道。

use base64::Engine;

use crate::error::{Error, Result};

use super::params::Security;
use super::uri::{percent_decode, percent_encode, preview, UriParts};
use super::{NodeConfig, ProtocolAuth, ProtocolKind};

/// AmneziaWG 混淆扩展参数（所有字段缺省时退化为标准 WireGuard）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmneziaWgConfig {
    /// 握手前发送的垃圾 UDP 包数量
    pub jc: u16,
    /// 垃圾包最小长度（字节）
    pub jmin: u16,
    /// 垃圾包最大长度（字节）
    pub jmax: u16,
    /// Initiation 握手包前缀随机填充长度（字节）
    pub s1: u16,
    /// Response 握手包前缀随机填充长度（字节）
    pub s2: u16,
    /// 自定义 Initiation 消息类型（默认 1）
    pub h1: u32,
    /// 自定义 Response 消息类型（默认 2）
    pub h2: u32,
    /// 自定义 Cookie Reply 消息类型（默认 3）
    pub h3: u32,
    /// 自定义 Transport Data 消息类型（默认 4）
    pub h4: u32,
}

impl Default for AmneziaWgConfig {
    fn default() -> Self {
        Self {
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            h1: 1,
            h2: 2,
            h3: 3,
            h4: 4,
        }
    }
}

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
    /// AmneziaWG 混淆扩展参数（可选）
    pub amnezia: Option<AmneziaWgConfig>,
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
    let amnezia = parse_amnezia(&get)?;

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
            amnezia,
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
    // base64 含 `+` `/` `=`：userinfo 与查询参数都必须做百分号编码，否则链接不可解析。
    uri.push_str(&percent_encode(
        &base64::engine::general_purpose::STANDARD.encode(config.private_key),
    ));
    uri.push('@');
    super::vless::push_host_port(&mut uri, &node.server, node.port);
    uri.push_str("?public_key=");
    uri.push_str(&percent_encode(
        &base64::engine::general_purpose::STANDARD.encode(config.peer_public_key),
    ));
    if let Some(psk) = &config.preshared_key {
        uri.push_str("&preshared_key=");
        uri.push_str(&percent_encode(
            &base64::engine::general_purpose::STANDARD.encode(psk),
        ));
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
    if let Some(awg) = &config.amnezia {
        if awg.jc != 0 {
            uri.push_str(&format!("&jc={}", awg.jc));
        }
        if awg.jmin != 0 {
            uri.push_str(&format!("&jmin={}", awg.jmin));
        }
        if awg.jmax != 0 {
            uri.push_str(&format!("&jmax={}", awg.jmax));
        }
        if awg.s1 != 0 {
            uri.push_str(&format!("&s1={}", awg.s1));
        }
        if awg.s2 != 0 {
            uri.push_str(&format!("&s2={}", awg.s2));
        }
        if awg.h1 != 1 {
            uri.push_str(&format!("&h1={}", awg.h1));
        }
        if awg.h2 != 2 {
            uri.push_str(&format!("&h2={}", awg.h2));
        }
        if awg.h3 != 3 {
            uri.push_str(&format!("&h3={}", awg.h3));
        }
        if awg.h4 != 4 {
            uri.push_str(&format!("&h4={}", awg.h4));
        }
    }
    uri.push('#');
    uri.push_str(&percent_encode(&node.name));
    uri
}

fn parse_amnezia(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<AmneziaWgConfig>> {
    let keys = ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"];
    if !keys.iter().any(|k| get(k).is_some()) {
        return Ok(None);
    }
    let parse_u16 = |name: &str| -> Result<u16> {
        match get(name) {
            Some(v) => v
                .parse::<u16>()
                .map_err(|_| Error::config(format!("invalid amneziawg {name} {v:?}"))),
            None => Ok(0),
        }
    };
    let parse_u32 = |name: &str, default: u32| -> Result<u32> {
        match get(name) {
            Some(v) => v
                .parse::<u32>()
                .map_err(|_| Error::config(format!("invalid amneziawg {name} {v:?}"))),
            None => Ok(default),
        }
    };
    let awg = AmneziaWgConfig {
        jc: parse_u16("jc")?,
        jmin: parse_u16("jmin")?,
        jmax: parse_u16("jmax")?,
        s1: parse_u16("s1")?,
        s2: parse_u16("s2")?,
        h1: parse_u32("h1", 1)?,
        h2: parse_u32("h2", 2)?,
        h3: parse_u32("h3", 3)?,
        h4: parse_u32("h4", 4)?,
    };
    Ok(Some(awg))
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

    #[test]
    fn parses_and_round_trips_amneziawg_params() {
        let private = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        let public = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
        let uri = format!(
            "wireguard://{private}@vpn.example.com:51820?public_key={public}&address=10.0.0.2/32&jc=4&jmin=50&jmax=1000&s1=64&s2=32&h1=1001&h2=1002&h3=1003&h4=1004#awg"
        );
        let node = parse(&uri).unwrap();
        let back = to_uri(&node);
        let reparsed = parse(&back).unwrap();
        assert_eq!(node.auth, reparsed.auth);
        let ProtocolAuth::WireGuard(wg) = &reparsed.auth else {
            panic!("expected wireguard");
        };
        let awg = wg.amnezia.as_ref().expect("expected amneziawg");
        assert_eq!((awg.jc, awg.jmin, awg.jmax, awg.s1, awg.s2), (4, 50, 1000, 64, 32));
        assert_eq!((awg.h1, awg.h2, awg.h3, awg.h4), (1001, 1002, 1003, 1004));
    }

    #[test]
    fn round_trips_keys_whose_base64_contains_plus_and_slash() {
        // 0xfb 字节的 base64 含 '+'；0xff 的 base64 含 '/'。
        let private_key = [0xfbu8; 32];
        let peer_public_key = [0xffu8; 32];
        let node = NodeConfig {
            name: "wg+key/test".to_string(),
            server: "vpn.example.com".to_string(),
            port: 51820,
            protocol: ProtocolKind::WireGuard,
            auth: ProtocolAuth::WireGuard(WireGuardConfig {
                private_key,
                peer_public_key,
                preshared_key: Some([0xf7u8; 32]),
                address: "10.0.0.2/32".to_string(),
                allowed_ips: vec!["0.0.0.0/0".to_string()],
                reserved: [0, 0, 0],
                mtu: 1420,
                listen_port: 0,
                amnezia: None,
            }),
            transport: crate::node::Transport::Tcp,
            security: Security::None,
            mux: None,
        };
        let uri = to_uri(&node);
        let reparsed = parse(&uri).expect("encoded wireguard link parses");
        assert_eq!(reparsed.name, node.name);
        let ProtocolAuth::WireGuard(config) = &reparsed.auth else {
            panic!("expected wireguard");
        };
        assert_eq!(config.private_key, private_key);
        assert_eq!(config.peer_public_key, peer_public_key);
        assert_eq!(config.preshared_key, Some([0xf7u8; 32]));
    }
}
