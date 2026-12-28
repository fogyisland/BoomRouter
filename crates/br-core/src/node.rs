//! 节点模型：多协议统一的节点配置与链接解析。
//!
//! 一个节点由「协议 + 凭据 + 传输层 + 安全层」四部分组成：
//!
//! - 协议：[`ProtocolKind`]（VLESS / Trojan / Shadowsocks / VMess / SOCKS5 / HTTP /
//!   WireGuard / Hysteria2 / TUIC）
//! - 凭据：[`ProtocolAuth`]（UUID、密码、密钥等协议专属数据）
//! - 传输层：[`Transport`]（TCP / WebSocket / HTTPUpgrade / gRPC / XHTTP）
//! - 安全层：[`Security`]（明文 / TLS / REALITY）
//!
//! 各协议的链接解析实现在 `node/` 子模块里，公共部分（查询参数、百分号编解码、
//! `host:port` 解析）集中在 `node/params.rs` 与 `node/uri.rs`。

pub mod params;
pub mod quic;
pub mod relay;
pub mod shadowsocks;
pub mod socks;
pub mod anytls;
pub mod naive;
pub mod trojan;
pub mod uri;
pub mod vless;
pub mod vmess;
pub mod wireguard;

use crate::error::{Error, Result};
use crate::mux::MuxConfig;
use crate::protocol::vless::FLOW_VISION;
use crate::vless_encryption::EncryptionConfig;

pub use params::{Params, Security, Transport};
pub use quic::QuicConfig;
pub use relay::RelayAuth;
pub use wireguard::WireGuardConfig;

use uri::preview;

/// 出站协议类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolKind {
    /// VLESS
    Vless,
    /// Trojan
    Trojan,
    /// ANYTLS
    AnyTls,
    /// Shadowsocks
    Shadowsocks,
    /// VMess
    Vmess,
    /// SOCKS5 出站
    Socks5,
    /// HTTP 出站
    Http,
    /// WireGuard 隧道
    WireGuard,
    /// Hysteria2
    Hysteria2,
    /// TUIC
    Tuic,
    /// NaïveProxy（HTTP/2 CONNECT over TLS）
    Naive,
    /// 经云端中继使用跳板出口
    Relay,
}
impl ProtocolKind {
    /// 稳定的协议名（用于展示与日志）。
    pub fn as_str(self) -> &'static str {
        match self {
            ProtocolKind::Vless => "vless",
            ProtocolKind::Trojan => "trojan",
            ProtocolKind::AnyTls => "anytls",
            ProtocolKind::Shadowsocks => "shadowsocks",
            ProtocolKind::Vmess => "vmess",
            ProtocolKind::Socks5 => "socks5",
            ProtocolKind::Http => "http",
            ProtocolKind::WireGuard => "wireguard",
            ProtocolKind::Hysteria2 => "hysteria2",
            ProtocolKind::Tuic => "tuic",
            ProtocolKind::Naive => "naive",
            ProtocolKind::Relay => "relay",
        }
    }

    /// 链接使用的 scheme。
    pub fn scheme(self) -> &'static str {
        match self {
            ProtocolKind::Vless => "vless",
            ProtocolKind::Trojan => "trojan",
            ProtocolKind::AnyTls => "anytls",
            ProtocolKind::Shadowsocks => "ss",
            ProtocolKind::Vmess => "vmess",
            ProtocolKind::Socks5 => "socks5",
            ProtocolKind::Http => "http",
            ProtocolKind::WireGuard => "wireguard",
            ProtocolKind::Hysteria2 => "hy2",
            ProtocolKind::Tuic => "tuic",
            ProtocolKind::Naive => "naive+https",
            ProtocolKind::Relay => "relay",
        }
    }
}

/// 协议专属的凭据与参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolAuth {
    /// VLESS：UUID、flow 与 VLESS Encryption。
    Vless {
        uuid: [u8; 16],
        flow: Option<String>,
        encryption: Option<EncryptionConfig>,
    },
    /// Trojan：密码。
    Trojan {
        password: String,
    },
    /// ANYTLS：密码。
    AnyTls {
        password: String,
    },
    /// Shadowsocks：加密方式与密码。
    Shadowsocks {
        method: String,
        password: String,
    },
    /// VMess：UUID、alterId 与传输加密方式。
    Vmess {
        uuid: [u8; 16],
        alter_id: u16,
        security: String,
    },
    /// SOCKS5 出站：可选的用户名与密码。
    Socks5 {
        username: Option<String>,
        password: Option<String>,
    },
    /// HTTP 出站：可选的用户名与密码。
    Http {
        username: Option<String>,
        password: Option<String>,
    },
    /// WireGuard 隧道参数。
    WireGuard(WireGuardConfig),
    /// Hysteria2 参数。
    Hysteria2(QuicConfig),
    /// TUIC 参数。
    Tuic(QuicConfig),
    /// NaïveProxy 凭据与填充选项。
    Naive {
        username: Option<String>,
        password: Option<String>,
        padding: bool,
    },
    /// 跳板节点：控制面地址与凭据。
    Relay(RelayAuth),
}

/// 一个出站节点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeConfig {
    /// 节点名（展示用）。
    pub name: String,
    /// 服务器地址。
    pub server: String,
    /// 服务器端口。
    pub port: u16,
    /// 协议类型。
    pub protocol: ProtocolKind,
    /// 协议专属凭据。
    pub auth: ProtocolAuth,
    /// 传输层。
    pub transport: Transport,
    /// 外层安全层。
    pub security: Security,
    /// 多路复用（仅 VLESS 支持）。
    pub mux: Option<MuxConfig>,
}

impl NodeConfig {
    /// 按 scheme 分发解析节点链接。
    pub fn parse_uri(uri: &str) -> Result<Self> {
        let trimmed = uri.trim();
        let scheme = trimmed
            .split_once("://")
            .map(|(scheme, _)| scheme.to_ascii_lowercase())
            .ok_or_else(|| Error::config(format!("invalid node link: {}", preview(uri))))?;
        let node = match scheme.as_str() {
            "vless" => vless::parse(trimmed)?,
            "trojan" => trojan::parse(trimmed)?,
            "anytls" => anytls::parse(trimmed)?,
            "ss" => shadowsocks::parse(trimmed)?,
            "vmess" => vmess::parse(trimmed)?,
            "socks" | "socks5" | "socks5h" => socks::parse_socks(trimmed)?,
            "http" | "https" => socks::parse_http(trimmed)?,
            "wireguard" | "wg" => wireguard::parse(trimmed)?,
            "hy2" | "hysteria2" => quic::parse_hysteria2(trimmed)?,
            "tuic" => quic::parse_tuic(trimmed)?,
            "naive" | "naive+https" | "naive+http" => naive::parse(trimmed)?,
            other => {
                return Err(Error::config(format!(
                    "unsupported node link scheme {other:?}: {}",
                    preview(uri)
                )))
            }
        };
        node.validate()?;
        Ok(node)
    }

    /// 还原为该协议的链接。
    pub fn to_uri(&self) -> String {
        match self.protocol {
            ProtocolKind::Vless => vless::to_uri(self),
            ProtocolKind::Trojan => trojan::to_uri(self),
            ProtocolKind::AnyTls => anytls::to_uri(self),
            ProtocolKind::Shadowsocks => shadowsocks::to_uri(self),
            ProtocolKind::Vmess => vmess::to_uri(self),
            ProtocolKind::Socks5 | ProtocolKind::Http => socks::to_uri(self),
            ProtocolKind::WireGuard => wireguard::to_uri(self),
            ProtocolKind::Hysteria2 | ProtocolKind::Tuic => quic::to_uri(self),
            ProtocolKind::Naive => naive::to_uri(self),
            ProtocolKind::Relay => relay::to_uri(self),
        }
    }

    /// UUID（VLESS / VMess）。
    pub fn uuid(&self) -> Option<[u8; 16]> {
        match &self.auth {
            ProtocolAuth::Vless { uuid, .. } | ProtocolAuth::Vmess { uuid, .. } => Some(*uuid),
            _ => None,
        }
    }

    /// VLESS flow。
    pub fn flow(&self) -> Option<&str> {
        match &self.auth {
            ProtocolAuth::Vless { flow, .. } => flow.as_deref(),
            _ => None,
        }
    }

    /// VLESS Encryption 配置。
    pub fn encryption(&self) -> Option<&EncryptionConfig> {
        match &self.auth {
            ProtocolAuth::Vless { encryption, .. } => encryption.as_ref(),
            _ => None,
        }
    }

    /// 是否使用 Vision flow。
    pub fn is_vision(&self) -> bool {
        self.flow() == Some(FLOW_VISION)
    }

    /// 结构自检：把运行时才发现的问题提前到解析/加载阶段。
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() {
            return Err(Error::config("node name must not be empty"));
        }
        if self.server.is_empty() {
            return Err(Error::config(format!(
                "node {:?}: server must not be empty",
                self.name
            )));
        }
        if self.port == 0 {
            return Err(Error::config(format!(
                "node {:?}: port must not be 0",
                self.name
            )));
        }
        if let Transport::Ws { path, .. } | Transport::HttpUpgrade { path, .. } = &self.transport {
            if !path.starts_with('/') {
                return Err(Error::config(format!(
                    "node {:?}: {} path must start with '/'",
                    self.name,
                    self.transport.as_str()
                )));
            }
        }
        match &self.security {
            Security::None | Security::Tls { .. } => {}
            Security::Reality { sni, .. } => {
                if sni.is_empty() {
                    return Err(Error::config(format!(
                        "node {:?}: reality requires sni",
                        self.name
                    )));
                }
            }
            Security::ShadowTls { password, sni } => {
                if password.is_empty() {
                    return Err(Error::config(format!(
                        "node {:?}: shadowtls requires a password",
                        self.name
                    )));
                }
                if sni.is_empty() {
                    return Err(Error::config(format!(
                        "node {:?}: shadowtls requires sni (disguise host)",
                        self.name
                    )));
                }
            }
        }
        match &self.auth {
            ProtocolAuth::Vless {
                flow,
                encryption,
                ..
            } => {
                match flow {
                    None => {}
                    Some(flow) if flow == FLOW_VISION => {
                        if !matches!(self.transport, Transport::Tcp) {
                            return Err(Error::config(format!(
                                "node {:?}: flow {flow} requires tcp transport",
                                self.name
                            )));
                        }
                        if matches!(self.security, Security::None) {
                            return Err(Error::config(format!(
                                "node {:?}: flow {flow} requires tls or reality",
                                self.name
                            )));
                        }
                    }
                    Some(other) => {
                        return Err(Error::unsupported(format!(
                            "node {:?}: flow {other:?} is not supported",
                            self.name
                        )))
                    }
                }
                if let Some(encryption) = encryption {
                    encryption
                        .validate()
                        .map_err(|e| e.context(&format!("node {:?}: VLESS encryption", self.name)))?;
                    if self.is_vision() {
                        return Err(Error::unsupported(format!(
                            "node {:?}: flow {} cannot be combined with VLESS encryption yet",
                            self.name, FLOW_VISION
                        )));
                    }
                }
            }
            ProtocolAuth::Relay(auth) => {
                if auth.scheme != "http" && auth.scheme != "https" {
                    return Err(Error::config(format!(
                        "node {:?}: relay scheme {:?} must be http or https",
                        self.name, auth.scheme
                    )));
                }
                if !matches!(self.transport, Transport::Tcp) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: relay only supports tcp transport",
                        self.name
                    )));
                }
            }
            ProtocolAuth::Trojan { password } => {
                if password.is_empty() {
                    return Err(Error::config(format!(
                        "node {:?}: trojan requires a password",
                        self.name
                    )));
                }
                if matches!(self.security, Security::Reality { .. }) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: trojan does not support the reality security layer",
                        self.name
                    )));
                }
                if !matches!(
                    self.transport,
                    Transport::Tcp | Transport::Ws { .. } | Transport::Grpc { .. }
                ) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: trojan does not support {} transport",
                        self.name,
                        self.transport.as_str()
                    )));
                }
            }
            ProtocolAuth::AnyTls { password } => {
                if password.is_empty() {
                    return Err(Error::config(format!(
                        "node {:?}: anytls requires a password",
                        self.name
                    )));
                }
                // ANYTLS 必须跑在 TLS 之上（协议本身以 TLS 为前提）。
                if !matches!(self.security, Security::Tls { .. }) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: anytls requires the tls security layer",
                        self.name
                    )));
                }
                if !matches!(self.transport, Transport::Tcp) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: anytls does not support {} transport",
                        self.name,
                        self.transport.as_str()
                    )));
                }
            }
            ProtocolAuth::Shadowsocks { method, password } => {
                if password.is_empty() {
                    return Err(Error::config(format!(
                        "node {:?}: shadowsocks requires a password",
                        self.name
                    )));
                }
                if !shadowsocks::SUPPORTED_METHODS.contains(&method.as_str()) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: shadowsocks method {method:?} is not supported",
                        self.name
                    )));
                }
                if !matches!(self.transport, Transport::Tcp) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: shadowsocks only supports tcp transport",
                        self.name
                    )));
                }
                if !matches!(
                    self.security,
                    Security::None | Security::ShadowTls { .. }
                ) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: shadowsocks does not support an outer {} layer",
                        self.name,
                        self.security.as_str()
                    )));
                }
            }
            ProtocolAuth::Vmess { security, .. } => {
                if !matches!(
                    security.as_str(),
                    "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero"
                ) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: vmess security {security:?} is not supported",
                        self.name
                    )));
                }
                if matches!(self.security, Security::Reality { .. }) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: vmess does not support the reality security layer",
                        self.name
                    )));
                }
                if !matches!(self.transport, Transport::Tcp | Transport::Ws { .. }) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: vmess does not support {} transport",
                        self.name,
                        self.transport.as_str()
                    )));
                }
            }
            ProtocolAuth::Socks5 { .. } | ProtocolAuth::Http { .. } => {
                if !matches!(self.transport, Transport::Tcp) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: {} proxy only supports tcp transport",
                        self.name,
                        self.protocol.as_str()
                    )));
                }
                if matches!(self.protocol, ProtocolKind::Socks5)
                    && !matches!(self.security, Security::None)
                {
                    return Err(Error::unsupported(format!(
                        "node {:?}: socks5 proxy does not support a tls layer",
                        self.name
                    )));
                }
            }
            ProtocolAuth::WireGuard(config) => {
                if config.address.is_empty() {
                    return Err(Error::config(format!(
                        "node {:?}: wireguard requires a tunnel address",
                        self.name
                    )));
                }
                if config.private_key == [0u8; 32] {
                    return Err(Error::config(format!(
                        "node {:?}: wireguard private key is empty",
                        self.name
                    )));
                }
                if config.peer_public_key == [0u8; 32] {
                    return Err(Error::config(format!(
                        "node {:?}: wireguard peer public key is empty",
                        self.name
                    )));
                }
                if config.mtu < 576 || config.mtu > 9000 {
                    return Err(Error::config(format!(
                        "node {:?}: wireguard mtu {} is out of range (576-9000)",
                        self.name, config.mtu
                    )));
                }
            }
            ProtocolAuth::Hysteria2(config) | ProtocolAuth::Tuic(config) => {
                if config.auth.is_empty() {
                    return Err(Error::config(format!(
                        "node {:?}: {} requires an authentication string",
                        self.name,
                        self.protocol.as_str()
                    )));
                }
            }
            ProtocolAuth::Naive { .. } => {
                if !matches!(self.transport, Transport::Tcp) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: naive proxy only supports tcp transport",
                        self.name
                    )));
                }
                if !matches!(self.security, Security::None | Security::Tls { .. }) {
                    return Err(Error::unsupported(format!(
                        "node {:?}: naive proxy only supports tls or plain tcp",
                        self.name
                    )));
                }
            }
        }
        if let Some(mux) = &self.mux {
            mux.validate()
                .map_err(|e| e.context(&format!("node {:?}: mux", self.name)))?;
            if !matches!(self.protocol, ProtocolKind::Vless) {
                return Err(Error::unsupported(format!(
                    "node {:?}: mux is only supported by vless",
                    self.name
                )));
            }
            if self.is_vision() {
                return Err(Error::unsupported(format!(
                    "node {:?}: flow {} cannot be combined with mux yet",
                    self.name, FLOW_VISION
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatches_by_scheme() {
        let node = NodeConfig::parse_uri("vless://01020304-0506-0708-090a-0b0c0d0e0f10@a.com:443?security=tls").unwrap();
        assert_eq!(node.protocol, ProtocolKind::Vless);
        let node = NodeConfig::parse_uri("trojan://pw@a.com:443").unwrap();
        assert_eq!(node.protocol, ProtocolKind::Trojan);
        let node = NodeConfig::parse_uri("socks5://a.com:1080").unwrap();
        assert_eq!(node.protocol, ProtocolKind::Socks5);
        assert!(NodeConfig::parse_uri("unknown://a.com").is_err());
    }

    #[test]
    fn rejects_mux_for_non_vless() {
        let mut node = NodeConfig::parse_uri("trojan://pw@a.com:443").unwrap();
        node.mux = Some(MuxConfig::default());
        assert!(node.validate().is_err());
    }
}
