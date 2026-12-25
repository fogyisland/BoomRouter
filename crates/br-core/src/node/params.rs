//! 节点传输层、安全层与查询参数解析。
//!
//! 这些结构被所有出站协议共用：VLESS / Trojan / VMess 走 TCP / WS / gRPC / XHTTP 传输，
//! 外层可选 TLS 或 REALITY；Shadowsocks / SOCKS5 / HTTP 则只用其中一部分。

use base64::Engine as _;
use crate::error::{Error, Result};
use crate::grpc::GrpcConfig;
use crate::mux::MuxConfig;

/// 传输层。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// 纯 TCP（协议报文直接跑在 TCP / TLS / REALITY 之上）
    Tcp,
    /// WebSocket（握手路径与 Host 头）
    Ws {
        path: String,
        host: Option<String>,
    },
    /// HTTPUpgrade（HTTP/1.1 Upgrade 后裸字节流透传）
    HttpUpgrade {
        path: String,
        host: Option<String>,
    },
    /// gRPC（HTTP/2 上的 gRPC 双向流）
    Grpc {
        /// 服务名（Xray 默认空串）
        service_name: String,
        /// 覆盖 `:authority`
        authority: Option<String>,
        /// 多路模式（方法名 `TunMulti`）
        multi_mode: bool,
    },
    /// XHTTP（HTTP 分片传输，当前实现 `stream-one` 模式）
    XHttp {
        /// 请求路径
        path: String,
        /// `Host` 头
        host: Option<String>,
    },
}

impl Transport {
    pub fn as_str(&self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Ws { .. } => "ws",
            Transport::HttpUpgrade { .. } => "httpupgrade",
            Transport::Grpc { .. } => "grpc",
            Transport::XHttp { .. } => "xhttp",
        }
    }

    /// 把传输参数追加到链接查询串（各协议共用）。
    pub fn push_query(&self, uri: &mut String) {
        match self {
            Transport::Tcp => uri.push_str("&type=tcp"),
            Transport::Ws { path, host } => {
                uri.push_str("&type=ws&path=");
                uri.push_str(&crate::node::uri::percent_encode(path));
                if let Some(host) = host {
                    uri.push_str("&host=");
                    uri.push_str(&crate::node::uri::percent_encode(host));
                }
            }
            Transport::HttpUpgrade { path, host } => {
                uri.push_str("&type=httpupgrade&path=");
                uri.push_str(&crate::node::uri::percent_encode(path));
                if let Some(host) = host {
                    uri.push_str("&host=");
                    uri.push_str(&crate::node::uri::percent_encode(host));
                }
            }
            Transport::Grpc {
                service_name,
                authority,
                multi_mode,
            } => {
                uri.push_str("&type=grpc");
                if !service_name.is_empty() {
                    uri.push_str("&serviceName=");
                    uri.push_str(&crate::node::uri::percent_encode(service_name));
                }
                if let Some(authority) = authority {
                    uri.push_str("&authority=");
                    uri.push_str(&crate::node::uri::percent_encode(authority));
                }
                if *multi_mode {
                    uri.push_str("&mode=multi");
                }
            }
            Transport::XHttp { path, host } => {
                uri.push_str("&type=xhttp&path=");
                uri.push_str(&crate::node::uri::percent_encode(path));
                if let Some(host) = host {
                    uri.push_str("&host=");
                    uri.push_str(&crate::node::uri::percent_encode(host));
                }
                uri.push_str("&mode=stream-one");
            }
        }
    }
}

/// 外层安全层。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Security {
    /// 明文（仅用于本地测试）
    None,
    /// 标准 TLS 1.3
    Tls {
        sni: String,
        /// 为空表示使用默认（`h2`, `http/1.1`；WS 场景自动退化为 `http/1.1`）
        alpn: Vec<String>,
        allow_insecure: bool,
        /// ClientHello 指纹（chrome / edge / firefox / safari / ios / android / randomized）
        fingerprint: String,
    },
    /// REALITY
    Reality {
        sni: String,
        public_key: [u8; 32],
        short_id: [u8; 8],
        /// 浏览器指纹（chrome / edge / firefox / safari / ios / android / randomized）
        fingerprint: String,
    },
    /// ShadowTLS v3：先与伪装站点完成真实 TLS 1.3 握手（sessionID 注入 HMAC 认证），
    /// 之后在其数据通道上跑内层协议。本身不含加密，内层协议需自带加密（如 SS-2022）。
    ShadowTls {
        password: String,
        sni: String,
    },
}

impl Security {
    pub fn as_str(&self) -> &'static str {
        match self {
            Security::None => "none",
            Security::Tls { .. } => "tls",
            Security::Reality { .. } => "reality",
            Security::ShadowTls { .. } => "shadowtls",
        }
    }

    /// 把安全层参数追加到链接查询串（各协议共用）。
    pub fn push_query(&self, uri: &mut String) {
        match self {
            Security::None => {}
            Security::Tls {
                sni,
                alpn,
                allow_insecure,
                fingerprint,
            } => {
                uri.push_str("&security=tls");
                if !sni.is_empty() {
                    uri.push_str("&sni=");
                    uri.push_str(&crate::node::uri::percent_encode(sni));
                }
                if !alpn.is_empty() {
                    uri.push_str("&alpn=");
                    uri.push_str(&crate::node::uri::percent_encode(&alpn.join(",")));
                }
                if fingerprint != "chrome" && !fingerprint.is_empty() {
                    uri.push_str("&fp=");
                    uri.push_str(&crate::node::uri::percent_encode(fingerprint));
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
                uri.push_str(&crate::node::uri::percent_encode(sni));
                uri.push_str("&fp=");
                uri.push_str(&crate::node::uri::percent_encode(fingerprint));
                uri.push_str("&pbk=");
                uri.push_str(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_key),
                );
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
                uri.push_str(&crate::node::uri::percent_encode(sni));
                uri.push_str("&stlpass=");
                uri.push_str(&crate::node::uri::percent_encode(password));
            }
        }
    }
}

/// 链接查询参数。
#[derive(Default)]
pub struct Params {
    pub encryption: Option<String>,
    pub flow: Option<String>,
    pub security: Option<String>,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub fingerprint: Option<String>,
    pub public_key: Option<String>,
    pub short_id: Option<String>,
    pub allow_insecure: bool,
    pub transport: Option<String>,
    pub header_type: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub mux: Option<String>,
    pub mux_concurrency: Option<String>,
    pub mux_max_conns: Option<String>,
    pub mux_max_reuse: Option<String>,
    pub service_name: Option<String>,
    pub authority: Option<String>,
    pub mode: Option<String>,
    /// 密码（Trojan / Shadowsocks / SOCKS5 / HTTP）
    pub password: Option<String>,
    /// 用户名（SOCKS5 / HTTP）
    pub username: Option<String>,
    /// Shadowsocks 加密方式
    pub method: Option<String>,
    /// VMess alterId
    pub alter_id: Option<String>,
    /// VMess 传输加密方式
    pub vmess_security: Option<String>,
    /// ShadowTLS v3 密码（`security=shadowtls` 时必填）
    pub stl_password: Option<String>,
}

impl Params {
    /// 解析查询串。
    pub fn parse(query: Option<&str>) -> Result<Self> {
        let mut params = Params::default();
        for (key, value) in crate::node::uri::parse_query(query)? {
            // 参数名大小写不敏感（`allowInsecure`、`ALPN` 等写法都要认）。
            params.apply(&key.to_ascii_lowercase(), value)?;
        }
        Ok(params)
    }

    /// 记录一个查询参数。
    pub fn apply(&mut self, key: &str, value: String) -> Result<()> {
        match key {
            "encryption" => self.encryption = Some(value),
            "flow" => self.flow = Some(value),
            "security" => self.security = Some(value.to_ascii_lowercase()),
            "sni" | "peer" => self.sni = Some(value),
            "alpn" => self.alpn = Some(value),
            "fp" => self.fingerprint = Some(value.to_ascii_lowercase()),
            "pbk" => self.public_key = Some(value),
            "sid" => self.short_id = Some(value),
            "allowinsecure" | "allow_insecure" => {
                self.allow_insecure = matches!(
                    value.to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                );
            }
            "type" => self.transport = Some(value.to_ascii_lowercase()),
            "headertype" => self.header_type = Some(value.to_ascii_lowercase()),
            "host" => self.host = Some(value),
            "path" => self.path = Some(value),
            "mux" => self.mux = Some(value),
            "muxconcurrency" => self.mux_concurrency = Some(value),
            "muxmaxconns" => self.mux_max_conns = Some(value),
            "muxmaxreuse" => self.mux_max_reuse = Some(value),
            "servicename" => self.service_name = Some(value),
            "authority" => self.authority = Some(value),
            "mode" => self.mode = Some(value.to_ascii_lowercase()),
            "password" | "pwd" => self.password = Some(value),
            "username" | "user" => self.username = Some(value),
            "method" => self.method = Some(value.to_ascii_lowercase()),
            "alterid" => self.alter_id = Some(value),
            "vmess_security" | "scy" => self.vmess_security = Some(value.to_ascii_lowercase()),
            "stlpass" | "shadowtlspassword" | "shadow-tls-password" => {
                self.stl_password = Some(value)
            }
            // 已知但本实现不使用的参数：spx / pqv 属于 REALITY 服务端侧配置，
            // packetEncoding 属于 XUDP，不影响 TCP 转发
            "spx" | "pqv" | "packetencoding" | "seed" => {}
            // 其余未知参数忽略，保持对上游新参数的前向兼容
            _ => {}
        }
        Ok(())
    }

    /// 构造安全层。
    pub fn build_security(&self, server: &str) -> Result<Security> {
        let security = self.security.as_deref().unwrap_or("none");
        match security {
            "none" | "" => Ok(Security::None),
            "tls" => {
                let sni = self
                    .sni
                    .clone()
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| server.to_string());
                let alpn = match &self.alpn {
                    Some(text) if !text.is_empty() => text
                        .split(',')
                        .map(|item| item.trim().to_string())
                        .filter(|item| !item.is_empty())
                        .collect(),
                    _ => Vec::new(),
                };
                let fingerprint = normalize_fingerprint(self.fingerprint.as_deref())?;
                Ok(Security::Tls {
                    sni,
                    alpn,
                    allow_insecure: self.allow_insecure,
                    fingerprint,
                })
            }
            "reality" => {
                let sni = self
                    .sni
                    .clone()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| Error::config("reality link requires sni"))?;
                let pbk_text = self
                    .public_key
                    .as_deref()
                    .ok_or_else(|| Error::config("reality link requires pbk"))?;
                let public_key = decode_public_key(pbk_text)?;
                let short_id = match &self.short_id {
                    Some(text) if !text.is_empty() => decode_short_id(text)?,
                    _ => [0u8; 8],
                };
                let fingerprint = normalize_fingerprint(self.fingerprint.as_deref())?;
                Ok(Security::Reality {
                    sni,
                    public_key,
                    short_id,
                    fingerprint,
                })
            }
            "shadowtls" => {
                let sni = self
                    .sni
                    .clone()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| Error::config("shadowtls link requires sni (disguise host)"))?;
                let password = self
                    .stl_password
                    .clone()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| Error::config("shadowtls link requires stlpass"))?;
                Ok(Security::ShadowTls { password, sni })
            }
            other => Err(Error::unsupported(format!(
                "unsupported security layer {other:?}"
            ))),
        }
    }

    /// 解析多路复用参数：`mux=1` 开启，`muxConcurrency` / `muxMaxConns` / `muxMaxReuse` 调参。
    pub fn build_mux(&self) -> Result<Option<MuxConfig>> {
        let enabled = match self.mux.as_deref().map(str::trim) {
            None => return Ok(None),
            Some(value) => match value.to_ascii_lowercase().as_str() {
                "" | "0" | "false" | "no" | "off" => false,
                "1" | "true" | "yes" | "on" => true,
                other => {
                    return Err(Error::config(format!(
                        "invalid mux value {other:?}: expected 0 or 1"
                    )))
                }
            },
        };
        if !enabled {
            return Ok(None);
        }
        let mut config = MuxConfig::default();
        if let Some(value) = &self.mux_concurrency {
            config.concurrency =
                parse_u64(value, "muxConcurrency", 1, 1024)? as u32;
        }
        if let Some(value) = &self.mux_max_conns {
            config.max_conns = parse_u64(value, "muxMaxConns", 1, 64)? as u32;
        }
        if let Some(value) = &self.mux_max_reuse {
            config.max_reuse = parse_u64(value, "muxMaxReuse", 0, 65535)? as u32;
        }
        config.validate()?;
        Ok(Some(config))
    }

    /// 构造传输层。
    pub fn build_transport(&self, _server: &str) -> Result<Transport> {
        let transport = self.transport.as_deref().unwrap_or("tcp");
        match transport {
            "tcp" | "raw" | "" => {
                if let Some(header_type) = &self.header_type {
                    if !header_type.is_empty() && header_type != "none" {
                        return Err(Error::unsupported(format!(
                            "tcp header type {header_type:?} is not supported"
                        )));
                    }
                }
                Ok(Transport::Tcp)
            }
            "ws" | "websocket" => {
                let path = self
                    .path
                    .clone()
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| "/".to_string());
                if !path.starts_with('/') {
                    return Err(Error::config(format!(
                        "websocket path {path:?} must start with '/'"
                    )));
                }
                let host = self.host.clone().filter(|value| !value.is_empty());
                Ok(Transport::Ws { path, host })
            }
            "httpupgrade" | "http-upgrade" => {
                let path = self
                    .path
                    .clone()
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| "/".to_string());
                if !path.starts_with('/') {
                    return Err(Error::config(format!(
                        "httpupgrade path {path:?} must start with '/'"
                    )));
                }
                let host = self.host.clone().filter(|value| !value.is_empty());
                Ok(Transport::HttpUpgrade { path, host })
            }
            "xhttp" | "splithttp" => {
                let path = self
                    .path
                    .clone()
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| "/".to_string());
                if !path.starts_with('/') {
                    return Err(Error::config(format!(
                        "xhttp path {path:?} must start with '/'"
                    )));
                }
                if let Some(mode) = self.mode.as_deref() {
                    let mode = mode.trim().to_ascii_lowercase();
                    if !matches!(mode.as_str(), "stream-one" | "one") {
                        return Err(Error::unsupported(format!(
                            "xhttp mode {mode:?} is not supported yet (only stream-one)"
                        )));
                    }
                }
                let host = self.host.clone().filter(|value| !value.is_empty());
                Ok(Transport::XHttp { path, host })
            }
            "grpc" => {
                let service_name = self
                    .service_name
                    .clone()
                    .unwrap_or_default()
                    .trim_matches('/')
                    .to_string();
                let authority = self.authority.clone().filter(|value| !value.is_empty());
                let multi_mode = matches!(
                    self.mode.as_deref().map(str::trim),
                    Some("multi") | Some("multimode")
                );
                let config = GrpcConfig {
                    service_name,
                    authority,
                    user_agent: crate::grpc::DEFAULT_USER_AGENT.to_string(),
                    multi_mode,
                };
                config.validate()?;
                Ok(Transport::Grpc {
                    service_name: config.service_name,
                    authority: config.authority,
                    multi_mode: config.multi_mode,
                })
            }
            other => Err(Error::unsupported(format!(
                "unsupported transport type {other:?}"
            ))),
        }
    }
}

/// 解析无符号整数指令（带范围检查）。
pub fn parse_u64(value: &str, name: &str, min: u64, max: u64) -> Result<u64> {
    let parsed: u64 = value
        .parse()
        .map_err(|_| Error::config(format!("invalid {name} {value:?}: expected integer")))?;
    if parsed < min || parsed > max {
        return Err(Error::config(format!(
            "invalid {name} {parsed}: expected {min}..={max}"
        )));
    }
    Ok(parsed)
}

/// 归一化 ClientHello 指纹名。
pub fn normalize_fingerprint(value: Option<&str>) -> Result<String> {
    let name = value.unwrap_or("chrome").trim().to_ascii_lowercase();
    match name.as_str() {
        "chrome" | "edge" | "firefox" | "safari" | "ios" | "android" | "randomized" | "random" => {
            Ok(name)
        }
        other => Err(Error::unsupported(format!(
            "unsupported fingerprint {other:?}"
        ))),
    }
}

/// 解析 REALITY 公钥（base64url，32 字节）。
pub fn decode_public_key(text: &str) -> Result<[u8; 32]> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(text))
        .map_err(|_| Error::config("reality pbk is not valid base64"))?;
    if bytes.len() != 32 {
        return Err(Error::config(format!(
            "reality pbk must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// 解析 REALITY short id（十六进制，最长 8 字节）。
pub fn decode_short_id(text: &str) -> Result<[u8; 8]> {
    let mut id = [0u8; 8];
    let bytes = text.as_bytes();
    if bytes.len() > 16 {
        return Err(Error::config("reality sid must be at most 8 bytes"));
    }
    let mut index = 0usize;
    while index < bytes.len() {
        let high = hex_value(bytes[index])?;
        let low = if index + 1 < bytes.len() {
            hex_value(bytes[index + 1])?
        } else {
            0
        };
        id[index / 2] = (high << 4) | low;
        index += 2;
    }
    Ok(id)
}

/// 单个十六进制字符的数值。
fn hex_value(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(Error::config("reality sid must be hexadecimal")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_parameters() {
        let params = Params::parse(Some("type=ws&path=%2Fws&host=a.com&security=tls&sni=b.com&fp=chrome&mux=1")).unwrap();
        assert_eq!(params.transport.as_deref(), Some("ws"));
        assert_eq!(params.path.as_deref(), Some("/ws"));
        assert_eq!(params.host.as_deref(), Some("a.com"));
        assert_eq!(params.security.as_deref(), Some("tls"));
        let security = params.build_security("example.com").unwrap();
        assert!(matches!(security, Security::Tls { .. }));
        let transport = params.build_transport("example.com").unwrap();
        assert!(matches!(transport, Transport::Ws { .. }));
        assert!(params.build_mux().unwrap().is_some());
    }

    #[test]
    fn rejects_unknown_fingerprint_and_transport() {
        let params = Params::parse(Some("security=tls&fp=nope")).unwrap();
        assert!(params.build_security("a.com").is_err());
        let params = Params::parse(Some("type=quic")).unwrap();
        assert!(params.build_transport("a.com").is_err());
    }

    #[test]
    fn decodes_reality_fields() {
        use base64::Engine;
        let pbk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x22u8; 32]);
        let key = decode_public_key(&pbk).unwrap();
        assert_eq!(key, [0x22u8; 32]);
        let sid = decode_short_id("ab12").unwrap();
        assert_eq!(sid[0], 0xab);
        assert_eq!(sid[1], 0x12);
        assert!(decode_short_id("zz").is_err());
    }
}
