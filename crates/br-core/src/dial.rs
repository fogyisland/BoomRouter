//! 拨号层：把节点配置变成「已就绪的字节流」。
//!
//! 连接顺序：`TCP → [TLS 1.3 / REALITY] → [WebSocket / HTTPUpgrade / gRPC / XHTTP]`。
//! 各出站协议（VLESS / Trojan / VMess …）都复用这里的传输与安全层建立逻辑，
//! 之后再叠加自己的协议握手。

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::config::{NodeConfig, Security, Transport};
use crate::error::{Error, Result};
use crate::grpc::{self, GrpcConfig};
use crate::httpupgrade::{self, HttpUpgradeConfig};
use crate::tls::{
    self, RealityAuth, TlsConfig, TlsStream, VerifyMode,
};
use crate::ws::{self, WsConfig};
use crate::xhttp::{self, XHttpConfig};

use crate::outbound::BoxStream;

/// 报给 REALITY 服务端的客户端版本号，对齐 Xray-core 26.11.9。
pub const CLIENT_VERSION: [u8; 3] = [26, 11, 9];

/// 按节点配置建立传输层（TCP + 可选 TLS + 可选子传输）。
pub async fn connect_transport(
    node: &NodeConfig,
    deadline: tokio::time::Instant,
) -> Result<BoxStream> {
    let tcp = connect_tcp(node, deadline).await?;
    let mut stream: BoxStream = match &node.security {
        Security::None => Box::new(tcp),
        Security::Tls { .. } | Security::Reality { .. } => {
            Box::new(connect_tls(node, tcp, deadline).await?)
        }
        Security::ShadowTls { password, sni } => Box::new(
            timeout_at(
                deadline,
                crate::protocol::shadowtls::connect(tcp, password, sni),
                "shadowtls handshake",
            )
            .await?,
        ),
    };
    match &node.transport {
        Transport::Tcp => {}
        Transport::Ws { path, host } => {
            let ws_host = ws_host_header(node, host.as_deref());
            let ws_config = WsConfig::new(ws_host, path.clone());
            stream = Box::new(
                timeout_at(
                    deadline,
                    ws::connect(stream, &ws_config),
                    "websocket handshake",
                )
                .await?,
            );
        }
        Transport::HttpUpgrade { path, host } => {
            let upgrade_host = ws_host_header(node, host.as_deref());
            let upgrade_config = HttpUpgradeConfig::new(upgrade_host, path.clone());
            stream = Box::new(
                timeout_at(
                    deadline,
                    httpupgrade::connect(stream, &upgrade_config),
                    "httpupgrade handshake",
                )
                .await?,
            );
        }
        Transport::Grpc {
            service_name,
            authority,
            multi_mode,
        } => {
            let grpc_config = GrpcConfig {
                service_name: service_name.clone(),
                authority: authority.clone().or_else(|| Some(grpc_authority(node))),
                user_agent: crate::grpc::DEFAULT_USER_AGENT.to_string(),
                multi_mode: *multi_mode,
            };
            stream = Box::new(
                timeout_at(
                    deadline,
                    grpc::connect(stream, &grpc_config),
                    "grpc handshake",
                )
                .await?,
            );
        }
        Transport::XHttp { path, host } => {
            let xhttp_config = XHttpConfig {
                path: path.clone(),
                host: host.clone().or_else(|| Some(grpc_authority(node))),
                extra_headers: Vec::new(),
            };
            stream = Box::new(
                timeout_at(
                    deadline,
                    xhttp::connect(stream, &xhttp_config),
                    "xhttp handshake",
                )
                .await?,
            );
        }
    }
    Ok(stream)
}

/// gRPC 的默认 `:authority`：优先用 SNI，其次用服务器地址。
pub fn grpc_authority(node: &NodeConfig) -> String {
    match &node.security {
        Security::Tls { sni, .. } | Security::Reality { sni, .. } if !sni.is_empty() => {
            sni.clone()
        }
        _ => node.server.clone(),
    }
}

/// 建立到节点的 TCP 连接。
pub async fn connect_tcp(
    node: &NodeConfig,
    deadline: tokio::time::Instant,
) -> Result<TcpStream> {
    let host = node.server.as_str();
    let tcp = timeout_at(
        deadline,
        async {
            TcpStream::connect((host, node.port))
                .await
                .map_err(|e| Error::Io(e).context("tcp connect"))
        },
        "node tcp connect",
    )
    .await
    .map_err(|e| e.context(&format!("connect node {:?} ({}:{})", node.name, host, node.port)))?;
    if let Err(error) = tcp.set_nodelay(true) {
        crate::warn!("set_nodelay on node connection failed: {error}");
    }
    Ok(tcp)
}

/// 各传输层默认的 ALPN。
pub fn default_alpn(node: &NodeConfig) -> Vec<String> {
    match node.transport {
        Transport::Ws { .. } | Transport::HttpUpgrade { .. } => vec!["http/1.1".to_string()],
        Transport::Grpc { .. } => vec!["h2".to_string()],
        Transport::XHttp { .. } => vec!["h2".to_string()],
        Transport::Tcp => vec!["h2".to_string(), "http/1.1".to_string()],
    }
}

/// 构造 TLS 配置（TLS / REALITY）。
pub fn tls_config_for(node: &NodeConfig) -> Result<TlsConfig> {
    match &node.security {
        Security::Tls {
            sni,
            alpn,
            allow_insecure,
            fingerprint,
        } => {
            let alpn = if node.protocol == crate::config::ProtocolKind::AnyTls {
                // ANYTLS 服务端不协商 ALPN（官方客户端即为空）。
                Vec::new()
            } else if node.protocol == crate::config::ProtocolKind::Naive {
                // NaïveProxy 固定协商 HTTP/2。
                vec!["h2".to_string()]
            } else if alpn.is_empty() {
                default_alpn(node)
            } else {
                alpn.clone()
            };
            Ok(TlsConfig {
                server_name: sni.clone(),
                alpn,
                verify: if *allow_insecure {
                    VerifyMode::Insecure
                } else {
                    VerifyMode::Chain
                },
                reality: None,
                shadowtls_password: None,
                shuffle_extensions: true,
                fingerprint: crate::tls::hello::Fingerprint::parse(fingerprint)?,
            })
        }
        Security::Reality {
            sni,
            public_key,
            short_id,
            fingerprint,
        } => {
            let auth = RealityAuth::new(*public_key, short_id, CLIENT_VERSION)?;
            Ok(TlsConfig {
                server_name: sni.clone(),
                alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                verify: VerifyMode::Insecure,
                reality: Some(auth),
                shadowtls_password: None,
                shuffle_extensions: true,
                fingerprint: crate::tls::hello::Fingerprint::parse(fingerprint)?,
            })
        }
        Security::None => Err(Error::internal(
            "tls_config_for called on a node without tls/reality",
        )),
        Security::ShadowTls { .. } => Err(Error::internal(
            "tls_config_for called on a shadowtls node",
        )),
    }
}

/// 建立 TLS 连接。
pub async fn connect_tls<S>(
    node: &NodeConfig,
    io: S,
    deadline: tokio::time::Instant,
) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let config = tls_config_for(node)?;
    timeout_at(deadline, tls::connect(io, &config), "tls handshake").await
}

/// WebSocket / HTTPUpgrade 的 Host 头。
pub fn ws_host_header(node: &NodeConfig, configured: Option<&str>) -> String {
    if let Some(host) = configured {
        if !host.is_empty() {
            return host.to_string();
        }
    }
    let default_port = match &node.security {
        Security::None => 80,
        _ => 443,
    };
    if node.port == default_port {
        if node.server.contains(':') {
            format!("[{}]", node.server)
        } else {
            node.server.clone()
        }
    } else if node.server.contains(':') {
        format!("[{}]:{}", node.server, node.port)
    } else {
        format!("{}:{}", node.server, node.port)
    }
}

/// 带截止时间的等待，超时统一转成 [`Error::Timeout`]。
pub async fn timeout_at<F, T>(
    deadline: tokio::time::Instant,
    future: F,
    what: &str,
) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    match tokio::time::timeout_at(deadline, future).await {
        Ok(result) => result.map_err(|e| e.context(what)),
        Err(_) => Err(Error::Timeout.context(what)),
    }
}
