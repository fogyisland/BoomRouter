//! Hysteria2 出站协议（QUIC 传输）。
//!
//! 实现分层：
//!
//! `QUIC (quinn + rustls/ring) → HTTP/3 认证 → TCP relay / UDP relay`
//!
//! - **HTTP/3 认证**：自研最小 h3 客户端（见 [`h3`] 模块）——控制流 SETTINGS、
//!   QPACK 静态表编码请求头、HPACK Huffman 解码响应头，仅覆盖认证路径。
//! - **TCP relay**：每条连接一个 QUIC 双向流，`0x401 TCPRequest` 帧握手
//!   （RFC: PROTOCOL.md "Proxy Requests / TCP"）。
//! - **UDP relay**：QUIC Unreliable Datagram 承载 `UDPMessage`，支持分片重组
//!   （RFC 9221 datagram + Hysteria2 会话/分片头）。
//! - **Salamander 混淆**：支持 `obfs=salamander`（8 字节随机盐 + `BLAKE2b-256(psk || salt)`
//!   流式异或封装，通过自定义 `quinn::AsyncUdpSocket` 透明包裹）。
//!
//! 限定：每条 [`connect`] / [`connect_udp`] 隧道复用或新建 QUIC 连接；
//! 带宽参数只用于认证协商，不做 BRUTAL 拥塞控制（依赖 quinn 默认 cubic）。

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::config::NodeConfig;
use crate::dial::timeout_at;
use crate::error::{Error, Result};
use crate::node::quic::QuicConfig;
use crate::protocol::address::Address;
use crate::protocol::h3::{self, H3Response};

use super::h3::{
    read_exact_error as h3_read_exact_error, read_varint, read_varint_from_stream, put_varint,
    varint_len, write_error as h3_write_error,
};

/// Hysteria2 TCPRequest 帧类型（官方 `protocol.FrameTypeTCPRequest`）。
const FRAME_TCP_REQUEST: u64 = 0x401;

/// 认证路径中使用的 HTTP/3 host（官方 `protocol.URLHost`）。
const HYSTERIA_URL_HOST: &str = "hysteria";

/// 认证请求路径（官方 `protocol.URLPath`）。
const HYSTERIA_URL_PATH: &str = "/auth";

/// 帧字段最大长度上限（官方 `protocol.MaxPaddingLength`），防 DoS。
const MAX_PADDING_LENGTH: u64 = 4096;

/// 响应消息最大长度（官方 `protocol.MaxMessageLength`）。
const MAX_MESSAGE_LENGTH: u64 = 2048;

/// 地址最大长度（官方 `protocol.MaxAddressLength`）。
const MAX_ADDRESS_LENGTH: u64 = 2048;

/// TCPRequest 随机 padding 的长度区间（模仿官方客户端的握手混淆）。
const TCP_REQUEST_PADDING_RANGE: std::ops::Range<usize> = 64..192;

/// QUIC 空闲超时。
const QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// QUIC keep-alive 间隔（小于空闲超时的一半）。
const QUIC_KEEP_ALIVE: Duration = Duration::from_secs(15);

/// Hysteria2 节点配置。
///
/// [`QuicConfig`] 字段语义见其文档；支持 `obfs=salamander`。
fn node_quic_config(node: &NodeConfig) -> Result<&QuicConfig> {
    match &node.auth {
        crate::node::ProtocolAuth::Hysteria2(config) => Ok(config),
        other => Err(Error::internal(format!(
            "hysteria2 outbound called with non-hysteria2 auth {:?}",
            std::mem::discriminant(other)
        ))),
    }
}

/// TCP 出站：经 Hysteria2 节点转发到 `address:port`（复用已认证的 QUIC 连接）。
pub async fn connect(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<Box<dyn crate::outbound::AsyncStream>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let connection = get_or_establish_pooled(node, deadline).await?;
    match open_tcp_relay(&connection, address, port, deadline).await {
        Ok(stream) => Ok(Box::new(Hy2TcpStream::new(stream.0, stream.1))),
        Err(_) => {
            evict_pooled(node).await;
            let fresh = get_or_establish_pooled(node, deadline).await?;
            let stream = open_tcp_relay(&fresh, address, port, deadline).await?;
            Ok(Box::new(Hy2TcpStream::new(stream.0, stream.1)))
        }
    }
}

fn hy2_pool() -> &'static tokio::sync::Mutex<std::collections::HashMap<String, quinn::Connection>> {
    static POOL: OnceLock<tokio::sync::Mutex<std::collections::HashMap<String, quinn::Connection>>> =
        OnceLock::new();
    POOL.get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()))
}

fn hy2_pool_key(node: &NodeConfig, config: &QuicConfig) -> String {
    format!(
        "{}:{}|{}|{}|{}|{}|{}",
        node.server,
        node.port,
        config.sni.as_deref().unwrap_or(""),
        config.allow_insecure,
        config.auth,
        config.obfs.as_deref().unwrap_or(""),
        config.obfs_password.as_deref().unwrap_or("")
    )
}

async fn evict_pooled(node: &NodeConfig) {
    if let Ok(config) = node_quic_config(node) {
        let key = hy2_pool_key(node, config);
        hy2_pool().lock().await.remove(&key);
    }
}

async fn get_or_establish_pooled(
    node: &NodeConfig,
    deadline: tokio::time::Instant,
) -> Result<quinn::Connection> {
    let config = node_quic_config(node)?;
    let key = hy2_pool_key(node, config);
    {
        let mut guard = hy2_pool().lock().await;
        if let Some(conn) = guard.get(&key) {
            if conn.close_reason().is_none() {
                return Ok(conn.clone());
            }
            guard.remove(&key);
        }
    }
    let (connection, response) = establish(node, deadline).await?;
    ensure_auth_ok(&response)?;
    hy2_pool().lock().await.insert(key, connection.clone());
    Ok(connection)
}

/// UDP 出站：经 Hysteria2 节点建立一个 UDP 会话（独占 QUIC 连接）。
pub async fn connect_udp(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<Hy2UdpSession> {
    let deadline = tokio::time::Instant::now() + timeout;
    let (connection, response) = establish(node, deadline).await?;
    ensure_auth_ok(&response)?;
    if !matches!(response.header("hysteria-udp"), Some("true") | Some("True")) {
        return Err(Error::Unsupported(
            "hysteria2 server does not enable udp relay".to_string(),
        ));
    }
    Hy2UdpSession::new(connection, address, port)
}

/// 校验认证响应状态（非 233 即失败，按规范断开）。
fn ensure_auth_ok(response: &H3Response) -> Result<()> {
    if response.status != 233 {
        return Err(Error::Auth(format!(
            "hysteria2 auth rejected by server (status {})",
            response.status
        )));
    }
    Ok(())
}

/// 完成 QUIC 握手 + HTTP/3 认证，返回可用的 QUIC 连接与认证响应。
async fn establish(
    node: &NodeConfig,
    deadline: tokio::time::Instant,
) -> Result<(quinn::Connection, H3Response)> {
    let config = node_quic_config(node)?;
    if let Some(obfs) = config.obfs.as_deref() {
        if !obfs.eq_ignore_ascii_case("salamander") {
            return Err(Error::unsupported(format!(
                "hysteria2 obfs {obfs:?} is not supported"
            )));
        }
        if config
            .obfs_password
            .as_deref()
            .is_none_or(|p| p.is_empty())
        {
            return Err(Error::config(
                "hysteria2 salamander obfs requires non-empty obfs-password",
            ));
        }
    }
    let connection = connect_quic(node, config, deadline).await?;
    let rx_bps = config.down_mbps.unwrap_or(0) as u64 * 1_000_000 / 8;
    let response = timeout_at(
        deadline,
        auth_over_h3(&connection, &config.auth, rx_bps),
        "hysteria2 http/3 auth",
    )
    .await?;
    Ok((connection, response))
}

/// 建立 QUIC 连接（复用全局客户端 endpoint，支持 `mport` 端口跳跃与 Salamander 混淆）。
async fn connect_quic(
    node: &NodeConfig,
    config: &QuicConfig,
    deadline: tokio::time::Instant,
) -> Result<quinn::Connection> {
    let endpoint = match config.obfs.as_deref() {
        Some(obfs) if obfs.eq_ignore_ascii_case("salamander") => {
            let password = config.obfs_password.as_deref().unwrap_or_default();
            salamander_endpoint(password).await?
        }
        _ => shared_endpoint()?.clone(),
    };
    let port = pick_hop_port(node.port, config.ports.as_deref());
    let remote = resolve_server(&node.server, port, deadline).await?;
    let client_config = quinn_client_config(config)?;
    let server_name = config
        .sni
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or(&node.server);
    let connecting = timeout_at(
        deadline,
        async {
            endpoint
                .connect_with(client_config, remote, server_name)
                .map_err(|error| Error::Protocol(format!("quic connect: {error}")))?
                .await
                .map_err(|error| Error::Protocol(format!("quic handshake: {error}")))
        },
        "hysteria2 quic handshake",
    )
    .await?;
    Ok(connecting)
}

/// 从 `mport`（如 `20000-30000,40000`）中挑选一个目标端口；解析失败时回落到默认端口。
fn pick_hop_port(default_port: u16, ports: Option<&str>) -> u16 {
    let Some(spec) = ports.map(str::trim).filter(|s| !s.is_empty()) else {
        return default_port;
    };
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if start > 0 && end >= start {
                    ranges.push((start, end));
                }
            }
        } else if let Ok(p) = part.parse::<u16>() {
            if p > 0 {
                ranges.push((p, p));
            }
        }
    }
    if ranges.is_empty() {
        return default_port;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64 ^ d.as_secs())
        .unwrap_or(1);
    let (start, end) = ranges[(nanos as usize) % ranges.len()];
    let span = u64::from(end - start) + 1;
    start + (nanos % span) as u16
}

/// 解析服务器地址。
pub(crate) async fn resolve_server(
    server: &str,
    port: u16,
    _deadline: tokio::time::Instant,
) -> Result<SocketAddr> {
    let mut addrs = tokio::net::lookup_host((server, port))
        .await
        .map_err(|error| Error::Io(io::Error::new(error.kind(), format!("resolve {server}: {error}"))))?;
    let remote = addrs
        .next()
        .ok_or_else(|| Error::NotFound(format!("no address resolved for {server}")))?;
    Ok(remote)
}

/// 全局共享的 QUIC 客户端 endpoint（绑定任意本地端口，进程生命周期复用）。
pub(crate) fn shared_endpoint() -> Result<&'static quinn::Endpoint> {
    static ENDPOINT: OnceLock<quinn::Endpoint> = OnceLock::new();
    if let Some(endpoint) = ENDPOINT.get() {
        return Ok(endpoint);
    }
    let endpoint = quinn::Endpoint::client(SocketAddr::from(([0, 0, 0, 0], 0)))
        .map_err(|error| Error::Io(io::Error::new(error.kind(), format!("quic client bind: {error}"))))?;
    Ok(ENDPOINT.get_or_init(|| endpoint))
}

/// 组装 quinn 客户端配置（rustls TLS + 传输参数）。
fn quinn_client_config(config: &QuicConfig) -> Result<quinn::ClientConfig> {
    quinn_client_config_with_alpn(config, &[b"h3".to_vec()])
}

/// 组装指定 ALPN 列表的 quinn 客户端配置。
pub(crate) fn quinn_client_config_with_alpn(
    config: &QuicConfig,
    alpn_protocols: &[Vec<u8>],
) -> Result<quinn::ClientConfig> {
    #[allow(deprecated)] // ring provider 无后量子算法，但 QUIC 隧道场景无需 PQ。
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| Error::Tls(format!("rustls config: {error}")))?;
    let mut tls_config = if config.allow_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier {
                supported_schemes: provider.signature_verification_algorithms.supported_schemes(),
            }))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .roots
            .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    tls_config.alpn_protocols = alpn_protocols.to_vec();

    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|error| Error::Tls(format!("quic tls config: {error}")))?;
    let idle_timeout = quinn::IdleTimeout::try_from(QUIC_IDLE_TIMEOUT)
        .map_err(|error| Error::Config(format!("quic idle timeout: {error:?}")))?;
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(idle_timeout));
    transport.keep_alive_interval(Some(QUIC_KEEP_ALIVE));
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
    client_config.transport_config(Arc::new(transport));
    Ok(client_config)
}

/// 跳过证书校验的 verifier（`allow_insecure` 节点）。
///
/// 注：`rustls::crypto::ring::default_provider` 被标记弃用是因为其不含
/// 后量子密钥交换；Hysteria2 服务端当前普遍不启用 PQ，故直接沿用。
#[derive(Debug)]
struct InsecureCertVerifier {
    supported_schemes: Vec<rustls::SignatureScheme>,
}

impl rustls::client::danger::ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported_schemes.clone()
    }
}

/// 通过 HTTP/3 完成认证，返回响应。
///
/// 认证请求（RFC: PROTOCOL.md "Authentication & HTTP/3 masquerading"）：
/// `POST /auth` + `Hysteria-Auth` / `Hysteria-CC-RX` / `Hysteria-Padding`。
async fn auth_over_h3(
    connection: &quinn::Connection,
    auth: &str,
    rx_bps: u64,
) -> Result<H3Response> {
    h3::authenticate(
        connection,
        &h3::AuthRequest {
            method: "POST",
            scheme: "https",
            authority: HYSTERIA_URL_HOST,
            path: HYSTERIA_URL_PATH,
            headers: vec![
                ("hysteria-auth".to_string(), auth.to_string()),
                ("hysteria-cc-rx".to_string(), rx_bps.to_string()),
                ("hysteria-padding".to_string(), random_padding()),
            ],
        },
    )
    .await
}

/// 生成随机小写字母 padding（模仿官方客户端的握手混淆）。
fn random_padding() -> String {
    use ring::rand::SecureRandom;
    let rng = ring::rand::SystemRandom::new();
    let mut seed = [0u8; 8];
    if rng.fill(&mut seed).is_err() {
        seed = [0x5a; 8];
    }
    let span = TCP_REQUEST_PADDING_RANGE.end - TCP_REQUEST_PADDING_RANGE.start;
    let length = TCP_REQUEST_PADDING_RANGE.start + u64::from_le_bytes(seed) as usize % span;
    let mut bytes = vec![0u8; length];
    if rng.fill(&mut bytes).is_err() {
        bytes.iter_mut().for_each(|byte| *byte = 0x41);
    }
    bytes
        .iter_mut()
        .for_each(|byte| *byte = b'a' + (*byte % 26));
    String::from_utf8(bytes).unwrap_or_default()
}

/// 打开 TCP relay 双向流并完成 0x401 握手，返回原始收发流。
async fn open_tcp_relay(
    connection: &quinn::Connection,
    address: &Address,
    port: u16,
    deadline: tokio::time::Instant,
) -> Result<(quinn::SendStream, quinn::RecvStream)> {
    let target = format!("{address}:{port}");
    let request = encode_tcp_request(&target, &random_padding())?;
    let mut stream = timeout_at(
        deadline,
        async {
            connection
                .open_bi()
                .await
                .map_err(|error| Error::Protocol(format!("hysteria2 open stream: {error}")))
        },
        "hysteria2 open stream",
    )
    .await?;
    timeout_at(
        deadline,
        async {
            stream
                .0
                .write_all(&request)
                .await
                .map_err(|error| h3_write_error(error, "hysteria2 tcp request write"))
        },
        "hysteria2 tcp request",
    )
    .await?;
    let (ok, message) = timeout_at(
        deadline,
        read_tcp_response(&mut stream.1),
        "hysteria2 tcp response",
    )
    .await?;
    if !ok {
        return Err(Error::Protocol(format!(
            "hysteria2 tcp relay rejected: {message}"
        )));
    }
    Ok(stream)
}

/// 编码 TCPRequest 帧（官方 `protocol.WriteTCPRequest`）：
/// `0x401 varint + 地址长度 varint + 地址 + padding 长度 varint + padding`。
fn encode_tcp_request(target: &str, padding: &str) -> Result<Vec<u8>> {
    let addr_len = target.len() as u64;
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return Err(Error::Protocol(format!(
            "hysteria2 target length out of range: {addr_len}"
        )));
    }
    let padding_len = padding.len() as u64;
    if padding_len > MAX_PADDING_LENGTH {
        return Err(Error::Protocol(format!(
            "hysteria2 padding length out of range: {padding_len}"
        )));
    }
    let mut frame = Vec::with_capacity(
        1 + 1 + target.len() + 1 + padding.len() + 8,
    );
    put_varint(&mut frame, FRAME_TCP_REQUEST);
    put_varint(&mut frame, addr_len);
    frame.extend_from_slice(target.as_bytes());
    put_varint(&mut frame, padding_len);
    frame.extend_from_slice(padding.as_bytes());
    Ok(frame)
}

/// 读取 TCPResponse（官方 `protocol.ReadTCPResponse`）：
/// `状态 u8 + 消息长度 varint + 消息 + padding 长度 varint + padding`。
async fn read_tcp_response(
    stream: &mut quinn::RecvStream,
) -> Result<(bool, String)> {
    let mut status = [0u8; 1];
    stream
        .read_exact(&mut status)
        .await
        .map_err(|error| h3_read_exact_error(error, "hysteria2 tcp response status read"))?;
    let message_len = read_varint_from_stream(stream).await?;
    if message_len > MAX_MESSAGE_LENGTH {
        return Err(Error::Protocol(format!(
            "hysteria2 response message too long: {message_len}"
        )));
    }
    let mut message = vec![0u8; message_len as usize];
    if message_len > 0 {
        stream
            .read_exact(&mut message)
            .await
            .map_err(|error| h3_read_exact_error(error, "hysteria2 tcp response message read"))?;
    }
    let padding_len = read_varint_from_stream(stream).await?;
    if padding_len > MAX_PADDING_LENGTH {
        return Err(Error::Protocol(format!(
            "hysteria2 response padding too long: {padding_len}"
        )));
    }
    if padding_len > 0 {
        let mut sink = vec![0u8; padding_len as usize];
        stream
            .read_exact(&mut sink)
            .await
            .map_err(|error| h3_read_exact_error(error, "hysteria2 tcp response padding read"))?;
    }
    let message = String::from_utf8_lossy(&message).into_owned();
    Ok((status[0] == 0, message))
}

/// TCP relay 字节流：QUIC 双向流的透传封装。
pub struct Hy2TcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl Hy2TcpStream {
    fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self { send, recv }
    }
}

impl AsyncRead for Hy2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // 命中的是 quinn 固有的 poll_write（返回 WriteError），映射为 io::Error。
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(Into::into)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // QUIC 流的 shutdown = 发送 FIN。
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Hysteria2 UDP 会话：QUIC Unreliable Datagram 承载的 UDP 中继。
///
/// 每条报文按 `UDPMessage` 编码（官方 `protocol.UDPMessage`）：
/// `SessionID u32 BE + PacketID u16 BE + FragID u8 + FragCount u8 +
/// 地址长度 varint + 地址 + 载荷`。超过单 datagram 上限的载荷自动分片。
pub struct Hy2UdpSession {
    connection: quinn::Connection,
    session_id: u32,
    next_packet_id: AtomicU16,
    target: String,
    /// 单 datagram 载荷上限（`max_datagram_size` 减去协议头）。
    fragment_size: usize,
    receiver: mpsc::Receiver<std::result::Result<Vec<u8>, Error>>,
}

impl Hy2UdpSession {
    /// 建立会话：分配 Session ID 并启动接收重组任务。
    fn new(connection: quinn::Connection, address: &Address, port: u16) -> Result<Self> {
        let fragment_size = connection.max_datagram_size().ok_or_else(|| {
            Error::Unsupported("hysteria2 server does not support QUIC datagrams".to_string())
        })? - udp_header_size(&format!("{address}:{port}"));
        if fragment_size < 1 {
            return Err(Error::Protocol(
                "hysteria2 datagram size too small for udp relay".to_string(),
            ));
        }
        let session_id = random_u32();
        let (sender, receiver) = mpsc::channel(64);
        tokio::spawn(receive_loop(connection.clone(), session_id, sender));
        Ok(Self {
            connection,
            session_id,
            next_packet_id: AtomicU16::new(0),
            target: format!("{address}:{port}"),
            fragment_size,
            receiver,
        })
    }

    /// 发送一条 UDP 报文（自动分片，超过分片上限时报错）。
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        if payload.is_empty() {
            return Err(Error::Protocol(
                "hysteria2 udp payload must not be empty".to_string(),
            ));
        }
        let fragment_count = payload.len().div_ceil(self.fragment_size);
        if fragment_count > u8::MAX as usize {
            return Err(Error::Protocol(format!(
                "hysteria2 udp payload too large: {} bytes (max {})",
                payload.len(),
                self.fragment_size * u8::MAX as usize
            )));
        }
        let packet_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        for fragment_id in 0..fragment_count {
            let start = fragment_id * self.fragment_size;
            let end = (start + self.fragment_size).min(payload.len());
            let message = encode_udp_message(
                self.session_id,
                packet_id,
                fragment_id as u8,
                fragment_count as u8,
                &self.target,
                &payload[start..end],
            );
            let datagram = Bytes::copy_from_slice(&message);
            self.connection
                .send_datagram(datagram)
                .map_err(|error| Error::Protocol(format!("hysteria2 udp send: {error}")))?;
        }
        Ok(())
    }

    /// 接收一条 UDP 报文；连接关闭时返回 `Ok(None)`。
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        match self.receiver.recv().await {
            Some(Ok(payload)) => Ok(Some(payload)),
            Some(Err(error)) => Err(error),
            None => Ok(None),
        }
    }
}

impl Drop for Hy2UdpSession {
    fn drop(&mut self) {
        // 接收任务随连接关闭而退出；这里只需让任务停止阻塞。
        self.connection.close(0x100u32.into(), b"session closed");
    }
}

/// 单条报文的协议头大小（会话 + 分片 + 地址）。
fn udp_header_size(target: &str) -> usize {
    4 + 2 + 1 + 1 + varint_len(target.len() as u64) + target.len()
}

/// 编码 UDPMessage。
fn encode_udp_message(
    session_id: u32,
    packet_id: u16,
    fragment_id: u8,
    fragment_count: u8,
    target: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut message = Vec::with_capacity(udp_header_size(target) + payload.len());
    message.extend_from_slice(&session_id.to_be_bytes());
    message.extend_from_slice(&packet_id.to_be_bytes());
    message.push(fragment_id);
    message.push(fragment_count);
    put_varint(&mut message, target.len() as u64);
    message.extend_from_slice(target.as_bytes());
    message.extend_from_slice(payload);
    message
}

/// 解析后的 UDPMessage 字段（官方 `protocol.ParseUDPMessage`）。
struct UdpMessage<'a> {
    session_id: u32,
    packet_id: u16,
    fragment_id: u8,
    fragment_count: u8,
    /// 服务端回显的目标地址；客户端发送方向自带地址，响应方向仅作参考。
    #[allow(dead_code)]
    address: String,
    payload: &'a [u8],
}

/// 解析 UDPMessage（官方 `protocol.ParseUDPMessage`）。
fn parse_udp_message(message: &[u8]) -> Result<UdpMessage<'_>> {
    if message.len() < 8 {
        return Err(Error::Protocol(
            "hysteria2 udp message truncated".to_string(),
        ));
    }
    let (addr_len, consumed) = read_varint(&message[8..])
        .map_err(|error| Error::Protocol(format!("hysteria2 udp address length: {error:?}")))?;
    if addr_len == 0 || addr_len > MAX_MESSAGE_LENGTH {
        return Err(Error::Protocol(format!(
            "hysteria2 udp address length out of range: {addr_len}"
        )));
    }
    let address_start = 8 + consumed;
    let address_end = address_start + addr_len as usize;
    if message.len() <= address_end {
        return Err(Error::Protocol(
            "hysteria2 udp message truncated after address".to_string(),
        ));
    }
    Ok(UdpMessage {
        session_id: u32::from_be_bytes([message[0], message[1], message[2], message[3]]),
        packet_id: u16::from_be_bytes([message[4], message[5]]),
        fragment_id: message[6],
        fragment_count: message[7],
        address: String::from_utf8_lossy(&message[address_start..address_end]).into_owned(),
        payload: &message[address_end..],
    })
}

/// 接收重组循环：读 QUIC datagram，按会话过滤并按 PacketID 重组分片。
async fn receive_loop(
    connection: quinn::Connection,
    session_id: u32,
    sender: mpsc::Sender<std::result::Result<Vec<u8>, Error>>,
) {
    struct Pending {
        fragment_count: u8,
        received: u8,
        fragments: Vec<Option<Vec<u8>>>,
    }
    let mut pending: std::collections::HashMap<u16, Pending> = std::collections::HashMap::new();
    loop {
        let datagram = match connection.read_datagram().await {
            Ok(datagram) => datagram,
            Err(_) => {
                let _ = sender
                    .send(Err(Error::Protocol(
                        "hysteria2 udp session closed by connection".to_string(),
                    )))
                    .await;
                return;
            }
        };
        let message = match parse_udp_message(&datagram) {
            Ok(message) => message,
            Err(_) => continue,
        };
        if message.session_id != session_id {
            continue;
        }
        let fragment_count = message.fragment_count;
        if fragment_count == 0 || message.fragment_id >= fragment_count {
            continue;
        }
        if fragment_count == 1 {
            if sender.send(Ok(message.payload.to_vec())).await.is_err() {
                return;
            }
            continue;
        }
        let entry = pending
            .entry(message.packet_id)
            .or_insert(Pending {
                fragment_count,
                received: 0,
                fragments: vec![None; fragment_count as usize],
            });
        // 先校验分片总数一致再索引：否则不同 fragment_count 的报文会让
        // fragment_id 越界 panic（整个 UDP 会话任务崩溃）。
        if entry.fragment_count != fragment_count {
            continue;
        }
        let fragment_id = message.fragment_id as usize;
        let Some(fragment_slot) = entry.fragments.get_mut(fragment_id) else {
            continue;
        };
        if fragment_slot.is_some() {
            continue;
        }
        *fragment_slot = Some(message.payload.to_vec());
        entry.received += 1;
        if entry.received == entry.fragment_count {
            let mut full = Vec::new();
            for part in entry.fragments.drain(..).flatten() {
                full.extend_from_slice(&part);
            }
            pending.remove(&message.packet_id);
            if sender.send(Ok(full)).await.is_err() {
                return;
            }
        }
    }
}

/// 生成随机 u32（会话 ID）。
fn random_u32() -> u32 {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 4];
    match ring::rand::SystemRandom::new().fill(&mut bytes) {
        Ok(()) => u32::from_le_bytes(bytes),
        Err(_) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() ^ (d.as_secs() as u32).rotate_left(16))
            .unwrap_or(0x5e5e_5e5e),
    }
}

/// 按 Salamander 密码缓存的 QUIC endpoint 池。
fn salamander_endpoints(
) -> &'static tokio::sync::Mutex<std::collections::HashMap<String, quinn::Endpoint>> {
    static POOL: OnceLock<tokio::sync::Mutex<std::collections::HashMap<String, quinn::Endpoint>>> =
        OnceLock::new();
    POOL.get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()))
}

async fn salamander_endpoint(password: &str) -> Result<quinn::Endpoint> {
    let mut guard = salamander_endpoints().lock().await;
    if let Some(ep) = guard.get(password) {
        return Ok(ep.clone());
    }
    let std_sock = std::net::UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)))
        .map_err(|error| Error::Io(io::Error::new(error.kind(), format!("salamander bind: {error}"))))?;
    std_sock
        .set_nonblocking(true)
        .map_err(|error| Error::Io(io::Error::new(error.kind(), format!("salamander nonblocking: {error}"))))?;
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let inner = runtime
        .wrap_udp_socket(std_sock)
        .map_err(|error| Error::Io(io::Error::new(error.kind(), format!("salamander wrap: {error}"))))?;
    let wrapped = Arc::new(SalamanderUdpSocket {
        inner,
        psk: password.as_bytes().to_vec(),
        rng: SystemRandom::new(),
    });
    let ep = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        wrapped,
        runtime,
    )
    .map_err(|error| Error::Io(io::Error::new(error.kind(), format!("salamander endpoint: {error}"))))?;
    guard.insert(password.to_string(), ep.clone());
    Ok(ep)
}

#[derive(Debug)]
struct SalamanderUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    psk: Vec<u8>,
    rng: SystemRandom,
}

impl quinn::AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let mut salt = [0u8; 8];
        self.rng
            .fill(&mut salt)
            .map_err(|_| io::Error::other("salamander random salt failed"))?;
        let sealed = salamander_seal(&self.psk, &salt, transmit.contents);
        let wrapped = quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &sealed,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&wrapped)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(count)) => {
                for i in 0..count {
                    let len = meta[i].len;
                    if let Some(plain_len) = salamander_open_in_place(&self.psk, &mut bufs[i][..len]) {
                        meta[i].len = plain_len;
                        meta[i].stride = plain_len;
                    } else {
                        meta[i].len = 0;
                        meta[i].stride = 0;
                    }
                }
                Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

/// Salamander 出站封装：`[8 字节随机盐] || [payload ^ BLAKE2b-256(psk || salt)]`。
fn salamander_seal(psk: &[u8], salt: &[u8; 8], payload: &[u8]) -> Vec<u8> {
    let key = blake2b_256(&[psk, salt]);
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(salt);
    for (idx, &byte) in payload.iter().enumerate() {
        out.push(byte ^ key[idx % 32]);
    }
    out
}

/// Salamander 入站解封（原地修改缓冲区），返回明文长度；报文过短时返回 `None`。
fn salamander_open_in_place(psk: &[u8], packet: &mut [u8]) -> Option<usize> {
    if packet.len() < 8 {
        return None;
    }
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&packet[..8]);
    let key = blake2b_256(&[psk, &salt]);
    let plain_len = packet.len() - 8;
    for i in 0..plain_len {
        packet[i] = packet[8 + i] ^ key[i % 32];
    }
    Some(plain_len)
}

// -------------------- BLAKE2b-256（RFC 7693）--------------------

const BLAKE2B_IV: [u64; 8] = [
    0x6A09_E667_F3BC_C908,
    0xBB67_AE85_84CA_A73B,
    0x3C6E_F372_FE94_F82B,
    0xA54F_F53A_5F1D_36F1,
    0x510E_527F_ADE6_82D1,
    0x9B05_688C_2B3E_6C1F,
    0x1F83_D9AB_FB41_BD6B,
    0x5BE0_CD19_137E_2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn blake2b_compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    let mut m = [0u64; 16];
    for (i, chunk) in block.chunks_exact(8).enumerate() {
        m[i] = u64::from_le_bytes(chunk.try_into().unwrap());
    }
    macro_rules! g {
        ($a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($x);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(32);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(24);
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($y);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(63);
        };
    }
    for s in BLAKE2B_SIGMA {
        g!(0, 4, 8, 12, m[s[0]], m[s[1]]);
        g!(1, 5, 9, 13, m[s[2]], m[s[3]]);
        g!(2, 6, 10, 14, m[s[4]], m[s[5]]);
        g!(3, 7, 11, 15, m[s[6]], m[s[7]]);
        g!(0, 5, 10, 15, m[s[8]], m[s[9]]);
        g!(1, 6, 11, 12, m[s[10]], m[s[11]]);
        g!(2, 7, 8, 13, m[s[12]], m[s[13]]);
        g!(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

fn blake2b_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0000 ^ 32;
    let total_len: usize = parts.iter().map(|p| p.len()).sum();
    if total_len == 0 {
        blake2b_compress(&mut h, &[0u8; 128], 0, true);
    } else {
        let mut buf = Vec::with_capacity(total_len);
        for part in parts {
            buf.extend_from_slice(part);
        }
        let chunks = buf.chunks(128);
        let n_chunks = chunks.len();
        let mut offset = 0u128;
        for (idx, chunk) in chunks.enumerate() {
            let mut block = [0u8; 128];
            block[..chunk.len()].copy_from_slice(chunk);
            offset += chunk.len() as u128;
            blake2b_compress(&mut h, &block, offset, idx + 1 == n_chunks);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h[..4].iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trips_all_widths() {
        for value in [0u64, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, (1u64 << 62) - 1] {
            let mut buffer = Vec::new();
            put_varint(&mut buffer, value);
            let (decoded, consumed) = read_varint(&buffer).unwrap();
            assert_eq!(decoded, value, "value {value}");
            assert_eq!(consumed, buffer.len());
            assert_eq!(consumed, varint_len(value), "encoded length for {value}");
        }
        // QUIC varint 两字节形 = 0x4000 + 值：0x401 → 0x44 0x01。
        let mut buffer = Vec::new();
        put_varint(&mut buffer, 0x401);
        assert_eq!(buffer, vec![0x44, 0x01]);
    }

    #[test]
    fn tcp_request_matches_official_format() {
        let frame = encode_tcp_request("example.com:443", "").unwrap();
        // 0x401(varint 2B) + 15(1B) + "example.com:443" + 0 padding(1B)
        assert_eq!(frame[0..2], vec![0x44, 0x01]);
        assert_eq!(frame[2], 15);
        assert_eq!(&frame[3..18], b"example.com:443");
        assert_eq!(frame[18], 0);
        assert_eq!(frame.len(), 19);
    }

    #[test]
    fn tcp_request_rejects_oversized_target() {
        let target = "a".repeat(MAX_ADDRESS_LENGTH as usize + 1);
        assert!(encode_tcp_request(&target, "").is_err());
    }

    #[tokio::test]
    async fn udp_message_round_trips() {
        let message = encode_udp_message(0x0102_0304, 0x0506, 1, 3, "[::1]:53", &[1u8, 2, 3]);
        let parsed = parse_udp_message(&message).unwrap();
        assert_eq!(parsed.session_id, 0x0102_0304);
        assert_eq!(parsed.packet_id, 0x0506);
        assert_eq!(parsed.fragment_id, 1);
        assert_eq!(parsed.fragment_count, 3);
        assert_eq!(parsed.address, "[::1]:53");
        assert_eq!(parsed.payload, &[1u8, 2, 3]);
    }

    #[test]
    fn udp_message_rejects_truncation() {
        let message = encode_udp_message(1, 1, 0, 1, "a.com:53", &[1u8]);
        // 去掉地址后的最后一个字节（官方要求地址后至少 1 字节数据）。
        assert!(parse_udp_message(&message[..message.len() - 1]).is_err());
        assert!(parse_udp_message(&message[..7]).is_err());
    }

    #[test]
    fn huffman_decodes_rfc_vectors() {
        // RFC 7541 附录 C 样例（经 hpack 参考实现交叉验证）。
        let cases: Vec<(&str, &[u8])> = vec![
            ("302", &[0x64, 0x02]),
            ("private", &[0xae, 0xc3, 0x77, 0x1a, 0x4b]),
            ("gzip", &[0x9b, 0xd9, 0xab]),
            ("233", &[0x13, 0x2c, 0xff]),
            ("233 HyOK", &[0x13, 0x2c, 0xa9, 0x8f, 0xd6, 0xac, 0xdf]),
            ("hysteria", &[0x9f, 0xd2, 0x12, 0x5b, 0x0c, 0x3f]),
            ("true", &[0x4d, 0x96, 0x97]),
            ("false", &[0x94, 0x74, 0x20, 0xbf]),
            ("POST", &[0xd7, 0xab, 0x76, 0xff]),
            ("/auth", &[0x60, 0x76, 0xa6, 0x7f]),
            (
                "content-length",
                &[0x21, 0xea, 0x49, 0x6a, 0x4a, 0xd4, 0x16, 0xa9, 0x93, 0x3f],
            ),
            (
                "www.example.com",
                &[0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff],
            ),
        ];
        for (text, encoded) in cases {
            let decoded = crate::protocol::h3::huffman_decode(encoded).unwrap();
            assert_eq!(decoded, text.as_bytes(), "huffman {text:?}");
        }
    }

    #[test]
    fn qpack_request_block_round_trips_through_decoder() {
        let block = crate::protocol::h3::encode_request_block(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "hysteria"),
            (":path", "/auth"),
            ("hysteria-auth", "secret-pass"),
            ("hysteria-cc-rx", "125000"),
        ]);
        let headers = crate::protocol::h3::decode_field_block(&block).unwrap();
        assert_eq!(
            headers,
            vec![
                (":method".to_string(), "POST".to_string()),
                (":scheme".to_string(), "https".to_string()),
                (":authority".to_string(), "hysteria".to_string()),
                (":path".to_string(), "/auth".to_string()),
                ("hysteria-auth".to_string(), "secret-pass".to_string()),
                ("hysteria-cc-rx".to_string(), "125000".to_string()),
            ]
        );
    }

    #[test]
    fn qpack_decoder_handles_static_and_huffman_mix() {
        // :status 经静态表名称引用（名字取索引 24 = ":status"，4 位前缀装不下
        // 24 → 0x5F 续 varint 9），值 "233" 用 Huffman 编码；
        // 另一条 literal 全部不压缩。模拟官方服务端可能的响应编码。
        let mut block = vec![
            0x00, // Required Insert Count = 0
            0x00, // Base = 0
            0x5F, // 4.5.4 literal with name reference: 01 N=0 T=1 idx(4位前缀满 15)
            0x09, // 续 varint：24 - 15 = 9 → 静态索引 24（名字 ":status"）
        ];
        // value: H=1, len 3 → 0x80 | 3
        block.push(0x83);
        block.extend_from_slice(&[0x13, 0x2c, 0xff]); // huffman "233"
        // 4.5.6 literal with literal name: 001 N=0 H=0 len 7 ":method"
        block.push(0b0010_0111);
        block.push(0x00); // 3 位前缀 7 → 续 varint 0
        block.extend_from_slice(b":method");
        block.push(4); // H=0, len 4
        block.extend_from_slice(b"POST");
        let headers = crate::protocol::h3::decode_field_block(&block).unwrap();
        assert_eq!(
            headers,
            vec![
                (":status".to_string(), "233".to_string()),
                (":method".to_string(), "POST".to_string()),
            ]
        );
    }

    #[test]
    fn blake2b_256_matches_rfc_vector() {
        let digest = blake2b_256(&[b"abc"]);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
    }

    #[test]
    fn salamander_round_trips_and_rejects_short_packets() {
        let psk = b"my-salamander-secret";
        let salt = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        let payload = b"QUIC initial packet payload for hysteria2 salamander test";
        let mut sealed = salamander_seal(psk, &salt, payload);
        assert_eq!(sealed.len(), 8 + payload.len());
        assert_ne!(&sealed[8..], payload);

        let plain_len = salamander_open_in_place(psk, &mut sealed).expect("valid packet");
        assert_eq!(plain_len, payload.len());
        assert_eq!(&sealed[..plain_len], payload);

        let mut short = [0u8; 7];
        assert!(salamander_open_in_place(psk, &mut short).is_none());
    }
}
