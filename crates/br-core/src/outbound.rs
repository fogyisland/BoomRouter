//! 出站连接：把「目标地址」经出站节点转发。
//!
//! 支持的协议：VLESS、Trojan、Shadowsocks、VMess、SOCKS5、HTTP、AnyTLS、ShadowTLS、
//! Hysteria2、TUIC（QUIC）、WireGuard（纯用户态）、中继（relay://）。
//! 各协议在 [`crate::dial`] 建立的传输层之上叠加自己的握手。
//!
//! UDP 由 VLESS、VMess、Hysteria2、SS-2022、TUIC 与 WireGuard 实现了隧道
//! （[`connect_udp`]），其它协议会明确报「不支持」。
//! 注意 Shadowsocks 只有 2022 系列加密支持 UDP（SIP022），旧版 AEAD 会明确报「不支持」。
//!
//! VLESS 的连接顺序（自底向上）：
//!
//! `TCP → TLS 1.3 / REALITY → [WebSocket] → VLESS 请求头/响应头 → [Vision]`
//!
//! Vision 只能在 TCP + TLS/REALITY 上使用（`config::NodeConfig::validate` 已约束）。

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::config::{NodeConfig, ProtocolKind, Security};
use crate::dial::{connect_tcp, connect_tls, connect_transport, timeout_at};
use crate::error::{Error, Result};
use crate::mux::{self, MuxClient, MuxConfig, PhysicalFactory};
use crate::protocol::address::Address;
use crate::protocol::vless::{Addons, Command, RequestHeader, VLESS_VERSION};
use crate::tls::{TlsReadHalf, TlsStream};
use crate::vision::{self, VisionReader, VisionShared, VisionWriter};
use crate::vless_encryption;

/// 对象安全的异步双向流。
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// 装箱后的双向流。
pub type BoxStream = Box<dyn AsyncStream>;

/// 经 `node` 连接 `address:port`，返回已就绪的字节流。
///
/// `timeout` 覆盖从 TCP 建连到协议握手完成的整个过程。
///
/// VLESS 响应头不会在这里同步读取：Xray 服务端把响应头和首个下行载荷一起刷出，
/// 如果目标服务先等客户端发请求（如 HTTP），同步等待响应头会死锁。
/// 响应头由返回流在首次读取时按需消费，见 [`LazyHeaderStream`] / [`LazyVisionStream`]。
pub async fn connect(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<BoxStream> {
    node.validate()?;
    match node.protocol {
        ProtocolKind::Vless => connect_vless(node, address, port, timeout).await,
        ProtocolKind::Trojan => {
            crate::protocol::trojan::connect(node, address, port, timeout).await
        }
        ProtocolKind::AnyTls => {
            crate::protocol::anytls::connect(node, address, port, timeout).await
        }
        ProtocolKind::Shadowsocks => {
            crate::protocol::shadowsocks::connect(node, address, port, timeout).await
        }
        ProtocolKind::Vmess => {
            crate::protocol::vmess::connect(node, address, port, timeout).await
        }
        ProtocolKind::Socks5 => {
            crate::protocol::socks_client::connect_socks5(node, address, port, timeout).await
        }
        ProtocolKind::Http => {
            crate::protocol::socks_client::connect_http(node, address, port, timeout).await
        }
        ProtocolKind::Relay => {
            crate::protocol::relay_client::connect(node, address, port, timeout).await
        }
        ProtocolKind::Hysteria2 => {
            crate::protocol::hysteria2::connect(node, address, port, timeout).await
        }
        ProtocolKind::WireGuard => {
            crate::protocol::wireguard::connect(node, address, port, timeout).await
        }
        ProtocolKind::Tuic => {
            crate::protocol::tuic::connect(node, address, port, timeout).await
        }
        ProtocolKind::Naive => {
            crate::protocol::naive::connect(node, address, port, timeout).await
        }
    }
}

/// VLESS 出站：请求头 + 可选 Vision。
async fn connect_vless(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<BoxStream> {
    if node.mux.is_some() {
        // 多路复用：在复用的物理连接上开一条逻辑会话。
        let client = mux_client_for(node).await?;
        let target = mux::Target {
            address: address.clone(),
            port,
        };
        let stream = client.open(&target).await?;
        return Ok(Box::new(stream));
    }
    let deadline = tokio::time::Instant::now() + timeout;
    if node.is_vision() {
        let tcp = connect_tcp(node, deadline).await?;
        let tls_stream = match &node.security {
            Security::Tls { .. } | Security::Reality { .. } => {
                connect_tls(node, tcp, deadline).await?
            }
            Security::None => {
                return Err(Error::internal(
                    "vision node passed validation without tls/reality",
                ))
            }
            Security::ShadowTls { .. } => {
                return Err(Error::internal(
                    "vision node passed validation without tls/reality",
                ))
            }
        };
        return connect_vision(node, tls_stream, address, port, deadline).await;
    }

    let mut stream = connect_transport(node, deadline).await?;
    if let Some(encryption) = node.encryption() {
        stream = timeout_at(
            deadline,
            vless_encryption::handshake(stream, encryption, &encryption_cache_key(node)),
            "VLESS encryption handshake",
        )
        .await?;
    }

    let header = RequestHeader::new(
        vless_uuid(node)?,
        Addons::default(),
        Command::Tcp,
        address.clone(),
        port,
    )
    .encode()?;
    timeout_at(
        deadline,
        async {
            stream
                .write_all(&header)
                .await
                .map_err(|e| Error::Io(e).context("VLESS request header write"))?;
            stream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("VLESS request header flush"))
        },
        "VLESS request header",
    )
    .await?;
    Ok(Box::new(LazyHeaderStream {
        inner: stream,
        header: ResponseHeader::new(VLESS_VERSION),
    }))
}

/// UDP 隧道的内部实现：VLESS 用 2 字节长度前缀承载报文，VMess 用一个载荷块一条报文，
/// Hysteria2 走 QUIC Unreliable Datagram 会话，SS-2022 走独立加密的 UDP 报文。
enum UdpInner {
    Vless(LazyHeaderStream),
    Vmess(Box<crate::protocol::vmess_stream::VmessUdpStream<BoxStream>>),
    Hysteria2(crate::protocol::hysteria2::Hy2UdpSession),
    Tuic(crate::protocol::tuic::TuicUdpSession),
    WireGuard(crate::protocol::wireguard::WgUdpSession),
    Shadowsocks(crate::protocol::shadowsocks::Ss2022UdpSession),
}

/// UDP 会话：承载发往单个目标地址的 UDP 报文（VLESS/VMess 走 TCP 隧道，
/// Hysteria2 走 QUIC 数据报，SS-2022 走独立加密的 UDP socket）。
///
/// 每条报文按协议规范加帧（VLESS：2 字节大端长度前缀；VMess：恰好一个
/// 分块 AEAD 载荷块）；目标地址由请求头固定。
pub struct UdpStream {
    inner: UdpInner,
}

impl UdpStream {
    /// 发送一条 UDP 报文（载荷长度不能超过各协议的帧上限）。
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > u16::MAX as usize {
            return Err(Error::protocol(format!(
                "UDP datagram too large: {} bytes (max 65535)",
                payload.len()
            )));
        }
        match &mut self.inner {
            UdpInner::Vless(inner) => {
                let mut frame = Vec::with_capacity(2 + payload.len());
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                frame.extend_from_slice(payload);
                inner
                    .write_all(&frame)
                    .await
                    .map_err(|e| Error::Io(e).context("VLESS UDP packet write"))?;
                inner
                    .flush()
                    .await
                    .map_err(|e| Error::Io(e).context("VLESS UDP packet flush"))
            }
            UdpInner::Vmess(stream) => stream
                .send(payload)
                .await
                .map_err(|e| Error::Io(e).context("VMess UDP packet send")),
            UdpInner::Hysteria2(session) => session.send(payload).await,
            UdpInner::Tuic(session) => session.send(payload).await,
            UdpInner::WireGuard(session) => session.send(payload).await,
            UdpInner::Shadowsocks(session) => session.send(payload).await,
        }
    }

    /// 接收一条 UDP 报文；对端正常关闭时返回 `Ok(None)`。
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        match &mut self.inner {
            UdpInner::Vless(inner) => {
                let mut len_buf = [0u8; 2];
                match inner.read_exact(&mut len_buf).await {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                    Err(error) => {
                        return Err(Error::Io(error).context("VLESS UDP length read"))
                    }
                }
                let length = usize::from(u16::from_be_bytes(len_buf));
                let mut payload = vec![0u8; length];
                if length > 0 {
                    inner
                        .read_exact(&mut payload)
                        .await
                        .map_err(|e| Error::Io(e).context("VLESS UDP payload read"))?;
                }
                Ok(Some(payload))
            }
            UdpInner::Vmess(stream) => stream
                .recv()
                .await
                .map_err(|e| Error::Io(e).context("VMess UDP packet recv")),
            UdpInner::Hysteria2(session) => session.recv().await,
            UdpInner::Tuic(session) => session.recv().await,
            UdpInner::WireGuard(session) => session.recv().await,
            UdpInner::Shadowsocks(session) => session.recv().await.map(Some),
        }
    }
}

/// 经 `node` 建立到一个 UDP 目标的隧道（VLESS `Command=UDP`、VMess 经典 UDP、
/// Hysteria2 QUIC 数据报或 SS-2022 UDP 会话）。
///
/// 注意：VLESS 不携带 Vision flow（Xray 服务端明确拒绝 `xtls-rprx-vision` + UDP），
/// 但 VLESS 服务端仍接受该连接并把它转发为 UDP；VMess 走经典
/// `Command=UDP`（每条报文一个载荷块，上限 8174 字节）；Shadowsocks 仅
/// 2022 系列加密支持 UDP（SIP022），旧版 AEAD 明确报「不支持」。
///
/// 其余协议明确报「不支持」，不会退化成 TCP 隧道或静默丢弃报文。
pub async fn connect_udp(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<UdpStream> {
    node.validate()?;
    let deadline = tokio::time::Instant::now() + timeout;
    match node.protocol {
        ProtocolKind::Vless => {
            let mut stream = connect_transport(node, deadline).await?;
            if let Some(encryption) = node.encryption() {
                stream = timeout_at(
                    deadline,
                    vless_encryption::handshake(stream, encryption, &encryption_cache_key(node)),
                    "VLESS encryption handshake",
                )
                .await?;
            }
            let header = RequestHeader::new(
                vless_uuid(node)?,
                Addons::default(),
                Command::Udp,
                address.clone(),
                port,
            )
            .encode()?;
            timeout_at(
                deadline,
                async {
                    stream
                        .write_all(&header)
                        .await
                        .map_err(|e| Error::Io(e).context("VLESS UDP request header write"))?;
                    stream
                        .flush()
                        .await
                        .map_err(|e| Error::Io(e).context("VLESS UDP request header flush"))
                },
                "VLESS UDP request header",
            )
            .await?;
            Ok(UdpStream {
                inner: UdpInner::Vless(LazyHeaderStream {
                    inner: stream,
                    header: ResponseHeader::new(VLESS_VERSION),
                }),
            })
        }
        ProtocolKind::Vmess => {
            let stream =
                crate::protocol::vmess::connect_udp(node, address, port, timeout).await?;
            Ok(UdpStream {
                inner: UdpInner::Vmess(Box::new(stream)),
            })
        }
        ProtocolKind::Hysteria2 => {
            let session =
                crate::protocol::hysteria2::connect_udp(node, address, port, timeout).await?;
            Ok(UdpStream {
                inner: UdpInner::Hysteria2(session),
            })
        }
        ProtocolKind::Tuic => {
            let session =
                crate::protocol::tuic::connect_udp(node, address, port, timeout).await?;
            Ok(UdpStream {
                inner: UdpInner::Tuic(session),
            })
        }
        ProtocolKind::WireGuard => {
            let session =
                crate::protocol::wireguard::connect_udp(node, address, port, timeout).await?;
            Ok(UdpStream {
                inner: UdpInner::WireGuard(session),
            })
        }
        ProtocolKind::Shadowsocks => {
            let session =
                crate::protocol::shadowsocks::connect_udp(node, address, port, timeout).await?;
            Ok(UdpStream {
                inner: UdpInner::Shadowsocks(session),
            })
        }
        other => Err(Error::unsupported(format!(
            "udp over {} is not supported (only vless/vmess/hysteria2/shadowsocks-2022 udp is implemented)",
            other.as_str()
        ))),
    }
}

/// VLESS 节点的 UUID（VLESS 协议节点必定带 UUID）。
fn vless_uuid(node: &NodeConfig) -> Result<[u8; 16]> {
    node.uuid()
        .ok_or_else(|| Error::internal("vless node without a uuid"))
}

/// 0-RTT ticket 缓存键：节点地址端口 + 加密参数（同一节点不同模式/密钥互不复用）。
fn encryption_cache_key(node: &NodeConfig) -> String {
    match node.encryption() {
        Some(encryption) => format!("{}:{}|{}", node.server, node.port, encryption.spec()),
        None => String::new(),
    }
}

/// 多路复用物理连接的建立超时。
const MUX_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// 多路复用客户端注册表：同一节点复用同一条物理连接。
fn mux_registry() -> &'static StdMutex<HashMap<String, Arc<MuxClient>>> {
    static REGISTRY: OnceLock<StdMutex<HashMap<String, Arc<MuxClient>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| StdMutex::new(HashMap::new()))
}

/// 取出（或创建）节点对应的多路复用客户端。
async fn mux_client_for(node: &NodeConfig) -> Result<Arc<MuxClient>> {
    let key = node.to_uri();
    {
        let guard = mux_registry()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(client) = guard.get(&key) {
            return Ok(client.clone());
        }
    }
    let config: MuxConfig = node
        .mux
        .clone()
        .ok_or_else(|| Error::internal("mux config missing for node"))?;
    let factory_node = node.clone();
    let factory: PhysicalFactory = Arc::new(move || {
        let node = factory_node.clone();
        Box::pin(async move { connect_mux_physical(&node, MUX_CONNECT_TIMEOUT).await })
    });
    let client = Arc::new(MuxClient::new(config, factory)?);
    let mut guard = mux_registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Ok(guard.entry(key).or_insert(client).clone())
}

/// 建立一条多路复用的物理连接：TLS/REALITY → 加密握手 → VLESS（Mux）请求头。
async fn connect_mux_physical(node: &NodeConfig, timeout: Duration) -> Result<BoxStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = connect_transport(node, deadline).await?;
    if let Some(encryption) = node.encryption() {
        stream = timeout_at(
            deadline,
            vless_encryption::handshake(stream, encryption, &encryption_cache_key(node)),
            "VLESS encryption handshake",
        )
        .await?;
    }
    let header = RequestHeader::mux(vless_uuid(node)?, Addons::default()).encode()?;
    timeout_at(
        deadline,
        async {
            stream
                .write_all(&header)
                .await
                .map_err(|e| Error::Io(e).context("VLESS mux request header write"))?;
            stream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("VLESS mux request header flush"))
        },
        "VLESS mux request header",
    )
    .await?;
    Ok(Box::new(LazyHeaderStream {
        inner: stream,
        header: ResponseHeader::new(VLESS_VERSION),
    }))
}






/// 仅 Vision 允许在原始字节流上运行：服务端在响应头里返回 Vision 帧。
///
/// 连接顺序：`TCP → [TLS 1.3 / REALITY] → [WebSocket / HTTPUpgrade]`。
async fn connect_vision(
    node: &NodeConfig,
    mut tls_stream: TlsStream<TcpStream>,
    address: &Address,
    port: u16,
    deadline: tokio::time::Instant,
) -> Result<BoxStream> {
    let header = RequestHeader::new(
        vless_uuid(node)?,
        Addons::vision(),
        Command::Tcp,
        address.clone(),
        port,
    )
    .encode()?;
    let shared = VisionShared::new(vless_uuid(node)?);
    let initial_padding = shared.initial_uplink_padding()?;
    let mut first_flight = Vec::with_capacity(header.len() + initial_padding.len());
    first_flight.extend_from_slice(&header);
    first_flight.extend_from_slice(&initial_padding);
    timeout_at(
        deadline,
        async {
            tls_stream
                .write_all(&first_flight)
                .await
                .map_err(|e| Error::Io(e).context("VLESS+Vision request write"))?;
            tls_stream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("VLESS+Vision request flush"))
        },
        "VLESS request header",
    )
    .await?;

    let (read_half, write_half) = tls_stream.into_split()?;
    let writer = vision::wrap_writer(write_half, shared.clone());
    Ok(Box::new(LazyVisionStream {
        reader: LazyVisionReader {
            shared,
            tls: Some(read_half),
            reader: None,
            header: ResponseHeader::new(VLESS_VERSION),
        },
        writer,
    }))
}

/// VLESS 响应头读取状态机。
///
/// 每次最多读取响应头还差的字节数，不会吞掉后续载荷。
struct ResponseHeader {
    version: u8,
    buf: Vec<u8>,
    total: Option<usize>,
    done: bool,
}

impl ResponseHeader {
    fn new(version: u8) -> Self {
        Self {
            version,
            buf: Vec::new(),
            total: None,
            done: false,
        }
    }

    /// 按需从 `io` 读取并校验 VLESS 响应头。
    ///
    /// 返回 `Poll::Ready(Ok(()))` 时响应头已消费完毕，可以继续读载荷。
    fn poll_read_header<R: ?Sized + AsyncRead + Unpin>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while !self.done {
            let want = match self.total {
                Some(total) => {
                    if self.buf.len() >= total {
                        if let Err(error) = self.finish() {
                            return Poll::Ready(Err(error));
                        }
                        continue;
                    }
                    (total - self.buf.len()).min(64)
                }
                None => 2 - self.buf.len(),
            };
            let mut chunk = [0u8; 64];
            let mut read_buf = ReadBuf::new(&mut chunk[..want]);
            match Pin::new(&mut *io).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let filled_len = read_buf.filled().len();
                    if filled_len == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "VLESS response header: connection closed before header",
                        )));
                    }
                    self.buf.extend_from_slice(&chunk[..filled_len]);
                    if self.buf[0] != self.version {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "unexpected VLESS response version {}, expected {}",
                                self.buf[0], self.version
                            ),
                        )));
                    }
                    if self.total.is_none() && self.buf.len() >= 2 {
                        self.total = Some(2 + usize::from(self.buf[1]));
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn finish(&mut self) -> io::Result<()> {
        let total = match self.total {
            Some(total) => total,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VLESS response header: incomplete header",
                ))
            }
        };
        if self.buf.len() < total {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VLESS response header: truncated header",
            ));
        }
        if total > 2 {
            Addons::decode(&self.buf[2..total]).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("VLESS response addons: {error}"),
                )
            })?;
        }
        self.done = true;
        Ok(())
    }
}

/// 非 Vision 出站流的包装：首次读取前先消费 VLESS 响应头。
struct LazyHeaderStream {
    inner: BoxStream,
    header: ResponseHeader,
}

impl AsyncRead for LazyHeaderStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.header.done {
            match this.header.poll_read_header(&mut *this.inner, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut *this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for LazyHeaderStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Vision 出站读半部的底层类型（`TlsStream::into_split` 会把 TCP 拆成读写锁半部）。
type VisionReadHalf = TlsReadHalf<tokio::io::ReadHalf<TcpStream>>;
/// Vision 写端参数是 TLS 内部那层 IO 的类型。
type VisionWriteIo = tokio::io::WriteHalf<TcpStream>;

/// Vision 出站读端：消费 VLESS 响应头后再构造 [`VisionReader`]。
struct LazyVisionReader {
    shared: std::sync::Arc<VisionShared>,
    tls: Option<VisionReadHalf>,
    reader: Option<VisionReader<tokio::io::ReadHalf<TcpStream>>>,
    header: ResponseHeader,
}

impl LazyVisionReader {
    fn poll_read_vision(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(reader) = self.reader.as_mut() {
            return Pin::new(reader).poll_read(cx, buf);
        }
        let tls = match self.tls.as_mut() {
            Some(tls) => tls,
            None => {
                return Poll::Ready(Err(io::Error::other(
                    "vision: reader tls half missing",
                )))
            }
        };
        match self.header.poll_read_header(tls, cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        let tls = match self.tls.take() {
            Some(tls) => tls,
            None => {
                return Poll::Ready(Err(io::Error::other(
                    "vision: reader tls half already consumed",
                )))
            }
        };
        let mut reader = vision::wrap_reader(tls, self.shared.clone());
        let result = Pin::new(&mut reader).poll_read(cx, buf);
        self.reader = Some(reader);
        result
    }
}

/// Vision 出站流：写端立即包装，读端延迟到首次读取时消费 VLESS 响应头。
struct LazyVisionStream {
    reader: LazyVisionReader,
    writer: VisionWriter<VisionWriteIo>,
}

impl AsyncRead for LazyVisionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().reader.poll_read_vision(cx, buf)
    }
}

impl AsyncWrite for LazyVisionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

/// 把读半部与写半部拼回一个 `AsyncRead + AsyncWrite`（仅测试使用）。
#[cfg(test)]
struct JoinedStream<R, W> {
    reader: R,
    writer: W,
}

#[cfg(test)]
impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for JoinedStream<R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

#[cfg(test)]
impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for JoinedStream<R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}


/// 端到端延迟探测：经节点访问一个 HTTP 目标，返回从发起到收到首个响应字节的耗时。
///
/// 目标不可达、认证失败、握手超时都会返回错误，调用方据此展示"不可用"。
pub async fn probe_latency(
    node: &NodeConfig,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<Duration> {
    let address = Address::parse(target_host)?;
    let started = Instant::now();
    let mut stream = connect(node, &address, target_port, timeout).await?;
    let request = format!(
        "GET /generate_204 HTTP/1.1\r\nHost: {target_host}\r\nUser-Agent: BOOMRouter/0.1\r\nConnection: close\r\n\r\n"
    );
    let deadline = tokio::time::Instant::now() + timeout;
    timeout_at(
        deadline,
        async {
            stream
                .write_all(request.as_bytes())
                .await
                .map_err(|e| Error::Io(e).context("probe request write"))?;
            stream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("probe request flush"))
        },
        "probe request",
    )
    .await?;
    let mut first = [0u8; 1];
    let mut read_buf = ReadBuf::new(&mut first);
    timeout_at(
        deadline,
        std::future::poll_fn(|cx| {
            match Pin::new(&mut stream).poll_read(cx, &mut read_buf) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => Poll::Ready(Err(Error::Io(e).context("probe response"))),
                Poll::Ready(Ok(())) => {
                    if read_buf.filled().is_empty() {
                        Poll::Ready(Err(Error::protocol(
                            "probe: connection closed before response",
                        )))
                    } else {
                        Poll::Ready(Ok(()))
                    }
                }
            }
        }),
        "probe response",
    )
    .await?;
    Ok(started.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Transport;
    use crate::dial::{tls_config_for, ws_host_header, CLIENT_VERSION};
    use crate::tls::VerifyMode;

    fn node_with(security: Security, transport: Transport) -> NodeConfig {
        NodeConfig {
            name: "test".to_string(),
            server: "example.com".to_string(),
            port: 443,
            protocol: ProtocolKind::Vless,
            auth: crate::config::ProtocolAuth::Vless {
                uuid: [0x22u8; 16],
                flow: None,
                encryption: None,
            },
            transport,
            security,
            mux: None,
        }
    }

    #[test]
    fn tls_config_defaults_alpn_by_transport() {
        let node = node_with(
            Security::Tls {
                sni: "sni.example.com".to_string(),
                alpn: Vec::new(),
                allow_insecure: false,
                fingerprint: "chrome".to_string(),
            },
            Transport::Tcp,
        );
        let config = tls_config_for(&node).unwrap();
        assert_eq!(config.server_name, "sni.example.com");
        assert_eq!(config.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
        assert!(matches!(config.verify, VerifyMode::Chain));
        assert!(config.reality.is_none());

        let node = node_with(
            Security::Tls {
                sni: "sni.example.com".to_string(),
                alpn: Vec::new(),
                allow_insecure: true,
                fingerprint: "chrome".to_string(),
            },
            Transport::Ws {
                path: "/ws".to_string(),
                host: None,
            },
        );
        let config = tls_config_for(&node).unwrap();
        assert_eq!(config.alpn, vec!["http/1.1".to_string()]);
        assert!(matches!(config.verify, VerifyMode::Insecure));

        let node = node_with(
            Security::Tls {
                sni: "sni.example.com".to_string(),
                alpn: vec!["http/1.1".to_string()],
                allow_insecure: false,
                fingerprint: "chrome".to_string(),
            },
            Transport::Tcp,
        );
        assert_eq!(tls_config_for(&node).unwrap().alpn, vec!["http/1.1".to_string()]);
    }

    #[test]
    fn reality_tls_config_uses_client_version_and_short_id() {
        let node = node_with(
            Security::Reality {
                sni: "www.apple.com".to_string(),
                public_key: [0x33u8; 32],
                short_id: [0xab, 0xcd, 0, 0, 0, 0, 0, 0],
                fingerprint: "chrome".to_string(),
            },
            Transport::Tcp,
        );
        let config = tls_config_for(&node).unwrap();
        assert_eq!(config.server_name, "www.apple.com");
        let auth = config.reality.unwrap();
        assert_eq!(auth.server_public_key, [0x33u8; 32]);
        assert_eq!(auth.short_id, [0xab, 0xcd, 0, 0, 0, 0, 0, 0]);
        assert_eq!(auth.client_version, CLIENT_VERSION);
    }

    #[test]
    fn ws_host_header_prefers_configured_then_server_with_port_rules() {
        let node = node_with(
            Security::Tls {
                sni: "sni".to_string(),
                alpn: Vec::new(),
                allow_insecure: false,
                fingerprint: "chrome".to_string(),
            },
            Transport::Ws {
                path: "/ws".to_string(),
                host: None,
            },
        );
        assert_eq!(ws_host_header(&node, None), "example.com");
        assert_eq!(ws_host_header(&node, Some("cdn.example.com")), "cdn.example.com");

        let mut node8443 = node.clone();
        node8443.port = 8443;
        assert_eq!(ws_host_header(&node8443, None), "example.com:8443");

        let mut plain = node_with(
            Security::None,
            Transport::Ws {
                path: "/ws".to_string(),
                host: None,
            },
        );
        plain.port = 80;
        assert_eq!(ws_host_header(&plain, None), "example.com");

        let mut v6 = node.clone();
        v6.server = "2001:db8::1".to_string();
        v6.port = 8443;
        assert_eq!(ws_host_header(&v6, None), "[2001:db8::1]:8443");
    }

    #[tokio::test]
    async fn joined_stream_forwards_read_and_write() {
        let (a, mut b) = tokio::io::duplex(1024);
        let (mut c, d) = tokio::io::duplex(1024);
        let mut joined = JoinedStream {
            reader: a,
            writer: d,
        };
        let server = tokio::spawn(async move {
            b.write_all(b"pong").await.unwrap();
            b.flush().await.unwrap();
        });
        let client = tokio::spawn(async move {
            let mut buf = [0u8; 4];
            tokio::io::AsyncReadExt::read_exact(&mut c, &mut buf)
                .await
                .unwrap();
            buf
        });
        joined.write_all(b"ping").await.unwrap();
        joined.flush().await.unwrap();
        let mut response = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut joined, &mut response)
            .await
            .unwrap();
        assert_eq!(response, *b"pong");
        assert_eq!(&client.await.unwrap(), b"ping");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn lazy_header_is_consumed_on_first_read_without_deadlock() {
        let (client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            let mut request = [0u8; 4];
            tokio::io::AsyncReadExt::read_exact(&mut server, &mut request)
                .await
                .unwrap();
            assert_eq!(&request, b"ping");
            // 服务端先等客户端发数据，再把响应头与首个下行载荷一起发出。
            server
                .write_all(&[VLESS_VERSION, 0, b'p', b'o', b'n', b'g'])
                .await
                .unwrap();
            server.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        });
        let mut stream = LazyHeaderStream {
            inner: Box::new(client),
            header: ResponseHeader::new(VLESS_VERSION),
        };
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut payload = [0u8; 4];
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut payload),
        )
        .await
        .expect("lazy response header read deadlocked")
        .unwrap();
        assert_eq!(&payload, b"pong");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn vless_udp_stream_frames_datagrams_both_ways() {
        let (client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            // 响应头 + 两条长度前缀报文（第一条与响应头粘在一起）
            let mut first = vec![VLESS_VERSION, 0];
            first.extend_from_slice(&5u16.to_be_bytes());
            first.extend_from_slice(b"hello");
            first.extend_from_slice(&3u16.to_be_bytes());
            first.extend_from_slice(b"bye");
            server.write_all(&first).await.unwrap();
            server.flush().await.unwrap();

            let mut received = [0u8; 2 + 4];
            tokio::io::AsyncReadExt::read_exact(&mut server, &mut received)
                .await
                .unwrap();
            assert_eq!(&received[..2], &4u16.to_be_bytes());
            assert_eq!(&received[2..], b"ping");
            drop(server);
        });
        let mut udp = UdpStream {
            inner: UdpInner::Vless(LazyHeaderStream {
                inner: Box::new(client),
                header: ResponseHeader::new(VLESS_VERSION),
            }),
        };
        assert_eq!(udp.recv().await.unwrap().unwrap(), b"hello");
        assert_eq!(udp.recv().await.unwrap().unwrap(), b"bye");
        udp.send(b"ping").await.unwrap();
        assert_eq!(udp.recv().await.unwrap(), None);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_over_legacy_shadowsocks_fails_fast() {
        let node = NodeConfig {
            name: "test".to_string(),
            server: "example.com".to_string(),
            port: 443,
            protocol: ProtocolKind::Shadowsocks,
            auth: crate::config::ProtocolAuth::Shadowsocks {
                // 旧版 AEAD 没有 UDP 隧道（SIP022 只覆盖 2022 系列加密）。
                method: "aes-256-gcm".to_string(),
                password: "secret".to_string(),
            },
            transport: Transport::Tcp,
            security: Security::None,
            mux: None,
        };
        let error = match connect_udp(
            &node,
            &Address::Domain("dns.example.com".to_string()),
            53,
            Duration::from_secs(1),
        )
        .await
        {
            Err(error) => error,
            Ok(_) => panic!("udp over legacy shadowsocks should be rejected"),
        };
        assert!(matches!(error, Error::Unsupported(_)));
    }

    #[test]
    fn default_alpn_for_httpupgrade_is_http11() {
        let node = node_with(
            Security::Tls {
                sni: "sni.example.com".to_string(),
                alpn: Vec::new(),
                allow_insecure: false,
                fingerprint: "chrome".to_string(),
            },
            Transport::HttpUpgrade {
                path: "/up".to_string(),
                host: None,
            },
        );
        assert_eq!(
            tls_config_for(&node).unwrap().alpn,
            vec!["http/1.1".to_string()]
        );
    }

    #[tokio::test]
    async fn response_header_consumes_addons_and_rejects_bad_version() {
        let addons = Addons::vision().encode().unwrap();
        let mut bytes = vec![VLESS_VERSION, addons.len() as u8];
        bytes.extend_from_slice(&addons);
        bytes.extend_from_slice(b"body");
        let mut reader = bytes.as_slice();
        let mut header = ResponseHeader::new(VLESS_VERSION);
        std::future::poll_fn(|cx| header.poll_read_header(&mut reader, cx))
            .await
            .unwrap();
        assert!(header.done);
        assert_eq!(reader, b"body");

        let mut bad = [9u8, 0].as_slice();
        let mut header = ResponseHeader::new(VLESS_VERSION);
        let error = std::future::poll_fn(|cx| header.poll_read_header(&mut bad, cx))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        let mut empty = [].as_slice();
        let mut header = ResponseHeader::new(VLESS_VERSION);
        let error = std::future::poll_fn(|cx| header.poll_read_header(&mut empty, cx))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
