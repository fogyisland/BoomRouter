//! 本地混合入站：同一端口同时接受 SOCKS5 与 HTTP 代理（CONNECT 及普通 HTTP 转发）。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use br_core::error::{Error, Result};
use br_core::outbound::{self, BoxStream};
use br_core::protocol::address::Address;
use br_core::relay;
use br_core::router::{Action, Target};
use br_core::socks5;
use br_core::stats::Traffic;

use crate::state::AppState;
use crate::udp;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug)]
enum Inbound {
    Socks5,
    HttpConnect,
    /// 普通 HTTP 请求：连接上游后先写出这段已重写的请求头。
    HttpForward(Vec<u8>),
}

impl Inbound {
    fn label(&self) -> &'static str {
        match self {
            Inbound::Socks5 => "socks5",
            Inbound::HttpConnect => "http-connect",
            Inbound::HttpForward(_) => "http",
        }
    }
}

/// 启动监听循环。
///
/// `listen` 地址**热生效**：配置变更（改监听地址）后本循环会重新绑定，
/// 不需要重启进程——「允许局域网设备使用本机代理」就是靠这个做到无感切换。
pub async fn serve(state: Arc<AppState>) -> Result<()> {
    let mut first = true;
    loop {
        let address = state.runtime().config.listen.clone();
        let listener = match TcpListener::bind(&address).await {
            Ok(listener) => listener,
            Err(error) => {
                if first {
                    return Err(Error::Io(error).context(&format!("bind inbound {address}")));
                }
                // 重新绑定失败（例如端口被别的程序占住）：退避后重试，
                // 不能让代理服务就此停摆。
                br_core::warn!("bind inbound {address} failed: {error}");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        first = false;
        let local = listener
            .local_addr()
            .map_err(|e| Error::Io(e).context("inbound local_addr"))?;
        br_core::info!("inbound listening on {local} (socks5 + http proxy)");
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            let state = state.clone();
                            tokio::spawn(async move {
                                if let Err(error) = handle_connection(stream, peer, state).await {
                                    if !error.is_benign() {
                                        br_core::debug!("inbound connection from {peer} ended: {error}");
                                    }
                                }
                            });
                        }
                        Err(error) => {
                            // 文件句柄耗尽等瞬时错误：短暂退避，避免空转占满 CPU
                            br_core::warn!("inbound accept failed: {error}");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
                _ = state.wait_config_change() => {
                    // 配置变了：只有监听地址真的变了才重新绑定；
                    // 其余配置变化（换节点、改规则）不影响监听，继续accept。
                    let current = state.runtime().config.listen.clone();
                    if current != address {
                        br_core::info!("inbound address changed: {address} -> {current}");
                        break;
                    }
                }
            }
        }
        // 走到这里说明监听地址变了：旧监听器随作用域结束而释放，随后绑定新地址。
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<()> {
    if let Err(error) = stream.set_nodelay(true) {
        br_core::debug!("inbound set_nodelay failed for {peer}: {error}");
    }

    let mut first = [0u8; 1];
    let read = tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first))
        .await
        .map_err(|_| Error::Timeout.context("inbound handshake peek"))?
        .map_err(|e| Error::Io(e).context("inbound handshake peek"))?;
    if read == 0 {
        return Err(Error::protocol("connection closed before handshake"));
    }

    let (inbound, target) = if first[0] == socks5::SOCKS5_VERSION {
        match socks5::accept_socks5_command(&mut stream, HANDSHAKE_TIMEOUT)
            .await
            .map_err(|e| e.context("socks5 handshake"))?
        {
            socks5::Socks5Command::Connect(target) => (Inbound::Socks5, target),
            socks5::Socks5Command::UdpAssociate => {
                return serve_udp_associate(stream, peer, state).await;
            }
        }
    } else {
        match socks5::accept_http_proxy(&mut stream, HANDSHAKE_TIMEOUT).await {
            Ok(socks5::HttpProxyRequest::Connect(target)) => (Inbound::HttpConnect, target),
            Ok(socks5::HttpProxyRequest::Forward { target, head }) => {
                (Inbound::HttpForward(head), target)
            }
            Err(error) => {
                let status_line = match error {
                    Error::Unsupported(_) => "HTTP/1.1 501 Not Implemented",
                    _ => "HTTP/1.1 400 Bad Request",
                };
                let response = format!(
                    "{status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                if let Err(write_error) = stream.write_all(response.as_bytes()).await {
                    br_core::debug!("failed to send http error response to {peer}: {write_error}");
                }
                let _ = stream.flush().await;
                return Err(error.context("http proxy handshake"));
            }
        }
    };

    let runtime = state.runtime();
    let (host, ip) = match &target.address {
        Address::Domain(domain) => (Some(domain.as_str()), None),
        Address::Ip(address) => (None, Some(*address)),
    };
    // 按需解析：目标是域名、但规则里有 IP 维度条件（ip: / geoip:cn）时，
    // 先解析出 IP 供判定使用；**实际连接仍用域名**（由节点在境外解析），
    // 避免本地 DNS 污染影响连接目标。
    let ip = match ip {
        Some(address) => Some(address),
        None => {
            if runtime.router.needs_ip() {
                match host {
                    Some(domain) => state.resolve_for_routing(domain).await,
                    None => None,
                }
            } else {
                None
            }
        }
    };
    // 按应用分流：识别发起连接的本地进程。
    let process = client_process_name(&stream, peer);
    let decision = runtime.router.route_decision(&Target {
        host,
        ip,
        port: target.port,
        process: process.as_deref(),
    });
    let action = decision.action;
    // 目标域名所属的内置 AI 服务（规则 `node:auto` 按它对节点做可用性筛选）。
    let ai_service = host.and_then(br_core::router::ai_service_for_host);

    if action == Action::Block {
        reply_failure(&mut stream, &inbound, socks5::REP_NOT_ALLOWED).await;
        br_core::info!("blocked {} {} -> {}", inbound.label(), peer, target.display());
        return Ok(());
    }

    let started = Instant::now();
    let mut route_label = String::from("direct");
    let mut upstream: BoxStream = match action {
        Action::Direct => match connect_direct(&target, CONNECT_TIMEOUT).await {
            Ok(stream) => Box::new(stream),
            Err(error) => {
                reply_failure(&mut stream, &inbound, socks5::REP_HOST_UNREACHABLE).await;
                br_core::warn!(
                    "direct connect to {} for {peer} failed: {error}",
                    target.display()
                );
                return Ok(());
            }
        },
        Action::Proxy => {
            if runtime.config.nodes.is_empty() {
                reply_failure(&mut stream, &inbound, socks5::REP_GENERAL_FAILURE).await;
                br_core::warn!(
                    "proxy request to {} rejected: no nodes configured",
                    target.display()
                );
                return Ok(());
            }
            let max_attempts = runtime.config.nodes.len();
            let mut exclude: Vec<String> = Vec::new();
            let mut connected: Option<(String, BoxStream)> = None;
            while exclude.len() < max_attempts {
                let exclude_refs: Vec<&str> = exclude.iter().map(String::as_str).collect();
                // 规则第四段指定了节点选择器就按规则挑；否则沿用全局选节点逻辑。
                let Some(node) = state.pick_node_for_rule(
                    decision.node.as_ref(),
                    ai_service,
                    &exclude_refs,
                ) else {
                    break;
                };
                match outbound::connect(&node, &target.address, target.port, CONNECT_TIMEOUT).await {
                    Ok(upstream) => {
                        state.note_connect_success(&node.name);
                        connected = Some((node.name, upstream));
                        break;
                    }
                    Err(error) => {
                        let message = error.to_string();
                        state.note_connect_failure(&node.name, &message);
                        br_core::warn!(
                            "proxy connect to {} via {:?} failed: {message}",
                            target.display(),
                            node.name
                        );
                        exclude.push(node.name);
                    }
                }
            }
            match connected {
                Some((name, upstream)) => {
                    route_label = name;
                    upstream
                }
                None => {
                    reply_failure(&mut stream, &inbound, socks5::REP_HOST_UNREACHABLE).await;
                    br_core::warn!(
                        "proxy request to {} failed: no working node (tried {})",
                        target.display(),
                        exclude.len()
                    );
                    return Ok(());
                }
            }
        }
        Action::Block => {
            return Err(Error::internal("blocked action reached connect stage"));
        }
    };

    match inbound {
        Inbound::Socks5 => socks5::send_reply(&mut stream, socks5::REP_SUCCEEDED).await?,
        Inbound::HttpConnect => socks5::send_http_connect_ok(&mut stream).await?,
        Inbound::HttpForward(head) => {
            upstream
                .write_all(&head)
                .await
                .map_err(|e| Error::Io(e).context("http proxy request write"))?;
            upstream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("http proxy request flush"))?;
        }
    }

    let _guard = ConnGuard::open(state.traffic.clone());
    // 登记到活跃连接表：面板可实时看到目标、路由与字节数。
    let connection = state.register_connection(
        target.display(),
        action.to_string(),
        route_label.clone(),
        process.clone(),
    );
    let _connection_guard = ConnectionGuard::new(&state, connection.id);
    let stats = relay::relay(
        stream,
        upstream,
        Some(&state.traffic),
        Some(&connection.metrics),
        IDLE_TIMEOUT,
    )
    .await;
    br_core::info!(
        "{} {} via {} ({} ms, up {} B, down {} B){}",
        action,
        target.display(),
        route_label,
        started.elapsed().as_secs_f64() * 1000.0,
        stats.up,
        stats.down,
        match process {
            Some(name) => format!(", process: {name}"),
            None => String::new(),
        }
    );
    Ok(())
}

async fn serve_udp_associate(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<()> {
    let local = stream
        .local_addr()
        .map_err(|e| Error::Io(e).context("socks5 udp local_addr"))?;
    let bind_ip = udp::relay_bind_ip(local.ip());
    let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .map_err(|e| Error::Io(e).context("bind socks5 udp relay"))?;
    let bound = socket
        .local_addr()
        .map_err(|e| Error::Io(e).context("socks5 udp relay local_addr"))?;
    socks5::send_reply_addr(&mut stream, socks5::REP_SUCCEEDED, Some(bound))
        .await
        .map_err(|e| e.context("socks5 udp associate reply"))?;
    br_core::info!("socks5 udp associate from {peer} -> relay {bound}");
    udp::serve(stream, peer, socket, state)
        .await
        .map_err(|e| e.context("socks5 udp associate"))
}

async fn connect_direct(target: &socks5::Target, timeout: Duration) -> Result<TcpStream> {
    let future = async {
        match &target.address {
            Address::Ip(ip) => TcpStream::connect(SocketAddr::new(*ip, target.port))
                .await
                .map_err(|e| Error::Io(e).context("direct connect")),
            Address::Domain(domain) => TcpStream::connect((domain.as_str(), target.port))
                .await
                .map_err(|e| Error::Io(e).context("direct connect")),
        }
    };
    match tokio::time::timeout(timeout, future).await {
        Ok(result) => result,
        Err(_) => Err(Error::Timeout.context("direct connect")),
    }
}

async fn reply_failure(stream: &mut TcpStream, inbound: &Inbound, code: u8) {
    let result = match inbound {
        Inbound::Socks5 => socks5::send_reply(stream, code).await,
        Inbound::HttpConnect | Inbound::HttpForward(_) => {
            let (status, reason) = match code {
                socks5::REP_NOT_ALLOWED => (403u16, "Forbidden"),
                _ => (502u16, "Bad Gateway"),
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            match stream.write_all(response.as_bytes()).await {
                Ok(()) => stream
                    .flush()
                    .await
                    .map_err(|e| Error::Io(e).context("http failure reply flush")),
                Err(error) => Err(Error::Io(error).context("http failure reply")),
            }
        }
    };
    if let Err(error) = result {
        br_core::debug!("failed to send failure reply: {error}");
    }
}

/// 通过 TCP 连接表反查发起连接的本地进程名（失败时返回 `None`，不影响转发）。
fn client_process_name(stream: &TcpStream, peer: SocketAddr) -> Option<String> {
    let local = stream.local_addr().ok()?;
    let local_ip = match local.ip() {
        std::net::IpAddr::V4(address) => address,
        std::net::IpAddr::V6(_) => return None,
    };
    let peer_ip = match peer.ip() {
        std::net::IpAddr::V4(address) => address,
        std::net::IpAddr::V6(_) => return None,
    };
    crate::win::process_name_for_socket(local_ip, local.port(), peer_ip, peer.port())
        .ok()
        .flatten()
}

/// 连接计数守卫：无论正常结束还是中途返回都会归还 active 计数。
struct ConnGuard {
    traffic: Arc<Traffic>,
}

impl ConnGuard {
    fn open(traffic: Arc<Traffic>) -> Self {
        traffic.counters().conn_opened();
        Self { traffic }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.traffic.counters().conn_closed();
    }
}

/// 活跃连接表守卫：连接结束（正常或提前返回）时从表中移除。
struct ConnectionGuard {
    state: Arc<AppState>,
    id: u64,
}

impl ConnectionGuard {
    fn new(state: &Arc<AppState>, id: u64) -> Self {
        Self {
            state: state.clone(),
            id,
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.state.unregister_connection(self.id);
    }
}
