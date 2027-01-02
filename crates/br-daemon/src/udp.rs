//! SOCKS5 UDP ASSOCIATE 中继。
//!
//! 关联生命周期绑定在 TCP 控制连接上：TCP 关闭即结束关联并释放所有上游。
//! 每个目标地址维护一条独立的上游通道：
//!
//! - `direct`：直连 UDP socket（域名解析后首次解析结果）
//! - `proxy`：VLESS `Command=UDP` 隧道（2 字节长度前缀报文）
//!
//! 所有集合都有上限（目标数、队列长度、空闲超时），避免长时间运行后堆积。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

use br_core::error::{Error, Result};
use br_core::outbound::{self, UdpStream};
use br_core::protocol::address::Address;
use br_core::router::{Action, Target};
use br_core::socks5;
use crate::state::AppState;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 单个目标空闲多久后回收上游。
const DESTINATION_IDLE: Duration = Duration::from_secs(120);
/// 单个关联同时活跃的目标上限；超出时淘汰最久未使用的。
const MAX_DESTINATIONS: usize = 256;
/// 每个目标的上游待发队列长度；队满直接丢弃（UDP 语义）。
const UPSTREAM_QUEUE: usize = 64;
/// UDP 载荷上限（IPv4 最大 UDP 载荷）。
const MAX_UDP_PAYLOAD: usize = 65507;
const MAX_DATAGRAM: usize = 65536;

struct Destination {
    sender: mpsc::Sender<Vec<u8>>,
    last_used: Instant,
}

/// 运行一次 SOCKS5 UDP 关联，直到 TCP 控制连接关闭或中继出错。
pub async fn serve(
    mut tcp: TcpStream,
    peer: SocketAddr,
    relay: UdpSocket,
    state: Arc<AppState>,
) -> Result<()> {
    let _guard = AssociationGuard::open(state.traffic.clone());
    let relay = Arc::new(relay);
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let mut destinations: HashMap<(Address, u16), Destination> = HashMap::new();
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let mut tcp_buffer = [0u8; 64];
    let mut cleanup = tokio::time::interval(Duration::from_secs(15));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            result = tcp.read(&mut tcp_buffer) => {
                match result {
                    Ok(0) => break,
                    Ok(_) => {
                        // SOCKS5 UDP 关联期间控制连接不承载数据，收到字节直接忽略
                    }
                    Err(error) => {
                        br_core::debug!("udp associate {peer}: control connection closed: {error}");
                        break;
                    }
                }
            }
            result = relay.recv_from(&mut buffer) => {
                let (len, from) = match result {
                    Ok(value) => value,
                    Err(error) => {
                        br_core::warn!("udp associate {peer}: relay receive failed: {error}");
                        break;
                    }
                };
                if from.ip() != peer.ip() {
                    // 只接受 TCP 对端 IP 发来的报文，防止被当作开放 UDP 中继
                    continue;
                }
                update_client_addr(&client, from);
                let datagram = &buffer[..len];
                let (target, payload) = match socks5::parse_udp_request(datagram) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        br_core::debug!("udp associate {peer}: dropped invalid datagram: {error}");
                        continue;
                    }
                };
                if payload.len() > MAX_UDP_PAYLOAD {
                    br_core::debug!(
                        "udp associate {peer}: dropped oversized datagram ({} bytes) to {}",
                        payload.len(),
                        target.display()
                    );
                    continue;
                }
                let key = (target.address.clone(), target.port);
                let is_alive = destinations
                    .get(&key)
                    .map(|entry| !entry.sender.is_closed())
                    .unwrap_or(false);
                if is_alive {
                    if let Some(entry) = destinations.get_mut(&key) {
                        entry.last_used = Instant::now();
                    }
                } else {
                    destinations.remove(&key);
                    if destinations.len() >= MAX_DESTINATIONS {
                        evict_oldest(&mut destinations);
                    }
                    match start_destination(
                        &state,
                        &relay,
                        &client,
                        &target.address,
                        target.port,
                    ) {
                        Some(sender) => {
                            destinations.insert(
                                key.clone(),
                                Destination {
                                    sender,
                                    last_used: Instant::now(),
                                },
                            );
                        }
                        None => continue,
                    }
                }
                if let Some(entry) = destinations.get(&key) {
                    if let Err(error) = entry.sender.try_send(payload.to_vec()) {
                        br_core::debug!(
                            "udp associate {peer}: cannot queue datagram for {}: {error}",
                            target.display()
                        );
                    }
                }
            }
            _ = cleanup.tick() => {
                let before = destinations.len();
                destinations.retain(|_, entry| {
                    !entry.sender.is_closed() && entry.last_used.elapsed() < DESTINATION_IDLE
                });
                if destinations.len() != before {
                    br_core::debug!(
                        "udp associate {peer}: reclaimed {} idle destination(s)",
                        before - destinations.len()
                    );
                }
            }
        }
    }
    br_core::info!(
        "udp associate {peer} closed ({} active destination(s))",
        destinations.len()
    );
    Ok(())
}

fn update_client_addr(client: &Arc<Mutex<Option<SocketAddr>>>, from: SocketAddr) {
    let mut guard = client
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = Some(from);
}

fn client_addr(client: &Arc<Mutex<Option<SocketAddr>>>) -> Option<SocketAddr> {
    *client
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn evict_oldest(destinations: &mut HashMap<(Address, u16), Destination>) {
    let oldest = destinations
        .iter()
        .min_by_key(|(_, entry)| entry.last_used)
        .map(|(key, _)| key.clone());
    if let Some(key) = oldest {
        destinations.remove(&key);
    }
}

fn start_destination(
    state: &Arc<AppState>,
    relay: &Arc<UdpSocket>,
    client: &Arc<Mutex<Option<SocketAddr>>>,
    address: &Address,
    port: u16,
) -> Option<mpsc::Sender<Vec<u8>>> {
    let runtime = state.runtime();
    let (host, ip) = match address {
        Address::Domain(domain) => (Some(domain.as_str()), None),
        Address::Ip(ip) => (None, Some(*ip)),
    };
    let decision = runtime.router.route_decision(&Target {
        host,
        ip,
        port,
        process: None,
    });
    let action = decision.action;
    // 目标域名所属的内置 AI 服务（规则 `node:auto` 按它对节点做可用性筛选）。
    let ai_service = host.and_then(br_core::router::ai_service_for_host);
    let has_nodes = !runtime.config.nodes.is_empty();
    drop(runtime);

    match action {
        Action::Block => {
            br_core::debug!("udp blocked {address}:{port}");
            None
        }
        Action::Direct => Some(spawn_direct_upstream(
            state.clone(),
            relay.clone(),
            client.clone(),
            address.clone(),
            port,
        )),
        Action::Proxy => {
            if !has_nodes {
                br_core::warn!(
                    "udp request to {address}:{port} rejected: no nodes configured"
                );
                return None;
            }
            Some(spawn_proxy_upstream(
                state.clone(),
                relay.clone(),
                client.clone(),
                address.clone(),
                port,
                decision.node.clone(),
                ai_service,
            ))
        }
    }
}

fn spawn_direct_upstream(
    state: Arc<AppState>,
    relay: Arc<UdpSocket>,
    client: Arc<Mutex<Option<SocketAddr>>>,
    address: Address,
    port: u16,
) -> mpsc::Sender<Vec<u8>> {
    let (sender, mut receiver) = mpsc::channel::<Vec<u8>>(UPSTREAM_QUEUE);
    tokio::spawn(async move {
        let upstream = match connect_direct_udp(&address, port).await {
            Ok(socket) => socket,
            Err(error) => {
                br_core::warn!("udp direct connect to {address}:{port} failed: {error}");
                return;
            }
        };
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        loop {
            tokio::select! {
                maybe = receiver.recv() => {
                    let payload = match maybe {
                        Some(payload) => payload,
                        None => break,
                    };
                    match upstream.send(&payload).await {
                        Ok(sent) => state.traffic.record_up(sent as u64),
                        Err(error) => {
                            br_core::debug!("udp direct send to {address}:{port} failed: {error}");
                            break;
                        }
                    }
                }
                result = tokio::time::timeout(DESTINATION_IDLE, upstream.recv(&mut buffer)) => {
                    match result {
                        Ok(Ok(len)) => {
                            state.traffic.record_down(len as u64);
                            let reply = socks5::encode_udp_response(&address, port, &buffer[..len]);
                            let Some(target_client) = client_addr(&client) else {
                                continue;
                            };
                            if let Err(error) = relay.send_to(&reply, target_client).await {
                                br_core::debug!(
                                    "udp direct reply to {target_client} failed: {error}"
                                );
                                break;
                            }
                        }
                        Ok(Err(error)) => {
                            br_core::debug!("udp direct receive from {address}:{port} failed: {error}");
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });
    sender
}

fn spawn_proxy_upstream(
    state: Arc<AppState>,
    relay: Arc<UdpSocket>,
    client: Arc<Mutex<Option<SocketAddr>>>,
    address: Address,
    port: u16,
    selector: Option<br_core::router::NodeSelector>,
    service: Option<br_core::router::AiService>,
) -> mpsc::Sender<Vec<u8>> {
    let (sender, mut receiver) = mpsc::channel::<Vec<u8>>(UPSTREAM_QUEUE);
    tokio::spawn(async move {
        let (node_name, mut upstream) = match connect_proxy_udp(
            &state,
            &address,
            port,
            selector.as_ref(),
            service,
        )
        .await
        {
            Ok(value) => value,
            Err(error) => {
                br_core::warn!(
                    "udp proxy connect to {address}:{port} failed: {error}"
                );
                return;
            }
        };
        br_core::info!(
            "udp {address}:{port} via {node_name} opened"
        );
        let mut up_bytes = 0u64;
        let mut down_bytes = 0u64;
        let result = loop {
            tokio::select! {
                maybe = receiver.recv() => {
                    let payload = match maybe {
                        Some(payload) => payload,
                        None => break Ok(()),
                    };
                    match upstream.send(&payload).await {
                        Ok(()) => {
                            let bytes = (payload.len() + 2) as u64;
                            up_bytes += bytes;
                            state.traffic.record_up(bytes);
                        }
                        Err(error) => break Err(error.to_string()),
                    }
                }
                result = tokio::time::timeout(DESTINATION_IDLE, upstream.recv()) => {
                    match result {
                        Ok(Ok(Some(payload))) => {
                            let bytes = (payload.len() + 2) as u64;
                            down_bytes += bytes;
                            state.traffic.record_down(bytes);
                            let reply = socks5::encode_udp_response(&address, port, &payload);
                            let Some(target_client) = client_addr(&client) else {
                                continue;
                            };
                            if let Err(error) = relay.send_to(&reply, target_client).await {
                                break Err(format!("send reply to client: {error}"));
                            }
                        }
                        Ok(Ok(None)) => break Ok(()),
                        Ok(Err(error)) => break Err(error.to_string()),
                        Err(_) => break Ok(()),
                    }
                }
            }
        };
        match result {
            Ok(()) => br_core::info!(
                "udp {address}:{port} via {node_name} closed (up {up_bytes} B, down {down_bytes} B)"
            ),
            Err(error) => br_core::warn!(
                "udp {address}:{port} via {node_name} ended: {error} (up {up_bytes} B, down {down_bytes} B)"
            ),
        }
    });
    sender
}

async fn connect_direct_udp(address: &Address, port: u16) -> Result<UdpSocket> {
    let target = match address {
        Address::Ip(ip) => SocketAddr::new(*ip, port),
        Address::Domain(domain) => {
            let lookup = tokio::time::timeout(
                CONNECT_TIMEOUT,
                tokio::net::lookup_host((domain.as_str(), port)),
            )
            .await
            .map_err(|_| Error::Timeout.context("udp dns lookup"))?
            .map_err(|error| Error::Io(error).context("udp dns lookup"))?;
            match lookup.into_iter().next() {
                Some(addr) => addr,
                None => {
                    return Err(Error::protocol(format!(
                        "udp: no address resolved for {domain}"
                    )))
                }
            }
        }
    };
    let bind_addr = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|error| Error::Io(error).context("udp direct bind"))?;
    socket
        .connect(target)
        .await
        .map_err(|error| Error::Io(error).context("udp direct connect"))?;
    Ok(socket)
}

async fn connect_proxy_udp(
    state: &Arc<AppState>,
    address: &Address,
    port: u16,
    selector: Option<&br_core::router::NodeSelector>,
    service: Option<br_core::router::AiService>,
) -> Result<(String, UdpStream)> {
    let max_attempts = state.runtime().config.nodes.len();
    let mut exclude: Vec<String> = Vec::new();
    let mut last_error: Option<Error> = None;
    while exclude.len() < max_attempts {
        let exclude_refs: Vec<&str> = exclude.iter().map(String::as_str).collect();
        // 规则第四段指定了节点选择器就按规则挑；否则沿用全局选节点逻辑。
        let Some(node) = state.pick_node_for_rule(selector, service, &exclude_refs) else {
            break;
        };
        match outbound::connect_udp(&node, address, port, CONNECT_TIMEOUT).await {
            Ok(stream) => {
                state.note_connect_success(&node.name);
                return Ok((node.name, stream));
            }
            Err(error) => {
                let message = error.to_string();
                state.note_connect_failure(&node.name, &message);
                br_core::warn!(
                    "udp proxy connect to {address}:{port} via {:?} failed: {message}",
                    node.name
                );
                last_error = Some(error);
                exclude.push(node.name);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| Error::protocol("no working node for udp request")))
}

/// UDP 关联计数守卫。
struct AssociationGuard {
    traffic: Arc<br_core::stats::Traffic>,
}

impl AssociationGuard {
    fn open(traffic: Arc<br_core::stats::Traffic>) -> Self {
        traffic.counters().conn_opened();
        Self { traffic }
    }
}

impl Drop for AssociationGuard {
    fn drop(&mut self) {
        self.traffic.counters().conn_closed();
    }
}

/// 根据 TCP 连接本地地址计算中继应绑定的 IP。
pub fn relay_bind_ip(local: IpAddr) -> IpAddr {
    if local.is_unspecified() {
        IpAddr::from([127, 0, 0, 1])
    } else {
        local
    }
}
