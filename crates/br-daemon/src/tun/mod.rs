//! TUN 透明代理服务：把设备上的 IP 包转换成代理流量。
//!
//! IPv4 / IPv6 双栈的 TCP 与 UDP；UDP 53 端口的 DNS 查询由内置
//! DNS 内核（[`br_core::dns`]）劫持应答，解析失败时回退直连转发。

pub mod device;
pub mod network;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use br_core::dns::DnsResolver;
use br_core::fakeip::FakeIpPool;
use br_core::error::{Error, Result};
use br_core::outbound::{self, BoxStream};
use br_core::protocol::address::Address;
use br_core::router::{Action, Target};
use br_core::tun::packet::{tcp_flags, IpPacket, IpProtocol, TcpSegment};
use br_core::tun::tcp::TcpFlow;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::state::AppState;

use device::TunDevice;

/// TCP 流的标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpKey {
    source: SocketAddr,
    destination: SocketAddr,
}

/// 一个 TCP 流的运行时状态。
struct TcpEntry {
    /// 状态机（读写任务共享）。
    flow: Arc<tokio::sync::Mutex<TcpFlow>>,
    /// 到上游（代理）的写半部。
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>>,
    /// 最近一次活动时间，用于回收空闲连接。
    last_seen: std::time::Instant,
}

/// UDP 流的标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpKey {
    source: SocketAddr,
    destination: SocketAddr,
}

/// 一个 UDP 流的运行时状态。
struct UdpEntry {
    /// 往上行发送载荷的通道。
    sender: mpsc::UnboundedSender<Vec<u8>>,
    /// 最近一次活动时间，用于回收空闲会话。
    last_seen: std::time::Instant,
}

/// TCP 连接的空闲回收时间。
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// UDP 会话的空闲回收时间。
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// TUN 服务。
pub struct TunService {
    state: Arc<AppState>,
    incoming: mpsc::UnboundedReceiver<Vec<u8>>,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
    tcp: HashMap<TcpKey, TcpEntry>,
    udp: HashMap<UdpKey, UdpEntry>,
    /// 适配器的网络配置（地址与路由），用于定期刷新回环规避路由。
    network: Option<Arc<tokio::sync::Mutex<network::Guard>>>,
    /// 共享 DNS 解析器（带缓存）；与路由层的「按需解析」共用同一份实例。
    dns: Arc<DnsResolver>,
    /// Fake-IP 池（启用 `fakeip on` 时存在）：域名 ↔ 假 IP 的双向映射。
    fakeip: Option<Arc<Mutex<FakeIpPool>>>,
}

/// 启动 TUN 服务：设备线程负责收发 IP 包，异步任务负责协议处理。
///
/// `network` 是适配器的网络配置句柄；释放时自动回滚地址与路由。
pub fn spawn(
    state: Arc<AppState>,
    mut device: Box<dyn TunDevice>,
    network: Option<Arc<tokio::sync::Mutex<network::Guard>>>,
) -> Result<()> {
    let (incoming_tx, incoming_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (outgoing_tx, mut outgoing_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    // 流量统计：TUN 路径的字节数也要计入（Android 上整机流量都走 TUN，
    // 不统计的话面板的「实时流量」永远是 0）。
    let traffic = state.traffic.clone();

    let reader = std::thread::Builder::new()
        .name("br-tun-device".to_string())
        .spawn(move || loop {
            // 宿主断开隧道：读线程退出，dup 出来的描述符随之关闭。
            if device.is_cancelled() {
                br_core::debug!("tun device detached");
                return;
            }
            // 先把待发包写出去，再看设备里有没有新包。
            while let Ok(packet) = outgoing_rx.try_recv() {
                if let Err(error) = device.send(&packet) {
                    br_core::warn!("tun device write failed: {error}");
                    return;
                }
                // 写回给客户端的算下载。
                traffic.record_down(packet.len() as u64);
            }
            if !device.has_pending() {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            match device.receive() {
                Some(packet) => {
                    // 客户端发出来的算上传。
                    traffic.record_up(packet.len() as u64);
                    if incoming_tx.send(packet).is_err() {
                        return;
                    }
                }
                None => {
                    br_core::debug!("tun device closed");
                    return;
                }
            }
        })
        .map_err(|error| Error::internal(format!("spawn tun device thread failed: {error}")))?;

    // fake-ip 池：启用 `fakeip on` 时创建（域名 ↔ 假 IP 的双向映射）。
    let fakeip = {
        let enabled = state.runtime().config.fakeip;
        enabled.then(|| Arc::new(Mutex::new(FakeIpPool::with_defaults())))
    };

    let service = TunService {
        state,
        incoming: incoming_rx,
        outgoing: outgoing_tx,
        tcp: HashMap::new(),
        udp: HashMap::new(),
        network,
        dns: Arc::new(DnsResolver::new(Vec::new())),
        fakeip,
    };
    tokio::spawn(async move {
        let mut service = service;
        if let Err(error) = service.run().await {
            br_core::warn!("tun service stopped: {error}");
        }
        let _ = reader.join();
    });
    Ok(())
}

impl TunService {
    /// 处理循环。
    async fn run(&mut self) -> Result<()> {
        br_core::info!("tun service started");
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        // 第一次 tick 立刻返回，先跳过它，等一个完整周期再刷新路由。
        ticker.tick().await;
        loop {
            tokio::select! {
                packet = self.incoming.recv() => {
                    let Some(packet) = packet else { break };
                    if let Err(error) = self.handle_packet(&packet).await {
                        br_core::debug!("tun packet dropped: {error}");
                    }
                }
                _ = ticker.tick() => {
                    self.prune_idle();
                    self.refresh_bypass().await;
                }
                _ = self.state.wait_config_change() => {
                    // 配置刚改过（例如新增 TUN 绕过网段）：立即重建绕过路由。
                    self.refresh_bypass().await;
                }
            }
        }
        Ok(())
    }

    /// 回收空闲的 TCP / UDP 流，避免流表无限增长。
    fn prune_idle(&mut self) {
        let now = std::time::Instant::now();
        let before_tcp = self.tcp.len();
        let before_udp = self.udp.len();
        self.tcp.retain(|_, entry| {
            now.duration_since(entry.last_seen) <= TCP_IDLE_TIMEOUT
        });
        self.udp.retain(|_, entry| {
            now.duration_since(entry.last_seen) <= UDP_IDLE_TIMEOUT
        });
        let dropped_tcp = before_tcp - self.tcp.len();
        let dropped_udp = before_udp - self.udp.len();
        if dropped_tcp > 0 || dropped_udp > 0 {
            br_core::debug!(
                "tun pruned {dropped_tcp} idle tcp flow(s) and {dropped_udp} idle udp flow(s)"
            );
        }
    }

    /// 刷新绕过 TUN 的路由：代理服务器切换后，旧的绕过路由需要更新。
    async fn refresh_bypass(&self) {
        let Some(network) = self.network.clone() else {
            return;
        };
        let targets = bypass_targets(&self.state).await;
        if targets.is_empty() {
            return;
        }
        let mut guard = network.lock().await;
        if let Err(error) = guard.update_bypass(&targets) {
            br_core::warn!("failed to refresh the tun bypass routes: {error}");
        }
    }

    /// 处理一个 IP 包。
    async fn handle_packet(&mut self, raw: &[u8]) -> Result<()> {
        let packet = IpPacket::parse(raw)?;
        match packet.transport() {
            Some(br_core::tun::packet::PROTO_TCP) => self.handle_tcp(&packet).await,
            Some(br_core::tun::packet::PROTO_UDP) => self.handle_udp(&packet).await,
            _ => Ok(()),
        }
    }

    /// 处理 TCP 段。
    async fn handle_tcp(&mut self, packet: &IpPacket) -> Result<()> {
        let segment = TcpSegment::parse(&packet.payload)?;
        let (source_ip, destination_ip) = br_core::tun::flow_addrs(packet);
        let key = TcpKey {
            source: SocketAddr::new(source_ip, segment.source_port),
            destination: SocketAddr::new(destination_ip, segment.destination_port),
        };

        // 已存在的流：把数据交给上游。
        if let Some(entry) = self.tcp.get_mut(&key) {
            let outcome = {
                let mut flow = entry.flow.lock().await;
                flow.handle(&segment)?
            };
            entry.last_seen = std::time::Instant::now();
            for reply in outcome.replies {
                let _ = self.outgoing.send(reply);
            }
            if !outcome.to_upstream.is_empty() {
                let writer = entry.writer.clone();
                let mut guard = writer.lock().await;
                guard
                    .write_all(&outcome.to_upstream)
                    .await
                    .map_err(|error| Error::Io(error).context("tun upstream write"))?;
            }
            if outcome.upstream_closed {
                let writer = entry.writer.clone();
                let mut guard = writer.lock().await;
                let _ = guard.shutdown().await;
            }
            if outcome.reset {
                self.tcp.remove(&key);
            }
            return Ok(());
        }

        // 新连接：只有 SYN 才建立流。
        if segment.flags & tcp_flags::SYN == 0 || segment.flags & tcp_flags::ACK != 0 {
            return Ok(());
        }
        let (reader, writer) = self.connect_tcp(key.source, key.destination).await?;
        let mut flow = if packet.protocol == IpProtocol::V6 {
            TcpFlow::new_v6(
                packet.source,
                segment.source_port,
                packet.destination,
                segment.destination_port,
                random_sequence(),
            )
        } else {
            let mut source = [0u8; 4];
            source.copy_from_slice(&packet.source[..4]);
            let mut destination = [0u8; 4];
            destination.copy_from_slice(&packet.destination[..4]);
            TcpFlow::new(
                source,
                segment.source_port,
                destination,
                segment.destination_port,
                random_sequence(),
            )
        };
        let outcome = flow.handle(&segment)?;
        // 连接计数：TUN 路径也要计入（Android 上整机流量都走这里）。
        self.state.traffic.counters().conn_opened();
        for reply in outcome.replies {
            let _ = self.outgoing.send(reply);
        }
        let flow = Arc::new(tokio::sync::Mutex::new(flow));
        self.tcp.insert(
            key,
            TcpEntry {
                flow: flow.clone(),
                writer: Arc::new(tokio::sync::Mutex::new(writer)),
                last_seen: std::time::Instant::now(),
            },
        );
        self.spawn_tcp_reader(flow, reader);
        Ok(())
    }

    /// 查出假 IP 对应的域名（fake-ip 启用且该地址在池内时）。
    fn fakeip_domain(&self, ip: std::net::IpAddr) -> Option<String> {
        let pool = self.fakeip.as_ref()?;
        let address = match ip {
            std::net::IpAddr::V4(address) => address,
            std::net::IpAddr::V6(_) => return None,
        };
        let guard = match pool.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.lookup(address).map(|value| value.to_string())
    }

    /// 建立到上游的 TCP 连接（走代理或直连），在 Windows 下反查本地进程名以支持 `process:` 规则。
    async fn connect_tcp(
        &self,
        source: SocketAddr,
        target: SocketAddr,
    ) -> Result<(tokio::io::ReadHalf<BoxStream>, tokio::io::WriteHalf<BoxStream>)> {
        // fake-ip：目标是假地址时还原成域名 —— 路由能按域名匹配，出站也用域名（节点境外解析）。
        let domain = self.fakeip_domain(target.ip());
        let process = lookup_tun_process(source, target).await;
        let runtime = self.state.runtime();
        let action = runtime.router.route(&Target {
            host: domain.as_deref(),
            ip: Some(target.ip()),
            port: target.port(),
            process: process.as_deref(),
        });
        let node = runtime
            .config
            .nodes
            .iter()
            .find(|node| Some(node.name.as_str()) == runtime.config.selected.as_deref())
            .cloned();
        drop(runtime);
        match action {
            Action::Block => Err(Error::protocol("tun target blocked")),
            Action::Direct => {
                let stream = match &domain {
                    Some(domain) => tokio::net::TcpStream::connect((domain.as_str(), target.port()))
                        .await
                        .map_err(|error| Error::Io(error).context("tun direct connect"))?,
                    None => tokio::net::TcpStream::connect(target)
                        .await
                        .map_err(|error| Error::Io(error).context("tun direct connect"))?,
                };
                let boxed: BoxStream = Box::new(stream);
                let (reader, writer) = tokio::io::split(boxed);
                Ok((reader, writer))
            }            Action::Proxy => {
                let node = node.ok_or_else(|| Error::not_found("no node selected for tun proxy"))?;
                // 假地址换成真实域名：由节点在境外解析，避开本地污染。
                let address = match &domain {
                    Some(domain) => Address::Domain(domain.clone()),
                    None => Address::Ip(target.ip()),
                };
                let stream = outbound::connect(&node, &address, target.port(), Duration::from_secs(15))
                    .await?;
                let (reader, writer) = tokio::io::split(stream);
                Ok((reader, writer))
            }
        }
    }

    /// 读取上游数据并回写到设备。
    fn spawn_tcp_reader(
        &self,
        flow: Arc<tokio::sync::Mutex<TcpFlow>>,
        mut reader: tokio::io::ReadHalf<BoxStream>,
    ) {
        let outgoing = self.outgoing.clone();
        let traffic = self.state.traffic.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 16 * 1024];
            loop {
                let read = match reader.read(&mut buffer).await {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(error) => {
                        br_core::debug!("tun upstream read failed: {error}");
                        break;
                    }
                };
                let packets = {
                    let mut guard = flow.lock().await;
                    guard.push_upstream(&buffer[..read])
                };
                for packet in packets {
                    if outgoing.send(packet).is_err() {
                        return;
                    }
                }
            }
            // 上游结束：给客户端回 FIN。
            let packets = {
                let mut guard = flow.lock().await;
                guard.close_upstream()
            };
            for packet in packets {
                let _ = outgoing.send(packet);
            }
            // 连接关闭。
            traffic.counters().conn_closed();
        });
    }

    /// 处理 UDP 报文（IPv4 / IPv6 通用）。
    async fn handle_udp(&mut self, packet: &IpPacket) -> Result<()> {
        let (flow_key, payload) = br_core::tun::parse_udp_flow(packet)?;
        let key = UdpKey {
            source: flow_key.source,
            destination: flow_key.destination,
        };
        if !self.udp.contains_key(&key) {
            let sender = self.spawn_udp_flow(key).await?;
            self.udp.insert(
                key,
                UdpEntry {
                    sender,
                    last_seen: std::time::Instant::now(),
                },
            );
        }
        if let Some(entry) = self.udp.get_mut(&key) {
            entry.last_seen = std::time::Instant::now();
            let _ = entry.sender.send(payload);
        }
        Ok(())
    }

    /// 返回共享的 DNS 解析器；`dns` 配置变化时用新上游重建（热生效）。
    fn shared_dns_resolver(&mut self) -> Arc<DnsResolver> {
        // 统一走 AppState 的共享解析器：TUN 劫持与路由层按需解析共用缓存。
        self.dns = self.state.dns_resolver();
        Arc::clone(&self.dns)
    }

    /// 启动一个 UDP 会话任务：收发都在任务内完成。
    ///
    /// 路由规则与入站保持一致；目标端口为 53 的 DNS 查询由内置 DNS 内核
    /// （`br_core::dns`）按配置的上游解析后本地应答，无法识别的报文或
    /// 解析失败时回退直连转发到客户端原本查询的服务器。
    async fn spawn_udp_flow(&mut self, key: UdpKey) -> Result<mpsc::UnboundedSender<Vec<u8>>> {
        let target = key.destination;
        let is_dns = target.port() == br_core::dns::DNS_PORT;

        let mut upstream = if is_dns {
            let resolver = self.shared_dns_resolver();
            let fallback = bind_udp_any(target).await?;
            UdpUpstream::Dns {
                resolver,
                fallback,
                pending: None,
                fakeip: self.fakeip.clone(),
            }
        } else {
            // fake-ip：目标是假地址时还原成域名（路由按域名匹配，出站也用域名）。
            let domain = self.fakeip_domain(target.ip());
            let runtime = self.state.runtime();
            // UDP 也反查进程名：TUN 捕获的源端点即应用 socket 本地端点，
            // 这样 `process:` 规则在 TUN + UDP（游戏 / QUIC）下同样生效。
            let process = lookup_tun_udp_process(key.source).await;
            let action = runtime.router.route(&Target {
                host: domain.as_deref(),
                ip: Some(target.ip()),
                port: target.port(),
                process: process.as_deref(),
            });
            let node = runtime
                .config
                .nodes
                .iter()
                .find(|node| Some(node.name.as_str()) == runtime.config.selected.as_deref())
                .cloned();
            drop(runtime);
            match action {
                Action::Block => return Err(Error::protocol("tun udp target blocked")),
                Action::Direct => {
                    let socket = bind_udp_any(target).await?;
                    UdpUpstream::Direct(socket)
                }
                Action::Proxy => {
                    let node = node
                        .ok_or_else(|| Error::not_found("no node selected for tun proxy"))?;
                    let address = match &domain {
                        Some(domain) => Address::Domain(domain.clone()),
                        None => Address::Ip(target.ip()),
                    };
                    let stream = outbound::connect_udp(
                        &node,
                        &address,
                        target.port(),
                        Duration::from_secs(15),
                    )
                    .await?;
                    UdpUpstream::Proxy(stream)
                }
            }
        };

        let (payload_tx, mut payload_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let outgoing = self.outgoing.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    payload = payload_rx.recv() => {
                        let Some(payload) = payload else { break };
                        if upstream.send(&payload).await.is_err() {
                            break;
                        }
                    }
                    reply = upstream.recv() => {
                        let Ok(Some(reply)) = reply else { break };
                        let packet = build_udp_reply(&key, &reply);
                        if outgoing.send(packet).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(payload_tx)
    }
}

/// 按目标地址族绑定一个 UDP 套接字并连接到目标。
async fn bind_udp_any(target: SocketAddr) -> Result<tokio::net::UdpSocket> {
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|error| Error::Io(error).context("tun udp direct bind"))?;
    socket
        .connect(target)
        .await
        .map_err(|error| Error::Io(error).context("tun udp direct connect"))?;
    Ok(socket)
}

/// 把上游回包封装成发给客户端的 IP/UDP 包（按流自身的地址族选 v4 / v6）。
///
/// 回包的源地址是客户端查询的目标（例如 DNS 服务器），目的地址是客户端。
fn build_udp_reply(key: &UdpKey, reply: &[u8]) -> Vec<u8> {
    let datagram = br_core::tun::packet::UdpDatagram::build(
        key.destination.port(),
        key.source.port(),
        reply,
    );
    match (key.source.ip(), key.destination.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => br_core::tun::packet::build_ipv4_udp(
            destination.octets(),
            source.octets(),
            &datagram,
        ),
        (IpAddr::V6(source), IpAddr::V6(destination)) => br_core::tun::packet::build_ipv6_udp(
            destination.octets(),
            source.octets(),
            &datagram,
        ),
        // 混合地址族的流不应存在；返回空包由发送侧忽略。
        _ => Vec::new(),
    }
}

/// TUN 里的 UDP 上游通道：代理（VLESS UDP 隧道）、直连 UDP 套接字，
/// 或 DNS 劫持（本地用 [`br_core::dns::DnsResolver`] 应答）。
enum UdpUpstream {
    Proxy(outbound::UdpStream),
    Direct(tokio::net::UdpSocket),
    /// DNS 劫持：可识别的 A / AAAA 查询由内核解析应答；其余报文或解析
    /// 失败时经 `fallback` 直连转发到客户端原本查询的服务器。
    Dns {
        resolver: Arc<DnsResolver>,
        fallback: tokio::net::UdpSocket,
        /// 已构造待取走的应答报文。
        pending: Option<Vec<u8>>,
        /// Fake-IP 池（启用时存在）：A 查询直接答假 IP。
        fakeip: Option<Arc<Mutex<FakeIpPool>>>,
    },
}

impl UdpUpstream {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        match self {
            UdpUpstream::Proxy(stream) => stream.send(payload).await,
            UdpUpstream::Direct(socket) => socket
                .send(payload)
                .await
                .map(|_| ())
                .map_err(|error| Error::Io(error).context("tun udp direct send")),
            UdpUpstream::Dns {
                resolver,
                fallback,
                pending,
                fakeip,
            } => {
                match br_core::dns::parse_query(payload) {
                    Some(query) => {
                        // fake-ip：A 查询直接答假 IP，**不做真实解析**
                        // （省一次上游查询，也不受本地 DNS 污染影响）。
                        if query.qtype == br_core::dns::QTYPE_A {
                            if let Some(pool) = fakeip {
                                let address = {
                                    let mut guard = match pool.lock() {
                                        Ok(guard) => guard,
                                        Err(poisoned) => poisoned.into_inner(),
                                    };
                                    guard.allocate(&query.domain)
                                };
                                if !address.is_unspecified() {
                                    *pending = Some(br_core::dns::build_response(
                                        &query,
                                        &[std::net::IpAddr::V4(address)],
                                    ));
                                    return Ok(());
                                }
                            }
                        }
                        let want_ipv6 = query.qtype == br_core::dns::QTYPE_AAAA;
                        match resolver.resolve(&query.domain).await {
                            Ok(records) => {
                                let matched: Vec<std::net::IpAddr> = records
                                    .into_iter()
                                    .filter(|record| record.is_ipv6() == want_ipv6)
                                    .collect();
                                if matched.is_empty() {
                                    // 记录类型不匹配（如只有 AAAA 却问 A）：回退直连。
                                    fallback_send(fallback, payload).await
                                } else {
                                    *pending = Some(br_core::dns::build_response(&query, &matched));
                                    Ok(())
                                }
                            }
                            Err(_) => {
                                // 解析失败：回退直连转发，保持旧版行为。
                                fallback_send(fallback, payload).await
                            }
                        }
                    }
                    None => fallback_send(fallback, payload).await,
                }
            }
        }
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        match self {
            UdpUpstream::Proxy(stream) => stream.recv().await,
            UdpUpstream::Direct(socket) => {
                let mut buffer = vec![0u8; 65_536];
                let read = socket
                    .recv(&mut buffer)
                    .await
                    .map_err(|error| Error::Io(error).context("tun udp direct recv"))?;
                buffer.truncate(read);
                Ok(Some(buffer))
            }
            UdpUpstream::Dns {
                fallback,
                pending,
                ..
            } => {
                if let Some(reply) = pending.take() {
                    return Ok(Some(reply));
                }
                let mut buffer = vec![0u8; 65_536];
                let read = fallback
                    .recv(&mut buffer)
                    .await
                    .map_err(|error| Error::Io(error).context("tun udp dns fallback recv"))?;
                buffer.truncate(read);
                Ok(Some(buffer))
            }
        }
    }
}

/// DNS 劫持的直连回退：把原始查询转发到目标服务器。
async fn fallback_send(fallback: &tokio::net::UdpSocket, payload: &[u8]) -> Result<()> {
    fallback
        .send(payload)
        .await
        .map(|_| ())
        .map_err(|error| Error::Io(error).context("tun udp dns fallback send"))
}

#[cfg(windows)]
async fn lookup_tun_process(source: SocketAddr, target: SocketAddr) -> Option<String> {
    let (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) = (source, target) else {
        return None;
    };
    let src_ip = *src_v4.ip();
    let src_port = src_v4.port();
    let dst_ip = *dst_v4.ip();
    let dst_port = dst_v4.port();
    tokio::task::spawn_blocking(move || {
        crate::win::process_name_for_outbound_flow(src_ip, src_port, dst_ip, dst_port)
            .ok()
            .flatten()
    })
    .await
    .ok()
    .flatten()
}

#[cfg(windows)]
async fn lookup_tun_udp_process(source: SocketAddr) -> Option<String> {
    let SocketAddr::V4(src_v4) = source else {
        return None;
    };
    let src_ip = *src_v4.ip();
    let src_port = src_v4.port();
    tokio::task::spawn_blocking(move || {
        crate::win::process_name_for_outbound_udp(src_ip, src_port)
            .ok()
            .flatten()
    })
    .await
    .ok()
    .flatten()
}

#[cfg(not(windows))]
async fn lookup_tun_udp_process(_source: SocketAddr) -> Option<String> {
    None
}

#[cfg(not(windows))]
async fn lookup_tun_process(_source: SocketAddr, _target: SocketAddr) -> Option<String> {
    None
}

/// 生成一个随机的初始序号。
fn random_sequence() -> u32 {
    let mut bytes = [0u8; 4];
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    if rng.fill(&mut bytes).is_err() {
        return 1;
    }
    u32::from_le_bytes(bytes)
}

/// 当前选中节点的服务器地址（解析成 IP 列表）。
///
/// 这些地址需要绕过 TUN 直连，否则代理自身的连接会被 TUN 再次捕获。
/// 组装绕过 TUN 的路由目标：代理服务器地址（主机路由）+ 配置里的自定义网段。
///
/// `tun_bypass <cidr>` 的网段用对应前缀下发路由，流量直接走物理网卡，**不进 TUN 设备**。
pub async fn bypass_targets(state: &AppState) -> Vec<network::BypassTarget> {
    let mut targets: Vec<network::BypassTarget> = upstream_addresses(state)
        .await
        .into_iter()
        .map(network::BypassTarget::host)
        .collect();
    let runtime = state.runtime();
    for entry in &runtime.config.tun_bypass {
        match network::BypassTarget::parse(entry) {
            Ok(target) => {
                if !targets.contains(&target) {
                    targets.push(target);
                }
            }
            Err(error) => {
                br_core::warn!("invalid tun_bypass entry {entry:?}: {error}");
            }
        }
    }
    targets
}

pub async fn upstream_addresses(state: &AppState) -> Vec<IpAddr> {
    let runtime = state.runtime();
    let Some(node) = runtime.selected_node() else {
        return Vec::new();
    };
    let host = node.server.clone();
    let port = node.port;
    drop(runtime);
    let resolved = tokio::net::lookup_host((host.as_str(), port)).await;
    match resolved {
        Ok(addresses) => addresses.map(|address| address.ip()).collect(),
        Err(error) => {
            br_core::warn!("failed to resolve the node address {host}: {error}");
            Vec::new()
        }
    }
}


#[cfg(test)]
mod tests {
    use std::time::Duration;

    use br_core::tun::packet::{tcp_flags, TcpSegment};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::state::AppState;

    /// 构造一个只做直连的测试状态。
    fn direct_state() -> Arc<AppState> {
        let path = std::env::temp_dir().join(format!("br-tun-test-{}.conf", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut config = br_core::config::Config {
            listen: "127.0.0.1:0".to_string(),
            api: "127.0.0.1:0".to_string(),
            default_action: Action::Direct,
            ..br_core::config::Config::default()
        };
        config.db_enabled = false;
        config.save(&path).expect("save config");
        AppState::new(path).expect("create state")
    }

    /// 启动一个回显服务器，返回地址。
    async fn spawn_echo() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo");
        let address = listener.local_addr().expect("echo addr");
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buffer = vec![0u8; 1024];
                loop {
                    let read = match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => read,
                    };
                    if stream.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            }
        });
        address
    }

    /// 解析输出包里的 TCP 段。
    fn parse_segment(packet: &[u8]) -> TcpSegment {
        let parsed = br_core::tun::packet::IpPacket::parse(packet).expect("parse ip packet");
        TcpSegment::parse(&parsed.payload).expect("parse tcp segment")
    }

    /// 一次客户端报文的参数。
    struct ClientSegment {
        client_ip: [u8; 4],
        server_ip: [u8; 4],
        client_port: u16,
        server_port: u16,
        sequence: u32,
        acknowledgement: u32,
        flags: u8,
        payload: Vec<u8>,
    }

    impl ClientSegment {
        /// 构造一个纯 ACK 的报文。
        fn ack(
            client_ip: [u8; 4],
            server_ip: [u8; 4],
            client_port: u16,
            server_port: u16,
            sequence: u32,
            acknowledgement: u32,
        ) -> Self {
            Self {
                client_ip,
                server_ip,
                client_port,
                server_port,
                sequence,
                acknowledgement,
                flags: tcp_flags::ACK,
                payload: Vec::new(),
            }
        }

        /// 构造一个带数据的报文。
        fn data(
            client_ip: [u8; 4],
            server_ip: [u8; 4],
            client_port: u16,
            server_port: u16,
            sequence: u32,
            acknowledgement: u32,
            payload: &[u8],
        ) -> Self {
            Self {
                client_ip,
                server_ip,
                client_port,
                server_port,
                sequence,
                acknowledgement,
                flags: tcp_flags::ACK | tcp_flags::PSH,
                payload: payload.to_vec(),
            }
        }

        /// 封装成 IP 包。
        fn build(&self) -> Vec<u8> {
            let segment = TcpSegment::build(
                self.client_port,
                self.server_port,
                self.sequence,
                self.acknowledgement,
                self.flags,
                65535,
                &self.payload,
            );
            br_core::tun::packet::build_ipv4_tcp(self.client_ip, self.server_ip, &segment)
        }
    }

    /// fake-ip：假地址能还原成域名，普通地址没有映射。
    #[test]
    fn fakeip_maps_fake_addresses_back_to_domains() {
        let pool = Arc::new(Mutex::new(FakeIpPool::with_defaults()));
        let address = {
            let mut guard = match pool.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.allocate("www.example.com")
        };
        let (_incoming_tx, incoming_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (outgoing_tx, _outgoing_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let service = TunService {
            state: direct_state(),
            incoming: incoming_rx,
            outgoing: outgoing_tx,
            tcp: HashMap::new(),
            udp: HashMap::new(),
            network: None,
            dns: Arc::new(DnsResolver::new(Vec::new())),
            fakeip: Some(pool),
        };
        assert_eq!(
            service.fakeip_domain(IpAddr::V4(address)),
            Some("www.example.com".to_string())
        );
        // 非假地址没有映射。
        assert_eq!(
            service.fakeip_domain(IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))),
            None
        );
    }

    #[tokio::test]
    async fn tun_tcp_flow_reaches_the_upstream_and_comes_back() {
        let echo = spawn_echo().await;
        let state = direct_state();
        let (_incoming_tx, incoming_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (outgoing_tx, mut outgoing_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let mut service = TunService {
            state,
            incoming: incoming_rx,
            outgoing: outgoing_tx,
            tcp: HashMap::new(),
            udp: HashMap::new(),
            network: None,
            dns: Arc::new(DnsResolver::new(Vec::new())),
            fakeip: None,
        };

        let client_ip = [10, 0, 0, 2];
        let server_ip = match echo.ip() {
            IpAddr::V4(address) => address.octets(),
            IpAddr::V6(_) => panic!("the echo server must listen on IPv4"),
        };
        let client_port = 40000u16;
        let server_port = echo.port();

        // 1) SYN：服务应回 SYN-ACK。
        let syn = ClientSegment {
            client_ip,
            server_ip,
            client_port,
            server_port,
            sequence: 1000,
            acknowledgement: 0,
            flags: tcp_flags::SYN,
            payload: Vec::new(),
        };
        service
            .handle_packet(&syn.build())
            .await
            .expect("handle syn");
        let syn_ack = parse_segment(&outgoing_rx.recv().await.expect("syn-ack"));
        assert_eq!(syn_ack.flags & tcp_flags::SYN, tcp_flags::SYN);
        assert_eq!(syn_ack.flags & tcp_flags::ACK, tcp_flags::ACK);
        assert_eq!(syn_ack.acknowledgement, 1001);
        assert_eq!(syn_ack.source_port, server_port);
        assert_eq!(syn_ack.destination_port, client_port);

        // 2) ACK：握手完成。
        let ack = ClientSegment::ack(
            client_ip,
            server_ip,
            client_port,
            server_port,
            1001,
            syn_ack.sequence.wrapping_add(1),
        );
        service
            .handle_packet(&ack.build())
            .await
            .expect("handle ack");
        let ack_reply = parse_segment(&outgoing_rx.recv().await.expect("ack reply"));
        assert_eq!(ack_reply.flags & tcp_flags::ACK, tcp_flags::ACK);

        // 3) 数据：应被送到上游并被回显。
        let payload = b"hello-tun".to_vec();
        let data = ClientSegment::data(
            client_ip,
            server_ip,
            client_port,
            server_port,
            1001,
            syn_ack.sequence.wrapping_add(1),
            &payload,
        );
        service
            .handle_packet(&data.build())
            .await
            .expect("handle data");

        // 4) 等待回显数据。
        let mut echoed = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while echoed.len() < payload.len() {
            let Ok(received) = tokio::time::timeout_at(deadline, outgoing_rx.recv()).await else {
                break;
            };
            let Some(packet) = received else { break };
            let segment = parse_segment(&packet);
            echoed.extend_from_slice(&segment.payload);
        }
        assert_eq!(echoed, payload);
    }
}
