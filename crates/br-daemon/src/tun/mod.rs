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
    /// 往流任务投递客户端 TCP 段的通道。
    ///
    /// 每个连接由独立任务处理（建连、状态机、双向转发都在任务里），
    /// 主循环只负责投递报文 —— 单个连接慢或上游阻塞不会卡住其他连接。
    sender: mpsc::UnboundedSender<TcpSegment>,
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
/// 直连建连超时：避免一个不可达目标把连接任务拖太久。
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// UDP 会话的空闲回收时间。
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// DNS 解析结果（IP → 域名）的有效期：超过就当没解析过。
const DOMAIN_MAP_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// DNS 劫持记录表：IP → (域名, 记录时间)。
///
/// TUN 里的包只有 IP 没有域名，DNS 劫持解析成功时记下「IP → 域名」，
/// 建连时反查域名，域名类规则（国内域名直连等）在 TUN 下同样生效。
type DnsDomainMap = Arc<Mutex<HashMap<IpAddr, (String, std::time::Instant)>>>;

/// TUN 服务。
pub struct TunService {
    state: Arc<AppState>,
    incoming: mpsc::UnboundedReceiver<Vec<u8>>,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
    tcp: HashMap<TcpKey, TcpEntry>,
    udp: HashMap<UdpKey, UdpEntry>,
    /// 适配器的网络配置（地址与路由），用于定期刷新回环规避路由。
    network: Option<Arc<tokio::sync::Mutex<network::Guard>>>,
    /// Fake-IP 池（启用 `fakeip on` 时存在）：域名 ↔ 假 IP 的双向映射。
    fakeip: Option<Arc<Mutex<FakeIpPool>>>,
    /// DNS 解析结果：IP → 域名。
    ///
    /// TUN 里的包只有 IP，没有域名；把 DNS 劫持时解析到的「域名 → IP」记下来，
    /// 建连时就能反查域名，**域名类规则（国内域名直连等）在 TUN 下同样生效**。
    dns_domains: DnsDomainMap,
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

    // DNS 解析结果映射：IP → 域名（建连时还原域名，好让域名规则生效）。
    let dns_domains: DnsDomainMap =
        Arc::new(Mutex::new(HashMap::new()));

    let service = TunService {
        state,
        incoming: incoming_rx,
        outgoing: outgoing_tx,
        tcp: HashMap::new(),
        udp: HashMap::new(),
        network,

        fakeip,
        dns_domains: dns_domains.clone(),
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
                    if let Err(error) = self.handle_packet(&packet) {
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
    ///
    /// 解析不到任何目标（节点地址解析失败等）时保持旧路由不动，避免在途连接断流；
    /// `update_bypass` 失败时也会自行回滚新增项并保留旧路由，下一轮刷新重试。
    async fn refresh_bypass(&self) {
        let Some(network) = self.network.clone() else {
            return;
        };
        let targets = bypass_targets(&self.state).await;
        if targets.is_empty() {
            br_core::warn!("tun bypass targets are empty; keeping the previous bypass routes");
            return;
        }
        let mut guard = network.lock().await;
        if let Err(error) = guard.update_bypass(&targets) {
            br_core::warn!(
                "failed to refresh the tun bypass routes (keeping the previous routes): {error}"
            );
        }
    }

    /// 处理一个 IP 包。
    ///
    /// 只做解析与投递，不做任何网络 I/O：连接的建立、读写都在各自的
    /// 任务里，避免一条慢连接（不可达目标、代理握手）卡住整个隧道。
    fn handle_packet(&mut self, raw: &[u8]) -> Result<()> {
        let packet = IpPacket::parse(raw)?;
        match packet.transport() {
            Some(br_core::tun::packet::PROTO_TCP) => self.handle_tcp(&packet),
            Some(br_core::tun::packet::PROTO_UDP) => self.handle_udp(&packet),
            _ => Ok(()),
        }
    }

    /// 处理 TCP 段：已有流投递给流任务，新连接（SYN）创建流任务。
    fn handle_tcp(&mut self, packet: &IpPacket) -> Result<()> {
        let segment = TcpSegment::parse(&packet.payload)?;
        let (source_ip, destination_ip) = br_core::tun::flow_addrs(packet);
        let key = TcpKey {
            source: SocketAddr::new(source_ip, segment.source_port),
            destination: SocketAddr::new(destination_ip, segment.destination_port),
        };

        // 已存在的流：把段交给流任务处理（写上游在任务里做，不阻塞主循环）。
        if let Some(entry) = self.tcp.get_mut(&key) {
            entry.last_seen = std::time::Instant::now();
            if entry.sender.send(segment).is_err() {
                // 流任务已经退出（上游关闭 / 复位）：回收表项。
                self.tcp.remove(&key);
            }
            return Ok(());
        }

        // 新连接：只有 SYN 才建立流。
        if segment.flags & tcp_flags::SYN == 0 || segment.flags & tcp_flags::ACK != 0 {
            return Ok(());
        }
        // DoT（TCP 853）**直接复位**：
        // Android 的「专用 DNS（自动）」会先试 DoT，用 IP 形式做 DoT 必然 TLS 失败，
        // 客户端要等 30 秒超时才回退普通 DNS —— 期间整个网络都是「没网」。
        // 立刻 RST 让它秒回退到普通 DNS（我们在 UDP 53 上劫持并按规则应答）。
        if key.destination.port() == 853 {
            let flow = make_flow(packet, &segment);
            let reply = flow.reset_reply(&segment);
            let _ = self.outgoing.send(reply);
            br_core::info!("tun dot (tcp 853) reset: {}", key.destination);
            return Ok(());
        }
        // 0.0.0.0/8、:: 这类地址不可路由：连接会一直挂到系统超时（约 35 秒），
        // 直接复位让客户端立刻放弃。
        if is_unroutable_target(key.destination.ip()) {
            let flow = make_flow(packet, &segment);
            let reply = flow.reset_reply(&segment);
            let _ = self.outgoing.send(reply);
            return Ok(());
        }
        let (sender, receiver) = mpsc::unbounded_channel();
        self.tcp.insert(
            key,
            TcpEntry {
                sender,
                last_seen: std::time::Instant::now(),
            },
        );
        spawn_tcp_flow(
            self.state.clone(),
            self.outgoing.clone(),
            self.fakeip.clone(),
            self.dns_domains.clone(),
            packet.clone(),
            segment,
            receiver,
        );
        Ok(())
    }
}

/// 反查目标地址对应的域名：fake-ip 优先，其次 DNS 解析时记下的映射（带有效期）。
fn domain_for(
    fakeip: &Option<Arc<Mutex<FakeIpPool>>>,
    dns_domains: &DnsDomainMap,
    ip: IpAddr,
) -> Option<String> {
    if let Some(pool) = fakeip {
        if let IpAddr::V4(address) = ip {
            let guard = match pool.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(domain) = guard.lookup(address) {
                return Some(domain.to_string());
            }
        }
    }
    let mut guard = match dns_domains.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    // 顺带清掉过期条目，避免表无限增长。
    let now = std::time::Instant::now();
    guard.retain(|_, (_, at)| now.duration_since(*at) < DOMAIN_MAP_TTL);
    guard.get(&ip).map(|(domain, _)| domain.clone())
}

/// 不可路由的目标（0.0.0.0/8、::）：连接只会挂到系统超时，直接复位。
fn is_unroutable_target(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.octets()[0] == 0,
        IpAddr::V6(v6) => v6.is_unspecified(),
    }
}

/// 建立到上游的 TCP 连接（走代理或直连），在 Windows 下反查本地进程名以支持 `process:` 规则。
async fn connect_tcp_upstream(
    state: &Arc<AppState>,
    fakeip: &Option<Arc<Mutex<FakeIpPool>>>,
    dns_domains: &DnsDomainMap,
    source: SocketAddr,
    target: SocketAddr,
) -> Result<(tokio::io::ReadHalf<BoxStream>, tokio::io::WriteHalf<BoxStream>)> {
    // 目标是假地址或 DNS 解析过的地址时还原成域名 ——
    // 路由能按域名匹配（国内域名直连），出站也用域名（节点境外解析）。
    let domain = domain_for(fakeip, dns_domains, target.ip());
    let process = lookup_tun_process(source, target).await;
    let runtime = state.runtime();
    // 本机 / 保留地址（0.0.0.0、局域网段）一律直连：
    // 送进远端节点必然失败，有些 App（本机服务端口）会因此连不上。
    let action = if is_local_target(target.ip()) {
        Action::Direct
    } else {
        runtime.router.route(&Target {
            host: domain.as_deref(),
            ip: Some(target.ip()),
            port: target.port(),
            process: process.as_deref(),
        })
    };
    let node = runtime
        .config
        .nodes
        .iter()
        .find(|node| Some(node.name.as_str()) == runtime.config.selected.as_deref())
        .cloned();
    drop(runtime);
    // 路由判定结果写进日志：排障时能直接看到「这个连接走没走代理」。
    let route = match action {
        Action::Direct => "direct",
        Action::Proxy => "proxy",
        Action::Block => "block",
    };
    br_core::info!("tun tcp {} -> {} {}", source, target, route);
    match action {
        Action::Block => Err(Error::protocol("tun target blocked")),
        Action::Direct => {
            let connect = async {
                match &domain {
                    Some(domain) => {
                        tokio::net::TcpStream::connect((domain.as_str(), target.port())).await
                    }
                    None => tokio::net::TcpStream::connect(target).await,
                }
            };
            let stream = tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, connect)
                .await
                .map_err(|_| Error::protocol("tun direct connect timed out"))?
                .map_err(|error| Error::Io(error).context("tun direct connect"))?;
            let boxed: BoxStream = Box::new(stream);
            let (reader, writer) = tokio::io::split(boxed);
            Ok((reader, writer))
        }
        Action::Proxy => {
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

/// 启动一个 TCP 流任务：建连、握手、双向转发都在任务里完成。
fn spawn_tcp_flow(
    state: Arc<AppState>,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
    fakeip: Option<Arc<Mutex<FakeIpPool>>>,
    dns_domains: DnsDomainMap,
    packet: IpPacket,
    first: TcpSegment,
    receiver: mpsc::UnboundedReceiver<TcpSegment>,
) {
    tokio::spawn(async move {
        run_tcp_flow(state, outgoing, fakeip, dns_domains, packet, first, receiver).await;
    });
}

/// 单个 TCP 连接的处理：建立上游连接 → 完成握手 → 双向转发。
async fn run_tcp_flow(
    state: Arc<AppState>,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
    fakeip: Option<Arc<Mutex<FakeIpPool>>>,
    dns_domains: DnsDomainMap,
    packet: IpPacket,
    first: TcpSegment,
    mut incoming: mpsc::UnboundedReceiver<TcpSegment>,
) {
    let (source_ip, destination_ip) = br_core::tun::flow_addrs(&packet);
    let source = SocketAddr::new(source_ip, first.source_port);
    let destination = SocketAddr::new(destination_ip, first.destination_port);
    let (mut reader, mut writer) =
        match connect_tcp_upstream(&state, &fakeip, &dns_domains, source, destination).await {
            Ok(pair) => pair,
            Err(error) => {
                br_core::info!(
                    "tun tcp {} -> {} connect failed: {error}",
                    source,
                    destination
                );
                // 立刻复位：客户端不用等到连接超时。
                let flow = make_flow(&packet, &first);
                let _ = outgoing.send(flow.reset_reply(&first));
                return;
            }
        };
    // 连接计数：TUN 路径也要计入（Android 上整机流量都走这里）。
    state.traffic.counters().conn_opened();
    let mut flow = new_flow(&packet, &first, random_sequence());
    match flow.handle(&first) {
        Ok(outcome) => {
            for reply in outcome.replies {
                if outgoing.send(reply).is_err() {
                    state.traffic.counters().conn_closed();
                    return;
                }
            }
        }
        Err(error) => {
            br_core::debug!("tun tcp handshake rejected: {error}");
            state.traffic.counters().conn_closed();
            return;
        }
    }
    let mut buffer = vec![0u8; 16 * 1024];
    let mut client_open = true;
    let mut upstream_open = true;
    while client_open && upstream_open {
        tokio::select! {
            segment = incoming.recv(), if client_open => {
                let Some(segment) = segment else {
                    client_open = false;
                    continue;
                };
                let outcome = match flow.handle(&segment) {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        br_core::debug!("tun tcp segment rejected: {error}");
                        continue;
                    }
                };
                let mut delivered = true;
                for reply in outcome.replies {
                    if outgoing.send(reply).is_err() {
                        delivered = false;
                        break;
                    }
                }
                if !delivered {
                    break;
                }
                if !outcome.to_upstream.is_empty() {
                    if let Err(error) = writer.write_all(&outcome.to_upstream).await {
                        br_core::debug!("tun upstream write failed: {error}");
                        break;
                    }
                }
                if outcome.upstream_closed {
                    let _ = writer.shutdown().await;
                }
                if outcome.reset {
                    break;
                }
            }
            read = reader.read(&mut buffer), if upstream_open => {
                match read {
                    Ok(0) => {
                        upstream_open = false;
                        // 上游结束：给客户端回 FIN。
                        for packet in flow.close_upstream() {
                            let _ = outgoing.send(packet);
                        }
                    }
                    Ok(read) => {
                        for packet in flow.push_upstream(&buffer[..read]) {
                            if outgoing.send(packet).is_err() {
                                upstream_open = false;
                                break;
                            }
                        }
                    }
                    Err(error) => {
                        br_core::debug!("tun upstream read failed: {error}");
                        upstream_open = false;
                        for packet in flow.close_upstream() {
                            let _ = outgoing.send(packet);
                        }
                    }
                }
            }
        }
    }
    // 连接关闭。
    state.traffic.counters().conn_closed();
}

impl TunService {
    /// 处理 UDP 报文（IPv4 / IPv6 通用）：投递到会话任务。
    fn handle_udp(&mut self, packet: &IpPacket) -> Result<()> {
        let (flow_key, payload) = br_core::tun::parse_udp_flow(packet)?;
        let key = UdpKey {
            source: flow_key.source,
            destination: flow_key.destination,
        };
        if let Some(entry) = self.udp.get_mut(&key) {
            entry.last_seen = std::time::Instant::now();
            if entry.sender.send(payload).is_err() {
                self.udp.remove(&key);
            }
            return Ok(());
        }
        let (sender, receiver) = mpsc::unbounded_channel();
        if sender.send(payload).is_err() {
            return Ok(());
        }
        self.udp.insert(
            key,
            UdpEntry {
                sender,
                last_seen: std::time::Instant::now(),
            },
        );
        spawn_udp_flow(
            self.state.clone(),
            self.outgoing.clone(),
            self.fakeip.clone(),
            self.dns_domains.clone(),
            key,
            receiver,
        );
        Ok(())
    }
}

/// 启动一个 UDP 会话任务：建立上游通道并收发报文。
///
/// 路由规则与入站保持一致；目标端口为 53 的 DNS 查询由内置 DNS 内核
/// （`br_core::dns`）按配置的上游解析后本地应答，无法识别的报文或
/// 解析失败时回退直连转发到客户端原本查询的服务器。
fn spawn_udp_flow(
    state: Arc<AppState>,
    outgoing: mpsc::UnboundedSender<Vec<u8>>,
    fakeip: Option<Arc<Mutex<FakeIpPool>>>,
    dns_domains: DnsDomainMap,
    key: UdpKey,
    mut payload_rx: mpsc::UnboundedReceiver<Vec<u8>>,
) {
    tokio::spawn(async move {
        let mut upstream = match build_udp_upstream(&state, &fakeip, &dns_domains, &key).await {
            Ok(upstream) => upstream,
            Err(error) => {
                br_core::debug!(
                    "tun udp {} -> {} upstream failed: {error}",
                    key.source,
                    key.destination
                );
                return;
            }
        };
        loop {
            tokio::select! {
                payload = payload_rx.recv() => {
                    let Some(payload) = payload else { break };
                    if let Err(error) = upstream.send(&payload).await {
                        br_core::debug!("tun udp send failed: {error}");
                        break;
                    }
                }
                reply = upstream.recv() => {
                    let Ok(Some(reply)) = reply else { break };
                    let packet = build_udp_reply(&key, &reply);
                    if packet.is_empty() {
                        continue;
                    }
                    if outgoing.send(packet).is_err() {
                        break;
                    }
                }
            }
        }
    });
}

/// 为一个 UDP 会话建立上游通道（DNS 劫持 / 直连 / 代理）。
async fn build_udp_upstream(
    state: &Arc<AppState>,
    fakeip: &Option<Arc<Mutex<FakeIpPool>>>,
    dns_domains: &DnsDomainMap,
    key: &UdpKey,
) -> Result<UdpUpstream> {
    let target = key.destination;
    if target.port() == br_core::dns::DNS_PORT {
        return Ok(UdpUpstream::Dns {
            state: state.clone(),
            pending: None,
            fakeip: fakeip.clone(),
            domains: Some(dns_domains.clone()),
        });
    }
    // 目标是假地址或 DNS 解析过的地址时还原成域名（路由按域名匹配）。
    let domain = domain_for(fakeip, dns_domains, target.ip());
    let runtime = state.runtime();
    // UDP 也反查进程名：TUN 捕获的源端点即应用 socket 本地端点，
    // 这样 `process:` 规则在 TUN + UDP（游戏 / QUIC）下同样生效。
    let process = lookup_tun_udp_process(key.source).await;
    let action = if is_local_target(target.ip()) {
        Action::Direct
    } else {
        runtime.router.route(&Target {
            host: domain.as_deref(),
            ip: Some(target.ip()),
            port: target.port(),
            process: process.as_deref(),
        })
    };
    let node = runtime
        .config
        .nodes
        .iter()
        .find(|node| Some(node.name.as_str()) == runtime.config.selected.as_deref())
        .cloned();
    drop(runtime);
    match action {
        Action::Block => Err(Error::protocol("tun udp target blocked")),
        Action::Direct => {
            let socket = bind_udp_any(target).await?;
            Ok(UdpUpstream::Direct(socket))
        }
        Action::Proxy => {
            let node = node.ok_or_else(|| Error::not_found("no node selected for tun proxy"))?;
            let address = match &domain {
                Some(domain) => Address::Domain(domain.clone()),
                None => Address::Ip(target.ip()),
            };
            let stream = outbound::connect_udp(&node, &address, target.port(), Duration::from_secs(15))
                .await?;
            Ok(UdpUpstream::Proxy(stream))
        }
    }
}

/// 构造一个用于回复的 TCP 流（只用到序号与地址，不建立上游连接）。
fn make_flow(packet: &IpPacket, segment: &TcpSegment) -> TcpFlow {
    new_flow(packet, segment, 0)
}

/// 按地址族创建 TCP 流状态机（v4 / v6）。
fn new_flow(packet: &IpPacket, segment: &TcpSegment, initial_sequence: u32) -> TcpFlow {
    if packet.protocol == IpProtocol::V6 {
        TcpFlow::new_v6(
            packet.source,
            segment.source_port,
            packet.destination,
            segment.destination_port,
            initial_sequence,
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
            initial_sequence,
        )
    }
}

/// 判断目标地址是否是「本机 / 保留段」（这类必须直连，不能送进远端节点）。
fn is_local_target(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 0
                || octets[0] == 10
                || (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31)
                || (octets[0] == 192 && octets[1] == 168)
                || octets[0] == 127
                || (octets[0] == 169 && octets[1] == 254)
                || octets[0] >= 224
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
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
    /// DNS 劫持：A / AAAA 查询由内置解析器按域名应答；其它类型查询原样转发到
    /// 国内直连上游；解析失败回 SERVFAIL。
    Dns {
        /// 守护进程状态：按查询域名挑选解析器（respect-rules）。
        state: Arc<AppState>,
        /// 已构造待取走的应答报文。
        pending: Option<Vec<u8>>,
        /// Fake-IP 池（启用时存在）：A 查询直接答假 IP。
        fakeip: Option<Arc<Mutex<FakeIpPool>>>,
        /// 解析结果记录（IP → 域名），供建连时还原域名。
        domains: Option<DnsDomainMap>,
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
                state,
                pending,
                fakeip,
                domains,
            } => {
                let Some(question) = br_core::dns::parse_question(payload) else {
                    // 连问题段都解析不出（畸形包等）：尽力原样转发国内直连上游。
                    match relay_dns_direct(state, payload).await {
                        Some(response) => {
                            *pending = Some(response);
                            return Ok(());
                        }
                        None => {
                            br_core::debug!(
                                "tun udp dns: relay failed for unparsable query ({} bytes)",
                                payload.len()
                            );
                            return Ok(());
                        }
                    }
                };
                if question.qtype != br_core::dns::QTYPE_A
                    && question.qtype != br_core::dns::QTYPE_AAAA
                {
                    match handle_non_address_query(state, &question, payload).await {
                        Some(response) => *pending = Some(response),
                        None => {
                            br_core::debug!(
                                "tun udp dns: no reply for non-address query {} (type {})",
                                question.domain,
                                question.qtype
                            );
                        }
                    }
                    return Ok(());
                }
                let query = question;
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
                // 按域名选解析器：直连域名直连解析，代理域名走代理解析。
                let resolver = state.dns_resolver_for(&query.domain);
                let via = if resolver.is_direct_transport() { "direct" } else { "proxy" };
                match resolver.resolve(&query.domain).await {
                    Ok(records) => {
                        let matched: Vec<std::net::IpAddr> = records
                            .into_iter()
                            .filter(|record| record.is_ipv6() == want_ipv6)
                            .collect();
                        if matched.is_empty() {
                            // 该域名没有对应地址族的记录（例如只有 A 没有 AAAA）：
                            // 回 NODATA，客户端立即知道无记录，不必再等兜底超时。
                            br_core::debug!(
                                "dns {} via {} has no {} record",
                                query.domain,
                                via,
                                if want_ipv6 { "AAAA" } else { "A" }
                            );
                            *pending = Some(br_core::dns::build_response(&query, &[]));
                            return Ok(());
                        }
                        // 国内域名解析出来的 IP 记成「国内 IP」——
                        // 内置表覆盖不到的段（腾讯云海外段等）也能直连。
                        if br_core::geoip::is_china_domain(&query.domain) {
                            for address in &matched {
                                br_core::geoip::learn_china_ip(*address);
                            }
                        }
                        // 记下「IP → 域名」，建连时好还原域名（域名规则在 TUN 下生效）。
                        if let Some(domains) = domains {
                            let now = std::time::Instant::now();
                            let mut guard = match domains.lock() {
                                Ok(guard) => guard,
                                Err(poisoned) => poisoned.into_inner(),
                            };
                            for address in &matched {
                                guard.insert(*address, (query.domain.clone(), now));
                            }
                        }
                        br_core::info!(
                            "dns {} via {} -> {:?}",
                            query.domain,
                            via,
                            matched
                        );
                        *pending = Some(br_core::dns::build_response(&query, &matched));
                        Ok(())
                    }
                    Err(error) => {
                        // 解析失败：回 SERVFAIL，让客户端立即重试其它解析路径。
                        br_core::debug!("dns {} via {} failed: {error}", query.domain, via);
                        *pending = Some(br_core::dns::build_error_response(&query, 2));
                        Ok(())
                    }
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
            UdpUpstream::Dns { pending, .. } => {
                if let Some(reply) = pending.take() {
                    return Ok(Some(reply));
                }
                // 没有待取应答（查询被静默丢弃或转发失败）：挂起即可，
                // 由流空闲超时回收；不主动制造回包。
                std::future::pending::<()>().await;
                Ok(None)
            }
        }
    }
}

/// 处理非 A/AAAA 类型的 DNS 查询（HTTPS/SVCB、MX、TXT 等）。
///
/// 路由到**代理**的域名不能交给国内上游：实测 `www.google.com.hk` 的
/// HTTPS(65) 记录会被污染成 `ipv4hint 31.13.94.49`（Facebook 的地址），
/// 浏览器拿这个提示地址建连，收到的证书和域名对不上，直接报
/// `ERR_CERT_COMMON_NAME_INVALID`。因此代理域名回 `NODATA`，让客户端退回
/// A/AAAA（已由代理 DNS 正确解析）；直连域名仍原样转发国内直连上游。
async fn handle_non_address_query(
    state: &Arc<AppState>,
    question: &br_core::dns::DnsQuery,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let resolver = state.dns_resolver_for(&question.domain);
    if resolver.is_direct_transport() {
        let reply = relay_dns_direct(state, payload).await;
        if reply.is_none() {
            br_core::debug!(
                "tun udp dns: relay failed for non-address query {} (type {})",
                question.domain,
                question.qtype
            );
        }
        return reply;
    }
    br_core::debug!(
        "tun udp dns: {} type {} via proxy answered NODATA (skip polluted domestic reply)",
        question.domain,
        question.qtype
    );
    Some(br_core::dns::build_nodata_response(question))
}

/// 把非 A/AAAA 类型的 DNS 查询原样转发到国内直连上游，返回原始应答。
///
/// 每个上游用独立 UDP 套接字发出，最多等待 3 秒；全部失败返回 `None`。
async fn relay_dns_direct(state: &Arc<AppState>, payload: &[u8]) -> Option<Vec<u8>> {
    let expected_id = payload.get(..2)?;
    for server in state.domestic_dns_upstreams() {
        let address: IpAddr = match server.parse() {
            Ok(address) => address,
            Err(error) => {
                br_core::debug!("dns relay skips invalid upstream {server}: {error}");
                continue;
            }
        };
        let target = SocketAddr::new(address, br_core::dns::DNS_PORT);
        let bind = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let socket = match tokio::net::UdpSocket::bind(bind).await {
            Ok(socket) => socket,
            Err(error) => {
                br_core::debug!("dns relay bind {bind} failed: {error}");
                continue;
            }
        };
        if let Err(error) = socket.connect(target).await {
            br_core::debug!("dns relay connect {target} failed: {error}");
            continue;
        }
        if let Err(error) = socket.send(payload).await {
            br_core::debug!("dns relay send to {target} failed: {error}");
            continue;
        }
        let mut buffer = vec![0u8; 4096];
        match tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buffer)).await {
            Ok(Ok(read)) if buffer.get(..2) == Some(expected_id) => {
                buffer.truncate(read);
                return Some(buffer);
            }
            Ok(Ok(_)) => {
                br_core::debug!("dns relay reply id mismatch from {target}");
            }
            Ok(Err(error)) => {
                br_core::debug!("dns relay recv from {target} failed: {error}");
            }
            Err(_) => {
                br_core::debug!("dns relay timeout for {target}");
            }
        }
    }
    None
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

    /// 构造一个默认走代理（带一个选中节点）的测试状态。
    fn proxy_state() -> Arc<AppState> {
        let path =
            std::env::temp_dir().join(format!("br-tun-proxy-test-{}.conf", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let node = br_core::config::NodeConfig::parse_uri("trojan://pass@example.com:443")
            .expect("parse node");
        let name = node.name.clone();
        let mut config = br_core::config::Config {
            listen: "127.0.0.1:0".to_string(),
            api: "127.0.0.1:0".to_string(),
            default_action: Action::Proxy,
            dns_servers: vec!["1.1.1.1".to_string()],
            ..br_core::config::Config::default()
        };
        config.db_enabled = false;
        config.nodes.push(node);
        config.selected = Some(name);
        config.save(&path).expect("save config");
        AppState::new(path).expect("create state")
    }

    /// 代理域名的 HTTPS(65) 查询必须回 NODATA，绝不能转发国内上游拿污染记录。
    #[tokio::test]
    async fn proxy_https_query_is_answered_with_nodata() {
        let state = proxy_state();
        let payload =
            br_core::dns::build_query("www.google.com.hk", br_core::dns::QTYPE_HTTPS, 0x61)
                .expect("build query");
        let question = br_core::dns::parse_question(&payload).expect("parse question");
        let reply = handle_non_address_query(&state, &question, &payload)
            .await
            .expect("nodata reply");
        // NOERROR + ANCOUNT=0：NODATA。
        assert_eq!(reply[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0);
        // 问题段的类型仍是 HTTPS，客户端能匹配到自己的查询。
        assert_eq!(
            u16::from_be_bytes([reply[reply.len() - 4], reply[reply.len() - 3]]),
            br_core::dns::QTYPE_HTTPS
        );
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
            dns_domains: Arc::new(Mutex::new(HashMap::new())),
            fakeip: Some(pool),
        };
        assert_eq!(
            domain_for(&service.fakeip, &service.dns_domains, IpAddr::V4(address)),
            Some("www.example.com".to_string())
        );
        // 非假地址没有映射。
        assert_eq!(
            domain_for(
                &service.fakeip,
                &service.dns_domains,
                IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))
            ),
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
            dns_domains: Arc::new(Mutex::new(HashMap::new())),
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
