//! TUN 透明代理服务：把设备上的 IP 包转换成代理流量。
//!
//! 支持 IPv4 的 TCP 与 UDP；IPv6 报文会被丢弃并记录日志。

pub mod device;
pub mod network;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use br_core::error::{Error, Result};
use br_core::outbound::{self, BoxStream};
use br_core::protocol::address::Address;
use br_core::router::{Action, Target};
use br_core::tun::packet::{tcp_flags, IpPacket, TcpSegment};
use br_core::tun::tcp::TcpFlow;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::state::AppState;

use device::TunDevice;

/// TCP 流的标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpKey {
    source: [u8; 4],
    source_port: u16,
    destination: [u8; 4],
    destination_port: u16,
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
    source: [u8; 4],
    source_port: u16,
    destination: [u8; 4],
    destination_port: u16,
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

    let reader = std::thread::Builder::new()
        .name("br-tun-device".to_string())
        .spawn(move || loop {
            // 先把待发包写出去，再看设备里有没有新包。
            while let Ok(packet) = outgoing_rx.try_recv() {
                if let Err(error) = device.send(&packet) {
                    br_core::warn!("tun device write failed: {error}");
                    return;
                }
            }
            if !device.has_pending() {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            match device.receive() {
                Some(packet) => {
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

    let service = TunService {
        state,
        incoming: incoming_rx,
        outgoing: outgoing_tx,
        tcp: HashMap::new(),
        udp: HashMap::new(),
        network,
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

    /// 刷新回环规避路由：代理服务器切换后，旧的绕过路由需要更新。
    async fn refresh_bypass(&self) {
        let Some(network) = self.network.clone() else {
            return;
        };
        let addresses = upstream_addresses(&self.state).await;
        if addresses.is_empty() {
            return;
        }
        let mut guard = network.lock().await;
        if let Err(error) = guard.update_bypass(&addresses) {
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
        let source: [u8; 4] = packet.source[..4].try_into().unwrap_or([0; 4]);
        let destination: [u8; 4] = packet.destination[..4].try_into().unwrap_or([0; 4]);
        let key = TcpKey {
            source,
            source_port: segment.source_port,
            destination,
            destination_port: segment.destination_port,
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
        let target = SocketAddr::from((Ipv4Addr::from(destination), segment.destination_port));
        let (reader, writer) = self.connect_tcp(target).await?;
        let mut flow = TcpFlow::new(
            source,
            segment.source_port,
            destination,
            segment.destination_port,
            random_sequence(),
        );
        let outcome = flow.handle(&segment)?;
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

    /// 建立到上游的 TCP 连接（走代理或直连）。
    async fn connect_tcp(
        &self,
        target: SocketAddr,
    ) -> Result<(tokio::io::ReadHalf<BoxStream>, tokio::io::WriteHalf<BoxStream>)> {
        let runtime = self.state.runtime();
        let action = runtime.router.route(&Target {
            host: None,
            ip: Some(target.ip()),
            port: target.port(),
            process: None,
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
                let stream = tokio::net::TcpStream::connect(target)
                    .await
                    .map_err(|error| Error::Io(error).context("tun direct connect"))?;
                let boxed: BoxStream = Box::new(stream);
                let (reader, writer) = tokio::io::split(boxed);
                Ok((reader, writer))
            }            Action::Proxy => {
                let node = node.ok_or_else(|| Error::not_found("no node selected for tun proxy"))?;
                let address = Address::Ip(target.ip());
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
        });
    }

    /// 处理 UDP 报文。
    async fn handle_udp(&mut self, packet: &IpPacket) -> Result<()> {
        let (key, payload) = br_core::tun::parse_udp_flow(packet)?;
        let (source, destination) = (key.source.ip(), key.destination.ip());
        let (source, destination) = match (source, destination) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => (source, destination),
            _ => return Ok(()),
        };
        let key = UdpKey {
            source: source.octets(),
            source_port: key.source.port(),
            destination: destination.octets(),
            destination_port: key.destination.port(),
        };
        if !self.udp.contains_key(&key) {
            let target = SocketAddr::from((destination, key.destination_port));
            let sender = self.spawn_udp_flow(key, target, source).await?;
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

    /// 启动一个 UDP 会话任务：收发都在任务内完成。
    ///
    /// 路由规则与入站保持一致；目标端口为 53 的 DNS 报文强制直连，
    /// 否则系统解析器在代理模式下无法完成域名解析。
    async fn spawn_udp_flow(
        &self,
        key: UdpKey,
        target: SocketAddr,
        source: Ipv4Addr,
    ) -> Result<mpsc::UnboundedSender<Vec<u8>>> {
        let runtime = self.state.runtime();
        let action = if target.port() == 53 {
            Action::Direct
        } else {
            runtime.router.route(&Target {
                host: None,
                ip: Some(target.ip()),
                port: target.port(),
                process: None,
            })
        };
        let node = runtime
            .config
            .nodes
            .iter()
            .find(|node| Some(node.name.as_str()) == runtime.config.selected.as_deref())
            .cloned();
        drop(runtime);

        let mut upstream = match action {
            Action::Block => return Err(Error::protocol("tun udp target blocked")),
            Action::Direct => {
                let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
                    .await
                    .map_err(|error| Error::Io(error).context("tun udp direct bind"))?;
                socket
                    .connect(target)
                    .await
                    .map_err(|error| Error::Io(error).context("tun udp direct connect"))?;
                UdpUpstream::Direct(socket)
            }
            Action::Proxy => {
                let node =
                    node.ok_or_else(|| Error::not_found("no node selected for tun proxy"))?;
                let address = Address::Ip(target.ip());
                let stream = outbound::connect_udp(
                    &node,
                    &address,
                    target.port(),
                    Duration::from_secs(15),
                )
                .await?;
                UdpUpstream::Proxy(stream)
            }
        };

        let (payload_tx, mut payload_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let outgoing = self.outgoing.clone();
        let destination_octets = match target.ip() {
            IpAddr::V4(address) => address.octets(),
            IpAddr::V6(_) => [0; 4],
        };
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
                        let datagram = br_core::tun::packet::UdpDatagram::build(
                            target.port(),
                            key.source_port,
                            &reply,
                        );
                        let packet = br_core::tun::packet::build_ipv4_udp(
                            destination_octets,
                            source.octets(),
                            &datagram,
                        );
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

/// TUN 里的 UDP 上游通道：代理（VLESS UDP 隧道）或直连 UDP 套接字。
enum UdpUpstream {
    Proxy(outbound::UdpStream),
    Direct(tokio::net::UdpSocket),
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
        }
    }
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
