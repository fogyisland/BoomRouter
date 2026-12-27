//! Agent 侧反向隧道客户端：把本机作为跳板出口接入云端中继。
//!
//! 流程：
//! 1. 主动连接中继的数据面地址（`relay.url`）；
//! 2. 发送 HELLO 帧（`agent_id\nsession_token`）完成鉴权；
//! 3. 循环处理中继下发的帧：
//!    - `OPEN`（隧道号 + 目标 `host:port`）：先做私网阻断与服务端策略校验
//!      （封禁端口 / 最大连接数 / 日流量配额），再连接目标，
//!      成功后回 `OPEN_RESULT ok`（失败回 `err:原因`），随后双向转发数据；
//!    - `DATA`（隧道号 + 数据）：写入目标连接；
//!    - `CLOSE`（隧道号）：关闭目标连接。
//!
//! 帧格式与云端实现一致，见 `docs/relay.md`。
//!
//! 服务端策略（[`PoolPolicy`]）由调用方在心跳循环中刷新到共享句柄，
//! 本模块实时读取并强制执行：带宽用全局限速桶、日配额按 UTC 日窗口清零。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::api::PoolPolicy;
use crate::error::{Error, Result};
use crate::netguard;

/// HELLO 帧。
pub const FRAME_HELLO: u8 = 0x01;
/// OPEN 帧（中继 → agent）。
pub const FRAME_OPEN: u8 = 0x02;
/// OPEN_RESULT 帧（agent → 中继）。
pub const FRAME_OPEN_RESULT: u8 = 0x03;
/// DATA 帧。
pub const FRAME_DATA: u8 = 0x04;
/// CLOSE 帧。
pub const FRAME_CLOSE: u8 = 0x05;

/// 单帧最大长度。
pub const MAX_FRAME: usize = 256 * 1024;

/// 一帧。
#[derive(Debug, Clone)]
pub struct Frame {
    pub kind: u8,
    pub payload: Vec<u8>,
}

impl Frame {
    /// 构造一帧。
    pub fn new(kind: u8, payload: Vec<u8>) -> Self {
        Self { kind, payload }
    }

    /// 编码为字节。
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + self.payload.len());
        out.push(self.kind);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// 从字节解析一帧。
    pub fn decode(bytes: &[u8]) -> Result<Frame> {
        if bytes.len() < 3 {
            return Err(Error::protocol("relay frame is too short"));
        }
        let kind = bytes[0];
        let length = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
        if length > MAX_FRAME {
            return Err(Error::protocol("relay frame is too large"));
        }
        if bytes.len() < 3 + length {
            return Err(Error::protocol("relay frame is truncated"));
        }
        Ok(Frame {
            kind,
            payload: bytes[3..3 + length].to_vec(),
        })
    }

    /// 隧道号（载荷前 4 字节）。
    pub fn tunnel_id(&self) -> Option<u32> {
        if self.payload.len() < 4 {
            return None;
        }
        Some(u32::from_be_bytes([
            self.payload[0],
            self.payload[1],
            self.payload[2],
            self.payload[3],
        ]))
    }
}

/// Agent 侧隧道客户端配置。
#[derive(Debug, Clone)]
pub struct RelayAgent {
    /// agent 标识
    pub agent_id: String,
    /// 会话令牌
    pub session_token: String,
    /// 中继数据面地址（`host:port`）
    pub address: String,
    /// 服务端策略句柄（与节点池心跳循环共享，缺省用空策略）
    pub policy: Option<SharedPolicy>,
    /// 数据面 TLS 证书指纹（SHA-256 十六进制）；`None` 或空串表示明文连接（兼容旧中继）。
    pub tls_fingerprint: Option<String>,
}

/// 服务端策略共享句柄（节点池 agent 心跳刷新，隧道任务实时读取）。
pub type SharedPolicy = Arc<Mutex<PoolPolicy>>;

/// 一条已建立的隧道：持有到目标连接的写通道。
struct Tunnel {
    sender: mpsc::Sender<Vec<u8>>,
}

/// 服务端策略的本地执行器：端口/连接数/配额即时校验 + 带宽令牌桶。
pub struct PolicyEnforcer {
    policy: SharedPolicy,
    inner: Mutex<EnforcerState>,
}

#[derive(Debug)]
struct EnforcerState {
    /// 当前 UTC 日序号（用于日配额窗口重置）。
    day: u64,
    /// 当日已转发的字节数（双向累计）。
    bytes_today: u64,
    /// 带宽令牌桶余量（字节）。
    allowance: f64,
    /// 上次令牌补充时刻。
    last_refill: std::time::Instant,
}

impl PolicyEnforcer {
    /// 用服务端策略句柄构造执行器。
    pub fn new(policy: SharedPolicy) -> Self {
        Self {
            policy,
            inner: Mutex::new(EnforcerState {
                day: current_day(),
                bytes_today: 0,
                allowance: 0.0,
                last_refill: std::time::Instant::now(),
            }),
        }
    }

    fn snapshot(&self) -> PoolPolicy {
        match self.policy.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// 目标端口是否被服务端封禁。
    pub fn is_port_blocked(&self, port: u16) -> bool {
        self.snapshot().blocked_ports.contains(&port)
    }

    /// 并发连接数是否已达上限（0 = 不限）。
    pub fn conns_exhausted(&self, active_conns: usize) -> bool {
        let max_conns = self.snapshot().max_conns;
        max_conns > 0 && active_conns >= max_conns as usize
    }

    /// 日流量配额是否已用尽（0 = 不限；跨 UTC 日自动清零）。
    pub fn quota_exhausted(&self) -> bool {
        let quota_mb = self.snapshot().daily_quota_mb;
        if quota_mb == 0 {
            return false;
        }
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let day = current_day();
        if inner.day != day {
            inner.day = day;
            inner.bytes_today = 0;
        }
        inner.bytes_today >= u64::from(quota_mb) * 1_000_000
    }

    /// 计入流量并在超出带宽上限时异步等待（两个方向共用一个桶）。
    pub async fn charge_bytes(&self, bytes: u64) {
        let rate = {
            let kbps = self.snapshot().max_bandwidth_kbps;
            if kbps == 0 {
                0.0
            } else {
                f64::from(kbps) * 1000.0 / 8.0
            }
        };
        let mut delay_secs = 0.0f64;
        {
            let mut inner = match self.inner.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let day = current_day();
            if inner.day != day {
                inner.day = day;
                inner.bytes_today = 0;
            }
            inner.bytes_today = inner.bytes_today.saturating_add(bytes);
            if rate > 0.0 {
                let elapsed = inner.last_refill.elapsed().as_secs_f64();
                inner.last_refill = std::time::Instant::now();
                // 桶容量按 1 秒突发封顶，避免长时间空闲后一次性超发。
                inner.allowance = (inner.allowance + elapsed * rate).min(rate);
                inner.allowance -= bytes as f64;
                if inner.allowance < 0.0 {
                    delay_secs = -inner.allowance / rate;
                    inner.allowance = 0.0;
                }
            }
        }
        if delay_secs > 0.0 {
            tokio::time::sleep(Duration::from_secs_f64(delay_secs.min(60.0))).await;
        }
    }
}

/// 当前 UTC 日序号。
fn current_day() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs() / 86_400)
        .unwrap_or(0)
}

/// 连接中继并持续服务隧道，直到连接断开。
///
/// 调用方负责重连与退避；本函数在连接断开时返回错误。
pub async fn serve(agent: RelayAgent) -> Result<()> {
    let stream =
        super::relay_tls::connect(&agent.address, agent.tls_fingerprint.as_deref()).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (sender, mut receiver) = mpsc::channel::<Frame>(256);
    let enforcer = Arc::new(PolicyEnforcer::new(agent.policy.unwrap_or_else(|| {
        Arc::new(Mutex::new(PoolPolicy::default()))
    })));

    // HELLO 鉴权。
    let hello = Frame::new(
        FRAME_HELLO,
        format!("{}\n{}", agent.agent_id, agent.session_token).into_bytes(),
    );
    write_frame(&mut writer, &hello).await?;

    // 写任务：把待发帧写回中继。
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = receiver.recv().await {
            if write_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
    });

    let tunnels: Arc<Mutex<HashMap<u32, Tunnel>>> = Arc::new(Mutex::new(HashMap::new()));
    let result = loop {
        let frame = match read_frame(&mut reader).await {
            Ok(frame) => frame,
            Err(error) => break Err(error),
        };
        match frame.kind {
            FRAME_OPEN => {
                let Some(tunnel_id) = frame.tunnel_id() else {
                    continue;
                };
                let target = String::from_utf8_lossy(&frame.payload[4..]).to_string();
                // 服务端策略校验：封禁端口 / 连接数 / 日配额，失败直接回 err 帧。
                let rejection = match target_port(&target) {
                    Some(port) if enforcer.is_port_blocked(port) => {
                        Some(format!("port {port} is blocked by server policy"))
                    }
                    _ => None,
                }
                .or_else(|| {
                    let active = lock(&tunnels).len();
                    if enforcer.conns_exhausted(active) {
                        Some("connection limit reached (server policy)".to_string())
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if enforcer.quota_exhausted() {
                        Some("daily traffic quota exhausted (server policy)".to_string())
                    } else {
                        None
                    }
                });
                if let Some(reason) = rejection {
                    let payload = tunnel_prefix(tunnel_id)
                        .into_iter()
                        .chain(format!("err:{reason}").into_bytes())
                        .collect();
                    let _ = sender.send(Frame::new(FRAME_OPEN_RESULT, payload)).await;
                    continue;
                }
                let tunnels = tunnels.clone();
                let sender = sender.clone();
                let enforcer = Arc::clone(&enforcer);
                tokio::spawn(async move {
                    open_tunnel(tunnel_id, target, tunnels, sender, enforcer).await;
                });
            }
            FRAME_DATA => {
                let Some(tunnel_id) = frame.tunnel_id() else {
                    continue;
                };
                let data = frame.payload[4..].to_vec();
                let enforcer = Arc::clone(&enforcer);
                let sender = {
                    let guard = lock(&tunnels);
                    guard.get(&tunnel_id).map(|tunnel| tunnel.sender.clone())
                };
                if let Some(sender) = sender {
                    // 中继 → 目标方向的流量计入限速桶与日配额。
                    enforcer.charge_bytes(data.len() as u64).await;
                    if sender.send(data).await.is_err() {
                        lock(&tunnels).remove(&tunnel_id);
                    }
                }
            }
            FRAME_CLOSE => {
                if let Some(tunnel_id) = frame.tunnel_id() {
                    lock(&tunnels).remove(&tunnel_id);
                }
            }
            _ => {}
        }
    };

    writer_task.abort();
    Err(match result {
        Ok(()) => Error::protocol("relay tunnel closed"),
        Err(error) => error,
    })
}

/// 处理一条 OPEN 帧：连接目标并建立隧道。
async fn open_tunnel(
    tunnel_id: u32,
    target: String,
    tunnels: Arc<Mutex<HashMap<u32, Tunnel>>>,
    sender: mpsc::Sender<Frame>,
    enforcer: Arc<PolicyEnforcer>,
) {
    let result = dial_target(&target).await;
    let (mut reader, writer) = match result {
        Ok(pair) => pair,
        Err(error) => {
            let payload = tunnel_prefix(tunnel_id)
                .into_iter()
                .chain(format!("err:{error}").into_bytes())
                .collect();
            let _ = sender.send(Frame::new(FRAME_OPEN_RESULT, payload)).await;
            return;
        }
    };
    let (writer_tx, mut writer_rx) = mpsc::channel::<Vec<u8>>(64);

    // 告知中继隧道就绪。
    let payload = tunnel_prefix(tunnel_id)
        .into_iter()
        .chain(b"ok".to_vec())
        .collect();
    if sender.send(Frame::new(FRAME_OPEN_RESULT, payload)).await.is_err() {
        return;
    }

    lock(&tunnels).insert(tunnel_id, Tunnel { sender: writer_tx.clone() });

    // 中继 → 目标：把收到的数据写进目标连接。
    tokio::spawn(async move {
        let mut writer = writer;
        while let Some(data) = writer_rx.recv().await {
            if writer.write_all(&data).await.is_err() {
                break;
            }
        }
    });

    // 目标 → 中继。
    let sender = sender.clone();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 32 * 1024];
        loop {
            let read = match reader.read(&mut buffer).await {
                Ok(0) => break,
                Ok(count) => count,
                Err(_) => break,
            };
            // 目标 → 中继方向的流量同样计入限速桶与日配额。
            enforcer.charge_bytes(read as u64).await;
            let mut payload = tunnel_prefix(tunnel_id);
            payload.extend_from_slice(&buffer[..read]);
            if sender.send(Frame::new(FRAME_DATA, payload)).await.is_err() {
                break;
            }
        }
        let _ = sender
            .send(Frame::new(FRAME_CLOSE, tunnel_prefix(tunnel_id)))
            .await;
    });
}

/// 从 `host:port` 目标串解析端口。
fn target_port(target: &str) -> Option<u16> {
    let (_host, port) = target.rsplit_once(':')?;
    port.trim().parse().ok()
}

/// 连接目标（先做私网阻断）。
async fn dial_target(target: &str) -> Result<(tokio::net::tcp::OwnedReadHalf, tokio::net::tcp::OwnedWriteHalf)> {
    let (host, port) = crate::config::parse_host_port(target)?;
    if netguard::is_blocked_host(&host) {
        return Err(Error::config(format!(
            "target {target} is inside a private network and is blocked"
        )));
    }
    let resolved = resolve(&host).await?;
    if let Some(ip) = resolved {
        if netguard::is_blocked_ip(&ip) {
            return Err(Error::config(format!(
                "target {target} ({ip}) is inside a private network and is blocked"
            )));
        }
    }
    let stream = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|error| Error::Io(error).context("relay target connect"))?;
    Ok(stream.into_split())
}

/// 解析域名（失败时返回 `None`）。
async fn resolve(host: &str) -> Result<Option<std::net::IpAddr>> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(Some(ip));
    }
    use std::net::ToSocketAddrs;
    match (host, 0u16).to_socket_addrs() {
        Ok(mut addresses) => Ok(addresses.next().map(|socket| socket.ip())),
        Err(_) => Ok(None),
    }
}

/// 隧道号前缀（4 字节大端）。
fn tunnel_prefix(tunnel_id: u32) -> Vec<u8> {
    tunnel_id.to_be_bytes().to_vec()
}

/// 读取一帧。
async fn read_frame<R>(reader: &mut R) -> Result<Frame>
where
    R: AsyncRead + Unpin,
{
    let mut head = [0u8; 3];
    reader
        .read_exact(&mut head)
        .await
        .map_err(|error| Error::Io(error).context("relay frame head read"))?;
    let length = u16::from_be_bytes([head[1], head[2]]) as usize;
    if length > MAX_FRAME {
        return Err(Error::protocol("relay frame is too large"));
    }
    let mut payload = vec![0u8; length];
    if length > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|error| Error::Io(error).context("relay frame payload read"))?;
    }
    Ok(Frame {
        kind: head[0],
        payload,
    })
}

/// 写一帧。
async fn write_frame<W>(writer: &mut W, frame: &Frame) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(&frame.encode())
        .await
        .map_err(|error| Error::Io(error).context("relay frame write"))?;
    writer
        .flush()
        .await
        .map_err(|error| Error::Io(error).context("relay frame flush"))?;
    Ok(())
}

/// 加锁（忽略中毒的锁）。
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::api::PoolPolicy;

    #[test]
    fn frames_round_trip() {
        let frame = Frame::new(FRAME_OPEN, vec![0, 0, 0, 7, b'h', b'i']);
        let bytes = frame.encode();
        assert_eq!(bytes[0], FRAME_OPEN);
        assert_eq!(u16::from_be_bytes([bytes[1], bytes[2]]), 6);
        let parsed = Frame::decode(&bytes).unwrap();
        assert_eq!(parsed.kind, FRAME_OPEN);
        assert_eq!(parsed.payload, frame.payload);
        assert_eq!(parsed.tunnel_id(), Some(7));
    }

    #[test]
    fn rejects_malformed_frames() {
        assert!(Frame::decode(&[0x01, 0x00]).is_err());
        assert!(Frame::decode(&[0x01, 0x00, 0x08, 0x00]).is_err());
        let mut oversized = vec![0x01, 0xff, 0xff];
        oversized.extend(std::iter::repeat_n(0u8, 10));
        assert!(Frame::decode(&oversized).is_err());
    }

    #[tokio::test]
    async fn blocks_internal_targets() {
        let error = dial_target("router.local:80").await.unwrap_err();
        assert!(error.to_string().contains("blocked"));
        let error = dial_target("10.0.0.1:80").await.unwrap_err();
        assert!(error.to_string().contains("blocked"));
    }

    #[test]
    fn target_port_parses_host_port() {
        assert_eq!(target_port("example.com:443"), Some(443));
        assert_eq!(target_port("10.0.0.1:8080"), Some(8080));
        assert_eq!(target_port("no-port-here"), None);
        assert_eq!(target_port("example.com:notaport"), None);
    }

    #[tokio::test]
    async fn enforcer_blocks_ports_conns_and_quota() {
        let policy = Arc::new(Mutex::new(PoolPolicy {
            max_bandwidth_kbps: 0,
            max_conns: 2,
            daily_quota_mb: 1,
            blocked_ports: vec![25, 445],
        }));
        let enforcer = PolicyEnforcer::new(policy);
        assert!(enforcer.is_port_blocked(25));
        assert!(enforcer.is_port_blocked(445));
        assert!(!enforcer.is_port_blocked(443));
        assert!(!enforcer.conns_exhausted(1));
        assert!(enforcer.conns_exhausted(2));
        assert!(!enforcer.quota_exhausted());

        // 计入超过日配额（1 MB）的流量后拒绝新隧道。
        enforcer.charge_bytes(600_000).await;
        enforcer.charge_bytes(600_000).await;
        assert!(enforcer.quota_exhausted());
    }

    #[tokio::test]
    async fn bandwidth_limit_throttles_bursts() {
        // 1 kbps = 125 B/s：一次计入 250 字节应产生约 1 秒的等待。
        let policy = Arc::new(Mutex::new(PoolPolicy {
            max_bandwidth_kbps: 1,
            max_conns: 0,
            daily_quota_mb: 0,
            blocked_ports: Vec::new(),
        }));
        let enforcer = PolicyEnforcer::new(policy);
        let started = std::time::Instant::now();
        enforcer.charge_bytes(250).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(900),
            "250 B @125 B/s 应等待约 1s，实际 {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn unlimited_bandwidth_never_sleeps() {
        let policy = Arc::new(Mutex::new(PoolPolicy::default()));
        let enforcer = PolicyEnforcer::new(policy);
        let started = std::time::Instant::now();
        enforcer.charge_bytes(10_000_000).await;
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test]
    async fn policy_updates_propagate_into_enforcer() {
        // 心跳刷新共享句柄后，执行器下一次读取立即生效。
        let policy = Arc::new(Mutex::new(PoolPolicy::default()));
        let enforcer = PolicyEnforcer::new(Arc::clone(&policy));
        assert!(!enforcer.is_port_blocked(25));
        {
            let mut guard = policy.lock().unwrap();
            guard.blocked_ports = vec![25];
            guard.max_conns = 1;
            guard.daily_quota_mb = 1;
        }
        assert!(enforcer.is_port_blocked(25));
        assert!(enforcer.conns_exhausted(1));
    }
}
