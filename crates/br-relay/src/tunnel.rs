//! 数据面：agent 反向隧道与客户端隧道转发。
//!
//! 帧格式（`[类型(1)][长度(2 BE)][载荷]`）：
//!
//! | 类型 | 方向 | 载荷 |
//! | --- | --- | --- |
//! | `0x01` HELLO | agent → relay | `agent_id\nsession_token` |
//! | `0x02` OPEN | relay → agent | `隧道号(4 BE) + 目标 host:port` |
//! | `0x03` OPEN_RESULT | agent → relay | `隧道号(4 BE) + "ok"` 或 `"err:原因"` |
//! | `0x04` DATA | 双向 | `隧道号(4 BE) + 数据` |
//! | `0x05` CLOSE | 双向 | `隧道号(4 BE)` |
//!
//! 客户端侧先发一行 `TICKET <票据>\n`；票据目标为 `*` 时再发 `TARGET <host:port>\n`；
//! 中继建好隧道后回一行 `OK\n`（失败回 `ERR <原因>\n`），随后是隧道数据。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

use br_core::error::{Error, Result};
use br_core::netguard;

use crate::registry::Registry;
use crate::ticket::TicketIssuer;

/// HELLO 帧。
const FRAME_HELLO: u8 = 0x01;
/// OPEN 帧（relay → agent）。
const FRAME_OPEN: u8 = 0x02;
/// OPEN_RESULT 帧（agent → relay）。
const FRAME_OPEN_RESULT: u8 = 0x03;
/// DATA 帧。
const FRAME_DATA: u8 = 0x04;
/// CLOSE 帧。
const FRAME_CLOSE: u8 = 0x05;

/// 单帧最大长度（防止恶意长度导致内存膨胀）。
const MAX_FRAME: usize = 256 * 1024;
/// 隧道号上限。
const MAX_TUNNEL_ID: u32 = 1 << 20;

/// 一帧。
#[derive(Debug, Clone)]
pub struct Frame {
    pub kind: u8,
    pub payload: Vec<u8>,
}

/// 数据面服务。
pub struct TunnelServer {
    registry: Arc<Registry>,
    tickets: Arc<TicketIssuer>,
    /// 在线 agent 的发送通道。
    agents: Mutex<HashMap<String, mpsc::Sender<Frame>>>,
    /// 等待 OPEN 结果的隧道。
    pending: Mutex<HashMap<u32, oneshot::Sender<std::result::Result<String, String>>>>,
    /// 隧道号 → 客户端写通道（用于把 agent 的 DATA 送回客户端）。
    clients: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
    /// 隧道号 → 所属 agent。
    tunnel_owner: Mutex<HashMap<u32, String>>,
    next_tunnel: Mutex<u32>,
    /// 是否允许访问私网目标（私有部署场景，默认关闭）。
    allow_private: bool,
}

impl TunnelServer {
    /// 构造数据面服务。
    pub fn new(
        registry: Arc<Registry>,
        tickets: Arc<TicketIssuer>,
        allow_private: bool,
    ) -> Self {
        Self {
            registry,
            tickets,
            agents: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            clients: Mutex::new(HashMap::new()),
            tunnel_owner: Mutex::new(HashMap::new()),
            next_tunnel: Mutex::new(1),
            allow_private,
        }
    }

    fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        match mutex.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// 接受连接并按身份分流（agent 或客户端）。
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        loop {
            let (stream, peer) = listener.accept().await?;
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(error) = server.handle(stream).await {
                    br_core::info!("tunnel connection from {peer} closed: {error}");
                }
            });
        }
    }

    /// 处理一条连接。
    async fn handle(self: Arc<Self>, mut stream: TcpStream) -> Result<()> {
        let mut first = [0u8; 1];
        stream
            .read_exact(&mut first)
            .await
            .map_err(|error| Error::Io(error).context("tunnel read first byte"))?;
        if first[0] == FRAME_HELLO {
            // 首字节是类型，接着是长度与载荷。
            let mut head = [0u8; 2];
            stream
                .read_exact(&mut head)
                .await
                .map_err(|error| Error::Io(error).context("tunnel hello length read"))?;
            let length = u16::from_be_bytes(head) as usize;
            let payload = read_payload(&mut stream, length).await?;
            self.handle_agent(stream, payload).await
        } else if first[0] == b'T' {
            let mut line = vec![first[0]];
            let mut byte = [0u8; 1];
            loop {
                let read = stream
                    .read(&mut byte)
                    .await
                    .map_err(|error| Error::Io(error).context("tunnel read ticket"))?;
                if read == 0 {
                    return Err(Error::protocol("client closed before sending the ticket"));
                }
                line.push(byte[0]);
                if byte[0] == b'\n' || line.len() > 1024 {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&line).trim().to_string();
            self.handle_client(stream, text).await
        } else {
            Err(Error::protocol(format!(
                "unexpected tunnel handshake byte {:#04x}",
                first[0]
            )))
        }
    }

    /// agent 连接：校验会话后进入转发循环。
    async fn handle_agent(self: Arc<Self>, stream: TcpStream, hello: Vec<u8>) -> Result<()> {
        let text = String::from_utf8_lossy(&hello).to_string();
        let (agent_id, session_token) = text
            .split_once('\n')
            .ok_or_else(|| Error::protocol("agent hello is malformed"))?;
        let entry = self
            .registry
            .get(agent_id.trim())
            .ok_or_else(|| Error::protocol(format!("unknown agent {agent_id:?}")))?;
        if entry.session_token != session_token.trim() {
            return Err(Error::protocol("agent session token mismatch"));
        }
        let agent_id = agent_id.trim().to_string();

        let (mut reader, mut writer) = stream.into_split();
        let (sender, mut receiver) = mpsc::channel::<Frame>(64);
        Self::lock(&self.agents).insert(agent_id.clone(), sender);
        self.registry.set_tunnel_state(&agent_id, true);
        br_core::info!("agent {agent_id} tunnel connected");

        // 写任务：把 relay → agent 的帧（OPEN / DATA / CLOSE）写回 agent。
        let writer_task = tokio::spawn(async move {
            while let Some(frame) = receiver.recv().await {
                if write_frame(&mut writer, &frame).await.is_err() {
                    break;
                }
            }
        });

        // agent → relay 的帧
        loop {
            let frame = match read_frame(&mut reader).await {
                Ok(frame) => frame,
                Err(_) => break,
            };
            match frame.kind {
                FRAME_OPEN_RESULT => {
                    if frame.payload.len() < 4 {
                        continue;
                    }
                    let tunnel_id = tunnel_id_of(&frame.payload);
                    let result = String::from_utf8_lossy(&frame.payload[4..]).to_string();
                    let sender = Self::lock(&self.pending).remove(&tunnel_id);
                    if let Some(sender) = sender {
                        let _ = sender.send(if result == "ok" {
                            Ok(result)
                        } else {
                            Err(result)
                        });
                    }
                }
                FRAME_DATA => {
                    if frame.payload.len() < 4 {
                        continue;
                    }
                    let tunnel_id = tunnel_id_of(&frame.payload);
                    let data = frame.payload[4..].to_vec();
                    let sender = Self::lock(&self.clients).get(&tunnel_id).cloned();
                    if let Some(sender) = sender {
                        let _ = sender.send(data).await;
                    }
                }
                FRAME_CLOSE => {
                    if frame.payload.len() < 4 {
                        continue;
                    }
                    self.close_tunnel(tunnel_id_of(&frame.payload));
                }
                _ => {}
            }
        }

        writer_task.abort();
        // agent 断开：清理它名下的所有隧道。
        Self::lock(&self.agents).remove(&agent_id);
        self.registry.set_tunnel_state(&agent_id, false);
        let owned: Vec<u32> = Self::lock(&self.tunnel_owner)
            .iter()
            .filter(|(_, owner)| owner.as_str() == agent_id)
            .map(|(id, _)| *id)
            .collect();
        for tunnel_id in owned {
            self.close_tunnel(tunnel_id);
        }
        br_core::info!("agent {agent_id} tunnel disconnected");
        Ok(())
    }

    /// 客户端连接：校验票据、挑选 agent、建立隧道并双向转发。
    async fn handle_client(self: Arc<Self>, mut stream: TcpStream, line: String) -> Result<()> {
        let ticket = line
            .strip_prefix("TICKET ")
            .ok_or_else(|| Error::protocol("client did not send a TICKET line"))?;
        let now = now_secs();
        let (agent_id, ticket_target, _expires) = self.tickets.verify(ticket, now)?;

        // 目标：票据里绑定（`host:port`），或由客户端在握手里指定（票据为 `*`）。
        let target = if ticket_target == "*" {
            read_target_line(&mut stream).await?
        } else {
            ticket_target
        };

        // 私网阻断：relay 侧先拦一道，agent 侧再拦一道。
        let (host, _port) = split_target(&target)?;
        if !self.allow_private {
            let resolved = resolve_host(&host).await?;
            if netguard::is_blocked_target(&host, resolved) {
                let message = format!("target {target} is inside a private network");
                let _ = write_client_reply(&mut stream, &format!("ERR {message}")).await;
                return Err(Error::config(message));
            }
        }

        let chosen = match self.pick_agent(&agent_id) {
            Some(chosen) => chosen,
            None => {
                let _ = write_client_reply(&mut stream, "ERR no online agent is available").await;
                return Err(Error::protocol("no online agent is available"));
            }
        };
        if !self.registry.acquire_slot(&chosen) {
            let message = format!("agent {chosen} reached its connection limit");
            let _ = write_client_reply(&mut stream, &format!("ERR {message}")).await;
            return Err(Error::protocol(message));
        }

        let tunnel_id = self.allocate_tunnel(&chosen);
        let (result_tx, result_rx) = oneshot::channel();
        Self::lock(&self.pending).insert(tunnel_id, result_tx);

        let agent_sender = Self::lock(&self.agents).get(&chosen).cloned();
        let Some(agent_sender) = agent_sender else {
            self.registry.release_slot(&chosen);
            let _ = write_client_reply(&mut stream, "ERR agent tunnel disappeared").await;
            return Err(Error::protocol("agent tunnel disappeared"));
        };
        let mut open_payload = Vec::with_capacity(4 + target.len());
        open_payload.extend_from_slice(&tunnel_id.to_be_bytes());
        open_payload.extend_from_slice(target.as_bytes());
        if agent_sender
            .send(Frame {
                kind: FRAME_OPEN,
                payload: open_payload,
            })
            .await
            .is_err()
        {
            self.registry.release_slot(&chosen);
            let _ = write_client_reply(&mut stream, "ERR agent tunnel is gone").await;
            return Err(Error::protocol("agent tunnel is gone"));
        }

        match result_rx.await {
            Ok(Ok(_)) => {
            }
            Ok(Err(reason)) => {
                self.registry.release_slot(&chosen);
                Self::lock(&self.pending).remove(&tunnel_id);
                Self::lock(&self.tunnel_owner).remove(&tunnel_id);
                let message = format!("agent refused the tunnel: {reason}");
                let _ = write_client_reply(&mut stream, &format!("ERR {message}")).await;
                return Err(Error::protocol(message));
            }
            Err(_) => {
                self.registry.release_slot(&chosen);
                let _ = write_client_reply(&mut stream, "ERR agent did not answer").await;
                return Err(Error::protocol("agent did not answer the tunnel request"));
            }
        }

        // 隧道就绪：告知客户端，然后开始双向转发。
        let (mut reader, mut writer) = stream.into_split();
        if writer.write_all(b"OK\n").await.is_err() {
            self.close_tunnel(tunnel_id);
            return Err(Error::protocol("client closed before the tunnel started"));
        }
        let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(64);
        Self::lock(&self.clients).insert(tunnel_id, data_tx);
        let agent_sender = Self::lock(&self.agents).get(&chosen).cloned();
        let Some(agent_sender) = agent_sender else {
            self.close_tunnel(tunnel_id);
            return Err(Error::protocol("agent tunnel disappeared"));
        };

        // agent → 客户端
        let upstream = tokio::spawn(async move {
            while let Some(data) = data_rx.recv().await {
                if writer.write_all(&data).await.is_err() {
                    break;
                }
            }
        });

        // 客户端 → agent
        let mut buffer = vec![0u8; 32 * 1024];
        loop {
            let read = match reader.read(&mut buffer).await {
                Ok(0) => break,
                Ok(count) => count,
                Err(_) => break,
            };
            let mut payload = Vec::with_capacity(4 + read);
            payload.extend_from_slice(&tunnel_id.to_be_bytes());
            payload.extend_from_slice(&buffer[..read]);
            if agent_sender
                .send(Frame {
                    kind: FRAME_DATA,
                    payload,
                })
                .await
                .is_err()
            {
                break;
            }
        }

        // 收尾：通知 agent 关闭隧道并释放配额。
        let mut close = Vec::with_capacity(4);
        close.extend_from_slice(&tunnel_id.to_be_bytes());
        let _ = agent_sender
            .send(Frame {
                kind: FRAME_CLOSE,
                payload: close,
            })
            .await;
        upstream.abort();
        self.close_tunnel(tunnel_id);
        self.registry.release_slot(&chosen);
        Ok(())
    }

    /// 挑选 agent：优先使用票据指定的 agent，其次选负载最低的在线 agent。
    fn pick_agent(&self, preferred: &str) -> Option<String> {
        let agents = Self::lock(&self.agents);
        if agents.contains_key(preferred) {
            return Some(preferred.to_string());
        }
        let mut best: Option<(u32, String)> = None;
        for agent_id in agents.keys() {
            let load = self
                .registry
                .get(agent_id)
                .map(|entry| entry.active_conns)
                .unwrap_or(0);
            let candidate = (load, agent_id.clone());
            best = match best {
                Some(current) if current.0 <= candidate.0 => Some(current),
                _ => Some(candidate),
            };
        }
        best.map(|(_, agent_id)| agent_id)
    }

    /// 分配一个隧道号。
    fn allocate_tunnel(&self, agent_id: &str) -> u32 {
        let mut next = Self::lock(&self.next_tunnel);
        let tunnel_id = *next;
        *next = next.wrapping_add(1).max(1);
        if tunnel_id > MAX_TUNNEL_ID {
            *next = 1;
        }
        Self::lock(&self.tunnel_owner).insert(tunnel_id, agent_id.to_string());
        tunnel_id
    }

    /// 关闭隧道：清理登记并释放配额。
    fn close_tunnel(&self, tunnel_id: u32) {
        Self::lock(&self.clients).remove(&tunnel_id);
        Self::lock(&self.pending).remove(&tunnel_id);
        let owner = Self::lock(&self.tunnel_owner).remove(&tunnel_id);
        if let Some(owner) = owner {
            self.registry.release_slot(&owner);
        }
    }
}

/// 读取载荷前 4 字节作为隧道号。
fn tunnel_id_of(payload: &[u8]) -> u32 {
    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
}

/// 读取客户端指定的目标行（`TARGET host:port\n`）。
async fn read_target_line(stream: &mut TcpStream) -> Result<String> {
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        let read = stream
            .read(&mut byte)
            .await
            .map_err(|error| Error::Io(error).context("read target line"))?;
        if read == 0 {
            return Err(Error::protocol("client closed before sending the target"));
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
        if line.len() > 1024 {
            return Err(Error::protocol("target line is too long"));
        }
    }
    let text = String::from_utf8_lossy(&line).trim().to_string();
    let target = text
        .strip_prefix("TARGET ")
        .ok_or_else(|| Error::protocol("client did not send a TARGET line"))?;
    Ok(target.trim().to_string())
}

/// 向客户端回一行握手结果（`OK` 或 `ERR <原因>`）。
async fn write_client_reply(stream: &mut TcpStream, message: &str) -> Result<()> {
    let mut line = String::from(message);
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .await
        .map_err(|error| Error::Io(error).context("write client reply"))?;
    stream
        .flush()
        .await
        .map_err(|error| Error::Io(error).context("flush client reply"))?;
    Ok(())
}

/// 拆分 `host:port`。
fn split_target(target: &str) -> Result<(String, u16)> {
    br_core::config::parse_host_port(target)
}

/// 解析域名（失败时返回 `None`，交给私网判定按名字判断）。
async fn resolve_host(host: &str) -> Result<Option<std::net::IpAddr>> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(Some(ip));
    }
    use std::net::ToSocketAddrs;
    match (host, 0u16).to_socket_addrs() {
        Ok(mut addresses) => Ok(addresses.next().map(|socket| socket.ip())),
        Err(_) => Ok(None),
    }
}

/// 当前 Unix 时间（秒）。
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default()
}

/// 读取一帧（含类型与长度）。
async fn read_frame<S: AsyncRead + Unpin>(reader: &mut S) -> Result<Frame> {
    let mut head = [0u8; 3];
    reader
        .read_exact(&mut head)
        .await
        .map_err(|error| Error::Io(error).context("tunnel frame head read"))?;
    let kind = head[0];
    let length = u16::from_be_bytes([head[1], head[2]]) as usize;
    if length > MAX_FRAME {
        return Err(Error::protocol("tunnel frame is too large"));
    }
    let payload = read_payload(reader, length).await?;
    Ok(Frame { kind, payload })
}

/// 读取指定长度的帧载荷。
async fn read_payload<S: AsyncRead + Unpin>(stream: &mut S, length: usize) -> Result<Vec<u8>> {
    if length > MAX_FRAME {
        return Err(Error::protocol("tunnel frame is too large"));
    }
    let mut payload = vec![0u8; length];
    if length > 0 {
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|error| Error::Io(error).context("tunnel frame payload read"))?;
    }
    Ok(payload)
}

/// 写一帧。
async fn write_frame(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    frame: &Frame,
) -> Result<()> {
    let mut bytes = Vec::with_capacity(3 + frame.payload.len());
    bytes.push(frame.kind);
    bytes.extend_from_slice(&(frame.payload.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&frame.payload);
    writer
        .write_all(&bytes)
        .await
        .map_err(|error| Error::Io(error).context("tunnel frame write"))?;
    writer
        .flush()
        .await
        .map_err(|error| Error::Io(error).context("tunnel frame flush"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_targets() {
        let (host, port) = split_target("example.com:443").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
        assert!(split_target("example.com").is_err());
    }

    #[test]
    fn allocates_unique_tunnel_ids() {
        let registry = Arc::new(Registry::new(None, 60, 4).unwrap());
        let server = TunnelServer::new(
            registry,
            Arc::new(TicketIssuer::new("0123456789abcdef")),
            false,
        );
        let first = server.allocate_tunnel("agent-1");
        let second = server.allocate_tunnel("agent-1");
        assert_ne!(first, second);
    }
}
