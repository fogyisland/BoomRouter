//! Agent 侧反向隧道客户端：把本机作为跳板出口接入云端中继。
//!
//! 流程：
//! 1. 主动连接中继的数据面地址（`relay.url`）；
//! 2. 发送 HELLO 帧（`agent_id\nsession_token`）完成鉴权；
//! 3. 循环处理中继下发的帧：
//!    - `OPEN`（隧道号 + 目标 `host:port`）：先做私网阻断，再连接目标，
//!      成功后回 `OPEN_RESULT ok`（失败回 `err:原因`），随后双向转发数据；
//!    - `DATA`（隧道号 + 数据）：写入目标连接；
//!    - `CLOSE`（隧道号）：关闭目标连接。
//!
//! 帧格式与云端实现一致，见 `docs/relay.md`。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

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
}

/// 一条已建立的隧道：持有到目标连接的写通道。
struct Tunnel {
    sender: mpsc::Sender<Vec<u8>>,
}

/// 连接中继并持续服务隧道，直到连接断开。
///
/// 调用方负责重连与退避；本函数在连接断开时返回错误。
pub async fn serve(agent: RelayAgent) -> Result<()> {
    let stream = TcpStream::connect(&agent.address)
        .await
        .map_err(|error| Error::Io(error).context("relay tunnel connect"))?;
    let (mut reader, mut writer) = stream.into_split();
    let (sender, mut receiver) = mpsc::channel::<Frame>(256);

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
                let tunnels = tunnels.clone();
                let sender = sender.clone();
                tokio::spawn(async move {
                    open_tunnel(tunnel_id, target, tunnels, sender).await;
                });
            }
            FRAME_DATA => {
                let Some(tunnel_id) = frame.tunnel_id() else {
                    continue;
                };
                let data = frame.payload[4..].to_vec();
                let sender = {
                    let guard = lock(&tunnels);
                    guard.get(&tunnel_id).map(|tunnel| tunnel.sender.clone())
                };
                if let Some(sender) = sender {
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
async fn read_frame(reader: &mut tokio::net::tcp::OwnedReadHalf) -> Result<Frame> {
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
async fn write_frame(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    frame: &Frame,
) -> Result<()> {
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
}
