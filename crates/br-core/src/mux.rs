//! VLESS 多路复用（Xray `proxy/vless/multiplex`，即 xmux）客户端。
//!
//! 线格式：
//!
//! ```text
//! 帧     = 长度(2, 大端) + 元数据 + [数据长度(2, 大端) + 数据]
//! 元数据 = 会话 ID(2) + 状态(1) + 选项(1) [+ 目标]
//! 目标   = 网络类型(1) + 端口(2, 大端) + 地址(ATYP + 本体)
//! ```
//!
//! 注意与 VLESS 请求头的差异：多路复用的目标地址是**端口在前、地址在后**
//! （Xray 的 `protocol.PortThenAddress()`）。
//!
//! 状态位：
//!
//! - `0x01` New：新会话，首帧携带目标地址；
//! - `0x02` Keep：同一会话的后续数据；
//! - `0x03` End：会话结束（选项 `0x02` 表示异常结束）；
//! - `0x04` KeepAlive：心跳。
//!
//! 本实现只承载 TCP 逻辑流（UDP 走原生 VLESS UDP），因此帧内网络类型固定为 `0x01`。

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::sync::{Mutex, Notify};

use crate::error::{Error, Result};
use crate::outbound::BoxStream;
use crate::protocol::address::Address;
use crate::tls::wire::Reader;

/// 元数据长度上限（与 Xray `readBlock` 一致）。
pub const MAX_META_LEN: usize = 512;
/// 单帧载荷上限（与 Xray 的 8 KiB 分片一致）。
pub const MAX_CHUNK_LEN: usize = 8 * 1024;
/// 发送队列容量（帧数）。
const WRITE_QUEUE_CAPACITY: usize = 64;

/// 会话状态。
pub const STATUS_NEW: u8 = 0x01;
pub const STATUS_KEEP: u8 = 0x02;
pub const STATUS_END: u8 = 0x03;
pub const STATUS_KEEP_ALIVE: u8 = 0x04;

/// 帧选项位。
pub const OPTION_DATA: u8 = 0x01;
pub const OPTION_ERROR: u8 = 0x02;

/// 帧内网络类型。
pub const NETWORK_TCP: u8 = 0x01;
pub const NETWORK_UDP: u8 = 0x02;

/// 多路复用参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxConfig {
    /// 单条物理连接上允许的逻辑会话数。
    pub concurrency: u32,
    /// 允许同时存在的物理连接数。
    pub max_conns: u32,
    /// 单条物理连接最多承载多少个逻辑会话（0 表示不限）。
    pub max_reuse: u32,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            concurrency: 64,
            max_conns: 4,
            max_reuse: 0,
        }
    }
}

impl MuxConfig {
    /// 参数自检。
    pub fn validate(&self) -> Result<()> {
        if self.concurrency == 0 {
            return Err(Error::config("mux concurrency must be greater than 0"));
        }
        if self.max_conns == 0 {
            return Err(Error::config("mux max conns must be greater than 0"));
        }
        if self.concurrency > 1024 {
            return Err(Error::config("mux concurrency must not exceed 1024"));
        }
        if self.max_conns > 64 {
            return Err(Error::config("mux max conns must not exceed 64"));
        }
        Ok(())
    }
}

/// 逻辑会话的目标地址。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub address: Address,
    pub port: u16,
}

/// 一个多路复用帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub session_id: u16,
    pub status: u8,
    pub option: u8,
    pub target: Option<Target>,
    pub data: Vec<u8>,
}

impl Frame {
    /// 新会话帧（只带元数据）。
    pub fn new_session(session_id: u16, target: &Target) -> Self {
        Self {
            session_id,
            status: STATUS_NEW,
            option: 0,
            target: Some(target.clone()),
            data: Vec::new(),
        }
    }

    /// 携带数据的新会话帧。
    pub fn new_session_with_data(session_id: u16, target: &Target, data: &[u8]) -> Self {
        Self {
            session_id,
            status: STATUS_NEW,
            option: OPTION_DATA,
            target: Some(target.clone()),
            data: data.to_vec(),
        }
    }

    /// 携带数据的后续帧。
    pub fn keep_with_data(session_id: u16, data: &[u8]) -> Self {
        Self {
            session_id,
            status: STATUS_KEEP,
            option: OPTION_DATA,
            target: None,
            data: data.to_vec(),
        }
    }

    /// 会话结束帧。
    pub fn end(session_id: u16, failed: bool) -> Self {
        Self {
            session_id,
            status: STATUS_END,
            option: if failed { OPTION_ERROR } else { 0 },
            target: None,
            data: Vec::new(),
        }
    }

    /// 序列化为线格式。
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut meta = Vec::with_capacity(16);
        meta.extend_from_slice(&self.session_id.to_be_bytes());
        meta.push(self.status);
        meta.push(self.option);
        if let Some(target) = &self.target {
            meta.push(NETWORK_TCP);
            meta.extend_from_slice(&target.port.to_be_bytes());
            target.address.encode(&mut meta)?;
        }
        if meta.len() > MAX_META_LEN {
            return Err(Error::protocol(format!(
                "mux frame metadata too large: {} bytes",
                meta.len()
            )));
        }
        if self.data.len() > u16::MAX as usize {
            return Err(Error::protocol(format!(
                "mux frame payload too large: {} bytes",
                self.data.len()
            )));
        }
        let mut out = Vec::with_capacity(meta.len() + 4 + self.data.len());
        out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
        out.extend_from_slice(&meta);
        if self.option & OPTION_DATA != 0 {
            out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
            out.extend_from_slice(&self.data);
        }
        Ok(out)
    }
}

/// 从字节流读取一个帧。
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame> {
    let mut len_buf = [0u8; 2];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| Error::Io(e).context("mux frame length"))?;
    let meta_len = usize::from(u16::from_be_bytes(len_buf));
    if meta_len > MAX_META_LEN {
        return Err(Error::protocol(format!(
            "mux frame metadata too large: {meta_len} bytes"
        )));
    }
    if meta_len < 4 {
        return Err(Error::protocol(format!(
            "mux frame metadata too short: {meta_len} bytes"
        )));
    }
    let mut meta = vec![0u8; meta_len];
    reader
        .read_exact(&mut meta)
        .await
        .map_err(|e| Error::Io(e).context("mux frame metadata"))?;
    let session_id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];

    let mut target = None;
    let mut cursor = 4usize;
    let is_udp_keep = status == STATUS_KEEP && meta.len() > 4 && meta[4] == NETWORK_UDP;
    if status == STATUS_NEW || is_udp_keep {
        if meta.len() < cursor + 3 {
            return Err(Error::protocol("mux frame target is truncated"));
        }
        let network = meta[cursor];
        cursor += 1;
        let port = u16::from_be_bytes([meta[cursor], meta[cursor + 1]]);
        cursor += 2;
        if network != NETWORK_TCP && network != NETWORK_UDP {
            return Err(Error::protocol(format!(
                "mux frame has unknown network type {network}"
            )));
        }
        let mut address_reader = Reader::new(&meta[cursor..]);
        let address = Address::decode(&mut address_reader)?;
        target = Some(Target { address, port });
    }

    let mut data = Vec::new();
    if option & OPTION_DATA != 0 {
        let mut data_len_buf = [0u8; 2];
        reader
            .read_exact(&mut data_len_buf)
            .await
            .map_err(|e| Error::Io(e).context("mux frame payload length"))?;
        let data_len = usize::from(u16::from_be_bytes(data_len_buf));
        if data_len > 0 {
            data = vec![0u8; data_len];
            reader
                .read_exact(&mut data)
                .await
                .map_err(|e| Error::Io(e).context("mux frame payload"))?;
        }
    }

    Ok(Frame {
        session_id,
        status,
        option,
        target,
        data,
    })
}

/// 物理连接的创建工厂（返回已握手完成的 VLESS 字节流）。
pub type PhysicalFactory =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<BoxStream>> + Send>> + Send + Sync>;

/// 一条物理连接（一条 VLESS 隧道承载多个逻辑会话）。
struct Physical {
    /// 会话 ID → 下行数据发送端（发送端被丢弃即代表会话结束）。
    sessions: StdMutex<HashMap<u16, mpsc::UnboundedSender<Vec<u8>>>>,
    next_session: AtomicU16,
    closed: AtomicBool,
    /// 待发送帧队列。
    tx: mpsc::Sender<Vec<u8>>,
    /// 会话数（原子计数，便于快速判断是否达到上限）。
    session_count: AtomicU64,
    /// 最近一次活动时间（毫秒时间戳）。
    last_active: AtomicU64,
    /// 物理连接关闭信号。
    close_signal: Notify,
}

impl Physical {
    fn session_count(&self) -> u64 {
        self.session_count.load(Ordering::Relaxed)
    }

    fn touch(&self) {
        self.last_active.store(now_millis(), Ordering::Relaxed);
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    fn insert_session(&self, id: u16, uplink: mpsc::UnboundedSender<Vec<u8>>) {
        self.sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id, uplink);
        self.session_count.fetch_add(1, Ordering::Relaxed);
        self.touch();
    }

    fn remove_session(&self, id: u16) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.remove(&id).is_some() {
            self.session_count.fetch_sub(1, Ordering::Relaxed);
        }
        drop(guard);
        self.touch();
    }

    fn session(&self, id: u16) -> Option<mpsc::UnboundedSender<Vec<u8>>> {
        self.sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned()
    }

    /// 关闭物理连接：写任务退出，底层套接字随之关闭。
    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.close_signal.notify_waiters();
    }
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// 多路复用客户端：按节点复用物理连接，并在其上开启逻辑会话。
pub struct MuxClient {
    config: MuxConfig,
    factory: PhysicalFactory,
    physicals: Mutex<Vec<Arc<Physical>>>,
}

impl MuxClient {
    /// 创建客户端。
    pub fn new(config: MuxConfig, factory: PhysicalFactory) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            factory,
            physicals: Mutex::new(Vec::new()),
        })
    }

    /// 打开一个指向 `target` 的逻辑会话。
    pub async fn open(&self, target: &Target) -> Result<MuxStream> {
        let physical = self.pick_physical().await?;
        let raw = physical.next_session.fetch_add(1, Ordering::Relaxed);
        let id = if raw == 0 { 1 } else { raw };

        let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        physical.insert_session(id, tx);

        // 新会话帧只带元数据：目标地址在第一帧就交给服务端，
        // 后续数据用 Keep 帧续传（与 Xray 客户端的 `SessionStatusNew` 语义一致）。
        let frame = Frame::new_session(id, target).encode()?;
        if physical.tx.send(frame).await.is_err() {
            physical.remove_session(id);
            return Err(Error::internal(
                "mux physical connection is closed, cannot open session",
            ));
        }
        physical.touch();

        Ok(MuxStream {
            physical,
            session_id: id,
            downlink: rx,
            pending_in: VecDeque::new(),
            pending: None,
            permit: None,
            end_sent: false,
            finished: false,
        })
    }

    /// 选择一条物理连接：优先复用未满的，否则新建。
    async fn pick_physical(&self) -> Result<Arc<Physical>> {
        {
            let guard = self.physicals.lock().await;
            let mut best: Option<Arc<Physical>> = None;
            for physical in guard.iter() {
                if physical.is_closed() {
                    continue;
                }
                if self.config.max_reuse > 0
                    && physical.session_count() >= u64::from(self.config.max_reuse)
                {
                    continue;
                }
                match &best {
                    Some(current) if current.session_count() <= physical.session_count() => {}
                    _ => best = Some(physical.clone()),
                }
            }
            if let Some(physical) = best {
                if physical.session_count() < u64::from(self.config.concurrency) {
                    return Ok(physical);
                }
            }
        }

        let mut guard = self.physicals.lock().await;
        // 清理已关闭的物理连接。
        guard.retain(|physical| !physical.is_closed());
        if guard.len() >= self.config.max_conns as usize {
            // 全部达到上限：复用会话数最少的一条。
            if let Some(physical) = guard
                .iter()
                .min_by_key(|physical| physical.session_count())
                .cloned()
            {
                return Ok(physical);
            }
        }
        let physical = self.create_physical().await?;
        guard.push(physical.clone());
        Ok(physical)
    }

    /// 建立一条新的物理连接。
    async fn create_physical(&self) -> Result<Arc<Physical>> {
        let stream = (self.factory)().await?;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(WRITE_QUEUE_CAPACITY);
        let physical = Arc::new(Physical {
            sessions: StdMutex::new(HashMap::new()),
            next_session: AtomicU16::new(1),
            closed: AtomicBool::new(false),
            tx,
            session_count: AtomicU64::new(0),
            last_active: AtomicU64::new(now_millis()),
            close_signal: Notify::new(),
        });

        // 写任务：唯一写物理连接的出口，保证帧不交错。
        let writer_physical = physical.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    frame = rx.recv() => {
                        match frame {
                            Some(frame) => {
                                if let Err(error) = writer.write_all(&frame).await {
                                    crate::debug!("mux writer failed: {error}");
                                    break;
                                }
                                if let Err(error) = writer.flush().await {
                                    crate::debug!("mux writer flush failed: {error}");
                                    break;
                                }
                                writer_physical.touch();
                            }
                            None => break,
                        }
                    }
                    _ = writer_physical.close_signal.notified() => break,
                }
            }
            let _ = writer.shutdown().await;
            writer_physical.closed.store(true, Ordering::Relaxed);
        });

        // 读任务：解析帧并分发到对应会话。
        let reader_physical = physical.clone();
        tokio::spawn(async move {
            loop {
                match read_frame(&mut reader).await {
                    Ok(frame) => dispatch_frame(&reader_physical, frame),
                    Err(error) => {
                        if !error.is_benign() {
                            crate::debug!("mux reader stopped: {error}");
                        }
                        break;
                    }
                }
            }
            reader_physical.closed.store(true, Ordering::Relaxed);
            close_all_sessions(&reader_physical);
        });

        Ok(physical)
    }

    /// 关闭所有物理连接（节点下线或配置重载时调用）。
    pub async fn shutdown(&self) {
        let mut guard = self.physicals.lock().await;
        for physical in guard.iter() {
            physical.close();
        }
        guard.clear();
    }
}

/// 把读到的帧分发给对应会话。
fn dispatch_frame(physical: &Arc<Physical>, frame: Frame) {
    match frame.status {
        STATUS_END => {
            // 移除发送端即关闭下行通道，读取方收到 EOF。
            physical.remove_session(frame.session_id);
        }
        STATUS_KEEP_ALIVE => {}
        _ => {
            if let Some(uplink) = physical.session(frame.session_id) {
                if !frame.data.is_empty() {
                    let _ = uplink.send(frame.data);
                }
            }
        }
    }
}

/// 物理连接断开时关闭全部会话。
fn close_all_sessions(physical: &Arc<Physical>) {
    let mut guard = physical
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.clear();
}

/// 等待发送队列空位的 Future（预留一个发送许可）。
type PermitFuture = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<
                    mpsc::OwnedPermit<Vec<u8>>,
                    mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

/// 一个逻辑会话（多路复用中的子流）。
pub struct MuxStream {
    physical: Arc<Physical>,
    /// 会话 ID。
    session_id: u16,
    /// 下行数据接收端（物理连接断开或会话结束时关闭）。
    downlink: mpsc::UnboundedReceiver<Vec<u8>>,
    /// 已收到但尚未交付给调用方的下行数据。
    pending_in: VecDeque<u8>,
    /// 待发送的帧（等待队列空位时暂存）。
    pending: Option<(Vec<u8>, usize)>,
    /// 等待中的队列预留。
    permit: Option<PermitFuture>,
    /// End 帧已发出（写方向已半关闭）。
    end_sent: bool,
    /// 会话映射已摘除。
    finished: bool,
}

impl MuxStream {
    /// 会话 ID。
    pub fn session_id(&self) -> u16 {
        self.session_id
    }

    /// 发送 End 帧（写方向半关闭），只发一次。
    fn send_end(&mut self) {
        if self.end_sent {
            return;
        }
        self.end_sent = true;
        let frame = Frame::end(self.session_id, false);
        if let Ok(bytes) = frame.encode() {
            let _ = self.physical.tx.try_send(bytes);
        }
    }

    /// 完全关闭会话：发送 End 帧并摘除会话（下行发送端随之释放，读取方收到 EOF）。
    fn finish(&mut self) {
        self.send_end();
        if self.finished {
            return;
        }
        self.finished = true;
        self.physical.remove_session(self.session_id);
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        self.finish();
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !this.pending_in.is_empty() {
                let take = this.pending_in.len().min(buf.remaining());
                let drained: Vec<u8> = this.pending_in.drain(..take).collect();
                buf.put_slice(&drained);
                return Poll::Ready(Ok(()));
            }
            match this.downlink.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    this.pending_in.extend(chunk);
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.pending.is_none() {
            let take = buf.len().min(MAX_CHUNK_LEN);
            let frame = Frame::keep_with_data(this.session_id, &buf[..take]);
            match frame.encode() {
                Ok(bytes) => this.pending = Some((bytes, take)),
                Err(error) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        error.to_string(),
                    )))
                }
            }
        }
        if this.permit.is_none() {
            let sender = this.physical.tx.clone();
            this.permit = Some(Box::pin(sender.reserve_owned()));
        }
        let permit = this.permit.as_mut().expect("permit future present");
        match permit.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => {
                this.permit = None;
                this.pending = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mux physical connection is closed",
                )))
            }
            Poll::Ready(Ok(permit)) => {
                let (bytes, len) = this.pending.take().expect("pending frame present");
                let _ = permit.send(bytes);
                this.permit = None;
                Poll::Ready(Ok(len))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 只半关闭写方向：发 End 通知服务端，但保留会话映射继续接收下行响应；
        // 完整的摘除留给 Drop（两个半部都释放时），否则响应会被提前截断。
        this.send_end();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn target() -> Target {
        Target {
            address: Address::Domain("example.com".to_string()),
            port: 443,
        }
    }

    #[test]
    fn new_session_frame_matches_xray_layout() {
        let frame = Frame::new_session(0x0102, &target());
        let encoded = frame.encode().unwrap();
        // 长度(2) + 会话 ID(2) + 状态(1) + 选项(1) + 网络(1) + 端口(2) + ATYP(1) + 长度(1) + 域名
        assert_eq!(&encoded[0..2], &20u16.to_be_bytes()[..]);
        assert_eq!(&encoded[2..4], &0x0102u16.to_be_bytes()[..]);
        assert_eq!(encoded[4], STATUS_NEW);
        assert_eq!(encoded[5], 0);
        assert_eq!(encoded[6], NETWORK_TCP);
        assert_eq!(&encoded[7..9], &443u16.to_be_bytes()[..]);
        assert_eq!(encoded[9], crate::protocol::address::ATYP_DOMAIN);
        assert_eq!(encoded[10], 11);
        assert_eq!(&encoded[11..22], b"example.com");
    }

    #[test]
    fn keep_frame_carries_payload_length() {
        let frame = Frame::keep_with_data(7, b"hello");
        let encoded = frame.encode().unwrap();
        assert_eq!(&encoded[0..2], &4u16.to_be_bytes()[..]);
        assert_eq!(&encoded[2..4], &7u16.to_be_bytes()[..]);
        assert_eq!(encoded[4], STATUS_KEEP);
        assert_eq!(encoded[5], OPTION_DATA);
        assert_eq!(&encoded[6..8], &5u16.to_be_bytes()[..]);
        assert_eq!(&encoded[8..13], b"hello");
    }

    #[test]
    fn end_frame_marks_failure_with_option_bit() {
        let frame = Frame::end(9, true);
        let encoded = frame.encode().unwrap();
        assert_eq!(&encoded[0..2], &4u16.to_be_bytes()[..]);
        assert_eq!(encoded[4], STATUS_END);
        assert_eq!(encoded[5], OPTION_ERROR);
    }

    #[tokio::test]
    async fn frames_round_trip_through_the_wire() {
        let (mut client, mut server) = duplex(4096);
        let cases = vec![
            Frame::new_session(1, &target()),
            Frame::new_session_with_data(
                2,
                &Target {
                    address: Address::Ip("1.2.3.4".parse().unwrap()),
                    port: 8443,
                },
                b"payload",
            ),
            Frame::keep_with_data(3, b"more"),
            Frame::end(4, true),
        ];
        let mut buffer = Vec::new();
        for frame in &cases {
            buffer.extend_from_slice(&frame.encode().unwrap());
        }
        tokio::spawn(async move {
            client.write_all(&buffer).await.unwrap();
        });
        for case in &cases {
            let decoded = read_frame(&mut server).await.unwrap();
            assert_eq!(&decoded, case);
        }
    }

    #[tokio::test]
    async fn read_frame_rejects_oversized_metadata() {
        let (mut client, mut server) = duplex(4096);
        let mut header = 4096u16.to_be_bytes().to_vec();
        header.extend_from_slice(&[0u8; 16]);
        tokio::spawn(async move {
            let _ = client.write_all(&header).await;
        });
        assert!(read_frame(&mut server).await.is_err());
    }

    #[tokio::test]
    async fn session_carries_data_over_a_shared_physical_connection() {
        // 物理连接的另一半扮演服务端：读帧、回声数据。
        let (client_side, server_side) = duplex(64 * 1024);
        let (server_reader, server_writer) = tokio::io::split(server_side);        let server_task = tokio::spawn(async move {
            let mut reader = server_reader;
            let mut writer = server_writer;
            let mut session_id = None;
            loop {
                let frame = match read_frame(&mut reader).await {
                    Ok(frame) => frame,
                    Err(_) => break,
                };
                match frame.status {
                    STATUS_NEW => {
                        session_id = Some(frame.session_id);
                        let target = frame.target.clone().expect("new frame carries target");
                        assert_eq!(target.address, Address::Domain("example.com".to_string()));
                        assert_eq!(target.port, 443);
                    }
                    STATUS_KEEP => {
                        let echo = Frame::keep_with_data(frame.session_id, &frame.data);
                        let bytes = echo.encode().unwrap();
                        if writer.write_all(&bytes).await.is_err() {
                            break;
                        }
                        let _ = writer.flush().await;
                    }
                    STATUS_END => break,
                    _ => {}
                }
            }
            let _ = session_id;
        });

        let client_slot = Arc::new(StdMutex::new(Some(client_side)));
        let factory: PhysicalFactory = Arc::new(move || {
            let slot = client_slot.clone();
            Box::pin(async move {
                let stream = slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                    .ok_or_else(|| Error::internal("mock physical connection already used"))?;
                Ok(Box::new(stream) as BoxStream)
            })
        });
        let client = MuxClient::new(MuxConfig::default(), factory).unwrap();
        let mut stream = client.open(&target()).await.unwrap();
        stream.write_all(b"hello mux").await.unwrap();
        stream.flush().await.unwrap();
        let mut buffer = [0u8; 9];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"hello mux");
        drop(stream);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn closing_a_session_sends_end_frame() {
        let (client_side, server_side) = duplex(64 * 1024);
        let (mut server_reader, _server_writer) = tokio::io::split(server_side);
        let client_slot = Arc::new(StdMutex::new(Some(client_side)));
        let factory: PhysicalFactory = Arc::new(move || {
            let slot = client_slot.clone();
            Box::pin(async move {
                let stream = slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                    .ok_or_else(|| Error::internal("mock physical connection already used"))?;
                Ok(Box::new(stream) as BoxStream)
            })
        });
        let client = MuxClient::new(MuxConfig::default(), factory).unwrap();
        let stream = client.open(&target()).await.unwrap();
        let session_id = stream.session_id();
        drop(stream);
        let frame = read_frame(&mut server_reader).await.unwrap();
        assert_eq!(frame.status, STATUS_NEW);
        let frame = read_frame(&mut server_reader).await.unwrap();
        assert_eq!(frame.status, STATUS_END);
        assert_eq!(frame.session_id, session_id);
    }
}
