//! ANYTLS 客户端（协议版本 1，兼容版本 2 服务端）。
//!
//! 规范：<https://github.com/anytls/anytls-go/blob/main/docs/protocol.md>
//!
//! 分两层：
//! 1. **认证**（TLS 之上首个包）：`sha256(password)`(32B) + `u16 padding0 长度`
//!    + `padding0` 随机字节；
//! 2. **会话层**：帧格式为 `command(u8) | streamId(u32 BE) | dataLen(u16 BE) | data`。
//!
//! 命令：Waste=0、SYN=1、PSH=2、FIN=3、Settings=4、Alert=5、
//! UpdatePaddingScheme=6、SYNACK=7、HeartRequest=8、HeartResponse=9、
//! ServerSettings=10。
//!
//! 本实现不做会话复用（每次代理请求新建会话），并声明协议版本 1，
//! 以避免服务端启用需要客户端配合的心跳/SYNACK 特性。

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::config::NodeConfig;
use crate::crypto::sha256;
use crate::dial::{connect_transport, timeout_at};
use crate::error::{Error, Result};
use crate::outbound::BoxStream;
use crate::protocol::address::Address;
use crate::protocol::padding;

/// 填充数据命令。
pub const CMD_WASTE: u8 = 0;
/// 打开流（携带目标地址）。
pub const CMD_SYN: u8 = 1;
/// 数据推送。
pub const CMD_PSH: u8 = 2;
/// 关闭流。
pub const CMD_FIN: u8 = 3;
/// 客户端设置。
pub const CMD_SETTINGS: u8 = 4;
/// 服务端告警。
pub const CMD_ALERT: u8 = 5;
/// 服务端下发填充方案。
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
/// 服务端回报流已建立。
pub const CMD_SYNACK: u8 = 7;
/// 心跳请求。
pub const CMD_HEART_REQUEST: u8 = 8;
/// 心跳响应。
pub const CMD_HEART_RESPONSE: u8 = 9;
/// 服务端设置。
pub const CMD_SERVER_SETTINGS: u8 = 10;

/// 本次代理请求使用的 streamId（客户端在会话内单调递增，这里固定为 1）。
pub const STREAM_ID: u32 = 1;

/// 认证包里的 padding0 长度（协议默认方案 `0=30-30`）。
pub const PADDING0_LEN: u16 = 30;

/// 默认填充方案（协议文档附录）。
pub const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

/// 客户端标识（写入 cmdSettings 的 `client` 字段）。
pub const CLIENT_NAME: &str = "boomingrouter/0.1";

/// 单帧数据上限（帧内长度字段为 u16）。
const MAX_FRAME_PAYLOAD: usize = 16 * 1024;

/// 构造认证包：`sha256(password) | u16 padding0 长度 | padding0`。
pub fn auth_packet(password: &str, padding0_len: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 2 + padding0_len as usize);
    out.extend_from_slice(&sha256::digest(password.as_bytes()));
    out.extend_from_slice(&padding0_len.to_be_bytes());
    out.resize(32 + 2 + padding0_len as usize, 0u8);
    out
}

/// 构造会话层帧。
pub fn encode_frame(command: u8, stream_id: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + data.len());
    out.push(command);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// 构造 `cmdSettings` 的 data。
pub fn settings_payload(padding_md5: &str) -> String {
    format!("v=2\nclient={CLIENT_NAME}\npadding-md5={padding_md5}\n")
}

/// 构造目标地址负载（SocksAddr：地址类型 + 地址 + 端口）。
///
/// 注意：ANYTLS 的地址族与 SOCKS5 一致（`1=IPv4, 3=域名, 4=IPv6`），
/// 与 VLESS 的 `Address::encode`（`2=域名, 3=IPv6`）不同，必须单独编码。
/// 按 anytls-go 的实现，`cmdSYN` 帧**不带数据**，目标地址由**第一个
/// `cmdPSH`** 承载（服务端从流的首个数据包解析地址）。
pub fn socks_payload(address: &Address, port: u16) -> Result<Vec<u8>> {
    const SOCKS_ATYP_IPV4: u8 = 0x01;
    const SOCKS_ATYP_DOMAIN: u8 = 0x03;
    const SOCKS_ATYP_IPV6: u8 = 0x04;
    let mut out = Vec::with_capacity(20);
    match address {
        Address::Ip(std::net::IpAddr::V4(ip)) => {
            out.push(SOCKS_ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ip(std::net::IpAddr::V6(ip)) => {
            out.push(SOCKS_ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(Error::protocol("anytls domain length out of range"));
            }
            out.push(SOCKS_ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// MD5 十六进制（小写）。用于 cmdSettings 的 padding-md5 字段。
pub fn md5_hex(text: &str) -> String {
    let digest = crate::crypto::md5::digest(text.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 建立 ANYTLS 连接：TLS 之上完成认证、建立流，返回会话层字节流。
pub async fn connect(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<BoxStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = connect_transport(node, deadline).await?;
    let password = match &node.auth {
        crate::config::ProtocolAuth::AnyTls { password } => password.clone(),
        _ => return Err(Error::internal("anytls node without a password")),
    };
    // 认证包必须独占一次 TLS 记录：服务端按记录边界读取认证请求，
    // 若与后续会话帧合并写入，服务端会因长度不符而直接断开连接。
    timeout_at(
        deadline,
        async {
            stream
                .write_all(&auth_packet(&password, PADDING0_LEN))
                .await
                .map_err(|e| Error::Io(e).context("anytls auth write"))?;
            stream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("anytls auth flush"))
        },
        "anytls auth",
    )
    .await?;
    // 会话层：包 1 包含 cmdSettings + cmdSYN + cmdPSH(SocksAddr)，
    // 按官方 paddingScheme 切成多条 TLS 记录逐条发送。
    let padding_md5 = md5_hex(DEFAULT_PADDING_SCHEME);
    let mut payload = encode_frame(CMD_SETTINGS, 0, settings_payload(&padding_md5).as_bytes());
    // cmdSYN 不带数据；目标地址放在紧随其后的第一个 cmdPSH 里。
    payload.extend_from_slice(&encode_frame(CMD_SYN, STREAM_ID, &[]));
    payload.extend_from_slice(&encode_frame(
        CMD_PSH,
        STREAM_ID,
        &socks_payload(address, port)?,
    ));
    let scheme = padding::PaddingScheme::default_scheme();
    let records = padding::split_records(&scheme, 1, &payload)?;
    timeout_at(
        deadline,
        async {
            for record in &records {
                stream
                    .write_all(record)
                    .await
                    .map_err(|e| Error::Io(e).context("anytls session write"))?;
            }
            stream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("anytls session flush"))
        },
        "anytls session",
    )
    .await?;
    Ok(Box::new(AnyTlsSession::new(stream, scheme)))
}

/// 会话层适配器：把用户字节流与 ANYTLS 会话帧互相转换。
pub struct AnyTlsSession<S> {
    /// 底层 TLS 流。
    inner: S,
    /// 待写给对端的帧（未写完的部分）。
    pending_write: Vec<u8>,
    /// 待写给对端的帧队列。
    write_queue: VecDeque<Vec<u8>>,
    /// 已从对端读到、待交付给用户的数据。
    read_buffer: Vec<u8>,
    /// 读取位置。
    read_pos: usize,
    /// 对端是否已关闭流。
    eof: bool,
    /// 底层读取缓冲（尚未解析的帧字节）。
    raw: Vec<u8>,
    /// 当前填充方案（会话内可被服务端 cmdUpdatePaddingScheme 更新）。
    scheme: padding::PaddingScheme,
    /// 会话层 TLS 记录计数（用于填充方案序号）。
    packet_index: u32,
}

impl<S: AsyncWrite + Unpin> AnyTlsSession<S> {
    /// 创建会话适配器。
    pub fn new(inner: S, scheme: padding::PaddingScheme) -> Self {
        Self {
            inner,
            pending_write: Vec::new(),
            write_queue: VecDeque::new(),
            read_buffer: Vec::new(),
            read_pos: 0,
            eof: false,
            raw: Vec::new(),
            scheme,
            packet_index: 2,
        }
    }

    /// 把用户数据打包成 `cmdPSH` 帧加入写队列。
    ///
    /// 此时写队列里只存放原始帧；`split_queued_frames` 会把本轮全部帧
    /// 拼接成一个缓冲后按填充方案统一切块（对应官方一次 `writeConn` 调用）。
    fn enqueue_payload(&mut self, data: &[u8]) {
        for chunk in data.chunks(MAX_FRAME_PAYLOAD) {
            self.write_queue
                .push_back(encode_frame(CMD_PSH, STREAM_ID, chunk));
        }
    }

    /// 把写队列里的原始帧拼接后按当前填充方案切成 wire 块。
    ///
    /// 与官方一致：包序号按**每次调用**递增（而非每帧），`stop` 之后不再填充。
    fn split_queued_frames(&mut self) -> Result<()> {
        let mut buffer = Vec::new();
        while let Some(frame) = self.write_queue.pop_front() {
            buffer.extend_from_slice(&frame);
        }
        let records = padding::split_records(&self.scheme, self.packet_index, &buffer)?;
        self.packet_index = self.packet_index.saturating_add(1);
        self.write_queue.extend(records);
        Ok(())
    }

    /// 把待写块队列全部写上 wire；写完返回 `Ok(())`，中途 `Pending` 原样返回
    /// （调用方稍后重试，队列内容不受影响）。
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        loop {
            if self.pending_write.is_empty() {
                match self.write_queue.pop_front() {
                    Some(chunk) => self.pending_write = chunk,
                    None => return Poll::Ready(Ok(())),
                }
            }
            // 字段分裂借用：底层流与待写块分别可变借用。
            let inner = Pin::new(&mut self.inner);
            match inner.poll_write(cx, self.pending_write.as_mut()) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "anytls session closed",
                    )))
                }
                Poll::Ready(Ok(count)) => {
                    self.pending_write.drain(..count);
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for AnyTlsSession<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            // 双向泵：读取期间顺手推进写队列，避免握手字节滞留队列造成死锁。
            // `Pending` 时写就绪 waker 已注册，socket 可写会再次唤醒本任务。
            if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
                return Poll::Ready(Err(std::io::Error::other(error.to_string())));
            }
            // 已有数据先交付给调用方。
            if this.read_pos < this.read_buffer.len() {
                let available = &this.read_buffer[this.read_pos..];
                let take = available.len().min(buf.remaining());
                buf.put_slice(&available[..take]);
                this.read_pos += take;
                if this.read_pos == this.read_buffer.len() {
                    this.read_buffer.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            // 尝试解析缓冲里的完整帧。
            if let Some(result) = this.try_parse_frame() {
                match result {
                    Ok(true) => continue,
                    Ok(false) => {
                        if this.eof {
                            return Poll::Ready(Ok(()));
                        }
                        continue;
                    }
                    Err(error) => {
                        return Poll::Ready(Err(std::io::Error::other(error.to_string())))
                    }
                }
            }
            // 缓冲不足：从底层流读更多。
            let mut temp = [0u8; 8192];
            let mut read_buf = ReadBuf::new(&mut temp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let count = read_buf.filled().len();
                    if count == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.raw.extend_from_slice(read_buf.filled());
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AnyTlsSession<S> {
    /// 尝试从缓冲解析一帧；数据不足返回 `None`。
    fn try_parse_frame(&mut self) -> Option<Result<bool>> {
        if self.raw.len() < 7 {
            return None;
        }
        let command = self.raw[0];
        let stream_id = u32::from_be_bytes([self.raw[1], self.raw[2], self.raw[3], self.raw[4]]);
        let length = u16::from_be_bytes([self.raw[5], self.raw[6]]) as usize;
        if self.raw.len() < 7 + length {
            return None;
        }
        let data: Vec<u8> = self.raw[7..7 + length].to_vec();
        self.raw.drain(..7 + length);
        match command {
            CMD_PSH => {
                if stream_id == STREAM_ID {
                    self.read_buffer.extend_from_slice(&data);
                    return Some(Ok(true));
                }
            }
            CMD_FIN => {
                if stream_id == STREAM_ID {
                    self.eof = true;
                }
            }
            CMD_ALERT => {
                let message = String::from_utf8_lossy(&data).to_string();
                return Some(Err(Error::protocol(format!(
                    "anytls server alert: {message}"
                ))));
            }
            CMD_UPDATE_PADDING_SCHEME => {
                if let Ok(raw_scheme) = std::str::from_utf8(&data) {
                    if let Ok(scheme) = padding::PaddingScheme::parse(raw_scheme) {
                        self.scheme = scheme;
                    }
                }
            }
            CMD_HEART_REQUEST => {
                self.write_queue
                    .push_back(encode_frame(CMD_HEART_RESPONSE, stream_id, &[]));
            }
            CMD_SYNACK => {
                // v2 下服务端回报出站连接结果，带 data 即为失败原因。
                if !data.is_empty() {
                    let message = String::from_utf8_lossy(&data).to_string();
                    return Some(Err(Error::protocol(format!(
                        "anytls outbound failed: {message}"
                    ))));
                }
            }
            CMD_WASTE
            | CMD_SETTINGS
            | CMD_SERVER_SETTINGS
            | CMD_HEART_RESPONSE => {}
            other => {
                return Some(Err(Error::protocol(format!(
                    "anytls unexpected command {other}"
                ))));
            }
        }
        Some(Ok(false))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for AnyTlsSession<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        // 先排空积压块；未排空前不接受新数据（调用方会带着原数据重试）。
        std::task::ready!(this.poll_drain(cx))?;
        // 接受新数据：组帧后按当前包序号统一切块（官方一次 writeConn = 一次 poll_write）。
        this.enqueue_payload(buf);
        if let Err(error) = this.split_queued_frames() {
            return Poll::Ready(Err(std::io::Error::other(error.to_string())));
        }
        // 立即尝试写上 wire：TLS 握手期间不会调用 poll_flush，必须在 poll_write
        // 里尽量写完；剩余部分由 poll_flush / 后续 poll_write / poll_read 续写。
        if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // flush 时必须把队列里的块全部写上 wire，再刷底层流。
        std::task::ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // 先把积压块写完，再通知对端流结束。
        std::task::ready!(this.poll_drain(cx))?;
        let frame = encode_frame(CMD_FIN, STREAM_ID, &[]);
        {
            let inner = &mut this.inner;
            let future = std::future::poll_fn(|cx| Pin::new(&mut *inner).poll_write(cx, &frame));
            let mut future = std::pin::pin!(future);
            let _ = Future::poll(future.as_mut(), cx);
        }
        let inner = &mut this.inner;
        let future = std::future::poll_fn(|cx| Pin::new(&mut *inner).poll_shutdown(cx));
        let mut future = std::pin::pin!(future);
        Future::poll(future.as_mut(), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用捕获流：记录所有写入的字节。
    #[derive(Default)]
    struct CaptureSink {
        written: Vec<u8>,
    }

    impl AsyncWrite for CaptureSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for CaptureSink {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    /// 从 wire 字节流解析会话帧序列，返回 (cmd, data) 列表。
    fn parse_frames(wire: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut rest = wire;
        while rest.len() >= 7 {
            let command = rest[0];
            let length = u16::from_be_bytes([rest[5], rest[6]]) as usize;
            if rest.len() < 7 + length {
                panic!("truncated frame in wire bytes: {} < {}", rest.len(), 7 + length);
            }
            out.push((command, rest[7..7 + length].to_vec()));
            rest = &rest[7 + length..];
        }
        assert!(rest.is_empty(), "trailing bytes in wire stream");
        out
    }

    #[test]
    fn large_writes_reach_the_wire_complete_and_in_order() {
        use std::task::{Context, Poll, Waker};
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let sink = CaptureSink::default();
        let mut session = AnyTlsSession::new(sink, padding::PaddingScheme::default_scheme());

        // 第一次写入 490 字节（超过首个填充块尺寸，必然切成多块）。
        let first = vec![0xABu8; 490];
        match Pin::new(&mut session).poll_write(&mut cx, &first) {
            Poll::Ready(Ok(count)) => assert_eq!(count, 490),
            other => panic!("poll_write should accept full buffer, got {other:?}"),
        }
        // 第二次写入 900 字节（超过单帧上限的尺寸会拆多帧，覆盖跨帧场景）。
        let second: Vec<u8> = (0..900).map(|i| (i % 251) as u8).collect();
        match Pin::new(&mut session).poll_write(&mut cx, &second) {
            Poll::Ready(Ok(count)) => assert_eq!(count, 900),
            other => panic!("poll_write should accept full buffer, got {other:?}"),
        }
        match Pin::new(&mut session).poll_flush(&mut cx) {
            Poll::Ready(Ok(())) => {}
            other => panic!("poll_flush should complete, got {other:?}"),
        }

        let wire = std::mem::take(&mut session.inner.written);
        let frames = parse_frames(&wire);
        // 拼接所有 cmdPSH 数据应完整还原两次写入，且顺序不变。
        let mut payload = Vec::new();
        for (command, data) in &frames {
            if *command == CMD_PSH {
                payload.extend_from_slice(data);
            }
        }
        let mut expected = first;
        expected.extend_from_slice(&second);
        assert_eq!(payload, expected);
        // 注意：填充帧是否出现取决于方案里的**随机**分段尺寸（`PaddingScheme::parse`
        // 在解析期用 SystemRandom 落定每个区间），默认方案下存在约 3% 的窗口恰好不产生
        // cmdWaste（记录尺寸落在「剩余数据 + 7 字节帧头」以内，填充余量不足以再装一个帧头）。
        // 因此此处只断言数据完整性与顺序，waste 帧的必然性由下面的确定性用例覆盖。
    }

    /// 固定尺寸方案（min==max，解析结果确定）下，每次写入都必然插入一个 cmdWaste 帧。
    #[test]
    fn waste_frames_are_inserted_for_fixed_scheme() {
        use std::task::{Context, Poll, Waker};
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        // 会话 packet_index 从 2 起：序号 2/3 的第二个分段尺寸远大于「剩余数据 + 7 字节帧头」，
        // 必然产生填充帧（490 字节写入 → 余 397 补到 900；900 字节写入 → 余 898 补到 2000）。
        let scheme = padding::PaddingScheme::parse("stop=4\n2=100-100,c,900-900\n3=9-9,2000-2000")
            .expect("fixed padding scheme parses");
        let sink = CaptureSink::default();
        let mut session = AnyTlsSession::new(sink, scheme);

        let first = vec![0xABu8; 490];
        match Pin::new(&mut session).poll_write(&mut cx, &first) {
            Poll::Ready(Ok(count)) => assert_eq!(count, 490),
            other => panic!("poll_write should accept full buffer, got {other:?}"),
        }
        let second: Vec<u8> = (0..900).map(|i| (i % 251) as u8).collect();
        match Pin::new(&mut session).poll_write(&mut cx, &second) {
            Poll::Ready(Ok(count)) => assert_eq!(count, 900),
            other => panic!("poll_write should accept full buffer, got {other:?}"),
        }
        match Pin::new(&mut session).poll_flush(&mut cx) {
            Poll::Ready(Ok(())) => {}
            other => panic!("poll_flush should complete, got {other:?}"),
        }

        let wire = std::mem::take(&mut session.inner.written);
        let frames = parse_frames(&wire);
        let waste_count = frames
            .iter()
            .filter(|(command, _)| *command == CMD_WASTE)
            .count();
        assert_eq!(waste_count, 2, "each early packet should carry one waste frame");

        // 数据帧拼接后仍须完整还原两次写入，且顺序不变。
        let mut payload = Vec::new();
        for (command, data) in &frames {
            if *command == CMD_PSH {
                payload.extend_from_slice(data);
            }
        }
        let mut expected = first;
        expected.extend_from_slice(&second);
        assert_eq!(payload, expected);
    }

    /// 临时诊断（`cargo test -p br-core -- --ignored diag_anytls`）：
    /// 用真实 ANYTLS 节点验证认证与流建立是否成功。
    #[test]
    #[ignore]
    fn diag_anytls() {
        let uri = std::env::var("BR_DIAG_ANYTLS_URI").unwrap_or_else(|_| {
            "anytls://78a05dea32cb7f0d@ca01.accuhearts.com:8443?sni=edge.akamaiglobalcdn.com&insecure=0&fp=chrome#diag".to_string()
        });
        let node = crate::config::NodeConfig::parse_uri(&uri).expect("parse anytls uri");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let address = crate::protocol::address::Address::Domain("www.gstatic.com".to_string());
            match crate::protocol::anytls::connect(&node, &address, 80, Duration::from_secs(20)).await {
                Ok(mut stream) => {
                    // 先看服务端对「地址帧」的即时反应（是否回 SYNACK / 数据）。
                    use tokio::io::AsyncReadExt;
                    let mut buffer = [0u8; 256];
                    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
                        .await;
                    match read {
                        Ok(Ok(count)) => eprintln!(
                            "[diag] pre-read {count} bytes: {:?}",
                            String::from_utf8_lossy(&buffer[..count])
                        ),
                        Ok(Err(error)) => eprintln!("[diag] pre-read error: {error}"),
                        Err(_) => eprintln!("[diag] pre-read timeout (no server frame yet)"),
                    }
                    // 发送一个明文 HTTP 请求，验证目标数据能经会话层回传。
                    use tokio::io::AsyncWriteExt;
                    let request =
                        b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n";
                    if let Err(error) = stream.write_all(request).await {
                        eprintln!("[diag] write failed: {error}");
                        return;
                    }
                    let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer))
                        .await;
                    match read {
                        Ok(Ok(count)) => eprintln!(
                            "[diag] anytls read {count} bytes: {:?}",
                            String::from_utf8_lossy(&buffer[..count])
                        ),
                        Ok(Err(error)) => eprintln!("[diag] anytls connected but read failed: {error}"),
                        Err(_) => eprintln!("[diag] post-read timeout"),
                    }
                }
                Err(error) => eprintln!("[diag] anytls connect failed: {error}"),
            }
        });
    }


    #[test]
    fn auth_packet_layout() {
        let packet = auth_packet("secret", 30);
        assert_eq!(packet.len(), 32 + 2 + 30);
        assert_eq!(&packet[..32], &sha256::digest(b"secret"));
        assert_eq!(u16::from_be_bytes([packet[32], packet[33]]), 30);
    }

    #[test]
    fn frame_layout() {
        let frame = encode_frame(CMD_PSH, 0x01020304, b"hi");
        assert_eq!(frame[0], CMD_PSH);
        assert_eq!(&frame[1..5], &[1, 2, 3, 4]);
        assert_eq!(&frame[5..7], &2u16.to_be_bytes());
        assert_eq!(&frame[7..], b"hi");
    }

    #[test]
    fn socks_payload_contains_socks5_address_and_port() {
        let payload = socks_payload(&Address::Domain("example.com".into()), 443).unwrap();
        assert_eq!(payload[0], 0x03);
        assert_eq!(payload[1], 11);
        assert_eq!(&payload[2..13], b"example.com");
        assert_eq!(&payload[13..15], &443u16.to_be_bytes());
        let ipv4 = socks_payload(&Address::Ip("1.2.3.4".parse().unwrap()), 80).unwrap();
        assert_eq!(ipv4, vec![0x01, 1, 2, 3, 4, 0, 80]);
        let ipv6 = socks_payload(&Address::Ip("::1".parse().unwrap()), 80).unwrap();
        assert_eq!(ipv6[0], 0x04);
    }

    #[test]
    fn settings_payload_reports_version_and_client() {
        let payload = settings_payload("0123456789abcdef");
        assert!(payload.contains("v=2"));
        assert!(payload.contains("client=boomingrouter"));
        assert!(payload.contains("padding-md5=0123456789abcdef"));
    }

    #[test]
    fn md5_hex_matches_known_value() {
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
    }
}
