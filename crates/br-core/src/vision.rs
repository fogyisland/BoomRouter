//! XTLS Vision（`xtls-rprx-vision`）流控封装。
//!
//! 行为对齐 Xray-core `proxy/proxy.go` 的 `VisionReader` / `VisionWriter` / `XtlsPadding` /
//! `XtlsUnpadding` / `XtlsFilterTls`，针对字节流场景做了单缓冲区简化：
//!
//! - 上行写：填充帧 = `[UUID 前缀（仅首帧）] + 命令(1) + 内容长度(2) + 填充长度(2) + 内容 + 零填充`
//! - 命令：`0` 继续填充、`1` 结束填充（之后仍走外层 TLS 透传）、`2` 切换 direct copy（之后裸读写 TCP）
//! - 前后 8 个包内做 TLS 特征识别：ClientHello 置 `is_tls`，ServerHello 解析出
//!   `supported_versions` 后置 `enable_xtls`，上行看到内层 TLS 应用数据记录时发 Direct 指令
//!
//! direct copy 依赖 [`TlsReadHalf::into_raw`] / [`TlsWriteHalf::into_raw`]，
//! 上行与下行各自独立切换。

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::{Error, Result};
use crate::tls::{RawRead, RawWrite, TlsReadHalf, TlsWriteHalf};

pub const COMMAND_PADDING_CONTINUE: u8 = 0x00;
pub const COMMAND_PADDING_END: u8 = 0x01;
pub const COMMAND_PADDING_DIRECT: u8 = 0x02;

/// Xray 默认 testseed：`{900, 500, 900, 256}`。
const LONG_PADDING_THRESHOLD: usize = 900;
const LONG_PADDING_RANDOM_RANGE: usize = 500;
const SHORT_PADDING_RANDOM_RANGE: usize = 256;

/// 过滤器最多观察的包数。
const PACKETS_TO_FILTER: i32 = 8;

const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const TLS13_AES_128_CCM_8_SHA256: u16 = 0x1305;

/// 读方向单次读取上限。
const READ_CHUNK: usize = 16 * 1024;

/// 过滤器的状态快照。
#[derive(Debug, Clone, Copy)]
struct FilterSnapshot {
    is_tls: bool,
    is_tls12_or_above: bool,
    enable_xtls: bool,
    number_of_packet_to_filter: i32,
}

#[derive(Debug)]
struct FilterState {
    number_of_packet_to_filter: i32,
    enable_xtls: bool,
    is_tls12_or_above: bool,
    is_tls: bool,
    cipher: u16,
    remaining_server_hello: i32,
}

impl FilterState {
    fn new() -> Self {
        Self {
            number_of_packet_to_filter: PACKETS_TO_FILTER,
            enable_xtls: false,
            is_tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
        }
    }

    fn snapshot(&self) -> FilterSnapshot {
        FilterSnapshot {
            is_tls: self.is_tls,
            is_tls12_or_above: self.is_tls12_or_above,
            enable_xtls: self.enable_xtls,
            number_of_packet_to_filter: self.number_of_packet_to_filter,
        }
    }

    /// 对应 Xray 的 `XtlsFilterTls` 对单个缓冲区的处理。
    fn filter(&mut self, data: &[u8]) {
        self.number_of_packet_to_filter -= 1;
        if data.len() >= 6 {
            let starts = &data[..6];
            if starts[..3] == [0x16, 0x03, 0x03] && starts[5] == 0x02 {
                self.remaining_server_hello = (i32::from(starts[3]) << 8 | i32::from(starts[4])) + 5;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if data.len() >= 79 && self.remaining_server_hello >= 79 {
                    let session_id_len = i32::from(data[43]);
                    let cipher_offset = 43 + session_id_len + 1;
                    if cipher_offset >= 0 && (cipher_offset as usize) + 2 <= data.len() {
                        let offset = cipher_offset as usize;
                        self.cipher = u16::from_be_bytes([data[offset], data[offset + 1]]);
                    }
                }
            } else if starts[..2] == [0x16, 0x03] && starts[5] == 0x01 {
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(data.len());
            self.remaining_server_hello -= data.len() as i32;
            if contains_subslice(&data[..end], &TLS13_SUPPORTED_VERSIONS) {
                if self.cipher != TLS13_AES_128_CCM_8_SHA256 {
                    self.enable_xtls = true;
                }
                self.number_of_packet_to_filter = 0;
            } else if self.remaining_server_hello <= 0 {
                self.number_of_packet_to_filter = 0;
            }
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// 上行写端与下行读端共享的状态：UUID 与 TLS 特征过滤器。
pub struct VisionShared {
    uuid: [u8; 16],
    filter: Mutex<FilterState>,
}

impl VisionShared {
    pub fn new(uuid: [u8; 16]) -> Arc<Self> {
        Arc::new(Self {
            uuid,
            filter: Mutex::new(FilterState::new()),
        })
    }

    fn lock_filter(&self) -> MutexGuard<'_, FilterState> {
        self.filter.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 首个上行填充块：携带 UUID 前缀，用于隐藏 VLESS 请求头。
    ///
    /// 必须在发出 VLESS 请求头之后、任何业务数据之前写入外层 TLS。
    pub fn initial_uplink_padding(&self) -> Result<Vec<u8>> {
        build_frame(Some(&self.uuid), COMMAND_PADDING_CONTINUE, &[], true)
    }
}

/// 判断缓冲区是否恰好是若干条完整的 TLS 应用数据记录。
fn is_complete_record(data: &[u8]) -> bool {
    let mut header_len = 5usize;
    let mut record_len = 0usize;
    let mut index = 0usize;
    let total = data.len();
    while index < total {
        if header_len > 0 {
            let byte = data[index];
            index += 1;
            match header_len {
                5 => {
                    if byte != 0x17 {
                        return false;
                    }
                }
                4 | 3 => {
                    if byte != 0x03 {
                        return false;
                    }
                }
                2 => record_len = usize::from(byte) << 8,
                1 => record_len |= usize::from(byte),
                _ => return false,
            }
            header_len -= 1;
        } else if record_len > 0 {
            let remaining = total - index;
            if remaining < record_len {
                return false;
            }
            index += record_len;
            record_len = 0;
            header_len = 5;
        } else {
            return false;
        }
    }
    header_len == 5 && record_len == 0
}

fn random_below(rng: &SystemRandom, bound: usize) -> Result<usize> {
    if bound == 0 {
        return Err(Error::internal("vision: random bound must be positive"));
    }
    let mut bytes = [0u8; 8];
    rng.fill(&mut bytes)
        .map_err(|_| Error::internal("system random generator failed"))?;
    Ok((u64::from_be_bytes(bytes) % bound as u64) as usize)
}

/// 构造一个填充帧。`uuid` 非空时写入 16 字节前缀（仅每个方向的首帧）。
fn build_frame(
    uuid: Option<&[u8; 16]>,
    command: u8,
    content: &[u8],
    long_padding: bool,
) -> Result<Vec<u8>> {
    if content.len() > u16::MAX as usize {
        return Err(Error::internal("vision: frame content exceeds 65535 bytes"));
    }
    let rng = SystemRandom::new();
    let padding_len = if content.len() < LONG_PADDING_THRESHOLD && long_padding {
        random_below(&rng, LONG_PADDING_RANDOM_RANGE)? + LONG_PADDING_THRESHOLD - content.len()
    } else {
        random_below(&rng, SHORT_PADDING_RANDOM_RANGE)?
    };
    if padding_len > u16::MAX as usize {
        return Err(Error::internal("vision: padding length exceeds 65535 bytes"));
    }
    let mut out = Vec::with_capacity(
        uuid.map_or(0, |_| 16) + 5 + content.len() + padding_len,
    );
    if let Some(uuid) = uuid {
        out.extend_from_slice(uuid);
    }
    out.push(command);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(padding_len as u16).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + padding_len, 0);
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// 等待至少 21 字节，校验 UUID 前缀
    Initial,
    /// 读取 5 字节块头
    Header,
    /// 读取内容
    Content,
    /// 跳过填充
    Padding,
    /// 填充已结束，后续字节透传
    Finished,
}

/// 下行解包状态机（不依赖 IO，便于单元测试）。
struct Unpadder {
    uuid: [u8; 16],
    phase: Phase,
    current_command: u8,
    remaining_content: usize,
    remaining_padding: usize,
    direct_copy: bool,
    buffer: Vec<u8>,
    buffer_pos: usize,
}

impl Unpadder {
    fn new(uuid: [u8; 16]) -> Self {
        Self {
            uuid,
            phase: Phase::Initial,
            current_command: 0,
            remaining_content: 0,
            remaining_padding: 0,
            direct_copy: false,
            buffer: Vec::new(),
            buffer_pos: 0,
        }
    }

    fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) {
        self.buffer.extend_from_slice(data);
        self.process(out);
    }

    fn on_eof(&mut self, out: &mut Vec<u8>) {
        if self.phase == Phase::Initial && self.buffer_pos < self.buffer.len() {
            out.extend_from_slice(&self.buffer[self.buffer_pos..]);
        }
        self.buffer.clear();
        self.buffer_pos = 0;
    }

    fn compact_buffer(&mut self) {
        if self.buffer_pos == self.buffer.len() {
            self.buffer.clear();
            self.buffer_pos = 0;
        } else if self.buffer_pos > READ_CHUNK * 2 {
            self.buffer.drain(..self.buffer_pos);
            self.buffer_pos = 0;
        }
    }

    fn finish_block(&mut self) {
        if self.current_command == COMMAND_PADDING_CONTINUE {
            self.phase = Phase::Header;
        } else {
            self.phase = Phase::Finished;
            if self.current_command == COMMAND_PADDING_DIRECT {
                self.direct_copy = true;
            }
        }
    }

    fn process(&mut self, out: &mut Vec<u8>) {
        loop {
            let available = self.buffer.len() - self.buffer_pos;
            match self.phase {
                Phase::Finished => {
                    if available > 0 {
                        out.extend_from_slice(&self.buffer[self.buffer_pos..]);
                        self.buffer_pos = self.buffer.len();
                    }
                    break;
                }
                Phase::Initial => {
                    if available < 21 {
                        break;
                    }
                    if self.buffer[self.buffer_pos..self.buffer_pos + 16] != self.uuid[..] {
                        // 不是 Vision 帧：后续全部按原始字节透传
                        self.phase = Phase::Finished;
                        continue;
                    }
                    self.buffer_pos += 16;
                    self.phase = Phase::Header;
                }
                Phase::Header => {
                    if available < 5 {
                        break;
                    }
                    let header = &self.buffer[self.buffer_pos..self.buffer_pos + 5];
                    self.current_command = header[0];
                    self.remaining_content = usize::from(u16::from_be_bytes([header[1], header[2]]));
                    self.remaining_padding = usize::from(u16::from_be_bytes([header[3], header[4]]));
                    self.buffer_pos += 5;
                    if self.remaining_content > 0 {
                        self.phase = Phase::Content;
                    } else if self.remaining_padding > 0 {
                        self.phase = Phase::Padding;
                    } else {
                        self.finish_block();
                    }
                }
                Phase::Content => {
                    if self.remaining_content == 0 {
                        self.finish_block();
                        continue;
                    }
                    if available == 0 {
                        break;
                    }
                    let take = available.min(self.remaining_content);
                    out.extend_from_slice(&self.buffer[self.buffer_pos..self.buffer_pos + take]);
                    self.buffer_pos += take;
                    self.remaining_content -= take;
                    if self.remaining_content == 0 {
                        if self.remaining_padding > 0 {
                            self.phase = Phase::Padding;
                        } else {
                            self.finish_block();
                        }
                    }
                }
                Phase::Padding => {
                    if self.remaining_padding == 0 {
                        self.finish_block();
                        continue;
                    }
                    if available == 0 {
                        break;
                    }
                    let take = available.min(self.remaining_padding);
                    self.buffer_pos += take;
                    self.remaining_padding -= take;
                    if self.remaining_padding == 0 {
                        self.finish_block();
                    }
                }
            }
        }
        self.compact_buffer();
    }
}

enum ReaderIo<R> {
    Tls(Box<TlsReadHalf<R>>),
    Raw(RawRead<R>),
    Switching,
}

impl<R: AsyncRead + Unpin> ReaderIo<R> {
    fn poll_read_io(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self {
            ReaderIo::Tls(tls) => Pin::new(tls).poll_read(cx, buf),
            ReaderIo::Raw(raw) => Pin::new(raw).poll_read(cx, buf),
            ReaderIo::Switching => Poll::Ready(Err(io::Error::other(
                "vision: reader io is switching",
            ))),
        }
    }
}

/// Vision 下行读端：解包服务端发来的填充帧，必要时切换到裸 TCP 直读。
pub struct VisionReader<R> {
    shared: Arc<VisionShared>,
    io: ReaderIo<R>,
    unpadder: Unpadder,
    out: Vec<u8>,
    out_pos: usize,
    eof: bool,
}

impl<R> VisionReader<R> {
    /// 是否已进入 direct copy 模式。
    pub fn is_direct_copy(&self) -> bool {
        self.unpadder.direct_copy
    }
}

impl<R: AsyncRead + Unpin> VisionReader<R> {
    fn switch_to_raw_if_needed(&mut self) -> io::Result<()> {
        if !self.unpadder.direct_copy {
            return Ok(());
        }
        if matches!(self.io, ReaderIo::Tls(_)) {
            let io = std::mem::replace(&mut self.io, ReaderIo::Switching);
            self.io = match io {
                ReaderIo::Tls(tls) => ReaderIo::Raw(tls.into_raw()),
                ReaderIo::Raw(raw) => ReaderIo::Raw(raw),
                ReaderIo::Switching => {
                    return Err(io::Error::other(
                        "vision: reader io is switching",
                    ))
                }
            };
        }
        Ok(())
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for VisionReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.out_pos < this.out.len() {
                let take = buf.remaining().min(this.out.len() - this.out_pos);
                buf.put_slice(&this.out[this.out_pos..this.out_pos + take]);
                this.out_pos += take;
                if this.out_pos == this.out.len() {
                    this.out.clear();
                    this.out_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let mut chunk = [0u8; READ_CHUNK];
            let mut read_buf = ReadBuf::new(&mut chunk);
            let result = this.io.poll_read_io(cx, &mut read_buf);
            let filled = read_buf.filled().len();
            match result {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if filled == 0 {
                        this.unpadder.on_eof(&mut this.out);
                        this.eof = true;
                        continue;
                    }
                    let before = this.out.len();
                    this.unpadder.feed(&chunk[..filled], &mut this.out);
                    if this.out.len() > before {
                        let should_filter = {
                            let filter = this.shared.lock_filter();
                            filter.number_of_packet_to_filter > 0
                        };
                        if should_filter {
                            let produced = this.out[before..].to_vec();
                            let mut filter = this.shared.lock_filter();
                            if filter.number_of_packet_to_filter > 0 {
                                filter.filter(&produced);
                            }
                        }
                    }
                    if let Err(e) = this.switch_to_raw_if_needed() {
                        return Poll::Ready(Err(e));
                    }
                    continue;
                }
            }
        }
    }
}

enum WriterIo<W> {
    Tls(Box<TlsWriteHalf<W>>),
    Raw(RawWrite<W>),
    Switching,
}

impl<W: AsyncWrite + Unpin> WriterIo<W> {
    fn poll_write_io(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            WriterIo::Tls(tls) => Pin::new(tls).poll_write(cx, buf),
            WriterIo::Raw(raw) => Pin::new(raw).poll_write(cx, buf),
            WriterIo::Switching => Poll::Ready(Err(io::Error::other(
                "vision: writer io is switching",
            ))),
        }
    }

    fn poll_flush_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            WriterIo::Tls(tls) => Pin::new(tls).poll_flush(cx),
            WriterIo::Raw(raw) => Pin::new(raw).poll_flush(cx),
            WriterIo::Switching => Poll::Ready(Err(io::Error::other(
                "vision: writer io is switching",
            ))),
        }
    }

    fn poll_shutdown_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            WriterIo::Tls(tls) => Pin::new(tls).poll_shutdown(cx),
            WriterIo::Raw(raw) => Pin::new(raw).poll_shutdown(cx),
            WriterIo::Switching => Poll::Ready(Err(io::Error::other(
                "vision: writer io is switching",
            ))),
        }
    }
}

/// Vision 上行写端：给内层数据加填充帧，必要时切换到裸 TCP 直写。
pub struct VisionWriter<W> {
    shared: Arc<VisionShared>,
    io: WriterIo<W>,
    out: Vec<u8>,
    out_pos: usize,
    pending_plain: Option<usize>,
    raw_inflight: bool,
    is_padding: bool,
    switch_to_raw: bool,
}

impl<W> VisionWriter<W> {
    /// 是否已经完成到裸写的切换。
    pub fn is_direct_copy(&self) -> bool {
        matches!(self.io, WriterIo::Raw(_))
    }
}

impl<W: AsyncWrite + Unpin> VisionWriter<W> {
    fn poll_finish_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        while self.out_pos < self.out.len() {
            match self.io.poll_write_io(cx, &self.out[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision: underlying writer returned zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
            }
        }
        self.out.clear();
        self.out_pos = 0;
        let written = self.pending_plain.take().unwrap_or(0);
        Poll::Ready(Ok(written))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for VisionWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.pending_plain.is_some() || this.out_pos < this.out.len() {
            return this.poll_finish_frame(cx);
        }
        if this.switch_to_raw {
            this.switch_to_raw = false;
            let io = std::mem::replace(&mut this.io, WriterIo::Switching);
            this.io = match io {
                WriterIo::Tls(tls) => WriterIo::Raw(tls.into_raw()),
                WriterIo::Raw(raw) => WriterIo::Raw(raw),
                WriterIo::Switching => {
                    return Poll::Ready(Err(io::Error::other(
                        "vision: writer io is switching",
                    )))
                }
            };
        }

        if !this.is_padding {
            // 填充结束后仍可能处于过滤期：与 Xray 一样继续观察。
            // poll_write 可能因底层 Pending 被重复轮询，同一份数据只过滤一次。
            if !this.raw_inflight {
                let mut filter = this.shared.lock_filter();
                if filter.number_of_packet_to_filter > 0 {
                    filter.filter(buf);
                }
                drop(filter);
                this.raw_inflight = true;
            }
            return match this.io.poll_write_io(cx, buf) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(written)) => {
                    this.raw_inflight = false;
                    Poll::Ready(Ok(written))
                }
                Poll::Ready(Err(e)) => {
                    this.raw_inflight = false;
                    Poll::Ready(Err(e))
                }
            };
        }

        let take = buf.len().min(u16::MAX as usize);
        let content = &buf[..take];
        let snapshot = {
            let mut filter = this.shared.lock_filter();
            if filter.number_of_packet_to_filter > 0 {
                filter.filter(content);
            }
            filter.snapshot()
        };

        let long_padding = snapshot.is_tls;
        let (command, long_pad) = if snapshot.is_tls
            && content.len() >= 6
            && content[..3] == TLS_APPLICATION_DATA_START
            && is_complete_record(content)
        {
            if snapshot.enable_xtls {
                (COMMAND_PADDING_DIRECT, true)
            } else {
                (COMMAND_PADDING_END, true)
            }
        } else if !snapshot.is_tls12_or_above && snapshot.number_of_packet_to_filter <= 1 {
            (COMMAND_PADDING_END, long_padding)
        } else {
            (COMMAND_PADDING_CONTINUE, long_padding)
        };

        // UUID 前缀已由 initial_uplink_padding 发送
        let frame = match build_frame(None, command, content, long_pad) {
            Ok(frame) => frame,
            Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
        };
        this.out = frame;
        this.out_pos = 0;
        this.pending_plain = Some(take);
        match command {
            COMMAND_PADDING_CONTINUE => {}
            COMMAND_PADDING_END => this.is_padding = false,
            COMMAND_PADDING_DIRECT => {
                this.is_padding = false;
                this.switch_to_raw = true;
            }
            _ => {}
        }
        this.poll_finish_frame(cx)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.out_pos < this.out.len() {
            match this.io.poll_write_io(cx, &this.out[this.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.pending_plain = None;
                    this.out.clear();
                    this.out_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    this.pending_plain = None;
                    this.out.clear();
                    this.out_pos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision: underlying writer returned zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.out_pos += n,
            }
        }
        this.out.clear();
        this.out_pos = 0;
        // 帧已完整写出：清掉待确认计数，避免下一次 poll_write 误报旧帧长度。
        this.pending_plain = None;
        this.io.poll_flush_io(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_plain.is_some() || this.out_pos < this.out.len() {
            match this.poll_finish_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        this.io.poll_shutdown_io(cx)
    }
}

/// 用 Vision 包装读半部。
///
/// 调用方必须已读完 VLESS 响应头，且已在写端发出 [`VisionShared::initial_uplink_padding`]。
pub fn wrap_reader<R>(read: TlsReadHalf<R>, shared: Arc<VisionShared>) -> VisionReader<R>
where
    R: AsyncRead + Unpin,
{
    let uuid = shared.uuid;
    VisionReader {
        shared,
        io: ReaderIo::Tls(Box::new(read)),
        unpadder: Unpadder::new(uuid),
        out: Vec::new(),
        out_pos: 0,
        eof: false,
    }
}

/// 用 Vision 包装写半部。
///
/// 调用方必须已在写端发出 [`VisionShared::initial_uplink_padding`]。
pub fn wrap_writer<W>(write: TlsWriteHalf<W>, shared: Arc<VisionShared>) -> VisionWriter<W>
where
    W: AsyncWrite + Unpin,
{
    VisionWriter {
        shared,
        io: WriterIo::Tls(Box::new(write)),
        out: Vec::new(),
        out_pos: 0,
        pending_plain: None,
        raw_inflight: false,
        is_padding: true,
        switch_to_raw: false,
    }
}

/// 用 Vision 包装已完成握手的 TLS 读半部与写半部。
///
/// 调用方必须已在写端发出 [`VisionShared::initial_uplink_padding`]，
/// 且已读完 VLESS 响应头。
pub fn wrap<R, W>(
    read: TlsReadHalf<R>,
    write: TlsWriteHalf<W>,
    shared: Arc<VisionShared>,
) -> (VisionReader<R>, VisionWriter<W>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    (
        wrap_reader(read, shared.clone()),
        wrap_writer(write, shared),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_uuid() -> [u8; 16] {
        [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ]
    }

    /// 模拟一个完整的服务端填充帧序列，返回帧字节。
    #[cfg(test)]
    fn server_frames(blocks: &[(u8, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (index, (command, content, long_padding)) in blocks.iter().enumerate() {
            let uuid = if index == 0 { Some(&sample_uuid()) } else { None };
            out.extend_from_slice(&build_frame(uuid, *command, content, *long_padding).unwrap());
        }
        out
    }

    #[test]
    fn vision_unpadder_handles_server_frame_sequence_with_tail() {
        let uuid = sample_uuid();
        let frames = server_frames(&[
            (COMMAND_PADDING_CONTINUE, b"hello ", true),
            (COMMAND_PADDING_END, b"world", false),
        ]);
        let mut unpadder = Unpadder::new(uuid);
        let mut out = Vec::new();
        unpadder.feed(&frames, &mut out);
        assert_eq!(out, b"hello world");
        assert_eq!(unpadder.phase, Phase::Finished);
        assert!(!unpadder.direct_copy);
        unpadder.feed(b"raw-tail", &mut out);
        assert_eq!(out, b"hello worldraw-tail");
    }

    #[test]
    fn complete_record_detection_matches_xray() {
        // 一条完整的应用数据记录：0x17 0x03 0x03 len(2) payload
        let mut record = vec![0x17, 0x03, 0x03, 0x00, 0x03, 1, 2, 3];
        assert!(is_complete_record(&record));
        record.push(4);
        assert!(!is_complete_record(&record));
        let mut two = vec![0x17, 0x03, 0x03, 0x00, 0x02, 9, 9];
        two.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x01, 8]);
        assert!(is_complete_record(&two));
        assert!(!is_complete_record(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x01]));
        assert!(!is_complete_record(&[0x17, 0x03, 0x03, 0x00, 0x05, 1]));
        // 空缓冲在 Xray 中视为完整
        assert!(is_complete_record(&[]));
    }

    #[test]
    fn frame_layout_has_uuid_header_content_and_zero_padding() {
        let content = b"abc";
        let frame = build_frame(Some(&sample_uuid()), COMMAND_PADDING_DIRECT, content, false).unwrap();
        assert_eq!(&frame[..16], &sample_uuid());
        assert_eq!(frame[16], COMMAND_PADDING_DIRECT);
        assert_eq!(u16::from_be_bytes([frame[17], frame[18]]) as usize, 3);
        let padding = u16::from_be_bytes([frame[19], frame[20]]) as usize;
        assert!(padding < SHORT_PADDING_RANDOM_RANGE);
        assert_eq!(&frame[21..24], content);
        assert_eq!(frame.len(), 21 + 3 + padding);
        assert!(frame[24..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn long_padding_pads_small_content_up_to_at_least_900_bytes() {
        let content = vec![0xaa; 100];
        let frame = build_frame(None, COMMAND_PADDING_CONTINUE, &content, true).unwrap();
        assert_eq!(frame[0], COMMAND_PADDING_CONTINUE);
        let content_len = u16::from_be_bytes([frame[1], frame[2]]) as usize;
        let padding = u16::from_be_bytes([frame[3], frame[4]]) as usize;
        assert_eq!(content_len, 100);
        assert!((800..800 + LONG_PADDING_RANDOM_RANGE).contains(&padding));
        assert_eq!(frame.len(), 5 + 100 + padding);
    }

    #[test]
    fn unpadder_restores_continue_blocks_across_arbitrary_chunks() {
        let uuid = sample_uuid();
        let first = build_frame(Some(&uuid), COMMAND_PADDING_CONTINUE, b"hello ", true).unwrap();
        let second = build_frame(None, COMMAND_PADDING_CONTINUE, b"world", false).unwrap();
        let third = build_frame(None, COMMAND_PADDING_END, b"!", false).unwrap();
        let fourth = b"plain-after-end".to_vec();
        let mut stream = Vec::new();
        stream.extend_from_slice(&first);
        stream.extend_from_slice(&second);
        stream.extend_from_slice(&third);
        stream.extend_from_slice(&fourth);

        // 逐字节喂入，验证跨块状态
        let mut unpadder = Unpadder::new(uuid);
        let mut out = Vec::new();
        for byte in &stream {
            unpadder.feed(&[*byte], &mut out);
        }
        assert_eq!(out, b"hello world!plain-after-end");
        assert!(!unpadder.direct_copy);
        assert_eq!(unpadder.phase, Phase::Finished);
    }

    #[test]
    fn unpadder_sets_direct_copy_on_direct_command_and_passes_leftover() {
        let uuid = sample_uuid();
        let mut stream = Vec::new();
        stream.extend_from_slice(
            &build_frame(Some(&uuid), COMMAND_PADDING_CONTINUE, b"hs", true).unwrap(),
        );
        stream.extend_from_slice(
            &build_frame(None, COMMAND_PADDING_DIRECT, b"app", true).unwrap(),
        );
        stream.extend_from_slice(b"raw-tail");

        let mut unpadder = Unpadder::new(uuid);
        let mut out = Vec::new();
        unpadder.feed(&stream, &mut out);
        assert!(unpadder.direct_copy);
        assert_eq!(out, b"hsappraw-tail");
    }

    #[test]
    fn unpadder_passes_through_when_prefix_does_not_match_uuid() {
        let mut unpadder = Unpadder::new(sample_uuid());
        let mut out = Vec::new();
        let raw = b"HTTP/1.1 200 OK\r\n\r\nbody-without-vision-framing";
        unpadder.feed(raw, &mut out);
        assert_eq!(out, raw);
        assert!(!unpadder.direct_copy);
        assert_eq!(unpadder.phase, Phase::Finished);

        // 短于 21 字节的流在 EOF 时原样交付
        let mut unpadder = Unpadder::new(sample_uuid());
        let mut out = Vec::new();
        unpadder.feed(b"short", &mut out);
        assert!(out.is_empty());
        unpadder.on_eof(&mut out);
        assert_eq!(out, b"short");
    }

    #[test]
    fn unpadder_handles_zero_length_blocks_and_unknown_commands() {
        let uuid = sample_uuid();
        let mut stream = Vec::new();
        stream.extend_from_slice(&build_frame(Some(&uuid), COMMAND_PADDING_CONTINUE, &[], false).unwrap());
        stream.extend_from_slice(&build_frame(None, COMMAND_PADDING_CONTINUE, b"data", false).unwrap());
        // 未知命令 7 视为结束填充
        stream.extend_from_slice(&build_frame(None, 7, b"end", false).unwrap());
        stream.extend_from_slice(b"tail");
        let mut unpadder = Unpadder::new(uuid);
        let mut out = Vec::new();
        unpadder.feed(&stream, &mut out);
        assert_eq!(out, b"dataendtail");
        assert_eq!(unpadder.phase, Phase::Finished);
        assert!(!unpadder.direct_copy);
    }

    #[test]
    fn filter_detects_tls13_server_hello_and_enables_xtls() {
        let mut state = FilterState::new();
        // 构造一个最小 ServerHello 记录：record 头 + handshake 头 + version + random + sid + cipher + comp + 扩展
        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x02, 0x00, 0x00, 0x40]); // ServerHello, len 64
        hello.extend_from_slice(&[0x03, 0x03]); // legacy version
        hello.extend_from_slice(&[0u8; 32]); // random
        hello.push(32); // session id len
        hello.extend_from_slice(&[0xaa; 32]); // session id
        hello.extend_from_slice(&0x1301u16.to_be_bytes()); // cipher
        hello.push(0x00); // compression
        hello.extend_from_slice(&[0x00, 0x08]); // extensions len
        hello.extend_from_slice(&TLS13_SUPPORTED_VERSIONS); // supported_versions
        hello.extend_from_slice(&[0x00, 0x00]); // padding-ish
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello);
        assert!(record.len() >= 79, "record len {}", record.len());

        state.filter(&record);
        assert!(state.is_tls);
        assert!(state.is_tls12_or_above);
        assert!(state.enable_xtls);
        assert_eq!(state.number_of_packet_to_filter, 0);
        assert_eq!(state.cipher, 0x1301);
    }

    #[test]
    fn filter_recognizes_client_hello_and_ccm8_does_not_enable_xtls() {
        let mut state = FilterState::new();
        let mut client_hello = vec![0x16, 0x03, 0x01, 0x00, 0x10, 0x01];
        client_hello.extend_from_slice(&[0u8; 12]);
        state.filter(&client_hello);
        assert!(state.is_tls);
        assert!(!state.is_tls12_or_above);
        assert!(!state.enable_xtls);

        let mut state = FilterState::new();
        let mut hello = vec![0x02, 0x00, 0x00, 0x40, 0x03, 0x03];
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(32);
        hello.extend_from_slice(&[0xbb; 32]);
        hello.extend_from_slice(&TLS13_AES_128_CCM_8_SHA256.to_be_bytes());
        hello.push(0);
        hello.extend_from_slice(&[0x00, 0x08]);
        hello.extend_from_slice(&TLS13_SUPPORTED_VERSIONS);
        hello.extend_from_slice(&[0x00, 0x00]);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello);
        state.filter(&record);
        assert!(state.is_tls12_or_above);
        assert!(!state.enable_xtls);
        assert_eq!(state.number_of_packet_to_filter, 0);
    }

    #[test]
    fn filter_stops_after_packets_exhausted() {
        let mut state = FilterState::new();
        for _ in 0..PACKETS_TO_FILTER {
            state.filter(b"not tls at all");
        }
        assert_eq!(state.number_of_packet_to_filter, 0);
        assert!(!state.is_tls);
    }
}
