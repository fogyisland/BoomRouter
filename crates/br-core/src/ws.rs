//! 最小 WebSocket 客户端传输（RFC 6455）。
//!
//! 只实现代理场景需要的能力：
//!
//! - HTTP/1.1 Upgrade 握手，校验 `101`、`Upgrade`、`Connection`、`Sec-WebSocket-Accept`
//! - 二进制帧流式读写（客户端发出的帧必须掩码，服务端发来的帧必须不掩码）
//! - 处理 Ping / Pong / Close，忽略分片边界（连续帧按字节流交付）
//!
//! 不支持扩展协商（permessage-deflate 等），也不接受文本帧。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::error::{Error, Result};
use crate::tls::wire::ct_eq;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xa;

/// 单帧载荷上限（超过直接按协议错误断开，防止被超大帧拖住）。
const MAX_FRAME_PAYLOAD: usize = 16 * 1024 * 1024;
/// 客户端单次写出的帧载荷上限。
const WRITE_CHUNK: usize = 32 * 1024;
/// 握手响应头读取上限。
const MAX_HANDSHAKE_RESPONSE: usize = 16 * 1024;
/// 每次从底层读取的块大小。
const READ_CHUNK: usize = 16 * 1024;

/// WebSocket 握手参数。
#[derive(Debug, Clone)]
pub struct WsConfig {
    /// `Host` 请求头（通常为 `host` 或 `host:port`）
    pub host: String,
    /// 请求路径，必须以 `/` 开头，可带查询串
    pub path: String,
    /// 额外请求头（例如 CDN 需要的自定义头）
    pub extra_headers: Vec<(String, String)>,
}

impl WsConfig {
    pub fn new(host: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            path: path.into(),
            extra_headers: Vec::new(),
        }
    }

    fn validate(&self) -> Result<()> {
        if self.host.is_empty() || self.host.len() > 255 {
            return Err(Error::config("websocket host length out of range"));
        }
        if self.path.is_empty() || !self.path.starts_with('/') {
            return Err(Error::config("websocket path must start with '/'"));
        }
        if self.path.len() > 4096 {
            return Err(Error::config("websocket path too long"));
        }
        if self.host.bytes().any(is_header_unsafe) || self.path.bytes().any(is_header_unsafe) {
            return Err(Error::config("websocket host/path contains control characters"));
        }
        for (name, value) in &self.extra_headers {
            if name.is_empty()
                || name.bytes().any(|b| is_header_unsafe(b) || b == b':' || b == b' ')
                || value.bytes().any(is_header_unsafe)
            {
                return Err(Error::config(format!(
                    "invalid websocket extra header {name:?}"
                )));
            }
        }
        Ok(())
    }
}

fn is_header_unsafe(byte: u8) -> bool {
    byte == b'\r' || byte == b'\n' || byte == 0
}

/// 生成 `Sec-WebSocket-Key` 并计算对应的 `Sec-WebSocket-Accept`。
fn make_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID);
    let digest = hasher.finalize();
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// 在底层流上完成 WebSocket 握手，返回帧流。
pub async fn connect<S>(mut io: S, config: &WsConfig) -> Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    config.validate()?;
    let rng = SystemRandom::new();
    let mut key_bytes = [0u8; 16];
    rng.fill(&mut key_bytes)
        .map_err(|_| Error::internal("system random generator failed"))?;
    let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let expected_accept = make_accept(&key);

    let mut request = String::with_capacity(256);
    request.push_str("GET ");
    request.push_str(&config.path);
    request.push_str(" HTTP/1.1\r\nHost: ");
    request.push_str(&config.host);
    request.push_str("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    request.push_str(&key);
    request.push_str("\r\nSec-WebSocket-Version: 13\r\n");
    for (name, value) in &config.extra_headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    io.write_all(request.as_bytes())
        .await
        .map_err(|e| Error::Io(e).context("websocket handshake write"))?;
    io.flush()
        .await
        .map_err(|e| Error::Io(e).context("websocket handshake flush"))?;

    // 读到 \r\n\r\n 为止，多读到的字节属于后续帧，留给帧解析器
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() >= MAX_HANDSHAKE_RESPONSE {
            return Err(Error::protocol(
                "websocket handshake response header too large",
            ));
        }
        let read = io
            .read(&mut chunk)
            .await
            .map_err(|e| Error::Io(e).context("websocket handshake read"))?;
        if read == 0 {
            return Err(Error::protocol(
                "websocket handshake: connection closed before response header",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };

    let leftover = buffer.split_off(header_end);
    let head = &buffer[..header_end - 4];
    let head = std::str::from_utf8(head)
        .map_err(|_| Error::protocol("websocket handshake response is not valid UTF-8"))?;
    validate_response(head, &expected_accept)?;

    Ok(WsStream {
        io,
        raw: leftover,
        raw_pos: 0,
        in_payload: false,
        payload_remaining: 0,
        eof: false,
        close_sent: false,
        out: Vec::new(),
        out_pos: 0,
        write_pending: None,
    })
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

fn validate_response(head: &str, expected_accept: &str) -> Result<()> {
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .ok_or_else(|| Error::protocol("websocket handshake: empty response"))?;
    let mut status_parts = status.split_whitespace();
    let version = status_parts.next().unwrap_or("");
    let code = status_parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") || code != "101" {
        return Err(Error::protocol(format!(
            "websocket handshake rejected: {status}"
        )));
    }
    let mut has_upgrade = false;
    let mut has_connection_upgrade = false;
    let mut accept: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Error::protocol("websocket handshake: malformed header line"))?;
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            has_upgrade = value.eq_ignore_ascii_case("websocket");
        } else if name.eq_ignore_ascii_case("connection") {
            has_connection_upgrade = value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            accept = Some(value.to_string());
        }
    }
    if !has_upgrade {
        return Err(Error::protocol(
            "websocket handshake: missing Upgrade: websocket",
        ));
    }
    if !has_connection_upgrade {
        return Err(Error::protocol(
            "websocket handshake: missing Connection: Upgrade",
        ));
    }
    match accept {
        Some(value) if ct_eq(value.as_bytes(), expected_accept.as_bytes()) => Ok(()),
        Some(_) => Err(Error::protocol(
            "websocket handshake: Sec-WebSocket-Accept mismatch",
        )),
        None => Err(Error::protocol(
            "websocket handshake: missing Sec-WebSocket-Accept",
        )),
    }
}

/// 服务端发来的帧头。
struct FrameHeader {
    fin: bool,
    opcode: u8,
    payload_len: usize,
    header_len: usize,
}

enum HeaderParse {
    NeedMore,
    Ready(FrameHeader),
}

fn parse_frame_header(data: &[u8]) -> Result<HeaderParse> {
    if data.len() < 2 {
        return Ok(HeaderParse::NeedMore);
    }
    let first = data[0];
    let second = data[1];
    if first & 0x70 != 0 {
        return Err(Error::protocol("websocket frame: reserved bits set"));
    }
    if second & 0x80 != 0 {
        return Err(Error::protocol("websocket frame: server frame must not be masked"));
    }
    let fin = first & 0x80 != 0;
    let opcode = first & 0x0f;
    let length_code = (second & 0x7f) as usize;
    let (payload_len, header_len) = match length_code {
        126 => {
            if data.len() < 4 {
                return Ok(HeaderParse::NeedMore);
            }
            (
                usize::from(u16::from_be_bytes([data[2], data[3]])),
                4usize,
            )
        }
        127 => {
            if data.len() < 10 {
                return Ok(HeaderParse::NeedMore);
            }
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&data[2..10]);
            let length = u64::from_be_bytes(bytes);
            let length = usize::try_from(length)
                .map_err(|_| Error::protocol("websocket frame: payload length overflow"))?;
            (length, 10usize)
        }
        other => (other, 2usize),
    };
    if payload_len > MAX_FRAME_PAYLOAD {
        return Err(Error::protocol(format!(
            "websocket frame payload too large: {payload_len}"
        )));
    }
    if opcode >= 0x8 {
        // 控制帧：不能分片，载荷不超过 125 字节
        if !fin || payload_len > 125 {
            return Err(Error::protocol("websocket frame: invalid control frame"));
        }
    }
    Ok(HeaderParse::Ready(FrameHeader {
        fin,
        opcode,
        payload_len,
        header_len,
    }))
}

/// 生成一帧客户端发出的掩码帧并追加到 `out`。
fn append_client_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8]) -> Result<()> {
    let rng = SystemRandom::new();
    let mut mask = [0u8; 4];
    rng.fill(&mut mask)
        .map_err(|_| Error::internal("system random generator failed"))?;

    out.push(0x80 | (opcode & 0x0f));
    let length = payload.len();
    if length < 126 {
        out.push(0x80 | length as u8);
    } else if length <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(length as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(length as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    let start = out.len();
    out.extend_from_slice(payload);
    for (index, byte) in out[start..].iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    Ok(())
}

/// WebSocket 帧流，实现 `AsyncRead` / `AsyncWrite`。
pub struct WsStream<S> {
    io: S,
    raw: Vec<u8>,
    raw_pos: usize,
    in_payload: bool,
    payload_remaining: usize,
    eof: bool,
    close_sent: bool,
    out: Vec<u8>,
    out_pos: usize,
    write_pending: Option<usize>,
}

impl<S> WsStream<S> {
    pub fn get_ref(&self) -> &S {
        &self.io
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }

    fn compact_raw(&mut self) {
        if self.raw_pos == self.raw.len() {
            self.raw.clear();
            self.raw_pos = 0;
        } else if self.raw_pos > READ_CHUNK * 2 {
            self.raw.drain(..self.raw_pos);
            self.raw_pos = 0;
        }
    }
}

fn io_error(error: Error) -> io::Error {
    match error {
        Error::Io(e) => e,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}

impl<S: AsyncRead + Unpin> WsStream<S> {
    /// 保证 `raw` 里至少多读一块数据。对端正常关闭返回 `false`。
    fn poll_fill_raw(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let current = self.raw.len();
        self.raw.resize(current + READ_CHUNK, 0);
        let mut buf = ReadBuf::new(&mut self.raw[current..]);
        let result = Pin::new(&mut self.io).poll_read(cx, &mut buf);
        let filled = buf.filled().len();
        self.raw.truncate(current + filled);
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(filled > 0)),
        }
    }
}

impl<S: AsyncWrite + Unpin> WsStream<S> {
    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "websocket: underlying writer returned zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
            }
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.out_pos < this.out.len() {
                match this.poll_flush_out(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
            }
            if this.eof || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }

            if this.in_payload {
                let available = this.raw.len() - this.raw_pos;
                if available > 0 {
                    let take = buf.remaining().min(available).min(this.payload_remaining);
                    buf.put_slice(&this.raw[this.raw_pos..this.raw_pos + take]);
                    this.raw_pos += take;
                    this.payload_remaining -= take;
                    if this.payload_remaining == 0 {
                        this.in_payload = false;
                    }
                    this.compact_raw();
                    return Poll::Ready(Ok(()));
                }
                match this.poll_fill_raw(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(true)) => continue,
                    Poll::Ready(Ok(false)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "websocket: connection closed in the middle of a frame",
                        )))
                    }
                }
            }

            // 解析下一帧头
            let parsed = match parse_frame_header(&this.raw[this.raw_pos..]) {
                Ok(parsed) => parsed,
                Err(e) => return Poll::Ready(Err(io_error(e))),
            };
            let header = match parsed {
                HeaderParse::NeedMore => match this.poll_fill_raw(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(true)) => continue,
                    Poll::Ready(Ok(false)) => {
                        if this.raw.len() == this.raw_pos {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "websocket: connection closed in the middle of a frame header",
                        )));
                    }
                },
                HeaderParse::Ready(header) => header,
            };

            if header.opcode >= 0x8 {
                // 控制帧：等载荷完整到达后一次性处理
                let total = header.header_len + header.payload_len;
                if this.raw.len() - this.raw_pos < total {
                    match this.poll_fill_raw(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(true)) => continue,
                        Poll::Ready(Ok(false)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "websocket: connection closed in the middle of a control frame",
                            )))
                        }
                    }
                }
                let payload =
                    this.raw[this.raw_pos + header.header_len..this.raw_pos + total].to_vec();
                this.raw_pos += total;
                this.compact_raw();
                match header.opcode {
                    OPCODE_PING => {
                        if let Err(e) = append_client_frame(&mut this.out, OPCODE_PONG, &payload) {
                            return Poll::Ready(Err(io_error(e)));
                        }
                        continue;
                    }
                    OPCODE_PONG => continue,
                    OPCODE_CLOSE => {
                        this.eof = true;
                        if !this.close_sent {
                            this.close_sent = true;
                            let reply: &[u8] = if payload.len() >= 2 { &payload[..2] } else { &[0x03, 0xe8] };
                            if let Err(e) = append_client_frame(&mut this.out, OPCODE_CLOSE, reply) {
                                return Poll::Ready(Err(io_error(e)));
                            }
                            if let Poll::Ready(Err(e)) = this.poll_flush_out(cx) {
                                return Poll::Ready(Err(e));
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }
                    other => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("websocket: unexpected control opcode {other:#x}"),
                        )))
                    }
                }
            }

            // 数据帧
            this.raw_pos += header.header_len;
            match header.opcode {
                OPCODE_BINARY | OPCODE_CONTINUATION => {}
                OPCODE_TEXT => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "websocket: text frames are not supported",
                    )))
                }
                other => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("websocket: unexpected data opcode {other:#x}"),
                    )))
                }
            }
            let _ = header.fin;
            if header.payload_len == 0 {
                continue;
            }
            this.in_payload = true;
            this.payload_remaining = header.payload_len;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pending.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(WRITE_CHUNK);
            if let Err(e) = append_client_frame(&mut this.out, OPCODE_BINARY, &buf[..take]) {
                return Poll::Ready(Err(io_error(e)));
            }
            this.write_pending = Some(take);
        }
        match this.poll_flush_out(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                this.write_pending = None;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(())) => {
                let written = this.write_pending.take().unwrap_or(0);
                Poll::Ready(Ok(written))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        // 上一帧已完整写出：清掉待确认计数，避免下一次 poll_write 误报旧长度。
        this.write_pending = None;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_sent {
            this.close_sent = true;
            if let Err(e) = append_client_frame(&mut this.out, OPCODE_CLOSE, &[0x03, 0xe8]) {
                return Poll::Ready(Err(io_error(e)));
            }
        }
        match this.poll_flush_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        this.write_pending = None;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// 读出一条客户端帧（必须是掩码帧），返回 `(opcode, payload)`。
    async fn read_client_frame<S: AsyncRead + Unpin>(io: &mut S) -> (u8, Vec<u8>) {
        let mut head = [0u8; 2];
        io.read_exact(&mut head).await.unwrap();
        let opcode = head[0] & 0x0f;
        assert_ne!(head[1] & 0x80, 0, "client frame must be masked");
        let length = match head[1] & 0x7f {
            126 => {
                let mut ext = [0u8; 2];
                io.read_exact(&mut ext).await.unwrap();
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                io.read_exact(&mut ext).await.unwrap();
                u64::from_be_bytes(ext) as usize
            }
            other => usize::from(other),
        };
        let mut mask = [0u8; 4];
        io.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0u8; length];
        io.read_exact(&mut payload).await.unwrap();
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
        (opcode, payload)
    }

    /// 组装一帧服务端帧（不掩码）。
    fn server_frame(opcode: u8, payload: &[u8], fin: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(if fin { 0x80 } else { 0x00 } | opcode);
        if payload.len() < 126 {
            out.push(payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    async fn read_handshake_request<S: AsyncRead + Unpin>(io: &mut S) -> String {
        let mut buffer = Vec::new();
        let mut byte = [0u8; 1];
        while !buffer.ends_with(b"\r\n\r\n") {
            io.read_exact(&mut byte).await.unwrap();
            buffer.push(byte[0]);
        }
        String::from_utf8(buffer).unwrap()
    }

    fn extract_key(request: &str) -> String {
        request
            .lines()
            .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap()
            .trim()
            .to_string()
    }

    #[tokio::test]
    async fn handshake_and_echo_round_trip() {
        let (client_io, mut server_io) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let request = read_handshake_request(&mut server_io).await;
            assert!(request.starts_with("GET /ws HTTP/1.1\r\n"));
            assert!(request.contains("Host: example.com\r\n"));
            assert!(request.contains("Upgrade: websocket\r\n"));
            assert!(request.contains("Connection: Upgrade\r\n"));
            assert!(request.contains("Sec-WebSocket-Version: 13\r\n"));
            assert!(request.contains("X-Custom: yes\r\n"));
            let key = extract_key(&request);
            let accept = make_accept(&key);
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            server_io.write_all(response.as_bytes()).await.unwrap();
            let (opcode, payload) = read_client_frame(&mut server_io).await;
            assert_eq!(opcode, OPCODE_BINARY);
            assert_eq!(payload, b"hello world");
            // 服务端回一个分两片发送的消息
            let mut frame = server_frame(OPCODE_BINARY, b"hello ", false);
            frame.extend_from_slice(&server_frame(OPCODE_CONTINUATION, b"back", true));
            server_io.write_all(&frame).await.unwrap();
            let (opcode, payload) = read_client_frame(&mut server_io).await;
            assert_eq!(opcode, OPCODE_CLOSE);
            assert_eq!(payload, vec![0x03, 0xe8]);
        });

        let mut config = WsConfig::new("example.com", "/ws");
        config
            .extra_headers
            .push(("X-Custom".to_string(), "yes".to_string()));
        let mut stream = connect(client_io, &config).await.unwrap();
        stream.write_all(b"hello world").await.unwrap();
        stream.flush().await.unwrap();
        let mut received = vec![0u8; 10];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, b"hello back");
        stream.shutdown().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_rejects_non_101_and_bad_accept() {
        let (client_io, mut server_io) = duplex(4096);
        let server = tokio::spawn(async move {
            let _ = read_handshake_request(&mut server_io).await;
            server_io
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let config = WsConfig::new("example.com", "/ws");
        let error = match connect(client_io, &config).await {
            Ok(_) => panic!("expected handshake failure"),
            Err(error) => error,
        };
        assert!(matches!(error, Error::Protocol(_)));
        server.await.unwrap();

        let (client_io, mut server_io) = duplex(4096);
        let server = tokio::spawn(async move {
            let _ = read_handshake_request(&mut server_io).await;
            server_io
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let error = match connect(client_io, &config).await {
            Ok(_) => panic!("expected accept mismatch"),
            Err(error) => error,
        };
        assert!(matches!(error, Error::Protocol(_)));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn answers_ping_and_treats_close_as_eof() {
        let (client_io, mut server_io) = duplex(4096);
        let server = tokio::spawn(async move {
            let request = read_handshake_request(&mut server_io).await;
            let accept = make_accept(&extract_key(&request));
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            server_io.write_all(response.as_bytes()).await.unwrap();
            let mut frame = server_frame(OPCODE_PING, b"ping", true);
            frame.extend_from_slice(&server_frame(OPCODE_BINARY, b"data", true));
            frame.extend_from_slice(&server_frame(OPCODE_CLOSE, &[0x03, 0xe8], true));
            server_io.write_all(&frame).await.unwrap();
            let (opcode, payload) = read_client_frame(&mut server_io).await;
            assert_eq!(opcode, OPCODE_PONG);
            assert_eq!(payload, b"ping");
            let (opcode, _) = read_client_frame(&mut server_io).await;
            assert_eq!(opcode, OPCODE_CLOSE);
        });

        let config = WsConfig::new("example.com", "/ws");
        let mut stream = connect(client_io, &config).await.unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"data");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_masked_server_frame() {
        let (client_io, mut server_io) = duplex(4096);
        let server = tokio::spawn(async move {
            let request = read_handshake_request(&mut server_io).await;
            let accept = make_accept(&extract_key(&request));
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            server_io.write_all(response.as_bytes()).await.unwrap();
            // 0x82 0x81：带掩码位的二进制帧
            server_io
                .write_all(&[0x82, 0x81, 0, 0, 0, 0, b'x'])
                .await
                .unwrap();
        });
        let config = WsConfig::new("example.com", "/ws");
        let mut stream = connect(client_io, &config).await.unwrap();
        let mut data = [0u8; 8];
        let error = stream.read(&mut data).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[test]
    fn config_validation_rejects_header_injection() {
        assert!(WsConfig::new("example.com", "ws").validate().is_err());
        assert!(WsConfig::new("bad\r\nhost", "/ws").validate().is_err());
        let mut config = WsConfig::new("example.com", "/ws");
        config
            .extra_headers
            .push(("Bad Name".to_string(), "v".to_string()));
        assert!(config.validate().is_err());
    }
}
