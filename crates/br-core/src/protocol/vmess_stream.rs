//! VMess 出站流：把明文按分块 AEAD 封装成 VMess 载荷帧。
//!
//! 帧格式为 `[u16 大端 密文长度][密文||标签]`，nonce 由会话 IV 的前 2 字节替换为
//! 大端计数器得到；空载荷块（长度等于标签长度）表示流结束。
//!
//! 响应头在首次读取时按需消费：服务端可能在收到请求头后立即回送响应头，也可能
//! 等到首个上行载荷之后才回送，因此不能在握手阶段同步读取。
//!
//! [`VmessUdpStream`] 在同一套分块 AEAD 之上提供 UDP 报文语义：
//! 每条报文恰好占用一个载荷块，收发都以报文为单位。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::future::poll_fn;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::protocol::vmess_crypto::chunk_nonce;

use super::vmess::{
    open_response_header_length, open_response_header_payload, parse_response_header, Algorithm,
    ResponseHeader, Session, TAG_LEN,
};

/// 单个载荷块的明文上限（对齐 Xray 的 8 KiB 缓冲）。
pub const MAX_CHUNK: usize = 8174;
/// 单次从底层流读取的最大字节数。
const READ_CHUNK: usize = 1024;
/// 读缓冲超过该阈值时整理一次，避免长期运行后无界增长。
const COMPACT_THRESHOLD: usize = 16 * 1024;

/// VMess 出站流：上行与下行都按分块 AEAD 封装。
pub struct VmessStream<S> {
    /// 底层字节流。
    inner: S,
    /// 会话密钥与算法。
    session: Session,
    /// 上行加密器。
    write_cipher: crate::protocol::vmess_crypto::Aead,
    /// 上行分块计数器。
    write_counter: u16,
    /// 下行解密器。
    read_cipher: crate::protocol::vmess_crypto::Aead,
    /// 下行分块计数器。
    read_counter: u16,
    /// 已加密、待发送的字节。
    out: Vec<u8>,
    /// `out` 中的发送位置。
    out_pos: usize,
    /// 本次写调用已接受的明文字节数（底层 Pending 时用于避免重复接受）。
    pending_plain: Option<usize>,
    /// 是否已发送结束块。
    sent_eof: bool,
    /// 底层读缓冲。
    read_buf: Vec<u8>,
    /// 读缓冲中的消费位置。
    read_pos: usize,
    /// 响应头载荷长度（已解开长度块时有效）。
    header_payload_len: Option<usize>,
    /// 响应头是否已解析完成。
    header_done: bool,
    /// 已解析的响应头。
    response_header: Option<ResponseHeader>,
    /// 已解密的明文缓冲。
    inbound: Vec<u8>,
    /// `inbound` 中的读取位置。
    cursor: usize,
}

impl<S> VmessStream<S> {
    /// 用既有会话包装底层字节流。
    pub fn new(inner: S, session: Session) -> Self {
        let write_cipher = session.write_cipher();
        let read_cipher = session.read_cipher();
        Self {
            inner,
            session,
            write_cipher,
            write_counter: 0,
            read_cipher,
            read_counter: 0,
            out: Vec::new(),
            out_pos: 0,
            pending_plain: None,
            sent_eof: false,
            read_buf: Vec::new(),
            read_pos: 0,
            header_payload_len: None,
            header_done: false,
            response_header: None,
            inbound: Vec::new(),
            cursor: 0,
        }
    }

    /// 已解析的响应头（尚未读取下行载荷时为 `None`）。
    pub fn response_header(&self) -> Option<ResponseHeader> {
        self.response_header
    }

    /// 把一段明文封装成载荷帧。
    fn seal_chunk(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = chunk_nonce(&self.session.request_iv, self.write_counter);
        self.write_counter = self.write_counter.checked_add(1).ok_or_else(|| {
            io::Error::other("vmess request chunk counter exhausted")
        })?;
        let sealed = self
            .write_cipher
            .seal(&nonce, &[], plaintext)
            .map_err(|_| io::Error::other("vmess request chunk encryption failed"))?;
        let mut frame = Vec::with_capacity(2 + sealed.len());
        frame.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
        frame.extend_from_slice(&sealed);
        Ok(frame)
    }

    /// 供测试使用：读取会话信息。
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// 供测试使用：当前使用的算法。
    pub fn algorithm(&self) -> Algorithm {
        self.session.algorithm
    }
}

impl<S: AsyncWrite + Unpin> VmessStream<S> {
    /// 把已封装好的帧写入底层流。
    fn poll_finish_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        while self.out_pos < self.out.len() {
            match AsyncWrite::poll_write(
                Pin::new(&mut self.inner),
                cx,
                &self.out[self.out_pos..],
            ) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.pending_plain = None;
                    self.out.clear();
                    self.out_pos = 0;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(0)) => {
                    self.pending_plain = None;
                    self.out.clear();
                    self.out_pos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess: underlying writer returned zero",
                    )));
                }
                Poll::Ready(Ok(count)) => self.out_pos += count,
            }
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(self.pending_plain.take().unwrap_or(0)))
    }

    /// 完整写出一个已封装的载荷帧（UDP 会话使用：一条报文恰好一帧）。
    ///
    /// 调用前 `out` 必须为空；帧在底层 Pending 时保留现场，下次继续写出。
    async fn write_frame(&mut self, frame: Vec<u8>) -> io::Result<()> {
        debug_assert!(
            self.out.is_empty() && self.out_pos == 0,
            "vmess: previous frame is not finished"
        );
        self.out = frame;
        self.out_pos = 0;
        poll_fn(|cx| {
            match self.poll_finish_frame(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(result) => Poll::Ready(result),
            }
        })
        .await
        .map(|_| ())
    }
}

impl<S: AsyncRead + Unpin> VmessStream<S> {
    /// 确保读缓冲里至少有 `need` 字节未消费。
    ///
    /// 返回 `false` 表示对端已关闭连接。
    fn poll_ensure(&mut self, need: usize, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        while self.buffered() < need {
            let start = self.read_buf.len();
            self.read_buf.resize(start + READ_CHUNK, 0);
            let (filled, result) = {
                let mut read_buf = ReadBuf::new(&mut self.read_buf[start..]);
                let result = Pin::new(&mut self.inner).poll_read(cx, &mut read_buf);
                (read_buf.filled().len(), result)
            };
            // 已经读到的字节要留在缓冲里，Pending 时下次继续用。
            self.read_buf.truncate(start + filled);
            match result {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            if filled == 0 {
                return Poll::Ready(Ok(false));
            }
        }
        Poll::Ready(Ok(true))
    }

    /// 读缓冲中尚未消费的字节数。
    fn buffered(&self) -> usize {
        self.read_buf.len() - self.read_pos
    }

    /// 复制读缓冲中的 `len` 字节（不消费）。
    fn peek(&self, len: usize) -> &[u8] {
        &self.read_buf[self.read_pos..self.read_pos + len]
    }

    /// 消费读缓冲中的 `len` 字节。
    fn consume(&mut self, len: usize) {
        self.read_pos += len;
        if self.read_pos == self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= COMPACT_THRESHOLD {
            self.read_buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }

    /// 读取并解析响应头。
    fn poll_read_response_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.header_payload_len.is_none() {
            match self.poll_ensure(2 + TAG_LEN, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(false)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vmess response header: connection closed before header",
                    )))
                }
                Poll::Ready(Ok(true)) => {}
            }
            let block = self.peek(2 + TAG_LEN).to_vec();
            let length = match open_response_header_length(&self.session, &block) {
                Ok(length) => length,
                Err(error) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        error.to_string(),
                    )))
                }
            };
            self.consume(2 + TAG_LEN);
            self.header_payload_len = Some(length);
        }
        let length = self.header_payload_len.unwrap_or(0);
        let total = length + TAG_LEN;
        match self.poll_ensure(total, cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(false)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "vmess response header: connection closed before payload",
                )))
            }
            Poll::Ready(Ok(true)) => {}
        }
        let block = self.peek(total).to_vec();
        self.consume(total);
        let payload = match open_response_header_payload(&self.session, &block) {
            Ok(payload) => payload,
            Err(error) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    error.to_string(),
                )))
            }
        };
        match parse_response_header(&payload, self.session.response_header) {
            Ok(header) => self.response_header = Some(header),
            Err(error) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    error.to_string(),
                )))
            }
        }
        self.header_done = true;
        Poll::Ready(Ok(()))
    }

    /// 读取下一个下行载荷块。
    ///
    /// 返回 `None` 表示流结束（收到空载荷块或对端关闭）。
    fn poll_read_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Vec<u8>>>> {
        self.poll_read_chunk_inner(cx, false)
    }

    /// 读取下一个下行载荷块的共享实现。
    ///
    /// `strict` 为 `true` 时（UDP 报文模式），对端在载荷块中间关闭连接会返回
    /// 错误而不是当作流结束——不能静默丢掉半条报文。
    fn poll_read_chunk_inner(
        &mut self,
        cx: &mut Context<'_>,
        strict: bool,
    ) -> Poll<io::Result<Option<Vec<u8>>>> {
        match self.poll_ensure(2, cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(false)) => return Poll::Ready(Ok(None)),
            Poll::Ready(Ok(true)) => {}
        }
        let length = usize::from(u16::from_be_bytes([self.peek(2)[0], self.peek(2)[1]]));
        self.consume(2);
        if length < TAG_LEN {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vmess response chunk is too short: {length} bytes"),
            )));
        }
        if length == TAG_LEN {
            // 空载荷块表示对端发送完毕。
            return Poll::Ready(Ok(None));
        }
        match self.poll_ensure(length, cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(false)) => {
                if strict {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vmess response chunk is truncated: connection closed mid-datagram",
                    )));
                }
                return Poll::Ready(Ok(None));
            }
            Poll::Ready(Ok(true)) => {}
        }
        let block = self.peek(length).to_vec();
        self.consume(length);
        let nonce = chunk_nonce(&self.session.response_iv, self.read_counter);
        self.read_counter = self.read_counter.checked_add(1).ok_or_else(|| {
            io::Error::other("vmess response chunk counter exhausted")
        })?;
        match self.read_cipher.open(&nonce, &[], &block) {
            Ok(plain) => Poll::Ready(Ok(Some(plain))),
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "vmess response chunk authentication failed",
            ))),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VmessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.cursor < this.inbound.len() {
                let remaining = this.inbound.len() - this.cursor;
                let take = remaining.min(buf.remaining());
                buf.put_slice(&this.inbound[this.cursor..this.cursor + take]);
                this.cursor += take;
                if this.cursor == this.inbound.len() {
                    this.inbound.clear();
                    this.cursor = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if !this.header_done {
                match this.poll_read_response_header(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {}
                }
            }
            match this.poll_read_chunk(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(Some(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    this.inbound = chunk;
                    this.cursor = 0;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VmessStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 上一帧还没写完：先把那一帧写完（调用方会带着同一个缓冲重试）。
        if this.pending_plain.is_some() || this.out_pos < this.out.len() {
            return this.poll_finish_frame(cx);
        }
        let take = data.len().min(MAX_CHUNK);
        let frame = match this.seal_chunk(&data[..take]) {
            Ok(frame) => frame,
            Err(error) => return Poll::Ready(Err(error)),
        };
        this.out = frame;
        this.out_pos = 0;
        this.pending_plain = Some(take);
        this.poll_finish_frame(cx)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_plain.is_some() || this.out_pos < this.out.len() {
            match this.poll_finish_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        AsyncWrite::poll_flush(Pin::new(&mut this.inner), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_plain.is_some() || this.out_pos < this.out.len() {
            match this.poll_finish_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        if !this.sent_eof {
            let frame = match this.seal_chunk(&[]) {
                Ok(frame) => frame,
                Err(error) => return Poll::Ready(Err(error)),
            };
            this.out = frame;
            this.out_pos = 0;
            this.sent_eof = true;
            match this.poll_finish_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        AsyncWrite::poll_shutdown(Pin::new(&mut this.inner), cx)
    }
}

/// VMess UDP 会话：一条 TCP 隧道承载发往单个目标的 UDP 报文。
///
/// 每条报文占用一个下行/上行载荷块（对齐上游 `buf.Copy` 把每条报文作为
/// 单个 buffer 写入 chunk writer 的语义），目标地址由请求头固定。
/// 空载荷块仍表示对端关闭，因此空报文无法表达，发送时会明确报错。
pub struct VmessUdpStream<S> {
    inner: VmessStream<S>,
}

impl<S> VmessUdpStream<S> {
    /// 用已握手的分块 AEAD 字节流构造 UDP 会话。
    pub fn new(inner: VmessStream<S>) -> Self {
        Self { inner }
    }

    /// 已解析的响应头（尚未读取下行载荷时为 `None`）。
    pub fn response_header(&self) -> Option<ResponseHeader> {
        self.inner.response_header
    }
}

impl<S: AsyncWrite + Unpin> VmessUdpStream<S> {
    /// 发送一条 UDP 报文（载荷长度不能超过 [`MAX_CHUNK`]）。
    ///
    /// 报文恰好占一个载荷块；超过 [`MAX_CHUNK`] 无法用单块表达（拆块会让
    /// 服务端把每半截当成独立报文），空报文会与服务端的结束块混淆，均报错。
    pub async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "vmess udp: empty datagram cannot be sent (an empty chunk marks end of stream)",
            ));
        }
        if payload.len() > MAX_CHUNK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "vmess udp: datagram too large: {} bytes (max {MAX_CHUNK})",
                    payload.len()
                ),
            ));
        }
        let frame = self.inner.seal_chunk(payload)?;
        self.inner.write_frame(frame).await
    }
}

impl<S: AsyncRead + Unpin> VmessUdpStream<S> {
    /// 接收一条 UDP 报文；对端关闭会话（空载荷块或连接关闭）时返回 `Ok(None)`。
    ///
    /// 响应头在首次调用时消费：服务端可能在收到请求头后立即回送响应头，
    /// 也可能等到首个下行载荷之后才回送，同步等待会死锁。
    pub async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        poll_fn(|cx| {
            if self.inner.header_done {
                return Poll::Ready(Ok(()));
            }
            self.inner.poll_read_response_header(cx)
        })
        .await?;
        poll_fn(|cx| self.inner.poll_read_chunk_inner(cx, true)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::vmess::Session;
    use crate::protocol::vmess_crypto::{chunk_nonce, kdf, kdf16, Aead};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const BODY_IV: [u8; 16] = [0x11; 16];
    const BODY_KEY: [u8; 16] = [0x22; 16];

    /// 把字节数组渲染成十六进制字符串。
    fn to_hex(data: &[u8]) -> String {
        data.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// 构造一个固定密钥的会话。
    fn session(response_header: u8) -> Session {
        Session::new(Algorithm::Aes128Gcm, BODY_KEY, BODY_IV, response_header)
    }

    #[test]
    fn chunk_frames_match_upstream_vectors() {
        let nonce = chunk_nonce(&BODY_IV, 0);
        let cipher = Aead::aes128_gcm(&BODY_KEY);
        let sealed = cipher.seal(&nonce, &[], b"hello vmess").unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
        frame.extend_from_slice(&sealed);
        assert_eq!(
            to_hex(&frame),
            "001b2b86f7dee2e2d7976c37f0812381c0223b60620dca33c7b3469e27"
        );

        // 空载荷块表示流结束。
        let nonce = chunk_nonce(&BODY_IV, 1);
        let sealed = cipher.seal(&nonce, &[], b"").unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
        frame.extend_from_slice(&sealed);
        assert_eq!(to_hex(&frame), "00107c6a6daa784fb2736f0bdd2cd6d119a4");
    }

    #[test]
    fn response_chunk_frame_matches_upstream_vector() {
        let session = session(0x55);
        let cipher = Aead::aes128_gcm(&session.response_key);
        let nonce = chunk_nonce(&session.response_iv, 0);
        let sealed = cipher.seal(&nonce, &[], b"hello response").unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
        frame.extend_from_slice(&sealed);
        assert_eq!(
            to_hex(&frame),
            "001e3a2081c3f634092c609449bcc44473d574e3f9a70e461d3af36accc0abfb"
        );
    }

    #[test]
    fn response_header_kdf_matches_upstream_vectors() {
        let session = session(0x55);
        assert_eq!(
            to_hex(&kdf16(
                &session.response_key,
                &[b"AEAD Resp Header Len Key".as_slice()]
            )),
            "afbae8db4c772a23489bf2e071f511db"
        );
        assert_eq!(
            to_hex(
                &kdf(&session.response_iv, &[b"AEAD Resp Header Len IV".as_slice()])[..12]
            ),
            "7ed17fe137bae18130cab191"
        );
        assert_eq!(
            to_hex(&kdf16(
                &session.response_key,
                &[b"AEAD Resp Header Key".as_slice()]
            )),
            "43ce3f6b4358479584bf18db6d15fc94"
        );
        assert_eq!(
            to_hex(&kdf(&session.response_iv, &[b"AEAD Resp Header IV".as_slice()])[..12]),
            "9fe7cfb5356f6b546e0adec8"
        );
    }

    #[test]
    fn chunk_nonce_replaces_the_counter_in_the_first_two_bytes() {
        assert_eq!(
            to_hex(&chunk_nonce(&BODY_IV, 0)),
            "000011111111111111111111"
        );
        assert_eq!(
            to_hex(&chunk_nonce(&BODY_IV, 1)),
            "000111111111111111111111"
        );
    }

    #[tokio::test]
    async fn stream_round_trips_payload_and_signals_eof() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let session = session(0x55);
        let server_session = session.clone();
        let server_task = tokio::spawn(async move {
            // 服务端：先回送响应头，再回送一个载荷块与结束块。
            let mut out = Vec::new();
            let length_key = kdf16(&server_session.response_key, &[b"AEAD Resp Header Len Key".as_slice()]);
            let length_nonce =
                kdf(&server_session.response_iv, &[b"AEAD Resp Header Len IV".as_slice()]);
            let payload_key = kdf16(&server_session.response_key, &[b"AEAD Resp Header Key".as_slice()]);
            let payload_nonce =
                kdf(&server_session.response_iv, &[b"AEAD Resp Header IV".as_slice()]);
            let length_cipher = Aead::aes128_gcm(&length_key);
            let payload_cipher = Aead::aes128_gcm(&payload_key);
            let mut length_nonce_bytes = [0u8; 12];
            length_nonce_bytes.copy_from_slice(&length_nonce[..12]);
            let mut payload_nonce_bytes = [0u8; 12];
            payload_nonce_bytes.copy_from_slice(&payload_nonce[..12]);
            let length_block = length_cipher
                .seal(&length_nonce_bytes, &[], &4u16.to_be_bytes())
                .unwrap();
            let payload_block = payload_cipher
                .seal(
                    &payload_nonce_bytes,
                    &[],
                    &[server_session.response_header, 0, 0, 0],
                )
                .unwrap();
            out.extend_from_slice(&length_block);
            out.extend_from_slice(&payload_block);

            let cipher = Aead::aes128_gcm(&server_session.response_key);
            let nonce = chunk_nonce(&server_session.response_iv, 0);
            let sealed = cipher.seal(&nonce, &[], b"pong").unwrap();
            out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
            out.extend_from_slice(&sealed);
            let nonce = chunk_nonce(&server_session.response_iv, 1);
            let sealed = cipher.seal(&nonce, &[], b"").unwrap();
            out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
            out.extend_from_slice(&sealed);
            server.write_all(&out).await.unwrap();
            server.flush().await.unwrap();

            // 读取客户端的上行载荷。
            let mut header = Vec::new();
            let mut chunk = [0u8; 2];
            tokio::io::AsyncReadExt::read_exact(&mut server, &mut chunk)
                .await
                .unwrap();
            let length = usize::from(u16::from_be_bytes([chunk[0], chunk[1]]));
            let mut block = vec![0u8; length];
            tokio::io::AsyncReadExt::read_exact(&mut server, &mut block)
                .await
                .unwrap();
            let cipher = Aead::aes128_gcm(&server_session.request_key);
            let nonce = chunk_nonce(&server_session.request_iv, 0);
            header.extend_from_slice(&cipher.open(&nonce, &[], &block).unwrap());
            // 结束块。
            tokio::io::AsyncReadExt::read_exact(&mut server, &mut chunk)
                .await
                .unwrap();
            let length = usize::from(u16::from_be_bytes([chunk[0], chunk[1]]));
            let mut block = vec![0u8; length];
            tokio::io::AsyncReadExt::read_exact(&mut server, &mut block)
                .await
                .unwrap();
            header
        });

        let mut stream = VmessStream::new(client, session);
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut received = [0u8; 4];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"pong");
        // 结束块之后读取应返回 0 字节。
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());
        assert_eq!(stream.response_header().unwrap().option, 0);
        stream.shutdown().await.unwrap();
        let _ = server_task.await.unwrap();
    }

    #[tokio::test]
    async fn stream_rejects_mismatched_response_header() {
        let (client, mut server) = tokio::io::duplex(4096);
        let session = session(0x55);
        let server_task = tokio::spawn(async move {
            // 回送一个响应头字节不匹配的响应头。
            let response_key = sha256_of(&BODY_KEY);
            let response_iv = sha256_of(&BODY_IV);
            let length_key = kdf16(&response_key, &[b"AEAD Resp Header Len Key".as_slice()]);
            let length_nonce = kdf(&response_iv, &[b"AEAD Resp Header Len IV".as_slice()]);
            let payload_key = kdf16(&response_key, &[b"AEAD Resp Header Key".as_slice()]);
            let payload_nonce = kdf(&response_iv, &[b"AEAD Resp Header IV".as_slice()]);
            let length_cipher = Aead::aes128_gcm(&length_key);
            let payload_cipher = Aead::aes128_gcm(&payload_key);
            let mut length_nonce_bytes = [0u8; 12];
            length_nonce_bytes.copy_from_slice(&length_nonce[..12]);
            let mut payload_nonce_bytes = [0u8; 12];
            payload_nonce_bytes.copy_from_slice(&payload_nonce[..12]);
            let mut out = length_cipher
                .seal(&length_nonce_bytes, &[], &4u16.to_be_bytes())
                .unwrap();
            out.extend_from_slice(
                &payload_cipher
                    .seal(&payload_nonce_bytes, &[], &[0x77, 0, 0, 0])
                    .unwrap(),
            );
            server.write_all(&out).await.unwrap();
            server.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        });

        let mut stream = VmessStream::new(client, session);
        let mut buf = [0u8; 1];
        let error = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_stream_carries_one_datagram_per_chunk() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let session = session(0x55);
        let server_session = session.clone();
        let server_task = tokio::spawn(async move {
            // 读取客户端的两条上行报文（每条恰好一个载荷块）。
            let cipher = Aead::aes128_gcm(&server_session.request_key);
            let mut datagrams = Vec::new();
            for counter in 0..2u16 {
                let mut chunk = [0u8; 2];
                tokio::io::AsyncReadExt::read_exact(&mut server, &mut chunk)
                    .await
                    .unwrap();
                let length = usize::from(u16::from_be_bytes([chunk[0], chunk[1]]));
                let mut block = vec![0u8; length];
                tokio::io::AsyncReadExt::read_exact(&mut server, &mut block)
                    .await
                    .unwrap();
                let nonce = chunk_nonce(&server_session.request_iv, counter);
                datagrams.push(cipher.open(&nonce, &[], &block).unwrap());
            }
            assert_eq!(datagrams[0], b"query one".to_vec());
            assert_eq!(datagrams[1], b"query two".to_vec());

            // 服务端：先回响应头，再逐块回两条报文，最后用空载荷块表示会话结束。
            let mut out = Vec::new();
            let length_key =
                kdf16(&server_session.response_key, &[b"AEAD Resp Header Len Key".as_slice()]);
            let length_nonce =
                kdf(&server_session.response_iv, &[b"AEAD Resp Header Len IV".as_slice()]);
            let payload_key =
                kdf16(&server_session.response_key, &[b"AEAD Resp Header Key".as_slice()]);
            let payload_nonce =
                kdf(&server_session.response_iv, &[b"AEAD Resp Header IV".as_slice()]);
            let length_cipher = Aead::aes128_gcm(&length_key);
            let payload_cipher = Aead::aes128_gcm(&payload_key);
            let mut length_nonce_bytes = [0u8; 12];
            length_nonce_bytes.copy_from_slice(&length_nonce[..12]);
            let mut payload_nonce_bytes = [0u8; 12];
            payload_nonce_bytes.copy_from_slice(&payload_nonce[..12]);
            out.extend_from_slice(
                &length_cipher
                    .seal(&length_nonce_bytes, &[], &4u16.to_be_bytes())
                    .unwrap(),
            );
            out.extend_from_slice(
                &payload_cipher
                    .seal(
                        &payload_nonce_bytes,
                        &[],
                        &[server_session.response_header, 0, 0, 0],
                    )
                    .unwrap(),
            );
            let cipher = Aead::aes128_gcm(&server_session.response_key);
            for (counter, payload) in
                [b"answer one".to_vec(), b"answer two".to_vec()].into_iter().enumerate()
            {
                let nonce = chunk_nonce(&server_session.response_iv, counter as u16);
                let sealed = cipher.seal(&nonce, &[], &payload).unwrap();
                out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
                out.extend_from_slice(&sealed);
            }
            let nonce = chunk_nonce(&server_session.response_iv, 2);
            let sealed = cipher.seal(&nonce, &[], b"").unwrap();
            out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
            out.extend_from_slice(&sealed);
            server.write_all(&out).await.unwrap();
            server.flush().await.unwrap();
        });

        let mut udp = VmessUdpStream::new(VmessStream::new(client, session));
        udp.send(b"query one").await.unwrap();
        udp.send(b"query two").await.unwrap();
        assert_eq!(udp.recv().await.unwrap().unwrap(), b"answer one");
        assert_eq!(udp.recv().await.unwrap().unwrap(), b"answer two");
        // 空载荷块 = 对端关闭会话。
        assert_eq!(udp.recv().await.unwrap(), None);
        assert_eq!(udp.response_header().unwrap().option, 0);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_stream_rejects_empty_and_oversized_datagrams() {
        let (client, _server) = tokio::io::duplex(64 * 1024);
        let mut udp = VmessUdpStream::new(VmessStream::new(client, session(0x55)));
        let error = udp.send(b"").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let oversized = vec![0u8; MAX_CHUNK + 1];
        let error = udp.send(&oversized).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        // 恰好 MAX_CHUNK 的报文可以作为一个载荷块发送。
        let max_datagram = vec![0x42u8; MAX_CHUNK];
        udp.send(&max_datagram).await.unwrap();
    }

    #[tokio::test]
    async fn udp_stream_errors_when_connection_closes_mid_chunk() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let server_session = session(0x55);
        let server_task = tokio::spawn(async move {
            let mut out = Vec::new();
            let length_key =
                kdf16(&server_session.response_key, &[b"AEAD Resp Header Len Key".as_slice()]);
            let length_nonce =
                kdf(&server_session.response_iv, &[b"AEAD Resp Header Len IV".as_slice()]);
            let payload_key =
                kdf16(&server_session.response_key, &[b"AEAD Resp Header Key".as_slice()]);
            let payload_nonce =
                kdf(&server_session.response_iv, &[b"AEAD Resp Header IV".as_slice()]);
            let mut length_nonce_bytes = [0u8; 12];
            length_nonce_bytes.copy_from_slice(&length_nonce[..12]);
            let mut payload_nonce_bytes = [0u8; 12];
            payload_nonce_bytes.copy_from_slice(&payload_nonce[..12]);
            out.extend_from_slice(
                &Aead::aes128_gcm(&length_key)
                    .seal(&length_nonce_bytes, &[], &4u16.to_be_bytes())
                    .unwrap(),
            );
            out.extend_from_slice(
                &Aead::aes128_gcm(&payload_key)
                    .seal(&payload_nonce_bytes, &[], &[server_session.response_header, 0, 0, 0])
                    .unwrap(),
            );
            // 长度前缀声称 40 字节载荷块，但只写出 8 字节就断开连接。
            out.extend_from_slice(&40u16.to_be_bytes());
            out.extend_from_slice(&[0u8; 8]);
            server.write_all(&out).await.unwrap();
            server.flush().await.unwrap();
            drop(server);
        });

        let mut udp = VmessUdpStream::new(VmessStream::new(client, session(0x55)));
        let error = udp.recv().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        server_task.await.unwrap();
    }

    /// SHA-256 摘要（测试里用于派生响应密钥）。
    fn sha256_of(data: &[u8]) -> [u8; 32] {
        crate::protocol::vmess_crypto::sha256(data)
    }
}
