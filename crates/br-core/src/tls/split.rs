//! 已完成握手的 TLS 连接的读半部与写半部。
//!
//! Vision（XTLS）在 direct copy 模式下需要把上行、下行分别切到裸 TCP：
//! 两个方向切换时机不同（各自收到/发出 Direct 指令时），所以必须能独立拆分。
//!
//! 拆分后：
//!
//! - [`TlsReadHalf`] 负责读记录、解密、处理告警与后握手消息（NewSessionTicket），
//!   调用 [`TlsReadHalf::into_raw`] 切到 [`RawRead`]（先吐出已解密残留与已缓冲裸字节）
//! - [`TlsWriteHalf`] 负责分片加密与写出，调用 [`TlsWriteHalf::into_raw`] 切到
//!   [`RawWrite`]（先把尚未写完的 TLS 密文刷完，再写裸字节）

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ring::aead;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::hello::{self, HS_KEY_UPDATE, HS_NEW_SESSION_TICKET};
use super::{
    alert_error, io_error, CipherState, Suite, CT_ALERT, CT_APPLICATION_DATA,
    CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, MAX_CIPHERTEXT, MAX_PLAINTEXT, RECORD_HEADER_LEN,
    READ_CHUNK,
};
use crate::error::{Error, Result};

/// TLS 连接的读半部。
pub struct TlsReadHalf<S> {
    io: S,
    raw: Vec<u8>,
    raw_pos: usize,
    plain: Vec<u8>,
    plain_pos: usize,
    read_cipher: CipherState,
    suite: Suite,
    eof: bool,
}

impl<S> TlsReadHalf<S> {
    pub(super) fn new(
        io: S,
        raw: Vec<u8>,
        raw_pos: usize,
        plain: Vec<u8>,
        plain_pos: usize,
        read_cipher: CipherState,
        suite: Suite,
    ) -> Self {
        Self {
            io,
            raw,
            raw_pos,
            plain,
            plain_pos,
            read_cipher,
            suite,
            eof: false,
        }
    }

    /// 拆掉 TLS 读层：返回裸读半部，附带尚未交付的明文字节与已缓冲的裸字节。
    pub fn into_raw(self) -> RawRead<S> {
        let mut pending =
            Vec::with_capacity((self.plain.len() - self.plain_pos) + (self.raw.len() - self.raw_pos));
        pending.extend_from_slice(&self.plain[self.plain_pos..]);
        pending.extend_from_slice(&self.raw[self.raw_pos..]);
        RawRead {
            io: self.io,
            pending,
            pending_pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> TlsReadHalf<S> {
    fn poll_fill_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<usize>>> {
        loop {
            if let Some(total) = self.peek_record_len()? {
                return Poll::Ready(Ok(Some(total)));
            }
            let current = self.raw.len();
            self.raw.resize(current + READ_CHUNK, 0);
            let mut buf = ReadBuf::new(&mut self.raw[current..]);
            let result = Pin::new(&mut self.io).poll_read(cx, &mut buf);
            let filled = buf.filled().len();
            self.raw.truncate(current + filled);
            match result {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if filled == 0 {
                        if self.raw.len() == self.raw_pos {
                            return Poll::Ready(Ok(None));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "tls: connection closed in the middle of a record",
                        )));
                    }
                }
            }
        }
    }

    fn peek_record_len(&self) -> io::Result<Option<usize>> {
        let available = self.raw.len() - self.raw_pos;
        if available < RECORD_HEADER_LEN {
            return Ok(None);
        }
        let header = &self.raw[self.raw_pos..self.raw_pos + RECORD_HEADER_LEN];
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > MAX_CIPHERTEXT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("tls: record length {len} exceeds limit"),
            ));
        }
        if available < RECORD_HEADER_LEN + len {
            return Ok(None);
        }
        Ok(Some(RECORD_HEADER_LEN + len))
    }

    fn compact_raw(&mut self) {
        if self.raw_pos == self.raw.len() {
            self.raw.clear();
            self.raw_pos = 0;
        } else if self.raw_pos > 2 * READ_CHUNK {
            self.raw.drain(..self.raw_pos);
            self.raw_pos = 0;
        }
    }

    fn take_record(&mut self, total: usize) -> Result<(u8, Vec<u8>)> {
        let start = self.raw_pos;
        let end = start + total;
        let mut header = [0u8; RECORD_HEADER_LEN];
        header.copy_from_slice(&self.raw[start..start + RECORD_HEADER_LEN]);
        let (content_type, data) = if header[0] == CT_CHANGE_CIPHER_SPEC || header[0] == CT_ALERT {
            (header[0], self.raw[start + RECORD_HEADER_LEN..end].to_vec())
        } else {
            if header[0] != CT_APPLICATION_DATA {
                return Err(Error::tls(format!(
                    "record: unexpected outer content type {}",
                    header[0]
                )));
            }
            let mut body = self.raw[start + RECORD_HEADER_LEN..end].to_vec();
            let nonce = self.read_cipher.nonce();
            self.read_cipher.advance()?;
            let (content_type, new_len) = {
                let plain = self
                    .read_cipher
                    .key
                    .open_in_place(
                        aead::Nonce::assume_unique_for_key(nonce),
                        aead::Aad::from(&header[..]),
                        &mut body,
                    )
                    .map_err(|_| Error::tls("record: decryption failed"))?;
                let mut len = plain.len();
                while len > 0 && plain[len - 1] == 0 {
                    len -= 1;
                }
                if len == 0 {
                    return Err(Error::tls("record: missing inner content type"));
                }
                (plain[len - 1], len - 1)
            };
            body.truncate(new_len);
            (content_type, body)
        };
        self.raw_pos = end;
        self.compact_raw();
        Ok((content_type, data))
    }

    fn handle_post_handshake(&mut self, data: &[u8]) -> Result<()> {
        let mut cursor = 0usize;
        while cursor < data.len() {
            let (msg_type, _body, consumed) =
                match hello::parse_handshake_message(&data[cursor..])? {
                    Some((msg_type, body, consumed)) => (msg_type, body.to_vec(), consumed),
                    None => return Err(Error::tls("truncated post-handshake message")),
                };
            cursor += consumed;
            match msg_type {
                HS_NEW_SESSION_TICKET => {}
                HS_KEY_UPDATE => {
                    return Err(Error::unsupported(
                        "TLS KeyUpdate on a split connection (vision direct copy)",
                    ))
                }
                other => {
                    return Err(Error::tls(format!(
                        "unexpected post-handshake message {other}"
                    )))
                }
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsReadHalf<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _ = this.suite;
        loop {
            if this.plain_pos < this.plain.len() {
                let take = buf.remaining().min(this.plain.len() - this.plain_pos);
                buf.put_slice(&this.plain[this.plain_pos..this.plain_pos + take]);
                this.plain_pos += take;
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let total = match this.poll_fill_record(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(None)) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(Some(total))) => total,
            };
            let (content_type, data) = match this.take_record(total) {
                Ok(value) => value,
                Err(e) => return Poll::Ready(Err(io_error(e))),
            };
            match content_type {
                CT_APPLICATION_DATA => {
                    this.plain = data;
                    this.plain_pos = 0;
                }
                CT_HANDSHAKE => {
                    if let Err(e) = this.handle_post_handshake(&data) {
                        return Poll::Ready(Err(io_error(e)));
                    }
                }
                CT_ALERT => {
                    if data.len() >= 2 && data[1] == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io_error(alert_error(&data))));
                }
                CT_CHANGE_CIPHER_SPEC => {}
                other => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("tls: unexpected record content type {other}"),
                    )))
                }
            }
        }
    }
}

/// TLS 连接的写半部。
pub struct TlsWriteHalf<S> {
    io: S,
    out: Vec<u8>,
    out_pos: usize,
    write_pending: Option<usize>,
    write_cipher: CipherState,
    suite: Suite,
    close_notify_sent: bool,
}

impl<S> TlsWriteHalf<S> {
    pub(super) fn new(
        io: S,
        out: Vec<u8>,
        out_pos: usize,
        write_pending: Option<usize>,
        write_cipher: CipherState,
        suite: Suite,
        close_notify_sent: bool,
    ) -> Self {
        Self {
            io,
            out,
            out_pos,
            write_pending,
            write_cipher,
            suite,
            close_notify_sent,
        }
    }

    /// 拆掉 TLS 写层：返回裸写半部，附带尚未写出的 TLS 密文（会先于裸数据写出）。
    pub fn into_raw(self) -> RawWrite<S> {
        let pending = if self.out_pos < self.out.len() {
            self.out[self.out_pos..].to_vec()
        } else {
            Vec::new()
        };
        RawWrite {
            io: self.io,
            pending,
            pending_pos: 0,
        }
    }
}

impl<S: AsyncWrite + Unpin> TlsWriteHalf<S> {
    fn seal_record(&mut self, content_type: u8, data: &[u8]) -> Result<()> {
        if data.len() > MAX_PLAINTEXT {
            return Err(Error::tls("record: plaintext too large"));
        }
        let mut inner = Vec::with_capacity(data.len() + 1 + 16);
        inner.extend_from_slice(data);
        inner.push(content_type);
        let len = inner.len() + 16;
        let header = [
            CT_APPLICATION_DATA,
            0x03,
            0x03,
            (len >> 8) as u8,
            len as u8,
        ];
        let nonce = self.write_cipher.nonce();
        self.write_cipher.advance()?;
        self.write_cipher
            .key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(&header[..]),
                &mut inner,
            )
            .map_err(|_| Error::tls("record: encryption failed"))?;
        self.out.extend_from_slice(&header);
        self.out.extend_from_slice(&inner);
        Ok(())
    }

    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tls: underlying writer returned zero",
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

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsWriteHalf<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let _ = this.suite;
        if this.write_pending.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(MAX_PLAINTEXT);
            if let Err(e) = this.seal_record(CT_APPLICATION_DATA, &buf[..take]) {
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
        // 已完整写出：清掉待确认计数，避免下一次 poll_write 误报旧帧长度。
        this.write_pending = None;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_notify_sent {
            this.close_notify_sent = true;
            if let Err(e) = this.seal_record(CT_ALERT, &[1, 0]) {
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

/// 拆掉 TLS 之后的裸读半部：先吐出残留字节，再直接读底层连接。
pub struct RawRead<S> {
    io: S,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for RawRead<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_pos < this.pending.len() {
            let take = buf.remaining().min(this.pending.len() - this.pending_pos);
            buf.put_slice(&this.pending[this.pending_pos..this.pending_pos + take]);
            this.pending_pos += take;
            if this.pending_pos == this.pending.len() {
                this.pending = Vec::new();
                this.pending_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.io).poll_read(cx, buf)
    }
}

/// 拆掉 TLS 之后的裸写半部：先把残留的 TLS 密文写完，再直接写底层连接。
pub struct RawWrite<S> {
    io: S,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl<S: AsyncWrite + Unpin> RawWrite<S> {
    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tls: underlying writer returned zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.pending_pos += n,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RawWrite<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.pending_pos < this.pending.len() {
            match this.poll_drain_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn raw_read_drains_pending_before_underlying() {
        let mut reader = RawRead {
            io: &b"world"[..],
            pending: b"hello ".to_vec(),
            pending_pos: 0,
        };
        let mut out = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut out)
            .await
            .unwrap();
        assert_eq!(out, b"hello world");
    }

    #[tokio::test]
    async fn raw_write_drains_pending_before_new_data() {
        let mut sink: Vec<u8> = Vec::new();
        {
            let mut writer = RawWrite {
                io: &mut sink,
                pending: b"abc".to_vec(),
                pending_pos: 0,
            };
            tokio::io::AsyncWriteExt::write_all(&mut writer, b"def")
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::flush(&mut writer).await.unwrap();
        }
        assert_eq!(sink, b"abcdef");
    }
}
