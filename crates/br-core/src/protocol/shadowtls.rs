//! ShadowTLS v3 传输层客户端（数据通道）。
//!
//! 与自研 TLS 1.3（[`crate::tls`]）配合：先对伪装站点完成真实 TLS 1.3 握手
//! （ClientHello sessionID 注入 HMAC 认证，见 [`crate::tls::connect_shadowtls`]），
//! 握手完成后拆掉 TLS，本模块把底层裸流封装成双向字节流：
//!
//! - 写：明文分片（≤ 16384）封装为 `[23 03 03 len+4][hmac4][payload]`，
//!   HMAC 链为 `HMAC-SHA1(password, serverRandom || "C")`，每帧 update(payload) →
//!   取摘要前 4 字节作头 → 再 update 这 4 字节（对齐 sing-shadowtls `putHeaderLocked`）。
//! - 读：`[hmac4][payload]` 帧先用桥接遗留链（握手期间服务端 `hmacWrite` 状态）尝试验证，
//!   匹配则丢弃（迟到的伪装站点会话票据）；否则用 `HMAC-SHA1(password, serverRandom || "S")`
//!   链验证后交付 payload（对齐 `verifiedConn`）。
//! - 收到 alert 记录视为远端关闭；其他记录类型一律报错。
//!
//! 语义参考：SagerNet/sing-shadowtls v3（v3_client.go / v3_conn.go / v3_server.go）。

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::Result;
use crate::tls::hmac_sha1::HmacSha1Chain;
use crate::tls::{RawStream, ShadowTlsHandshake, TlsConfig};

const TLS_HEADER_LEN: usize = 5;
const HMAC_LEN: usize = 4;
/// sing-shadowtls `tlsMaxPlaintextSize`：单条记录的 payload 上限。
const MAX_PLAINTEXT: usize = 16384;
const READ_CHUNK: usize = 16 * 1024;

const CT_ALERT: u8 = 21;
const CT_APPLICATION_DATA: u8 = 23;

/// 验证一条 applicationData 记录体 `[hmac4][payload]`。
///
/// `update` 为 true 时无论匹配与否都把摘要写回链（对齐 sing `verifyApplicationData`：
/// 链状态只跟 payload 序列走）；为 false 时只读不改。
fn verify_frame(frame: &[u8], ctx: &mut HmacSha1Chain, update: bool) -> bool {
    if frame.len() < HMAC_LEN {
        return false;
    }
    ctx.update(&frame[HMAC_LEN..]);
    let tag = ctx.tag();
    let matches = tag[..HMAC_LEN] == frame[..HMAC_LEN];
    if update {
        ctx.update(&tag[..HMAC_LEN]);
    }
    matches
}

/// ShadowTLS v3 数据通道流：实现 [`AsyncRead`] / [`AsyncWrite`]，
/// 对上层协议（如 Shadowsocks）呈现一条普通的双向字节流。
pub struct ShadowTlsStream<S> {
    io: RawStream<S>,
    /// 客户端 → 服务端帧的 HMAC 链（`HMAC-SHA1(password, serverRandom || "C")`）
    hmac_add: HmacSha1Chain,
    /// 服务端 → 客户端数据帧的 HMAC 链（`HMAC-SHA1(password, serverRandom || "S")`）
    hmac_verify: HmacSha1Chain,
    /// 桥接阶段遗留的 HMAC 链（迟到的伪装站点会话票据），验证失败后置空
    hmac_ignore: Option<HmacSha1Chain>,
    /// 已从底层读入、尚未按帧解析的字节
    in_buf: Vec<u8>,
    in_pos: usize,
    /// 已解开、尚未交给上层的数据
    buffer: Vec<u8>,
    buffer_pos: usize,
    /// 已封装、尚未写到底层的记录字节
    out: Vec<u8>,
    out_pos: usize,
    /// 已封装但尚未向调用方确认的明文字节数
    write_pending: Option<usize>,
    eof: bool,
}

impl<S> ShadowTlsStream<S> {
    /// 从握手产物组装数据通道。
    pub fn from_handshake(handshake: ShadowTlsHandshake<S>) -> Self {
        let mut add = HmacSha1Chain::new(handshake.password.as_bytes());
        add.update(&handshake.server_random);
        add.update(b"C");
        let mut verify = HmacSha1Chain::new(handshake.password.as_bytes());
        verify.update(&handshake.server_random);
        verify.update(b"S");
        Self {
            io: handshake.raw,
            hmac_add: add,
            hmac_verify: verify,
            hmac_ignore: Some(handshake.bridge_hmac),
            in_buf: Vec::new(),
            in_pos: 0,
            buffer: Vec::new(),
            buffer_pos: 0,
            out: Vec::new(),
            out_pos: 0,
            write_pending: None,
            eof: false,
        }
    }

    /// 把一段明文封装为一条 ShadowTLS 记录并追加到待写缓冲。
    fn seal_frame(&mut self, payload: &[u8]) {
        self.hmac_add.update(payload);
        let tag = self.hmac_add.tag();
        self.out.push(CT_APPLICATION_DATA);
        self.out.push(0x03);
        self.out.push(0x03);
        self.out
            .extend_from_slice(&((HMAC_LEN + payload.len()) as u16).to_be_bytes());
        self.out.extend_from_slice(&tag[..HMAC_LEN]);
        self.out.extend_from_slice(payload);
        self.hmac_add.update(&tag[..HMAC_LEN]);
    }

    fn compact_in(&mut self) {
        if self.in_pos == self.in_buf.len() {
            self.in_buf.clear();
            self.in_pos = 0;
        } else if self.in_pos > 2 * READ_CHUNK {
            self.in_buf.drain(..self.in_pos);
            self.in_pos = 0;
        }
    }
}

impl<S: AsyncRead + Unpin> ShadowTlsStream<S> {
    /// 保证输入缓冲里至少有 `want` 字节。
    ///
    /// 在记录边界上对端关闭时返回 `UnexpectedEof`（由调用方区分干净关闭）。
    fn poll_fill(&mut self, cx: &mut Context<'_>, want: usize) -> Poll<io::Result<()>> {
        loop {
            if self.in_buf.len() - self.in_pos >= want {
                return Poll::Ready(Ok(()));
            }
            self.compact_in();
            let current = self.in_buf.len();
            self.in_buf.resize(current + READ_CHUNK, 0);
            let mut buf = ReadBuf::new(&mut self.in_buf[current..]);
            let result = Pin::new(&mut self.io).poll_read(cx, &mut buf);
            let filled = buf.filled().len();
            self.in_buf.truncate(current + filled);
            match result {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if filled == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "shadowtls: connection closed",
                        )));
                    }
                }
            }
        }
    }

    /// 读取下一条记录并解出 payload（跳过桥接遗留记录）。
    ///
    /// 干净 EOF（无半条记录残留）通过置位 `eof` 表达；记录中间断开按错误处理。
    fn poll_next_payload(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Err(error) = ready!(self.poll_fill(cx, TLS_HEADER_LEN)) {
                if error.kind() == io::ErrorKind::UnexpectedEof && self.in_buf.len() == self.in_pos
                {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(error));
            }
            let frame_len = u16::from_be_bytes([
                self.in_buf[self.in_pos + 3],
                self.in_buf[self.in_pos + 4],
            ]) as usize;
            if frame_len < HMAC_LEN {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "shadowtls: record shorter than hmac header",
                )));
            }
            if let Err(error) = ready!(self.poll_fill(cx, TLS_HEADER_LEN + frame_len)) {
                return Poll::Ready(Err(error));
            }
            let record_type = self.in_buf[self.in_pos];
            if self.in_buf[self.in_pos + 1] != 3 || self.in_buf[self.in_pos + 2] != 3 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "shadowtls: invalid legacy record version",
                )));
            }
            let frame: Vec<u8> = self.in_buf
                [self.in_pos + TLS_HEADER_LEN..self.in_pos + TLS_HEADER_LEN + frame_len]
                .to_vec();
            self.in_pos += TLS_HEADER_LEN + frame_len;
            self.compact_in();
            match record_type {
                CT_ALERT => {
                    self.eof = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "shadowtls: remote alert",
                    )));
                }
                CT_APPLICATION_DATA => {
                    if let Some(ignore) = &mut self.hmac_ignore {
                        if verify_frame(&frame, ignore, false) {
                            // 桥接阶段迟到的伪装站点记录（如会话票据），丢弃
                            continue;
                        }
                        self.hmac_ignore = None;
                    }
                    if !verify_frame(&frame, &mut self.hmac_verify, true) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadowtls: application data verification failed",
                        )));
                    }
                    self.buffer.extend_from_slice(&frame[HMAC_LEN..]);
                    return Poll::Ready(Ok(()));
                }
                other => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("shadowtls: unexpected TLS record type {other}"),
                    )))
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> ShadowTlsStream<S> {
    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowtls: underlying writer returned zero",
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

impl<S: AsyncRead + Unpin> AsyncRead for ShadowTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.buffer_pos < this.buffer.len() {
                let take = buf.remaining().min(this.buffer.len() - this.buffer_pos);
                buf.put_slice(&this.buffer[this.buffer_pos..this.buffer_pos + take]);
                this.buffer_pos += take;
                if this.buffer_pos == this.buffer.len() {
                    this.buffer.clear();
                    this.buffer_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if let Err(error) = ready!(this.poll_next_payload(cx)) {
                return Poll::Ready(Err(error));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowTlsStream<S> {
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
            let take = buf.len().min(MAX_PLAINTEXT);
            this.seal_frame(&buf[..take]);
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
        // 帧已完整写出：清掉待确认计数，避免下一次 poll_write 误报旧帧长度。
        this.write_pending = None;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 数据通道没有定义关闭帧（sing-shadowtls 同样直接断 TCP），直接关闭底层连接。
        let this = self.get_mut();
        match this.poll_flush_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        // 帧已完整写出：清掉待确认计数，避免下一次 poll_write 误报旧帧长度。
        this.write_pending = None;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// 建立完整的 ShadowTLS v3 连接：TCP → 与伪装站点真实 TLS 1.3 握手 → 数据通道。
///
/// `sni` 是伪装站点域名（服务端会向它发起真实 TLS 握手）。
pub async fn connect(
    io: tokio::net::TcpStream,
    password: &str,
    sni: &str,
) -> Result<ShadowTlsStream<tokio::net::TcpStream>> {
    let mut config = TlsConfig::new(sni);
    config.shadowtls_password = Some(password.to_string());
    let handshake = crate::tls::connect_shadowtls(io, &config).await?;
    Ok(ShadowTlsStream::from_handshake(handshake))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::tls::ShadowTlsBridge;
    use crate::tls::hello::{SESSION_ID_LEN, SESSION_ID_OFFSET};
    use ring::digest;

    const TEST_PASSWORD: &str = "shadowtls-pass";
    const TEST_RANDOM: [u8; 32] = [0x42u8; 32];

    fn hmac_chain() -> HmacSha1Chain {
        HmacSha1Chain::new(TEST_PASSWORD.as_bytes())
    }

    /// 测试桩：一次性提供预置字节流，读完即 EOF（确定性、无线程竞态）。
    struct StaticReader {
        data: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for StaticReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let remaining = &self.data[self.pos..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.pos += take;
            Poll::Ready(Ok(()))
        }
    }

    /// 桥接阶段的 XOR 密钥：`SHA-256(password || serverRandom)`。
    fn bridge_xor_key() -> [u8; 32] {
        let mut hasher = digest::Context::new(&digest::SHA256);
        hasher.update(TEST_PASSWORD.as_bytes());
        hasher.update(&TEST_RANDOM);
        hasher
            .finish()
            .as_ref()
            .try_into()
            .expect("sha256 output length")
    }

    /// 模拟服务端包装一条桥接记录（sing `copyByFrameWithModification` 语义）：
    /// update XOR 后的记录体 → 取摘要前 4 字节作 hmac 头 → XOR 记录体。
    fn server_wrap_bridge(ctx: &mut HmacSha1Chain, xor_key: &[u8; 32], body: &[u8]) -> Vec<u8> {
        let xored: Vec<u8> = body
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ xor_key[index % xor_key.len()])
            .collect();
        ctx.update(&xored);
        let tag = ctx.tag();
        // 与 sing-box 一致：取出摘要后把头部 4 字节也并入链（链跨帧延续）。
        ctx.update(&tag[..HMAC_LEN]);
        let mut record = Vec::with_capacity(TLS_HEADER_LEN + HMAC_LEN + xored.len());
        record.push(CT_APPLICATION_DATA);
        record.push(0x03);
        record.push(0x03);
        record.extend_from_slice(&((HMAC_LEN + xored.len()) as u16).to_be_bytes());
        record.extend_from_slice(&tag[..HMAC_LEN]);
        record.extend_from_slice(&xored);
        record
    }

    /// 服务端数据帧（sing `putHeaderLocked` 语义，HMAC 链初始输入 `serverRandom || "S"`）。
    fn server_wrap_data(payload: &[u8]) -> Vec<u8> {        let mut ctx = hmac_chain();
        ctx.update(&TEST_RANDOM);
        ctx.update(b"S");
        ctx.update(payload);
        let tag = ctx.tag();
        ctx.update(&tag[..HMAC_LEN]);
        let mut record = Vec::with_capacity(TLS_HEADER_LEN + HMAC_LEN + payload.len());
        record.push(CT_APPLICATION_DATA);
        record.push(0x03);
        record.push(0x03);
        record.extend_from_slice(&((HMAC_LEN + payload.len()) as u16).to_be_bytes());
        record.extend_from_slice(&tag[..HMAC_LEN]);
        record.extend_from_slice(payload);
        record
    }

    #[test]
    fn bridge_unwrap_restores_wrapped_records_in_order() {
        let mut bridge = ShadowTlsBridge::new(TEST_PASSWORD, &TEST_RANDOM);
        let xor_key = bridge_xor_key();
        let mut server_ctx = hmac_chain();
        server_ctx.update(&TEST_RANDOM);

        let bodies: [Vec<u8>; 3] = [
            b"first wrapped handshake record".to_vec(),
            vec![0u8; 17],
            (0..255u8).collect(),
        ];
        for body in &bodies {
            let wrapped = server_wrap_bridge(&mut server_ctx, &xor_key, body);
            let mut header = [0u8; 5];
            header.copy_from_slice(&wrapped[..5]);
            let mut payload = wrapped[5..].to_vec();
            let restored = bridge
                .unwrap_record(&header, &mut payload)
                .expect("unwrap should succeed");
            assert_eq!(&restored[5..], body, "body must be restored byte-for-byte");
            let length = u16::from_be_bytes([restored[3], restored[4]]) as usize;
            assert_eq!(length, body.len());
        }
        assert!(bridge.verified());
    }

    #[test]
    fn bridge_unwrap_rejects_bad_hmac() {
        let mut bridge = ShadowTlsBridge::new(TEST_PASSWORD, &TEST_RANDOM);
        let mut header = [0u8; 5];
        header.copy_from_slice(&[CT_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x08]);
        let mut payload = vec![0xAA; 8];
        let error = bridge
            .unwrap_record(&header, &mut payload)
            .expect_err("random bytes must fail hmac verification");
        assert!(error.to_string().contains("hmac mismatch"));
        assert!(!bridge.verified());
    }

    #[test]
    fn write_chain_is_verified_by_server_side_c_chain() {
        // 模拟客户端连续封装两帧，服务端用 HMAC(password, serverRandom || "C") 链验证。
        let mut server_ctx = hmac_chain();
        server_ctx.update(&TEST_RANDOM);
        server_ctx.update(b"C");
        let mut client_ctx = hmac_chain();
        client_ctx.update(&TEST_RANDOM);
        client_ctx.update(b"C");

        let frames: [&[u8]; 2] = [b"hello inner protocol", &[0x11u8; 40]];
        for payload in frames {
            client_ctx.update(payload);
            let tag = client_ctx.tag();
            client_ctx.update(&tag[..HMAC_LEN]);
            // 服务端验证：update payload → 比较 → update hash（sing verifyApplicationData update=true）
            server_ctx.update(payload);
            let expected = server_ctx.tag();
            assert_eq!(&expected[..HMAC_LEN], &tag[..HMAC_LEN]);
            server_ctx.update(&expected[..HMAC_LEN]);
        }
    }

    #[test]
    fn session_id_injection_matches_server_verification() {
        // 构建一个带 32 字节随机 sessionID 占位的假 ClientHello 骨架，
        // 注入后按服务端 verifyClientHello 语义重算 HMAC，必须一致。
        let mut hello = Vec::with_capacity(SESSION_ID_OFFSET + SESSION_ID_LEN + 8);
        hello.extend_from_slice(&[0x01u8; SESSION_ID_OFFSET]); // 头部占位
        let mut session_id = [0x5Au8; SESSION_ID_LEN];
        hello.extend_from_slice(&session_id);
        hello.extend_from_slice(&[0x02u8; 8]); // 尾部占位

        crate::tls::inject_shadowtls_session_id_for_test(
            &mut hello,
            TEST_PASSWORD,
            &mut session_id,
        );

        // 服务端算法：hmac(frame[5..67] || [0,0,0,0] || frame[71:])（frame 为完整记录，
        // 去掉 5 字节记录头后与 hello 一致；sessionID 末 4 字节按零参与）。
        let mut ctx = hmac_chain();
        ctx.update(&hello[..SESSION_ID_OFFSET + SESSION_ID_LEN - 4]);
        ctx.update(&[0u8; 4]);
        ctx.update(&hello[SESSION_ID_OFFSET + SESSION_ID_LEN..]);
        let expected = ctx.tag();
        assert_eq!(
            &session_id[SESSION_ID_LEN - 4..],
            &expected[..4],
            "injected hmac must match server-side verification"
        );
        // 前 28 字节保持随机占位
        assert_eq!(&session_id[..SESSION_ID_LEN - 4], &[0x5Au8; 28]);
    }

    #[test]
    fn read_side_filters_bridge_records_before_data() {
        // 记录流：先一条桥接遗留记录（迟到的票据），再一条数据帧。
        // ShadowTlsStream 读出的 payload 必须只含数据帧内容。
        let xor_key = bridge_xor_key();
        let mut bridge_server_ctx = hmac_chain();
        bridge_server_ctx.update(&TEST_RANDOM);
        let bridge_record =
            server_wrap_bridge(&mut bridge_server_ctx, &xor_key, b"fake session ticket");
        let data_payload = b"shadowsocks request bytes";
        let data_record = server_wrap_data(data_payload);

        let mut wire: Vec<u8> = Vec::new();
        wire.extend_from_slice(&bridge_record);
        wire.extend_from_slice(&data_record);

        let mut stream = ShadowTlsStream::from_handshake(crate::tls::handshake_for_test(
            StaticReader {
                data: wire,
                pos: 0,
            },
            TEST_RANDOM,
            TEST_PASSWORD,
        ));

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async move {
            use tokio::io::AsyncReadExt;
            let mut output = Vec::new();
            stream
                .read_to_end(&mut output)
                .await
                .expect("read data frames");
            assert_eq!(output, data_payload, "bridge records must be filtered out");
        });
    }

    #[test]
    fn read_side_rejects_hmac_mismatch() {
        let mut wire = server_wrap_data(b"legit");
        // 第二帧使用随机 hmac 头，必须验证失败
        let broken = b"tampered payload!!";
        let mut record = Vec::with_capacity(TLS_HEADER_LEN + HMAC_LEN + broken.len());
        record.push(CT_APPLICATION_DATA);
        record.push(0x03);
        record.push(0x03);
        record.extend_from_slice(&((HMAC_LEN + broken.len()) as u16).to_be_bytes());
        record.extend_from_slice(&[0x99u8; HMAC_LEN]);
        record.extend_from_slice(broken);
        wire.extend_from_slice(&record);

        let mut stream = ShadowTlsStream::from_handshake(crate::tls::handshake_for_test(
            StaticReader {
                data: wire,
                pos: 0,
            },
            TEST_RANDOM,
            TEST_PASSWORD,
        ));

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async move {
            use tokio::io::AsyncReadExt;
            let mut output = Vec::new();
            let error = stream
                .read_to_end(&mut output)
                .await
                .expect_err("hmac mismatch must fail");
            assert!(error.to_string().contains("verification failed"));
            // 第一帧仍应已读出
            assert_eq!(output, b"legit");
        });
    }

    #[test]
    fn write_then_read_roundtrip_over_duplex() {
        // 客户端封装帧 → 服务端侧验证链逐帧通过。
        let mut wire = Vec::new();
        {
            let mut add = hmac_chain();
            add.update(&TEST_RANDOM);
            add.update(b"C");
            let payloads: [Vec<u8>; 3] = [
                b"first".to_vec(),
                vec![0x00u8; MAX_PLAINTEXT],
                vec![0xFFu8; MAX_PLAINTEXT + 500],
            ];
            for payload in &payloads {
                // 模拟 AsyncWrite 分片：>16384 的写入拆成多条记录
                for chunk in payload.chunks(MAX_PLAINTEXT) {
                    add.update(chunk);
                    let tag = add.tag();
                    add.update(&tag[..HMAC_LEN]);
                    wire.push(CT_APPLICATION_DATA);
                    wire.push(0x03);
                    wire.push(0x03);
                    wire.extend_from_slice(&((HMAC_LEN + chunk.len()) as u16).to_be_bytes());
                    wire.extend_from_slice(&tag[..HMAC_LEN]);
                    wire.extend_from_slice(chunk);
                }
            }
        }
        // 服务端验证链
        let mut verify = hmac_chain();
        verify.update(&TEST_RANDOM);
        verify.update(b"C");
        let mut cursor = 0usize;
        while cursor < wire.len() {
            let length = u16::from_be_bytes([wire[cursor + 3], wire[cursor + 4]]) as usize;
            let frame = &wire[cursor + 5..cursor + 5 + length];
            assert!(verify_frame(frame, &mut verify, true), "frame must verify");
            cursor += TLS_HEADER_LEN + length;
        }
        assert_eq!(cursor, wire.len());
    }
}
