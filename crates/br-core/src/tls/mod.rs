//! 自研最小 TLS 1.3 客户端。
//!
//! 为什么不直接用现成的 TLS 库：
//!
//! - REALITY 要求逐字节控制 ClientHello（浏览器指纹 + session_id 认证）
//! - Vision 需要挂在 TLS 记录层上，并且能在握手完成后"拆掉"TLS 直接读写裸字节
//!
//! 这两点现成库都不放开，所以握手与记录层自己实现；
//! 密码学原语仍然用经过审计的 ring / x25519-dalek / ml-kem。
//!
//! 支持范围：TLS 1.3、密码套件 AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305、
//! 密钥交换 X25519MLKEM768 与 X25519。不支持会话恢复、0-RTT、客户端证书、
//! HelloRetryRequest、证书压缩，遇到时给出明确错误。

pub mod cert;
pub mod hello;
pub mod hmac_sha1;
pub mod split;
pub mod wire;

pub use split::{RawRead, RawWrite, TlsReadHalf, TlsWriteHalf};

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Kem, KeyExport},
};
use ring::{
    aead, digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::Zeroize;

use crate::error::{Error, Result};
use cert::CertificateFields;
use hello::{
    GROUP_X25519, GROUP_X25519MLKEM768, HS_CERTIFICATE, HS_CERTIFICATE_REQUEST,
    HS_CERTIFICATE_VERIFY, HS_ENCRYPTED_EXTENSIONS, HS_FINISHED, HS_KEY_UPDATE,
    HS_NEW_SESSION_TICKET, HS_SERVER_HELLO, MLKEM768_CT_LEN, MLKEM768_EK_LEN, SESSION_ID_LEN,
    SESSION_ID_OFFSET,
};
use wire::{ct_eq, push_u24};

const MAX_PLAINTEXT: usize = 16 * 1024;
/// RFC 8446：密文记录长度不得超过 2^14 + 256
const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
const RECORD_HEADER_LEN: usize = 5;
/// ShadowTLS v3 的 HMAC 截断长度（sing-shadowtls `hmacSize`）。
const HMAC_LEN: usize = 4;
const READ_CHUNK: usize = MAX_CIPHERTEXT + RECORD_HEADER_LEN;

const CT_CHANGE_CIPHER_SPEC: u8 = 20;
const CT_ALERT: u8 = 21;
const CT_HANDSHAKE: u8 = 22;
const CT_APPLICATION_DATA: u8 = 23;

const TLS13_VERSION: u16 = 0x0304;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Suite {
    fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Suite::Aes128GcmSha256),
            0x1302 => Some(Suite::Aes256GcmSha384),
            0x1303 => Some(Suite::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn id(self) -> u16 {
        match self {
            Suite::Aes128GcmSha256 => 0x1301,
            Suite::Aes256GcmSha384 => 0x1302,
            Suite::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    fn digest_alg(self) -> &'static digest::Algorithm {
        match self {
            Suite::Aes128GcmSha256 | Suite::ChaCha20Poly1305Sha256 => &digest::SHA256,
            Suite::Aes256GcmSha384 => &digest::SHA384,
        }
    }

    fn hmac_alg(self) -> &'static hmac::Algorithm {
        match self {
            Suite::Aes128GcmSha256 | Suite::ChaCha20Poly1305Sha256 => &hmac::HMAC_SHA256,
            Suite::Aes256GcmSha384 => &hmac::HMAC_SHA384,
        }
    }

    fn aead_alg(self) -> &'static aead::Algorithm {
        match self {
            Suite::Aes128GcmSha256 => &aead::AES_128_GCM,
            Suite::Aes256GcmSha384 => &aead::AES_256_GCM,
            Suite::ChaCha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Suite::Aes128GcmSha256 => 16,
            Suite::Aes256GcmSha384 | Suite::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        self.digest_alg().output_len()
    }
}

fn hmac_sign(alg: &'static hmac::Algorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(*alg, key);
    hmac::sign(&key, data).as_ref().to_vec()
}

/// HKDF-Extract：PRK = HMAC(salt, ikm)
fn hkdf_extract(alg: &'static hmac::Algorithm, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    hmac_sign(alg, salt, ikm)
}

/// HKDF-Expand：T(i) = HMAC(PRK, T(i-1) || info || i)
fn hkdf_expand(
    alg: &'static hmac::Algorithm,
    prk: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut block: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    let mut written = 0usize;
    while written < out.len() {
        let mut input = Vec::with_capacity(block.len() + info.len() + 1);
        input.extend_from_slice(&block);
        input.extend_from_slice(info);
        input.push(counter);
        block = hmac_sign(alg, prk, &input);
        let take = (out.len() - written).min(block.len());
        out[written..written + take].copy_from_slice(&block[..take]);
        written += take;
        counter = counter
            .checked_add(1)
            .ok_or_else(|| Error::tls("hkdf: block counter overflow"))?;
    }
    Ok(())
}

/// HKDF-Expand-Label（RFC 8446 §7.1）
fn expand_label(
    alg: &'static hmac::Algorithm,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<()> {
    if 6 + label.len() > 255 || context.len() > 255 || out.len() > u16::MAX as usize {
        return Err(Error::tls("hkdf label: field too long"));
    }
    let mut info = Vec::with_capacity(4 + 6 + label.len() + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(alg, secret, &info, out)
}

/// 握手消息转录。握手阶段报文量很小（几 KB），整体保留后按需求哈希。
struct Transcript {
    bytes: Vec<u8>,
}

impl Transcript {
    fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(8192),
        }
    }

    fn update(&mut self, message: &[u8]) {
        self.bytes.extend_from_slice(message);
    }

    fn hash(&self, alg: &'static digest::Algorithm) -> Vec<u8> {
        digest::digest(alg, &self.bytes).as_ref().to_vec()
    }
}

struct CipherState {
    key: aead::LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl CipherState {
    fn new(suite: Suite, traffic_secret: &[u8]) -> Result<Self> {
        let mut key = vec![0u8; suite.key_len()];
        let mut iv = [0u8; 12];
        expand_label(suite.hmac_alg(), traffic_secret, b"key", b"", &mut key)?;
        expand_label(suite.hmac_alg(), traffic_secret, b"iv", b"", &mut iv)?;
        let unbound = aead::UnboundKey::new(suite.aead_alg(), &key)
            .map_err(|_| Error::tls("invalid AEAD key length"))?;
        key.zeroize();
        Ok(Self {
            key: aead::LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        for (index, byte) in self.seq.to_be_bytes().iter().enumerate() {
            nonce[4 + index] ^= *byte;
        }
        nonce
    }

    fn advance(&mut self) -> Result<()> {
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| Error::tls("record sequence number overflow"))?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMode {
    /// 校验证书链与主机名
    Chain,
    /// 不校验证书（仅用于本地互通测试）
    Insecure,
}

/// REALITY 客户端认证参数。
#[derive(Debug, Clone)]
pub struct RealityAuth {
    /// 服务端公钥（链接里的 `pbk`）
    pub server_public_key: [u8; 32],
    /// short id，左对齐、零填充到 8 字节
    pub short_id: [u8; 8],
    /// 报给服务端的客户端版本号
    pub client_version: [u8; 3],
}

impl RealityAuth {
    pub fn new(
        server_public_key: [u8; 32],
        short_id: &[u8],
        client_version: [u8; 3],
    ) -> Result<Self> {
        if short_id.len() > 8 {
            return Err(Error::config("reality short id must be at most 8 bytes"));
        }
        let mut padded = [0u8; 8];
        padded[..short_id.len()].copy_from_slice(short_id);
        Ok(Self {
            server_public_key,
            short_id: padded,
            client_version,
        })
    }
}

/// ShadowTLS v3 桥接层：握手期间，伪装站点发回的加密记录（外层 applicationData）
/// 会被 ShadowTLS 服务端包装成 `[hmac4][XOR(体)]`，这里负责还原成标准 TLS 记录。
///
/// HMAC 与 XOR 语义对齐 sing-shadowtls `copyByFrameWithModification`：
/// - HMAC 链初始输入为 serverRandom，每条记录 update XOR 后的记录体，取摘要前 4 字节比对；
/// - XOR 密钥为 `SHA-256(password || serverRandom)`，按字节循环异或。
pub struct ShadowTlsBridge {
    password: String,
    hmac_ctx: hmac_sha1::HmacSha1Chain,
    xor_key: [u8; 32],
    verified: bool,
}

impl ShadowTlsBridge {
    pub fn new(password: &str, server_random: &[u8; 32]) -> Self {
        let mut hmac_ctx = hmac_sha1::HmacSha1Chain::new(password.as_bytes());
        hmac_ctx.update(server_random);
        let mut hasher = digest::Context::new(&digest::SHA256);
        hasher.update(password.as_bytes());
        hasher.update(server_random);
        let xor_key: [u8; 32] = hasher
            .finish()
            .as_ref()
            .try_into()
            .expect("sha256 output length");
        Self {
            password: password.to_string(),
            hmac_ctx,
            xor_key,
            verified: false,
        }
    }

    /// 握手期间是否成功还原过至少一条记录（false 表示流量被劫持或服务端不支持 v3）。
    pub fn verified(&self) -> bool {
        self.verified
    }

    fn xor_slice(data: &mut [u8], key: &[u8]) {
        for (index, byte) in data.iter_mut().enumerate() {
            *byte ^= key[index % key.len()];
        }
    }

    /// 还原一条桥接记录。
    ///
    /// `header` 是外层 5 字节 TLS 记录头（内容类型恒为 applicationData），
    /// `body` 为 `[hmac4][XOR(记录体)]`；返回还原后的完整 TLS 记录（重写的 5 字节头 + 原密文体），
    /// 供上层按标准 TLS 记录继续解密。
    pub(crate) fn unwrap_record(
        &mut self,
        header: &[u8; RECORD_HEADER_LEN],
        body: &mut [u8],
    ) -> Result<Vec<u8>> {
        if body.len() < HMAC_LEN {
            return Err(Error::tls(
                "shadowtls: wrapped record shorter than hmac header",
            ));
        }
        self.hmac_ctx.update(&body[HMAC_LEN..]);
        let tag = self.hmac_ctx.tag();
        if tag[..HMAC_LEN] != body[..HMAC_LEN] {
            return Err(Error::tls(
                "shadowtls: hmac mismatch, possible data corruption",
            ));
        }
        // 与服务端一致：验证通过后把头 4 字节也并入链，下一帧的 HMAC 依赖它。
        self.hmac_ctx.update(&tag[..HMAC_LEN]);
        Self::xor_slice(&mut body[HMAC_LEN..], &self.xor_key);
        self.verified = true;
        let mut restored = Vec::with_capacity(RECORD_HEADER_LEN + body.len() - HMAC_LEN);
        restored.extend_from_slice(&header[..3]);
        restored
            .extend_from_slice(&((body.len() - HMAC_LEN) as u16).to_be_bytes());
        restored.extend_from_slice(&body[HMAC_LEN..]);
        Ok(restored)
    }

    /// 取走 HMAC 链的当前状态（握手结束后供数据通道吃掉迟到的桥接记录）。
    pub(crate) fn take_hmac_state(&mut self) -> hmac_sha1::HmacSha1Chain {
        std::mem::replace(
            &mut self.hmac_ctx,
            hmac_sha1::HmacSha1Chain::new(self.password.as_bytes()),
        )
    }
}

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub server_name: String,
    pub alpn: Vec<String>,
    pub verify: VerifyMode,
    pub reality: Option<RealityAuth>,
    /// ShadowTLS v3：对 ClientHello 的 sessionID 注入 HMAC-SHA1(password)，
    /// 服务端据此区分真实流量与 ShadowTLS 客户端。与 [`RealityAuth`] 互斥。
    pub shadowtls_password: Option<String>,
    /// 是否像 Chrome 106+ 那样打乱扩展顺序
    pub shuffle_extensions: bool,
    /// ClientHello 指纹
    pub fingerprint: hello::Fingerprint,
}

impl TlsConfig {
    pub fn new(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            verify: VerifyMode::Chain,
            reality: None,
            shadowtls_password: None,
            shuffle_extensions: true,
            fingerprint: hello::Fingerprint::Chrome,
        }
    }

    pub fn with_reality(mut self, auth: RealityAuth) -> Self {
        self.reality = Some(auth);
        self
    }

    pub fn with_alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
        self
    }

    pub fn insecure(mut self) -> Self {
        self.verify = VerifyMode::Insecure;
        self
    }
}

#[derive(Debug, Clone, Default)]
pub struct HandshakeInfo {
    pub cipher_suite: u16,
    pub alpn: Option<String>,
    pub peer_certificates: Vec<Vec<u8>>,
    /// REALITY 模式下是否确认了服务端身份
    pub reality_verified: bool,
}

pub struct TlsStream<S> {
    io: S,
    /// 已从底层读入、尚未消费的记录字节
    raw: Vec<u8>,
    raw_pos: usize,
    /// 已解密、尚未交给上层的数据
    plain: Vec<u8>,
    plain_pos: usize,
    /// 已封装、尚未写到底层的记录字节
    out: Vec<u8>,
    out_pos: usize,
    /// 已封装但尚未向调用方确认的明文字节数
    write_pending: Option<usize>,
    suite: Option<Suite>,
    read_cipher: Option<CipherState>,
    write_cipher: Option<CipherState>,
    read_secret: Vec<u8>,
    write_secret: Vec<u8>,
    info: HandshakeInfo,
    /// ShadowTLS v3 桥接还原层（仅 `TlsConfig::shadowtls_password` 存在时启用）
    shadowtls_bridge: Option<ShadowTlsBridge>,
    /// ServerHello 中的服务端随机数（ShadowTLS v3 数据通道密钥派生需要）
    server_random: Option<[u8; 32]>,
    eof: bool,
    close_notify_sent: bool,
}

impl<S> TlsStream<S> {
    fn new(io: S) -> Self {
        Self {
            io,
            raw: Vec::new(),
            raw_pos: 0,
            plain: Vec::new(),
            plain_pos: 0,
            out: Vec::new(),
            out_pos: 0,
            write_pending: None,
            suite: None,
            read_cipher: None,
            write_cipher: None,
            read_secret: Vec::new(),
            write_secret: Vec::new(),
            info: HandshakeInfo::default(),
            shadowtls_bridge: None,
            server_random: None,
            eof: false,
            close_notify_sent: false,
        }
    }

    pub fn info(&self) -> &HandshakeInfo {
        &self.info
    }

    pub fn get_ref(&self) -> &S {
        &self.io
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }

    /// 拆掉 TLS：返回底层连接以及尚未交付的明文与密文，顺序为
    /// "已解密未交付的明文" → "已读入未解密的密文" → 之后的裸字节。
    ///
    /// Vision 的 direct copy 模式依赖它。
    pub fn into_raw(self) -> RawStream<S> {
        let mut pending = Vec::with_capacity(
            (self.plain.len() - self.plain_pos) + (self.raw.len() - self.raw_pos),
        );
        pending.extend_from_slice(&self.plain[self.plain_pos..]);
        pending.extend_from_slice(&self.raw[self.raw_pos..]);
        RawStream {
            io: self.io,
            pending,
            pending_pos: 0,
        }
    }
}

/// TLS 流拆分后的读半部与写半部。
pub type TlsSplit<S> = (
    TlsReadHalf<tokio::io::ReadHalf<S>>,
    TlsWriteHalf<tokio::io::WriteHalf<S>>,
);

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// 把已完成握手的流拆成读半部与写半部，两个方向可以独立切换到裸 TCP。
    ///
    /// 底层 IO 通过 `tokio::io::split` 拆分为两半（轮询期间短暂加锁）。
    pub fn into_split(self) -> Result<TlsSplit<S>> {
        let suite = self
            .suite
            .ok_or_else(|| Error::internal("into_split called before handshake completed"))?;
        let read_cipher = self
            .read_cipher
            .ok_or_else(|| Error::internal("into_split called before handshake completed"))?;
        let write_cipher = self
            .write_cipher
            .ok_or_else(|| Error::internal("into_split called before handshake completed"))?;
        let (read_io, write_io) = tokio::io::split(self.io);
        Ok((
            TlsReadHalf::new(
                read_io,
                self.raw,
                self.raw_pos,
                self.plain,
                self.plain_pos,
                read_cipher,
                suite,
            ),
            TlsWriteHalf::new(
                write_io,
                self.out,
                self.out_pos,
                self.write_pending,
                write_cipher,
                suite,
                self.close_notify_sent,
            ),
        ))
    }
}

/// 拆掉 TLS 之后的裸流：先吐完残留字节，再直接读写底层连接。
pub struct RawStream<S> {
    io: S,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for RawStream<S> {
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

impl<S: AsyncWrite + Unpin> AsyncWrite for RawStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

fn io_error(error: Error) -> io::Error {
    match error {
        Error::Io(e) => e,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}

fn alert_error(data: &[u8]) -> Error {
    if data.len() >= 2 {
        Error::tls(format!(
            "peer alert: level {}, description {}",
            data[0], data[1]
        ))
    } else {
        Error::tls("malformed alert record")
    }
}

impl<S: AsyncRead + Unpin> TlsStream<S> {
    /// 保证 `raw` 里至少有一条完整记录，返回该记录的总长度（含 5 字节头）。
    ///
    /// 对端在记录边界上关闭连接时返回 `Ok(None)`；残留半条记录时按截断处理并报错。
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

    /// 消费一条完整记录，返回 `(内容类型, 明文)`。
    fn take_record(&mut self, total: usize) -> Result<(u8, Vec<u8>)> {
        let start = self.raw_pos;
        let end = start + total;
        let mut header = [0u8; RECORD_HEADER_LEN];
        header.copy_from_slice(&self.raw[start..start + RECORD_HEADER_LEN]);

        // ShadowTLS v3：伪装站点的加密记录被服务端包装成 [hmac4][XOR(体)]，先还原成标准 TLS 记录。
        if self.shadowtls_bridge.is_some() && header[0] == CT_APPLICATION_DATA {
            let bridge = self
                .shadowtls_bridge
                .as_mut()
                .expect("shadowtls bridge presence checked");
            let mut body = self.raw[start + RECORD_HEADER_LEN..end].to_vec();
            let restored = bridge.unwrap_record(&header, &mut body)?;
            self.raw_pos = end;
            self.compact_raw();
            return self.decrypt_restored(restored);
        }

        let (content_type, data) = match self.read_cipher.as_mut() {
            None => {
                if header[1] != 0x03 {
                    return Err(Error::tls("record: invalid legacy version"));
                }
                (header[0], self.raw[start + RECORD_HEADER_LEN..end].to_vec())
            }
            Some(cipher) => {
                if header[0] == CT_CHANGE_CIPHER_SPEC || header[0] == CT_ALERT {
                    // 密钥生效后仍会收到明文记录：中间盒兼容用的 CCS，以及未加密的告警
                    (header[0], self.raw[start + RECORD_HEADER_LEN..end].to_vec())
                } else {
                    if header[0] != CT_APPLICATION_DATA {
                        return Err(Error::tls(format!(
                            "record: unexpected outer content type {}",
                            header[0]
                        )));
                    }
                    let mut body = self.raw[start + RECORD_HEADER_LEN..end].to_vec();
                    let nonce = cipher.nonce();
                    cipher.advance()?;
                    let (content_type, new_len) = {
                        let plain = cipher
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
                }
            }
        };
        self.raw_pos = end;
        self.compact_raw();
        Ok((content_type, data))
    }

    /// 按标准 TLS 记录解密一条已还原的记录（完整字节：5 字节头 + 密文体）。
    ///
    /// 仅在 ShadowTLS 桥接还原后使用；调用方保证密钥已就绪。
    fn decrypt_restored(&mut self, record: Vec<u8>) -> Result<(u8, Vec<u8>)> {
        if record.len() < RECORD_HEADER_LEN {
            return Err(Error::tls("record: restored record truncated"));
        }
        let mut header = [0u8; RECORD_HEADER_LEN];
        header.copy_from_slice(&record[..RECORD_HEADER_LEN]);
        let cipher = self.read_cipher.as_mut().ok_or_else(|| {
            Error::tls("record: plaintext application data outside shadowtls unwrap")
        })?;
        let mut body = record[RECORD_HEADER_LEN..].to_vec();
        let nonce = cipher.nonce();
        cipher.advance()?;
        let (content_type, new_len) = {
            let plain = cipher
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
        Ok((content_type, body))
    }

    async fn next_record(&mut self) -> Result<(u8, Vec<u8>)> {
        let total = poll_fn(|cx| self.poll_fill_record(cx))
            .await
            .map_err(Error::Io)?
            .ok_or_else(|| Error::tls("peer closed the connection during handshake"))?;
        self.take_record(total)
    }

    fn update_read_key(&mut self) -> Result<()> {
        let suite = self
            .suite
            .ok_or_else(|| Error::internal("key update before handshake"))?;
        let mut next = vec![0u8; suite.hash_len()];
        expand_label(
            suite.hmac_alg(),
            &self.read_secret,
            b"traffic upd",
            b"",
            &mut next,
        )?;
        self.read_secret = next;
        self.read_cipher = Some(CipherState::new(suite, &self.read_secret)?);
        Ok(())
    }

    fn update_write_key(&mut self) -> Result<()> {
        let suite = self
            .suite
            .ok_or_else(|| Error::internal("key update before handshake"))?;
        let mut next = vec![0u8; suite.hash_len()];
        expand_label(
            suite.hmac_alg(),
            &self.write_secret,
            b"traffic upd",
            b"",
            &mut next,
        )?;
        self.write_secret = next;
        self.write_cipher = Some(CipherState::new(suite, &self.write_secret)?);
        Ok(())
    }
}

impl<S: AsyncWrite + Unpin> TlsStream<S> {
    /// 把一段明文封装成一条记录并追加到待写缓冲。
    fn seal_record(&mut self, content_type: u8, data: &[u8]) -> Result<()> {
        if data.len() > MAX_PLAINTEXT {
            return Err(Error::tls("record: plaintext too large"));
        }
        match self.write_cipher.as_mut() {
            None => {
                self.out.extend_from_slice(&[content_type, 0x03, 0x01]);
                self.out
                    .extend_from_slice(&(data.len() as u16).to_be_bytes());
                self.out.extend_from_slice(data);
            }
            Some(cipher) => {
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
                let nonce = cipher.nonce();
                cipher.advance()?;
                cipher
                    .key
                    .seal_in_place_append_tag(
                        aead::Nonce::assume_unique_for_key(nonce),
                        aead::Aad::from(&header[..]),
                        &mut inner,
                    )
                    .map_err(|_| Error::tls("record: encryption failed"))?;
                self.out.extend_from_slice(&header);
                self.out.extend_from_slice(&inner);
            }
        }
        Ok(())
    }

    /// 追加一条明文记录到待写缓冲。
    ///
    /// 仅用于 TLS 1.3 的兼容性 ChangeCipherSpec：它不受握手密钥保护，
    /// 也不消耗任何加密通道的序号。
    fn seal_plain_record(&mut self, content_type: u8, data: &[u8]) -> Result<()> {
        if data.len() > MAX_PLAINTEXT {
            return Err(Error::tls("record: plaintext too large"));
        }
        self.out.extend_from_slice(&[content_type, 0x03, 0x03]);
        self.out
            .extend_from_slice(&(data.len() as u16).to_be_bytes());
        self.out.extend_from_slice(data);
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

    async fn write_record(&mut self, content_type: u8, data: &[u8]) -> Result<()> {
        self.seal_record(content_type, data)?;
        poll_fn(|cx| self.poll_flush_out(cx)).await.map_err(Error::Io)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// 处理握手完成后的握手消息：NewSessionTicket 忽略，KeyUpdate 按要求更新密钥。
    fn handle_post_handshake(&mut self, data: &[u8]) -> Result<()> {
        let mut cursor = 0usize;
        while cursor < data.len() {
            let (msg_type, body, consumed) = match hello::parse_handshake_message(&data[cursor..])?
            {
                Some((msg_type, body, consumed)) => (msg_type, body.to_vec(), consumed),
                None => return Err(Error::tls("truncated post-handshake message")),
            };
            cursor += consumed;
            match msg_type {
                HS_NEW_SESSION_TICKET => {}
                HS_KEY_UPDATE => {
                    if body.len() != 1 || body[0] > 1 {
                        return Err(Error::tls("malformed key update"));
                    }
                    self.update_read_key()?;
                    if body[0] == 1 {
                        let mut message = vec![HS_KEY_UPDATE];
                        push_u24(&mut message, 1);
                        message.push(0);
                        self.seal_record(CT_HANDSHAKE, &message)?;
                        self.update_write_key()?;
                    }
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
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
                    if this.out_pos < this.out.len() {
                        match this.poll_flush_out(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {}
                        }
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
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
        // 上一帧已完整写出：清掉待确认计数，否则下一次 poll_write 会复用旧计数，
        // 把新数据误报成已写出（数据丢失）。
        this.write_pending = None;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_notify_sent && this.write_cipher.is_some() {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    ServerHello,
    EncryptedExtensions,
    Certificate,
    CertificateVerify,
    Finished,
    Done,
}

/// 与服务端完成 TLS 1.3 握手。
pub async fn connect<S>(io: S, config: &TlsConfig) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if config.reality.is_some() && config.shadowtls_password.is_some() {
        return Err(Error::config("shadowtls cannot be combined with reality"));
    }
    let mut stream = TlsStream::new(io);
    let rng = SystemRandom::new();
    let fill = |buffer: &mut [u8]| -> Result<()> {
        rng.fill(buffer)
            .map_err(|_| Error::tls("system random generator failed"))
    };

    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let mut hybrid_scalar = [0u8; 32];
    let mut x25519_scalar = [0u8; 32];
    fill(&mut random)?;
    fill(&mut session_id)?;
    fill(&mut hybrid_scalar)?;
    fill(&mut x25519_scalar)?;

    let hybrid_public = x25519(hybrid_scalar, X25519_BASEPOINT_BYTES);
    let x25519_public = x25519(x25519_scalar, X25519_BASEPOINT_BYTES);
    let (mlkem_decapsulation_key, mlkem_encapsulation_key) = MlKem768::generate_keypair();
    let mlkem_encapsulation_bytes = mlkem_encapsulation_key.to_bytes();
    if mlkem_encapsulation_bytes.len() != MLKEM768_EK_LEN {
        return Err(Error::internal("unexpected ML-KEM-768 key length"));
    }

    // REALITY 认证密钥：HKDF-SHA256(ikm = X25519(客户端标量, 服务端公钥), salt = random[..20], info = "REALITY")
    //
    // 服务端取的是"独立 X25519 份额"的公钥（若客户端同时提供了混合份额与独立份额），
    // 因此这里必须用 x25519_scalar，而不是 hybrid_scalar。
    let mut auth_key = None;
    if let Some(reality) = &config.reality {
        let shared = x25519(x25519_scalar, reality.server_public_key);
        let prk = hkdf_extract(&hmac::HMAC_SHA256, &random[..20], &shared);
        let mut key = [0u8; 32];
        hkdf_expand(&hmac::HMAC_SHA256, &prk, b"REALITY", &mut key)?;
        auth_key = Some(key);
    }

    let initial_session_id = if config.reality.is_some() {
        [0u8; 32]
    } else {
        session_id
    };
    let mut client_hello = hello::build_client_hello(&hello::ClientHelloInput {
        server_name: &config.server_name,
        alpn: &config.alpn,
        random,
        session_id: initial_session_id,
        mlkem_encapsulation_key: mlkem_encapsulation_bytes.as_slice(),
        hybrid_x25519_public: hybrid_public,
        x25519_public,
        shuffle_extensions: config.shuffle_extensions,
        fingerprint: config.fingerprint,
    })?;

    if let (Some(reality), Some(key)) = (&config.reality, &auth_key) {
        let mut plain = [0u8; 16];
        plain[..3].copy_from_slice(&reality.client_version);
        plain[3] = 0;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0) as u32;
        plain[4..8].copy_from_slice(&now.to_be_bytes());
        plain[8..16].copy_from_slice(&reality.short_id);

        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, key)
            .map_err(|_| Error::reality("invalid auth key length"))?;
        let sealing = aead::LessSafeKey::new(unbound);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&random[20..32]);
        let mut sealed = plain.to_vec();
        sealing
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(&client_hello[..]),
                &mut sealed,
            )
            .map_err(|_| Error::reality("failed to seal session id"))?;
        if sealed.len() != SESSION_ID_LEN {
            return Err(Error::reality("unexpected sealed session id length"));
        }
        client_hello[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN]
            .copy_from_slice(&sealed);
        session_id.copy_from_slice(&sealed);
    } else if let Some(password) = &config.shadowtls_password {
        // ShadowTLS v3：sessionID 前 28 字节保持随机，末 4 字节先按全零参与 HMAC 计算，
        // 再回填 HMAC-SHA1(password) 的前 4 字节。服务端用相同规则重算校验（sing-shadowtls
        // `generateSessionID` / `verifyClientHello`）。
        inject_shadowtls_session_id(&mut client_hello, password, &mut session_id);
    }

    // 诊断：可通过 BR_TLS_DUMP 环境变量导出 ClientHello 字节，便于逐扩展比对。
    if let Ok(path) = std::env::var("BR_TLS_DUMP") {
        if let Err(error) = std::fs::write(&path, &client_hello) {
            eprintln!("tls dump failed: {error}");
        }
    }
    stream.write_record(CT_HANDSHAKE, &client_hello).await?;
    let mut transcript = Transcript::new();
    transcript.update(&client_hello);

    let mut state = State::ServerHello;
    let mut handshake_buffer: Vec<u8> = Vec::new();
    let mut saw_change_cipher_spec = false;
    let mut suite: Option<Suite> = None;
    let mut handshake_secret: Vec<u8> = Vec::new();
    let mut client_handshake_secret: Vec<u8> = Vec::new();
    let mut server_handshake_secret: Vec<u8> = Vec::new();
    let mut leaf_fields: Option<CertificateFields> = None;

    loop {
        let (content_type, data) = stream.next_record().await?;
        match content_type {
            CT_CHANGE_CIPHER_SPEC => {
                saw_change_cipher_spec = true;
                continue;
            }
            CT_ALERT => return Err(alert_error(&data)),
            CT_HANDSHAKE => handshake_buffer.extend_from_slice(&data),
            other => {
                return Err(Error::tls(format!(
                    "unexpected record content type {other} during handshake"
                )))
            }
        }

        let mut cursor = 0usize;
        while cursor < handshake_buffer.len() {
            let (msg_type, body, consumed) =
                match hello::parse_handshake_message(&handshake_buffer[cursor..])? {
                    Some((msg_type, body, consumed)) => (msg_type, body.to_vec(), consumed),
                    None => break,
                };
            let raw = handshake_buffer[cursor..cursor + consumed].to_vec();
            cursor += consumed;

            match state {
                State::ServerHello => {
                    if msg_type != HS_SERVER_HELLO {
                        return Err(Error::tls(format!(
                            "expected ServerHello, got handshake message {msg_type}"
                        )));
                    }
                    let server_hello = hello::parse_server_hello(&body)?;
                    if server_hello.is_hello_retry_request {
                        return Err(Error::tls("hello retry request is not supported"));
                    }
                    if server_hello.supported_version != Some(TLS13_VERSION) {
                        return Err(Error::tls(format!(
                            "server did not negotiate TLS 1.3 (supported_versions={:?}, cipher_suite={:#06x}, session_id_echo_len={}, extensions={:?})",
                            server_hello.supported_version,
                            server_hello.cipher_suite,
                            server_hello.session_id.len(),
                            server_hello.extension_types
                        )));
                    }
                    if server_hello.session_id != session_id {
                        return Err(Error::tls("server hello session id mismatch"));
                    }
                    // ShadowTLS v3：从 ServerHello 提取服务端随机数并建立桥接还原层，
                    // 之后伪装站点的加密握手记录（外层 applicationData）都带 [hmac][xor] 包装。
                    if config.shadowtls_password.is_some() {
                        stream.server_random = Some(server_hello.random);
                        stream.shadowtls_bridge = Some(ShadowTlsBridge::new(
                            config
                                .shadowtls_password
                                .as_deref()
                                .expect("password checked above"),
                            &server_hello.random,
                        ));
                    }
                    let negotiated = Suite::from_id(server_hello.cipher_suite).ok_or_else(|| {
                        Error::tls(format!(
                            "unsupported cipher suite {:#06x}",
                            server_hello.cipher_suite
                        ))
                    })?;
                    let (group, share) = server_hello
                        .key_share
                        .ok_or_else(|| Error::tls("server hello without key_share"))?;
                    let shared_secret = match group {
                        GROUP_X25519MLKEM768 => {
                            if share.len() != MLKEM768_CT_LEN + 32 {
                                return Err(Error::tls("invalid X25519MLKEM768 server share"));
                            }
                            let (ciphertext, peer) = share.split_at(MLKEM768_CT_LEN);
                            let mlkem_secret = mlkem_decapsulation_key
                                .decapsulate_slice(ciphertext)
                                .map_err(|_| Error::tls("ML-KEM decapsulation failed"))?;
                            let mut peer_public = [0u8; 32];
                            peer_public.copy_from_slice(peer);
                            let x25519_secret = x25519(hybrid_scalar, peer_public);
                            if x25519_secret == [0u8; 32] {
                                return Err(Error::tls("degenerate X25519 shared secret"));
                            }
                            let mut combined = Vec::with_capacity(64);
                            combined.extend_from_slice(&mlkem_secret);
                            combined.extend_from_slice(&x25519_secret);
                            combined
                        }
                        GROUP_X25519 => {
                            if share.len() != 32 {
                                return Err(Error::tls("invalid X25519 server share"));
                            }
                            let mut peer_public = [0u8; 32];
                            peer_public.copy_from_slice(&share);
                            let secret = x25519(x25519_scalar, peer_public);
                            if secret == [0u8; 32] {
                                return Err(Error::tls("degenerate X25519 shared secret"));
                            }
                            secret.to_vec()
                        }
                        other => {
                            return Err(Error::tls(format!(
                                "unsupported key share group {other:#06x}"
                            )))
                        }
                    };

                    transcript.update(&raw);

                    let hash_len = negotiated.hash_len();
                    let zeros = vec![0u8; hash_len];
                    let empty_hash = digest::digest(negotiated.digest_alg(), b"")
                        .as_ref()
                        .to_vec();
                    let early_secret = hkdf_extract(negotiated.hmac_alg(), &zeros, &zeros);
                    let mut derived = vec![0u8; hash_len];
                    expand_label(
                        negotiated.hmac_alg(),
                        &early_secret,
                        b"derived",
                        &empty_hash,
                        &mut derived,
                    )?;
                    handshake_secret = hkdf_extract(negotiated.hmac_alg(), &derived, &shared_secret);
                    let transcript_hash = transcript.hash(negotiated.digest_alg());
                    client_handshake_secret = vec![0u8; hash_len];
                    server_handshake_secret = vec![0u8; hash_len];
                    expand_label(
                        negotiated.hmac_alg(),
                        &handshake_secret,
                        b"c hs traffic",
                        &transcript_hash,
                        &mut client_handshake_secret,
                    )?;
                    expand_label(
                        negotiated.hmac_alg(),
                        &handshake_secret,
                        b"s hs traffic",
                        &transcript_hash,
                        &mut server_handshake_secret,
                    )?;

                    stream.read_cipher =
                        Some(CipherState::new(negotiated, &server_handshake_secret)?);
                    stream.write_cipher =
                        Some(CipherState::new(negotiated, &client_handshake_secret)?);
                    stream.suite = Some(negotiated);
                    suite = Some(negotiated);
                    state = State::EncryptedExtensions;
                }
                State::EncryptedExtensions => {
                    if msg_type != HS_ENCRYPTED_EXTENSIONS {
                        return Err(Error::tls(format!(
                            "expected EncryptedExtensions, got handshake message {msg_type}"
                        )));
                    }
                    let extensions = hello::parse_encrypted_extensions(&body)?;
                    stream.info.alpn = extensions.alpn;
                    transcript.update(&raw);
                    state = State::Certificate;
                }
                State::Certificate => {
                    if msg_type == HS_CERTIFICATE_REQUEST {
                        return Err(Error::tls("client certificate requests are not supported"));
                    }
                    if msg_type != HS_CERTIFICATE {
                        return Err(Error::tls(format!(
                            "expected Certificate, got handshake message {msg_type}"
                        )));
                    }
                    let entries = hello::parse_certificate_message(&body)?;
                    let certificates: Vec<Vec<u8>> =
                        entries.into_iter().map(|entry| entry.der).collect();
                    transcript.update(&raw);

                    let leaf = &certificates[0];
                    let intermediates = &certificates[1..];
                    match (&config.reality, &auth_key) {
                        (Some(_), Some(key)) => {
                            if cert::reality_certificate_matches(leaf, key)? {
                                stream.info.reality_verified = true;
                            } else {
                                cert::verify_chain(leaf, intermediates, &config.server_name)
                                    .map_err(|e| e.context("reality: unverified certificate"))?;
                                return Err(Error::reality(
                                    "received real certificate (potential MITM or redirection)",
                                ));
                            }
                        }
                        _ => match config.verify {
                            VerifyMode::Chain => {
                                cert::verify_chain(leaf, intermediates, &config.server_name)?
                            }
                            VerifyMode::Insecure => {}
                        },
                    }
                    leaf_fields = Some(cert::parse_x509(leaf)?);
                    stream.info.peer_certificates = certificates;
                    state = State::CertificateVerify;
                }
                State::CertificateVerify => {
                    if msg_type != HS_CERTIFICATE_VERIFY {
                        return Err(Error::tls(format!(
                            "expected CertificateVerify, got handshake message {msg_type}"
                        )));
                    }
                    let negotiated = suite
                        .ok_or_else(|| Error::internal("certificate verify without suite"))?;
                    let fields = leaf_fields
                        .as_ref()
                        .ok_or_else(|| Error::internal("certificate verify before certificate"))?;
                    let verify = hello::parse_certificate_verify(&body)?;
                    let transcript_hash = transcript.hash(negotiated.digest_alg());
                    let mut signed = Vec::with_capacity(64 + 33 + 1 + transcript_hash.len());
                    signed.extend_from_slice(&[0x20u8; 64]);
                    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                    signed.push(0x00);
                    signed.extend_from_slice(&transcript_hash);
                    cert::verify_certificate_verify(
                        fields,
                        verify.scheme,
                        &signed,
                        &verify.signature,
                    )?;
                    transcript.update(&raw);
                    state = State::Finished;
                }
                State::Finished => {
                    if msg_type != HS_FINISHED {
                        return Err(Error::tls(format!(
                            "expected Finished, got handshake message {msg_type}"
                        )));
                    }
                    let negotiated =
                        suite.ok_or_else(|| Error::internal("finished without suite"))?;
                    let hash_len = negotiated.hash_len();
                    let zeros = vec![0u8; hash_len];
                    let empty_hash = digest::digest(negotiated.digest_alg(), b"")
                        .as_ref()
                        .to_vec();

                    let mut finished_key = vec![0u8; hash_len];
                    expand_label(
                        negotiated.hmac_alg(),
                        &server_handshake_secret,
                        b"finished",
                        b"",
                        &mut finished_key,
                    )?;
                    let transcript_hash = transcript.hash(negotiated.digest_alg());
                    let expected = hmac_sign(negotiated.hmac_alg(), &finished_key, &transcript_hash);
                    if !ct_eq(&expected, &body) {
                        return Err(Error::tls("server finished verify_data mismatch"));
                    }
                    transcript.update(&raw);

                    let mut derived = vec![0u8; hash_len];
                    expand_label(
                        negotiated.hmac_alg(),
                        &handshake_secret,
                        b"derived",
                        &empty_hash,
                        &mut derived,
                    )?;
                    let master_secret = hkdf_extract(negotiated.hmac_alg(), &derived, &zeros);
                    let application_hash = transcript.hash(negotiated.digest_alg());
                    let mut client_application_secret = vec![0u8; hash_len];
                    let mut server_application_secret = vec![0u8; hash_len];
                    expand_label(
                        negotiated.hmac_alg(),
                        &master_secret,
                        b"c ap traffic",
                        &application_hash,
                        &mut client_application_secret,
                    )?;
                    expand_label(
                        negotiated.hmac_alg(),
                        &master_secret,
                        b"s ap traffic",
                        &application_hash,
                        &mut server_application_secret,
                    )?;

                    let mut client_finished_key = vec![0u8; hash_len];
                    expand_label(
                        negotiated.hmac_alg(),
                        &client_handshake_secret,
                        b"finished",
                        b"",
                        &mut client_finished_key,
                    )?;
                    let client_verify_data =
                        hmac_sign(negotiated.hmac_alg(), &client_finished_key, &application_hash);
                    let mut client_finished = vec![HS_FINISHED];
                    push_u24(&mut client_finished, client_verify_data.len());
                    client_finished.extend_from_slice(&client_verify_data);

                    if saw_change_cipher_spec {
                        // 中间盒兼容用的 CCS：明文发送，绝不能走加密通道
                        stream.seal_plain_record(CT_CHANGE_CIPHER_SPEC, &[0x01])?;
                    }
                    stream.write_record(CT_HANDSHAKE, &client_finished).await?;

                    stream.read_cipher =
                        Some(CipherState::new(negotiated, &server_application_secret)?);
                    stream.write_cipher =
                        Some(CipherState::new(negotiated, &client_application_secret)?);
                    stream.read_secret = server_application_secret;
                    stream.write_secret = client_application_secret;
                    stream.info.cipher_suite = negotiated.id();
                    state = State::Done;
                    break;
                }
                State::Done => break,
            }
        }
        handshake_buffer.drain(..cursor);
        if state == State::Done {
            break;
        }
    }

    if !handshake_buffer.is_empty() {
        stream.handle_post_handshake(&handshake_buffer)?;
    }

    hybrid_scalar.zeroize();
    x25519_scalar.zeroize();
    if let Some(key) = auth_key.as_mut() {
        key.zeroize();
    }
    handshake_secret.zeroize();
    client_handshake_secret.zeroize();
    server_handshake_secret.zeroize();

    // ShadowTLS v3：握手期间至少成功还原过一条桥接记录，否则视为流量被劫持
    //（对齐 sing-shadowtls 的 "traffic hijacked" 检查）。
    if let Some(bridge) = &stream.shadowtls_bridge {
        if !bridge.verified() {
            return Err(Error::tls("shadowtls: traffic hijacked"));
        }
    }

    Ok(stream)
}

/// ShadowTLS v3：对已构建的 ClientHello 注入 HMAC 认证 sessionID。
///
/// 规则（对齐 sing-shadowtls `generateSessionID`）：sessionID 前 28 字节为随机数、
/// 末 4 字节先按全零参与 HMAC 计算，再把 HMAC-SHA1(password) 摘要的前 4 字节回填；
/// HMAC 输入为 `hello[:39] || sessionID || hello[71:]`。`session_id` 就地更新为注入后的值。
fn inject_shadowtls_session_id(
    client_hello: &mut [u8],
    password: &str,
    session_id: &mut [u8; SESSION_ID_LEN],
) {
    let mut sid = [0u8; SESSION_ID_LEN];
    sid[..SESSION_ID_LEN - 4].copy_from_slice(&session_id[..SESSION_ID_LEN - 4]);
    let mut ctx = hmac_sha1::HmacSha1Chain::new(password.as_bytes());
    ctx.update(&client_hello[..SESSION_ID_OFFSET]);
    ctx.update(&sid);
    ctx.update(&client_hello[SESSION_ID_OFFSET + SESSION_ID_LEN..]);
    let tag = ctx.tag();
    sid[SESSION_ID_LEN - 4..].copy_from_slice(&tag[..4]);
    client_hello[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN].copy_from_slice(&sid);
    *session_id = sid;
}

/// ShadowTLS v3 客户端握手产物：已拆掉 TLS 的裸流、服务端随机数与桥接 HMAC 状态。
pub struct ShadowTlsHandshake<S> {
    /// 底层裸流（含握手期间已读入、尚未消费的记录残留）。
    pub raw: RawStream<S>,
    /// ServerHello 中的服务端随机数。
    pub server_random: [u8; 32],
    /// 握手期间未消费完的桥接 HMAC 链（数据通道用它吃掉迟到的桥接记录）。
    pub bridge_hmac: hmac_sha1::HmacSha1Chain,
    /// ShadowTLS 密码（数据通道三条 HMAC 链的密钥材料）。
    pub password: String,
}

/// 以 ShadowTLS v3 方式与 `server_name` 指定的伪装站点完成真实 TLS 1.3 握手
///（ClientHello sessionID 注入 HMAC 认证），握手完成后拆掉 TLS 返回裸流。
///
/// 要求 `config.shadowtls_password` 已设置；伪装站点证书默认走系统信任链校验。
pub async fn connect_shadowtls<S>(io: S, config: &TlsConfig) -> Result<ShadowTlsHandshake<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let password = config
        .shadowtls_password
        .clone()
        .ok_or_else(|| Error::tls("shadowtls handshake requires shadowtls_password in tls config"))?;
    let mut stream = connect(io, config).await?;
    let mut bridge = stream
        .shadowtls_bridge
        .take()
        .ok_or_else(|| Error::internal("shadowtls handshake did not initialize bridge"))?;
    let server_random = stream
        .server_random
        .ok_or_else(|| Error::internal("shadowtls handshake did not capture server random"))?;
    if !bridge.verified() {
        return Err(Error::tls("shadowtls: traffic hijacked"));
    }
    let bridge_hmac = bridge.take_hmac_state();
    let raw = stream.into_raw();
    Ok(ShadowTlsHandshake {
        raw,
        server_random,
        bridge_hmac,
        password,
    })
}

#[cfg(test)]
impl<S> RawStream<S> {
    pub(crate) fn new_for_test(io: S) -> Self {
        Self {
            io,
            pending: Vec::new(),
            pending_pos: 0,
        }
    }
}

/// 测试辅助：直接构造握手产物（绕过真实 TLS 握手），供协议层数据通道单测使用。
#[cfg(test)]
pub(crate) fn handshake_for_test<S>(
    io: S,
    server_random: [u8; 32],
    password: &str,
) -> ShadowTlsHandshake<S> {
    let mut ctx = hmac_sha1::HmacSha1Chain::new(password.as_bytes());
    ctx.update(&server_random);
    ShadowTlsHandshake {
        raw: RawStream::new_for_test(io),
        server_random,
        bridge_hmac: ctx,
        password: password.to_string(),
    }
}

/// 测试辅助：暴露 ClientHello 的 sessionID HMAC 注入。
#[cfg(test)]
pub(crate) fn inject_shadowtls_session_id_for_test(
    hello: &mut [u8],
    password: &str,
    session_id: &mut [u8; SESSION_ID_LEN],
) {
    inject_shadowtls_session_id(hello, password, session_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn hkdf_matches_rfc5869_case1() {
        let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract(&hmac::HMAC_SHA256, &salt, &ikm);
        assert_eq!(
            prk,
            hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        let mut okm = vec![0u8; 42];
        hkdf_expand(&hmac::HMAC_SHA256, &prk, &info, &mut okm).unwrap();
        assert_eq!(
            okm,
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
    }

    #[test]
    fn hkdf_expand_handles_multi_block_output() {
        let prk = [0x0bu8; 32];
        let mut out = vec![0u8; 100];
        hkdf_expand(&hmac::HMAC_SHA256, &prk, b"info", &mut out).unwrap();
        let mut prefix = vec![0u8; 32];
        hkdf_expand(&hmac::HMAC_SHA256, &prk, b"info", &mut prefix).unwrap();
        assert_eq!(&out[..32], &prefix[..]);
    }

    #[test]
    fn expand_label_rejects_oversized_fields() {
        let mut out = [0u8; 16];
        let long_label = vec![b'a'; 250];
        assert!(expand_label(&hmac::HMAC_SHA256, &[0u8; 32], &long_label, b"", &mut out).is_err());
    }

    #[test]
    fn cipher_state_nonce_xors_sequence() {
        let suite = Suite::Aes128GcmSha256;
        let mut cipher = CipherState::new(suite, &[7u8; 32]).unwrap();
        let base = cipher.nonce();
        cipher.advance().unwrap();
        let next = cipher.nonce();
        assert_eq!(base[11] ^ next[11], 1);
        for index in 0..11 {
            assert_eq!(base[index], next[index]);
        }
    }

    #[test]
    fn suite_properties() {
        assert_eq!(Suite::Aes128GcmSha256.key_len(), 16);
        assert_eq!(Suite::Aes256GcmSha384.key_len(), 32);
        assert_eq!(Suite::Aes256GcmSha384.hash_len(), 48);
        assert_eq!(Suite::ChaCha20Poly1305Sha256.hash_len(), 32);
        assert_eq!(Suite::from_id(0x1302).unwrap().id(), 0x1302);
        assert!(Suite::from_id(0x1304).is_none());
    }

    #[test]
    fn reality_auth_pads_short_id() {
        let auth = RealityAuth::new([1u8; 32], &[0xab, 0xcd], [25, 12, 0]).unwrap();
        assert_eq!(auth.short_id, [0xab, 0xcd, 0, 0, 0, 0, 0, 0]);
        assert!(RealityAuth::new([1u8; 32], &[0u8; 9], [25, 12, 0]).is_err());
    }
}
