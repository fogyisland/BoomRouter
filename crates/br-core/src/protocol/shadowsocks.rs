//! Shadowsocks 出站客户端（AEAD 2017 与 AEAD 2022 两代协议）。
//!
//! - 旧版 AEAD（`aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`）：
//!   密钥由 `EVP_BytesToKey(MD5)` 派生，连接级 salt + `HKDF-SHA1` 得到会话子密钥，
//!   分块格式为「长度块 + 数据块」；nonce 为 12 字节全零初值 + 4 字节小端计数器
//!   （SIP004）。响应方向使用服务端新 salt 派生的独立子密钥。
//! - AEAD 2022（`2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` /
//!   `2022-blake3-chacha20-poly1305`）：使用预共享密钥（Base64），
//!   子密钥由 `blake3::derive_key("shadowsocks 2022 session subkey", psk || salt)` 得到，
//!   请求流带两个独立的加密头块，响应流另用服务端 salt 派生的子密钥。
//!
//! UDP（SIP022）：仅 2022 系列加密支持。每个报文独立加密——AES 方法用
//! `blake3::derive_key("shadowsocks 2022 session subkey", psk || session_id)` 派生子密钥，
//! 明文头 `session_id || packet_id`（16B）先做 AEAD 的 nonce 来源（取 `[4..16]`），
//! 整体加密后再对头部整块 AES-ECB(PSK) 加密（参考 shadowsocks-rust
//! `encrypt_message` 的顺序）；ChaCha 方法直接用 PSK 加密、12 字节随机 nonce 前置。
//! 服务端回包用 `psk || server_session_id` 重新派生密钥并校验会话、时间戳与
//! 目标地址；旧版 AEAD 不实现 UDP（`outbound::connect_udp` 明确报「不支持」）。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::config::{NodeConfig, ProtocolAuth};
use crate::crypto::md5;
use crate::dial::{connect_tcp, timeout_at};
use crate::error::{Error, Result};
use crate::protocol::address::Address;

/// AEAD 标签长度。
const TAG_LEN: usize = 16;
/// 旧版 AEAD 的数据块上限（0x3FFF）。
const LEGACY_MAX_CHUNK: usize = 0x3FFF;
/// 2022 版的数据块上限。
const MODERN_MAX_CHUNK: usize = 0xFFFF;
/// 2022 版填充长度上限。
const MAX_PADDING: usize = 900;
/// 2022 版的子密钥派生上下文。
const SESSION_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
/// 旧版 AEAD 的子密钥派生 info。
const LEGACY_SUBKEY_INFO: &[u8] = b"ss-subkey";

/// 支持的加密方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// aes-128-gcm（2017）
    Aes128Gcm,
    /// aes-256-gcm（2017）
    Aes256Gcm,
    /// chacha20-poly1305（2017）
    ChaCha20Poly1305,
    /// 2022-blake3-aes-128-gcm
    Aes128Gcm2022,
    /// 2022-blake3-aes-256-gcm
    Aes256Gcm2022,
    /// 2022-blake3-chacha20-poly1305
    ChaCha20Poly13052022,
}

impl Method {
    /// 解析加密方式名。
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "aes-128-gcm" => Ok(Method::Aes128Gcm),
            "aes-256-gcm" => Ok(Method::Aes256Gcm),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => Ok(Method::ChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Ok(Method::Aes128Gcm2022),
            "2022-blake3-aes-256-gcm" => Ok(Method::Aes256Gcm2022),
            "2022-blake3-chacha20-poly1305" => Ok(Method::ChaCha20Poly13052022),
            other => Err(Error::unsupported(format!(
                "shadowsocks method {other:?} is not supported"
            ))),
        }
    }

    /// 主密钥长度（字节）。
    pub fn key_len(self) -> usize {
        match self {
            Method::Aes128Gcm => 16,
            Method::Aes256Gcm => 32,
            Method::ChaCha20Poly1305 => 32,
            Method::Aes128Gcm2022 => 16,
            Method::Aes256Gcm2022 => 32,
            Method::ChaCha20Poly13052022 => 32,
        }
    }

    /// 连接级 salt 长度（字节）。
    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    /// 是否为 AEAD 2022。
    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Method::Aes128Gcm2022 | Method::Aes256Gcm2022 | Method::ChaCha20Poly13052022
        )
    }

    /// 数据块上限。
    pub fn max_chunk(self) -> usize {
        if self.is_2022() {
            MODERN_MAX_CHUNK
        } else {
            LEGACY_MAX_CHUNK
        }
    }

    /// 构造 AEAD 密钥。
    fn key(self, bytes: &[u8]) -> Result<LessSafeKey> {
        let unbound = match self {
            Method::Aes128Gcm | Method::Aes128Gcm2022 => {
                UnboundKey::new(&AES_128_GCM, bytes).map_err(|_| Error::internal("invalid aes-128 key"))?
            }
            Method::Aes256Gcm | Method::Aes256Gcm2022 => {
                UnboundKey::new(&AES_256_GCM, bytes).map_err(|_| Error::internal("invalid aes-256 key"))?
            }
            Method::ChaCha20Poly1305 | Method::ChaCha20Poly13052022 => {
                UnboundKey::new(&CHACHA20_POLY1305, bytes)
                    .map_err(|_| Error::internal("invalid chacha20 key"))?
            }
        };
        Ok(LessSafeKey::new(unbound))
    }
}

/// 加密器：密钥 + nonce 计数器。
#[derive(Clone)]
struct Cipher {
    key: LessSafeKey,
    /// nonce 前缀（两代 AEAD 均用全零初值 + 4 字节小端计数器，符合 SIP004 / SIP022）。
    prefix: [u8; 8],
    counter: u32,
}

impl Cipher {
    fn new(key: LessSafeKey, prefix: [u8; 8]) -> Self {
        Self {
            key,
            prefix,
            counter: 0,
        }
    }

    /// 构造当前 nonce 并递增计数器。
    fn next_nonce(&mut self) -> Nonce {
        let mut bytes = [0u8; 12];
        bytes[..8].copy_from_slice(&self.prefix);
        bytes[8..].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        Nonce::assume_unique_for_key(bytes)
    }

    /// 加密一段数据（输出密文 + 标签）。
    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut buffer = plaintext.to_vec();
        let nonce = self.next_nonce();
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), &mut buffer)
            .map_err(|_| Error::internal("shadowsocks encryption failed"))?;
        buffer.extend_from_slice(tag.as_ref());
        Ok(buffer)
    }

    /// 解密一段数据（密文 + 标签）。
    fn open(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() < TAG_LEN {
            return Err(Error::protocol("shadowsocks chunk is too short"));
        }
        let (ciphertext, tag) = data.split_at(data.len() - TAG_LEN);
        let mut buffer = ciphertext.to_vec();
        let nonce = self.next_nonce();
        let tag = ring::aead::Tag::try_from(tag)
            .map_err(|_| Error::protocol("shadowsocks chunk tag is malformed"))?;
        self.key
            .open_in_place_separate_tag(nonce, Aad::empty(), tag, &mut buffer, 0..)
            .map_err(|_| Error::protocol("shadowsocks chunk authentication failed"))?;
        Ok(buffer)
    }
}

/// 生成随机字节。
fn random_bytes(len: usize) -> Result<Vec<u8>> {
    use ring::rand::SecureRandom;
    let mut buffer = vec![0u8; len];
    ring::rand::SystemRandom::new()
        .fill(&mut buffer)
        .map_err(|_| Error::internal("secure random source failed"))?;
    Ok(buffer)
}

/// 旧版 AEAD：口令 → 主密钥（`EVP_BytesToKey`）。
fn legacy_master_key(method: Method, password: &str) -> Vec<u8> {
    let (key, _iv) = md5::evp_bytes_to_key(password.as_bytes(), method.key_len(), 0);
    key
}

/// 旧版 AEAD：由主密钥与 salt 派生会话子密钥。
fn legacy_subkey(method: Method, master_key: &[u8], salt: &[u8]) -> Result<Vec<u8>> {
    let salt_key = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let prk = salt_key.extract(master_key);
    let okm = prk
        .expand(&[LEGACY_SUBKEY_INFO], OutputLength(method.key_len()))
        .map_err(|_| Error::internal("shadowsocks hkdf expansion failed"))?;
    let mut out = vec![0u8; method.key_len()];
    okm.fill(&mut out)
        .map_err(|_| Error::internal("shadowsocks hkdf fill failed"))?;
    Ok(out)
}

/// HKDF 输出长度（`ring` 用 `KeyType` 表达）。
struct OutputLength(usize);

impl ring::hkdf::KeyType for OutputLength {
    fn len(&self) -> usize {
        self.0
    }
}

/// 2022 版：由预共享密钥与 salt 派生会话子密钥。
fn modern_subkey(method: Method, psk: &[u8], salt: &[u8]) -> Result<Vec<u8>> {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    let key = blake3::derive_key(SESSION_SUBKEY_CONTEXT, &material);
    Ok(key[..method.key_len()].to_vec())
}

/// 解析 2022 版的预共享密钥（Base64）。
fn parse_psk(method: Method, password: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let engines: [&base64::engine::general_purpose::GeneralPurpose; 4] = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(password) {
            if bytes.len() == method.key_len() {
                return Ok(bytes);
            }
        }
    }
    Err(Error::config(format!(
        "shadowsocks 2022 pre-shared key must be {} bytes of base64",
        method.key_len()
    )))
}

/// 读取方向的状态机。
enum ReadPhase {
    /// 旧版 AEAD：先读服务端 salt 并派生读子密钥。
    LegacySalt,
    /// 旧版 AEAD / 2022 后续块：直接读长度块。
    Legacy,
    /// 2022 版：先读服务端 salt。
    ModernSalt,
    /// 2022 版：读响应固定头。
    ModernHeader,
    /// 2022 版：读首个数据块。
    ModernPayload,
}

/// Shadowsocks TCP 流：把明文读写转换成加密分块。
pub struct ShadowsocksStream<S> {
    inner: S,
    write: Cipher,
    read: Cipher,
    /// 加密方式（用于派生 2022 响应子密钥）。
    method: Method,
    /// 2022 版的预共享密钥。
    psk: Option<Vec<u8>>,
    /// 旧版 AEAD 的主密钥（用来由服务端 salt 派生读子密钥）。
    legacy_master: Option<Vec<u8>>,
    /// 待发送的明文缓冲。
    pending: Vec<u8>,
    /// 待写出的密文块。
    out_block: Vec<u8>,
    /// 写入游标。
    out_cursor: usize,
    /// 已解密的明文。
    inbound: Vec<u8>,
    /// 读取游标。
    cursor: usize,
    /// 数据块上限。
    max_chunk: usize,
    /// 读取状态。
    phase: ReadPhase,
    /// 2022 版响应头的目标长度。
    modern_payload_len: usize,
}

impl<S: AsyncRead + Unpin> ShadowsocksStream<S> {
    /// 读取方向取一个明文块；返回 `None` 表示对端关闭。
    fn poll_next_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Vec<u8>>>> {
        loop {
            match self.phase {
                ReadPhase::LegacySalt => {
                    // 旧版 AEAD 的响应流以服务端生成的新 salt 开头，
                    // 读子密钥必须由它派生（不能复用请求方向的密钥/nonce 状态）。
                    let salt_len = self.method.salt_len();
                    let mut salt = vec![0u8; salt_len];
                    match poll_read_exact(Pin::new(&mut self.inner), &mut salt, cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(false)) => return Poll::Ready(Ok(None)),
                        Poll::Ready(Ok(true)) => {}
                    }
                    let master = match self.legacy_master.clone() {
                        Some(master) => master,
                        None => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "missing shadowsocks master key",
                            )))
                        }
                    };
                    let subkey = match legacy_subkey(self.method, &master, &salt) {
                        Ok(key) => key,
                        Err(error) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                error.to_string(),
                            )))
                        }
                    };
                    match self.method.key(&subkey) {
                        Ok(key) => self.read = Cipher::new(key, [0u8; 8]),
                        Err(error) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                error.to_string(),
                            )))
                        }
                    }
                    self.phase = ReadPhase::Legacy;
                }
                ReadPhase::Legacy => {
                    let mut length_block = vec![0u8; 2 + TAG_LEN];
                    match poll_read_exact(Pin::new(&mut self.inner), &mut length_block, cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(false)) => return Poll::Ready(Ok(None)),
                        Poll::Ready(Ok(true)) => {}
                    }
                    let length = match self.read.open(&length_block) {
                        Ok(value) if value.len() == 2 => {
                            usize::from(u16::from_be_bytes([value[0], value[1]]))
                        }
                        Ok(_) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "shadowsocks length block is malformed",
                            )))
                        }
                        Err(error) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                error.to_string(),
                            )))
                        }
                    };
                    match self.poll_read_payload(cx, length) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(None)) => return Poll::Ready(Ok(None)),
                        Poll::Ready(Ok(Some(chunk))) => return Poll::Ready(Ok(Some(chunk))),
                    }
                }
                ReadPhase::ModernSalt => {
                    let salt_len = self.method.salt_len();
                    let mut salt = vec![0u8; salt_len];
                    match poll_read_exact(Pin::new(&mut self.inner), &mut salt, cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(false)) => return Poll::Ready(Ok(None)),
                        Poll::Ready(Ok(true)) => {}
                    }
                    let psk = self.psk.clone().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "missing shadowsocks psk")
                    })?;
                    let subkey = match modern_subkey(self.method, &psk, &salt) {
                        Ok(key) => key,
                        Err(error) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                error.to_string(),
                            )))
                        }
                    };
                    match self.method.key(&subkey) {
                        Ok(key) => self.read = Cipher::new(key, [0u8; 8]),
                        Err(error) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                error.to_string(),
                            )))
                        }
                    }
                    self.phase = ReadPhase::ModernHeader;
                }
                ReadPhase::ModernHeader => {
                    // 响应固定头：类型(1) + 时间戳(8) + 请求 salt(16/32) + 长度(2)
                    let fixed_len = 1 + 8 + self.method.salt_len() + 2;
                    let mut block = vec![0u8; fixed_len + TAG_LEN];
                    match poll_read_exact(Pin::new(&mut self.inner), &mut block, cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(false)) => return Poll::Ready(Ok(None)),
                        Poll::Ready(Ok(true)) => {}
                    }
                    let header = match self.read.open(&block) {
                        Ok(value) => value,
                        Err(error) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                error.to_string(),
                            )))
                        }
                    };
                    if header.len() < fixed_len {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadowsocks response header is malformed",
                        )));
                    }
                    let length = usize::from(u16::from_be_bytes([
                        header[fixed_len - 2],
                        header[fixed_len - 1],
                    ]));
                    self.modern_payload_len = length;
                    self.phase = ReadPhase::ModernPayload;
                }
                ReadPhase::ModernPayload => {
                    let length = self.modern_payload_len;
                    match self.poll_read_payload(cx, length) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(None)) => return Poll::Ready(Ok(None)),
                        Poll::Ready(Ok(Some(chunk))) => {
                            // 首个数据块之后回到常规的长度块流程。
                            self.phase = ReadPhase::Legacy;
                            return Poll::Ready(Ok(Some(chunk)));
                        }
                    }
                }
            }
        }
    }

    /// 读取并解密一个数据块。
    fn poll_read_payload(&mut self, cx: &mut Context<'_>, length: usize) -> Poll<io::Result<Option<Vec<u8>>>> {
        let mut block = vec![0u8; length + TAG_LEN];
        match poll_read_exact(Pin::new(&mut self.inner), &mut block, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(false)) => Poll::Ready(Ok(None)),
            Poll::Ready(Ok(true)) => match self.read.open(&block) {
                Ok(plaintext) => Poll::Ready(Ok(Some(plaintext))),
                Err(error) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    error.to_string(),
                ))),
            },
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ShadowsocksStream<S> {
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
            match this.poll_next_chunk(cx) {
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ShadowsocksStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.pending.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            while this.out_cursor < this.out_block.len() {
                let cursor = this.out_cursor;
                let block = &mut this.out_block;
                let written = match AsyncWrite::poll_write(
                    Pin::new(&mut this.inner),
                    cx,
                    &block[cursor..],
                ) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "shadowsocks stream write returned zero",
                        )))
                    }
                    Poll::Ready(Ok(count)) => count,
                };
                this.out_cursor += written;
            }
            this.out_block.clear();
            this.out_cursor = 0;
            if this.pending.is_empty() {
                break;
            }
            // 还有待发送明文：继续切块加密直至 pending 清空（或底层阻塞）。
            let take = this.pending.len().min(this.max_chunk);
            let payload: Vec<u8> = this.pending.drain(..take).collect();
            let mut block = match this.write.seal(&(payload.len() as u16).to_be_bytes()) {
                Ok(block) => block,
                Err(error) => return Poll::Ready(Err(io::Error::other(error.to_string()))),
            };
            match this.write.seal(&payload) {
                Ok(encrypted) => block.extend_from_slice(&encrypted),
                Err(error) => return Poll::Ready(Err(io::Error::other(error.to_string()))),
            }
            this.out_block = block;
            this.out_cursor = 0;
        }
        match AsyncWrite::poll_flush(Pin::new(&mut this.inner), cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => Poll::Ready(result),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut *this).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => match AsyncWrite::poll_shutdown(Pin::new(&mut this.inner), cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(result) => Poll::Ready(result),
            },
        }
    }
}

/// 从内部流读取并要求读满 `buffer`；返回 `false` 表示对端在读满之前关闭。
fn poll_read_exact<S: AsyncRead + Unpin>(
    mut stream: Pin<&mut S>,
    buffer: &mut [u8],
    cx: &mut Context<'_>,
) -> Poll<io::Result<bool>> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        let mut buf = ReadBuf::new(&mut buffer[filled..]);
        match stream.as_mut().poll_read(cx, &mut buf) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        let read = buf.filled().len();
        if read == 0 {
            return Poll::Ready(Ok(false));
        }
        filled += read;
    }
    Poll::Ready(Ok(true))
}

/// 经 Shadowsocks 节点建立 TCP 隧道。
pub async fn connect(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<crate::outbound::BoxStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let tcp = connect_tcp(node, deadline).await?;
    let (method, password) = match &node.auth {
        ProtocolAuth::Shadowsocks { method, password } => {
            (Method::parse(method)?, password.clone())
        }
        _ => return Err(Error::internal("shadowsocks node without credentials")),
    };

    let salt = random_bytes(method.salt_len())?;
    let (write_cipher, read_cipher, psk, legacy_master) = if method.is_2022() {
        let psk = parse_psk(method, &password)?;
        let subkey = modern_subkey(method, &psk, &salt)?;
        let cipher = Cipher::new(method.key(&subkey)?, [0u8; 8]);
        (cipher.clone(), cipher, Some(psk), None)
    } else {
        let master = legacy_master_key(method, &password);
        let subkey = legacy_subkey(method, &master, &salt)?;
        // SIP004：nonce 为 12 字节全零初值 + 小端计数器（无随机前缀）。
        let cipher = Cipher::new(method.key(&subkey)?, [0u8; 8]);
        (cipher.clone(), cipher, None, Some(master))
    };

    // 首个分块：旧版 AEAD 直接把地址当作首个数据块；2022 版使用两段加密头。
    let mut address_bytes = Vec::new();
    address.encode(&mut address_bytes)?;
    address_bytes.extend_from_slice(&port.to_be_bytes());

    let mut stream = ShadowsocksStream {
        inner: tcp,
        write: write_cipher,
        read: read_cipher,
        method,
        psk,
        legacy_master,
        pending: Vec::new(),
        out_block: Vec::new(),
        out_cursor: 0,
        inbound: Vec::new(),
        cursor: 0,
        max_chunk: method.max_chunk(),
        phase: if method.is_2022() {
            ReadPhase::ModernSalt
        } else {
            ReadPhase::LegacySalt
        },
        modern_payload_len: 0,
    };

    let mut handshake = Vec::new();
    handshake.extend_from_slice(&salt);
    if method.is_2022() {
        let padding_len = 1 + (random_bytes(1)?[0] as usize % MAX_PADDING);
        let padding = random_bytes(padding_len)?;
        let mut header2 = Vec::new();
        header2.extend_from_slice(&address_bytes);
        header2.extend_from_slice(&(padding.len() as u16).to_be_bytes());
        header2.extend_from_slice(&padding);
        let mut header1 = Vec::with_capacity(11);
        header1.push(0u8);
        header1.extend_from_slice(&unix_timestamp().to_be_bytes());
        header1.extend_from_slice(&(header2.len() as u16).to_be_bytes());
        handshake.extend_from_slice(&stream.write.seal(&header1)?);
        handshake.extend_from_slice(&stream.write.seal(&header2)?);
    } else {
        let mut block = stream.write.seal(&(address_bytes.len() as u16).to_be_bytes())?;
        block.extend_from_slice(&stream.write.seal(&address_bytes)?);
        handshake.extend_from_slice(&block);
    }

    timeout_at(
        deadline,
        async {
            use tokio::io::AsyncWriteExt;
            stream
                .inner
                .write_all(&handshake)
                .await
                .map_err(|e| Error::Io(e).context("shadowsocks handshake write"))?;
            stream
                .inner
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("shadowsocks handshake flush"))
        },
        "shadowsocks handshake",
    )
    .await?;

    Ok(Box::new(stream))
}

/// 当前 Unix 时间（秒）。
fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default()
}

/// SS-2022 UDP 报文时间戳最大偏差（秒）。
const UDP_TIMESTAMP_MAX_DIFF: u64 = 30;
/// UDP 报文总长上限（IPv4 UDP 载荷理论上限 65507）。
const UDP_DATAGRAM_MAX: usize = 65507;
/// SS-2022 UDP 明文类型：客户端报文。
const UDP_TYPE_CLIENT: u8 = 0;
/// SS-2022 UDP 明文类型：服务端报文。
const UDP_TYPE_SERVER: u8 = 1;

/// 用 PSK 做 AES-ECB 加密单个 16 字节块（SS-2022 UDP 会话头）。
fn ecb_encrypt_block(psk: &[u8], block: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::generic_array::GenericArray;
    use aes::cipher::{BlockEncrypt, KeyInit};
    let mut out = *block;
    match psk.len() {
        16 => aes::Aes128::new_from_slice(psk)
            .expect("ss-2022 psk must be 16 bytes")
            .encrypt_block(GenericArray::from_mut_slice(&mut out)),
        32 => aes::Aes256::new_from_slice(psk)
            .expect("ss-2022 psk must be 32 bytes")
            .encrypt_block(GenericArray::from_mut_slice(&mut out)),
        other => unreachable!("ss-2022 psk must be 16 or 32 bytes, got {other}"),
    }
    out
}

/// 用 PSK 做 AES-ECB 解密单个 16 字节块。
fn ecb_decrypt_block(psk: &[u8], block: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::generic_array::GenericArray;
    use aes::cipher::{BlockDecrypt, KeyInit};
    let mut out = *block;
    match psk.len() {
        16 => aes::Aes128::new_from_slice(psk)
            .expect("ss-2022 psk must be 16 bytes")
            .decrypt_block(GenericArray::from_mut_slice(&mut out)),
        32 => aes::Aes256::new_from_slice(psk)
            .expect("ss-2022 psk must be 32 bytes")
            .decrypt_block(GenericArray::from_mut_slice(&mut out)),
        other => unreachable!("ss-2022 psk must be 16 or 32 bytes, got {other}"),
    }
    out
}

/// 2022 版 UDP：由 PSK 与 `session_id` 派生会话子密钥。
///
/// 与 TCP 不同（TCP 的材料是 `psk || salt`），UDP 没有 salt，材料为
/// `psk || session_id`（大端），上下文字符串与 TCP 一致。
fn udp_session_subkey(method: Method, psk: &[u8], session_id: u64) -> Result<Vec<u8>> {
    let mut material = Vec::with_capacity(psk.len() + 8);
    material.extend_from_slice(psk);
    material.extend_from_slice(&session_id.to_be_bytes());
    let key = blake3::derive_key(SESSION_SUBKEY_CONTEXT, &material);
    Ok(key[..method.key_len()].to_vec())
}

/// 用显式 nonce 加密（密文就地扩展 tag）。
fn seal_with_nonce(key: &LessSafeKey, nonce: [u8; 12], plaintext: &mut Vec<u8>) -> Result<()> {
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            plaintext,
        )
        .map_err(|_| Error::internal("shadowsocks udp encryption failed"))?;
    plaintext.extend_from_slice(tag.as_ref());
    Ok(())
}

/// 用显式 nonce 解密（数据 = 密文 + tag）。
fn open_with_nonce(key: &LessSafeKey, nonce: [u8; 12], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < TAG_LEN {
        return Err(Error::protocol("shadowsocks udp packet is too short"));
    }
    let (ciphertext, tag) = data.split_at(data.len() - TAG_LEN);
    let mut buffer = ciphertext.to_vec();
    let tag = ring::aead::Tag::try_from(tag)
        .map_err(|_| Error::protocol("shadowsocks udp packet tag is malformed"))?;
    key.open_in_place_separate_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::empty(),
        tag,
        &mut buffer,
        0..,
    )
    .map_err(|_| Error::protocol("shadowsocks udp packet authentication failed"))?;
    Ok(buffer)
}

/// 构造 Client → Server 的 SS-2022 UDP 报文。
///
/// `target` 是目标的线格式（ATYP + 地址 + 端口），每个报文都要携带；
/// SIP022 要求载荷为空时必须有非零 padding。
fn build_client_udp_packet(
    method: Method,
    psk: &[u8],
    session_id: u64,
    packet_id: u64,
    target: &[u8],
    timestamp: u64,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let padding_size = if payload.is_empty() {
        let raw = random_bytes(2)?;
        1 + (u16::from_be_bytes([raw[0], raw[1]]) as usize % MAX_PADDING)
    } else {
        0
    };

    let mut body = Vec::with_capacity(11 + padding_size + target.len() + payload.len());
    body.push(UDP_TYPE_CLIENT);
    body.extend_from_slice(&timestamp.to_be_bytes());
    body.extend_from_slice(&(padding_size as u16).to_be_bytes());
    if padding_size > 0 {
        body.extend_from_slice(&random_bytes(padding_size)?);
    }
    body.extend_from_slice(target);
    body.extend_from_slice(payload);

    match method {
        Method::Aes128Gcm2022 | Method::Aes256Gcm2022 => {
            // 明文头 16B = session_id || packet_id；nonce 取「明文头」的 [4..16]
            // （参考 shadowsocks-rust `encrypt_message`：先 AEAD 再对头部做 ECB）；
            // 载荷用 psk||session_id 派生的子密钥。
            let mut header = [0u8; 16];
            header[..8].copy_from_slice(&session_id.to_be_bytes());
            header[8..].copy_from_slice(&packet_id.to_be_bytes());
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&header[4..16]);
            let subkey = udp_session_subkey(method, psk, session_id)?;
            let key = method.key(&subkey)?;
            seal_with_nonce(&key, nonce, &mut body)?;
            let ecb_block = ecb_encrypt_block(psk, &header);
            let mut packet = Vec::with_capacity(16 + body.len());
            packet.extend_from_slice(&ecb_block);
            packet.extend_from_slice(&body);
            Ok(packet)
        }
        Method::ChaCha20Poly13052022 => {
            // ChaCha 直接用 PSK 加密，12 字节随机 nonce 前置，
            // session_id || packet_id 位于 AEAD 明文头部。
            let nonce_bytes = random_bytes(12)?;
            let mut plaintext = Vec::with_capacity(16 + body.len());
            plaintext.extend_from_slice(&session_id.to_be_bytes());
            plaintext.extend_from_slice(&packet_id.to_be_bytes());
            plaintext.extend_from_slice(&body);
            let key = method.key(psk)?;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&nonce_bytes);
            seal_with_nonce(&key, nonce, &mut plaintext)?;
            let mut packet = Vec::with_capacity(12 + plaintext.len());
            packet.extend_from_slice(&nonce_bytes);
            packet.extend_from_slice(&plaintext);
            Ok(packet)
        }
        other => Err(Error::internal(format!(
            "ss-2022 udp requires a 2022 cipher, got {other:?}"
        ))),
    }
}

/// 解析 Server → Client 的 SS-2022 UDP 报文，返回载荷。
///
/// 校验 `server_session_id == session_id`、时间戳偏差、
/// `client_session_id` 回显与目标地址一致性。
fn parse_server_udp_packet(
    method: Method,
    psk: &[u8],
    session_id: u64,
    target: &[u8],
    data: &[u8],
    now: u64,
) -> Result<Vec<u8>> {
    let body = match method {
        Method::Aes128Gcm2022 | Method::Aes256Gcm2022 => {
            if data.len() < 16 + TAG_LEN {
                return Err(Error::protocol(
                    "shadowsocks 2022 udp reply is too short",
                ));
            }
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[..16]);
            let header = ecb_decrypt_block(psk, &block);
            let server_session_id = u64::from_be_bytes(header[..8].try_into().expect("8 bytes"));
            if server_session_id != session_id {
                return Err(Error::protocol(
                    "shadowsocks 2022 udp reply server session id mismatch",
                ));
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&header[4..16]);
            let subkey = udp_session_subkey(method, psk, server_session_id)?;
            let key = method.key(&subkey)?;
            open_with_nonce(&key, nonce, &data[16..])?
        }
        Method::ChaCha20Poly13052022 => {
            // 明文 = server_session_id(8) || packet_id(8) || 报文体。
            if data.len() < 12 + TAG_LEN + 16 {
                return Err(Error::protocol(
                    "shadowsocks 2022 udp reply is too short",
                ));
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&data[..12]);
            let key = method.key(psk)?;
            let plaintext = open_with_nonce(&key, nonce, &data[12..])?;
            let server_session_id =
                u64::from_be_bytes(plaintext[..8].try_into().expect("8 bytes"));
            if server_session_id != session_id {
                return Err(Error::protocol(
                    "shadowsocks 2022 udp reply server session id mismatch",
                ));
            }
            plaintext[16..].to_vec()
        }
        other => {
            return Err(Error::internal(format!(
                "ss-2022 udp requires a 2022 cipher, got {other:?}"
            )))
        }
    };

    // body = type(1) || timestamp(8) || client_session_id(8) || padding_size(2)
    //        || padding || target || payload
    if body.len() < 1 + 8 + 8 + 2 {
        return Err(Error::protocol("shadowsocks 2022 udp reply is truncated"));
    }
    if body[0] != UDP_TYPE_SERVER {
        return Err(Error::protocol(format!(
            "shadowsocks 2022 udp reply has invalid socket type {}",
            body[0]
        )));
    }
    let timestamp = u64::from_be_bytes(body[1..9].try_into().expect("8 bytes"));
    if now.abs_diff(timestamp) > UDP_TIMESTAMP_MAX_DIFF {
        return Err(Error::protocol(
            "shadowsocks 2022 udp reply timestamp drifted",
        ));
    }
    let client_session_id = u64::from_be_bytes(body[9..17].try_into().expect("8 bytes"));
    if client_session_id != session_id {
        return Err(Error::protocol(
            "shadowsocks 2022 udp reply session id mismatch",
        ));
    }
    let padding_size = usize::from(u16::from_be_bytes(body[17..19].try_into().expect("2 bytes")));
    let rest = &body[19..];
    if rest.len() < padding_size + target.len() {
        return Err(Error::protocol("shadowsocks 2022 udp reply is truncated"));
    }
    if &rest[padding_size..padding_size + target.len()] != target {
        return Err(Error::protocol(
            "shadowsocks 2022 udp reply targets a different address",
        ));
    }
    Ok(rest[padding_size + target.len()..].to_vec())
}

/// SS-2022 UDP 会话：一条 UDP socket 承载发往单个目标地址的报文。
///
/// 与 TCP 不同，SS-2022 UDP 没有流式分块：每个报文独立加密
/// （AES 方法用 `psk||session_id` 派生密钥 + ECB 会话头做 nonce；
/// ChaCha 方法直接用 PSK 加密、随机 nonce 前置），报文间通过
/// `session_id` + `packet_id` 关联。
pub struct Ss2022UdpSession {
    socket: tokio::net::UdpSocket,
    method: Method,
    psk: Vec<u8>,
    /// 本端会话标识（随机生成，服务端回包必须原样带回）。
    session_id: u64,
    next_packet_id: u64,
    /// 目标地址线格式（ATYP + 地址 + 端口），每个报文都要携带。
    target: Vec<u8>,
}

impl Ss2022UdpSession {
    /// 发送一条 UDP 报文。
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        let packet_id = self.next_packet_id;
        self.next_packet_id = self.next_packet_id.wrapping_add(1);
        let packet = build_client_udp_packet(
            self.method,
            &self.psk,
            self.session_id,
            packet_id,
            &self.target,
            unix_timestamp(),
            payload,
        )?;
        if packet.len() > UDP_DATAGRAM_MAX {
            return Err(Error::protocol(format!(
                "shadowsocks udp datagram too large: {} bytes (max {})",
                packet.len(),
                UDP_DATAGRAM_MAX
            )));
        }
        self.socket
            .send(&packet)
            .await
            .map_err(|e| Error::Io(e).context("shadowsocks udp packet send"))?;
        Ok(())
    }

    /// 接收一条 UDP 报文（自动校验会话、时间戳与目标地址）。
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        let mut buffer = vec![0u8; UDP_DATAGRAM_MAX];
        let size = self
            .socket
            .recv(&mut buffer)
            .await
            .map_err(|e| Error::Io(e).context("shadowsocks udp packet recv"))?;
        parse_server_udp_packet(
            self.method,
            &self.psk,
            self.session_id,
            &self.target,
            &buffer[..size],
            unix_timestamp(),
        )
    }
}

/// 经 SS-2022 节点建立 UDP 会话（旧版 AEAD 不支持 UDP）。
pub async fn connect_udp(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<Ss2022UdpSession> {
    let (method, password) = match &node.auth {
        ProtocolAuth::Shadowsocks { method, password } => {
            (Method::parse(method)?, password.clone())
        }
        _ => return Err(Error::internal("shadowsocks node without credentials")),
    };
    if !method.is_2022() {
        return Err(Error::unsupported(format!(
            "udp over shadowsocks {} is not supported (only 2022 ciphers implement udp relay)",
            match method {
                Method::Aes128Gcm2022 => "2022-blake3-aes-128-gcm",
                Method::Aes256Gcm2022 => "2022-blake3-aes-256-gcm",
                Method::ChaCha20Poly13052022 => "2022-blake3-chacha20-poly1305",
                other => return Err(Error::unsupported(format!(
                    "udp over shadowsocks {other:?} is not supported (only 2022 ciphers implement udp relay)"
                ))),
            }
        )));
    }
    let psk = parse_psk(method, &password)?;

    let deadline = tokio::time::Instant::now() + timeout;
    let remote = timeout_at(
        deadline,
        async {
            tokio::net::lookup_host((node.server.as_str(), node.port))
                .await
                .map_err(|e| Error::Io(e).context("shadowsocks udp resolve"))?
                .next()
                .ok_or_else(|| {
                    Error::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        "shadowsocks udp resolve returned no address",
                    ))
                })
        },
        "shadowsocks udp resolve",
    )
    .await?;
    let bind_addr = if remote.is_ipv4() {
        std::net::SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        std::net::SocketAddr::from(([0u16; 8], 0))
    };
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| Error::Io(e).context("shadowsocks udp bind"))?;
    socket
        .connect(remote)
        .await
        .map_err(|e| Error::Io(e).context("shadowsocks udp connect"))?;

    let session_id = {
        let bytes = random_bytes(8)?;
        u64::from_be_bytes(bytes.as_slice().try_into().expect("8 bytes"))
    };
    let mut target = Vec::new();
    address.encode(&mut target)?;
    target.extend_from_slice(&port.to_be_bytes());

    Ok(Ss2022UdpSession {
        socket,
        method,
        psk,
        session_id,
        next_packet_id: 0,
        target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_methods() {
        assert_eq!(Method::parse("aes-256-gcm").unwrap(), Method::Aes256Gcm);
        assert_eq!(
            Method::parse("2022-blake3-aes-128-gcm").unwrap(),
            Method::Aes128Gcm2022
        );
        assert!(Method::parse("rc4-md5").is_err());
    }

    #[test]
    fn legacy_subkey_is_deterministic() {
        let master = legacy_master_key(Method::Aes256Gcm, "secret");
        assert_eq!(master.len(), 32);
        let salt = vec![0u8; 32];
        let first = legacy_subkey(Method::Aes256Gcm, &master, &salt).unwrap();
        let second = legacy_subkey(Method::Aes256Gcm, &master, &salt).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 32);
        let other = legacy_subkey(Method::Aes256Gcm, &master, &[1u8; 32]).unwrap();
        assert_ne!(first, other);
    }

    #[test]
    fn cipher_round_trips() {
        let key = vec![0x11u8; 32];
        let mut cipher = Cipher::new(Method::Aes256Gcm.key(&key).unwrap(), [0u8; 8]);
        let sealed = cipher.seal(b"hello shadowsocks").unwrap();
        assert_eq!(sealed.len(), b"hello shadowsocks".len() + TAG_LEN);
        let mut reader = Cipher::new(Method::Aes256Gcm.key(&key).unwrap(), [0u8; 8]);
        assert_eq!(reader.open(&sealed).unwrap(), b"hello shadowsocks");
    }

    #[test]
    fn modern_subkey_matches_blake3_context() {
        let psk = vec![0x22u8; 32];
        let salt = vec![0x33u8; 32];
        let derived = modern_subkey(Method::Aes256Gcm2022, &psk, &salt).unwrap();
        let mut material = psk.clone();
        material.extend_from_slice(&salt);
        let expected = blake3::derive_key(SESSION_SUBKEY_CONTEXT, &material);
        assert_eq!(derived, expected[..32].to_vec());
    }

    #[test]
    fn psk_must_match_key_length() {
        use base64::Engine;
        let psk = base64::engine::general_purpose::STANDARD.encode([0x33u8; 16]);
        assert!(parse_psk(Method::Aes128Gcm2022, &psk).is_ok());
        assert!(parse_psk(Method::Aes256Gcm2022, &psk).is_err());
    }

    /// 按服务端语义解析客户端 UDP 报文，返回
    /// `(session_id, packet_id, timestamp, padding_size, target+payload)`。
    #[allow(clippy::type_complexity)]
    fn parse_client_udp_packet(
        method: Method,
        psk: &[u8],
        data: &[u8],
        now: u64,
    ) -> Result<(u64, u64, u64, usize, Vec<u8>)> {
        let (session_id, packet_id, body) = match method {
            Method::Aes128Gcm2022 | Method::Aes256Gcm2022 => {
                let mut block = [0u8; 16];
                block.copy_from_slice(&data[..16]);
                let header = ecb_decrypt_block(psk, &block);
                let session_id = u64::from_be_bytes(header[..8].try_into().expect("8 bytes"));
                let packet_id = u64::from_be_bytes(header[8..].try_into().expect("8 bytes"));
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&header[4..16]);
                let subkey = udp_session_subkey(method, psk, session_id)?;
                let key = method.key(&subkey)?;
                let body = open_with_nonce(&key, nonce, &data[16..])?;
                (session_id, packet_id, body)
            }
            Method::ChaCha20Poly13052022 => {
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&data[..12]);
                let key = method.key(psk)?;
                let plaintext = open_with_nonce(&key, nonce, &data[12..])?;
                let session_id =
                    u64::from_be_bytes(plaintext[..8].try_into().expect("8 bytes"));
                let packet_id =
                    u64::from_be_bytes(plaintext[8..16].try_into().expect("8 bytes"));
                (session_id, packet_id, plaintext[16..].to_vec())
            }
            other => unreachable!("non-2022 method {other:?}"),
        };
        // body = type(1) || timestamp(8) || padding_size(2) || padding || target || payload
        if body.len() < 11 {
            return Err(Error::protocol("client packet is truncated"));
        }
        if body[0] != UDP_TYPE_CLIENT {
            return Err(Error::protocol("client packet has bad socket type"));
        }
        let timestamp = u64::from_be_bytes(body[1..9].try_into().expect("8 bytes"));
        if now.abs_diff(timestamp) > UDP_TIMESTAMP_MAX_DIFF {
            return Err(Error::protocol("client packet timestamp drifted"));
        }
        let padding_size = usize::from(u16::from_be_bytes(body[9..11].try_into().expect("2 bytes")));
        Ok((
            session_id,
            packet_id,
            timestamp,
            padding_size,
            body[11 + padding_size..].to_vec(),
        ))
    }

    /// 按服务端语义构造回包（验证客户端解析与 shadowsocks-rust 一致）。
    #[allow(clippy::too_many_arguments)]
    fn build_server_udp_packet(
        method: Method,
        psk: &[u8],
        server_session_id: u64,
        packet_id: u64,
        client_session_id: u64,
        target: &[u8],
        timestamp: u64,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        body.push(UDP_TYPE_SERVER);
        body.extend_from_slice(&timestamp.to_be_bytes());
        body.extend_from_slice(&client_session_id.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(target);
        body.extend_from_slice(payload);
        match method {
            Method::Aes128Gcm2022 | Method::Aes256Gcm2022 => {
                let mut header = [0u8; 16];
                header[..8].copy_from_slice(&server_session_id.to_be_bytes());
                header[8..].copy_from_slice(&packet_id.to_be_bytes());
                // nonce 取明文头的 [4..16]，ECB 加密在 AEAD 之后（同上）。
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&header[4..16]);
                let subkey = udp_session_subkey(method, psk, server_session_id)?;
                let key = method.key(&subkey)?;
                seal_with_nonce(&key, nonce, &mut body)?;
                let ecb_block = ecb_encrypt_block(psk, &header);
                let mut packet = Vec::with_capacity(16 + body.len());
                packet.extend_from_slice(&ecb_block);
                packet.extend_from_slice(&body);
                Ok(packet)
            }
            Method::ChaCha20Poly13052022 => {
                let nonce_bytes = random_bytes(12)?;
                let mut plaintext = Vec::with_capacity(16 + body.len());
                plaintext.extend_from_slice(&server_session_id.to_be_bytes());
                plaintext.extend_from_slice(&packet_id.to_be_bytes());
                plaintext.extend_from_slice(&body);
                let key = method.key(psk)?;
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&nonce_bytes);
                seal_with_nonce(&key, nonce, &mut plaintext)?;
                let mut packet = Vec::with_capacity(12 + plaintext.len());
                packet.extend_from_slice(&nonce_bytes);
                packet.extend_from_slice(&plaintext);
                Ok(packet)
            }
            other => unreachable!("non-2022 method {other:?}"),
        }
    }

    fn udp_test_target() -> Vec<u8> {
        let mut target = Vec::new();
        Address::Domain("dns.example.com".to_string())
            .encode(&mut target)
            .unwrap();
        target.extend_from_slice(&53u16.to_be_bytes());
        target
    }

    #[test]
    fn ss2022_udp_client_packet_round_trips_for_all_2022_methods() {
        for method in [
            Method::Aes128Gcm2022,
            Method::Aes256Gcm2022,
            Method::ChaCha20Poly13052022,
        ] {
            let psk = vec![0x44u8; method.key_len()];
            let session_id = 0x0102_0304_0506_0708;
            let packet_id = 42;
            let target = udp_test_target();
            let payload = b"hello udp";
            let timestamp = 1_700_000_000;

            let packet =
                build_client_udp_packet(method, &psk, session_id, packet_id, &target, timestamp, payload)
                    .unwrap();
            let (sid, pid, ts, padding, body) =
                parse_client_udp_packet(method, &psk, &packet, timestamp).unwrap();
            assert_eq!(sid, session_id);
            assert_eq!(pid, packet_id);
            assert_eq!(ts, timestamp);
            assert_eq!(padding, 0, "non-empty payload must not carry padding");
            assert_eq!(&body[..target.len()], &target[..]);
            assert_eq!(&body[target.len()..], payload);
        }
    }

    #[test]
    fn ss2022_udp_client_empty_payload_carries_padding() {
        for method in [Method::Aes128Gcm2022, Method::ChaCha20Poly13052022] {
            let psk = vec![0x55u8; method.key_len()];
            let session_id = 0x1122_3344_5566_7788;
            let target = udp_test_target();
            let packet =
                build_client_udp_packet(method, &psk, session_id, 0, &target, 1_700_000_000, b"")
                    .unwrap();
            let (_, _, _, padding, body) =
                parse_client_udp_packet(method, &psk, &packet, 1_700_000_000).unwrap();
            assert!(
                (1..=MAX_PADDING).contains(&padding),
                "empty payload must carry 1..={MAX_PADDING} padding, got {padding}"
            );
            assert_eq!(body, target, "empty payload carries only the target");
        }
    }

    #[test]
    fn ss2022_udp_server_packet_round_trips() {
        for method in [
            Method::Aes128Gcm2022,
            Method::Aes256Gcm2022,
            Method::ChaCha20Poly13052022,
        ] {
            let psk = vec![0x66u8; method.key_len()];
            let session_id = 0x0fed_cba9_8765_4321;
            let target = udp_test_target();
            let payload = b"answer bytes";
            let timestamp = 1_700_000_123;

            let packet = build_server_udp_packet(
                method, &psk, session_id, 7, session_id, &target, timestamp, payload,
            )
            .unwrap();
            let out =
                parse_server_udp_packet(method, &psk, session_id, &target, &packet, timestamp)
                    .unwrap();
            assert_eq!(out, payload);
        }
    }

    #[test]
    fn ss2022_udp_server_rejects_stale_timestamp() {
        let method = Method::Aes256Gcm2022;
        let psk = vec![0x77u8; method.key_len()];
        let session_id = 0x0a0b_0c0d_0e0f_1011;
        let target = udp_test_target();
        let packet = build_server_udp_packet(
            method, &psk, session_id, 1, session_id, &target, 1_000_000_000, b"late",
        )
        .unwrap();
        let now = 1_000_000_100;
        assert!(
            parse_server_udp_packet(method, &psk, session_id, &target, &packet, now).is_err(),
            "timestamp drift beyond {UDP_TIMESTAMP_MAX_DIFF}s must be rejected"
        );
    }

    #[test]
    fn ss2022_udp_server_rejects_foreign_session() {
        let method = Method::Aes256Gcm2022;
        let psk = vec![0x88u8; method.key_len()];
        let session_id = 0x1a1b_1c1d_1e1f_2021;
        let foreign = 0x2a2b_2c2d_2e2f_3031;
        let target = udp_test_target();
        let packet = build_server_udp_packet(
            method, &psk, foreign, 1, session_id, &target, 1_700_000_000, b"spoofed",
        )
        .unwrap();
        assert!(
            parse_server_udp_packet(method, &psk, session_id, &target, &packet, 1_700_000_000)
                .is_err(),
            "replies with a mismatched server session id must be rejected"
        );
    }

    #[test]
    fn ss2022_udp_server_rejects_wrong_target() {
        let method = Method::Aes256Gcm2022;
        let psk = vec![0x99u8; method.key_len()];
        let session_id = 0x3a3b_3c3d_3e3f_4041;
        let target = udp_test_target();
        let packet = build_server_udp_packet(
            method,
            &psk,
            session_id,
            1,
            session_id,
            &target,
            1_700_000_000,
            b"payload",
        )
        .unwrap();
        let other = {
            let mut bytes = Vec::new();
            Address::Domain("elsewhere.example.com".to_string())
                .encode(&mut bytes)
                .unwrap();
            bytes.extend_from_slice(&8080u16.to_be_bytes());
            bytes
        };
        assert!(
            parse_server_udp_packet(method, &psk, session_id, &other, &packet, 1_700_000_000)
                .is_err(),
            "replies for a different target address must be rejected"
        );
    }
}
