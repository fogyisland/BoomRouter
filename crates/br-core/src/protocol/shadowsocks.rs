//! Shadowsocks 出站客户端（AEAD 2017 与 AEAD 2022 两代协议）。
//!
//! - 旧版 AEAD（`aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`）：
//!   密钥由 `EVP_BytesToKey(MD5)` 派生，连接级 salt + `HKDF-SHA1` 得到会话子密钥，
//!   分块格式为「长度块 + 数据块」，nonce 为 8 字节随机前缀 + 4 字节小端计数器。
//! - AEAD 2022（`2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` /
//!   `2022-blake3-chacha20-poly1305`）：使用预共享密钥（Base64），
//!   子密钥由 `blake3::derive_key("shadowsocks 2022 session subkey", psk || salt)` 得到，
//!   请求流带两个独立的加密头块，响应流另用服务端 salt 派生的子密钥。
//!
//! UDP 目前只支持旧版 AEAD（2022 版的 UDP 会话协议差异较大，暂未实现）。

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
    /// nonce 前缀（旧版 AEAD 用 8 字节随机数，2022 版为空）。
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
    /// 旧版 AEAD：直接读长度块。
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
        if this.out_cursor >= this.out_block.len() && !this.pending.is_empty() {
            let take = this.pending.len().min(this.max_chunk);
            let payload: Vec<u8> = this.pending.drain(..take).collect();
            match this.write.seal(&(payload.len() as u16).to_be_bytes()) {
                Ok(mut block) => match this.write.seal(&payload) {
                    Ok(encrypted) => {
                        block.extend_from_slice(&encrypted);
                        this.out_block = block;
                        this.out_cursor = 0;
                    }
                    Err(error) => {
                        return Poll::Ready(Err(io::Error::other(error.to_string())))
                    }
                },
                Err(error) => {
                    return Poll::Ready(Err(io::Error::other(error.to_string())))
                }
            }
        }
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
    let (write_cipher, read_cipher, psk) = if method.is_2022() {
        let psk = parse_psk(method, &password)?;
        let subkey = modern_subkey(method, &psk, &salt)?;
        let cipher = Cipher::new(method.key(&subkey)?, [0u8; 8]);
        (cipher.clone(), cipher, Some(psk))
    } else {
        let master = legacy_master_key(method, &password);
        let subkey = legacy_subkey(method, &master, &salt)?;
        let prefix_bytes = random_bytes(8)?;
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&prefix_bytes);
        let cipher = Cipher::new(method.key(&subkey)?, prefix);
        (cipher.clone(), cipher, None)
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
        pending: Vec::new(),
        out_block: Vec::new(),
        out_cursor: 0,
        inbound: Vec::new(),
        cursor: 0,
        max_chunk: method.max_chunk(),
        phase: if method.is_2022() {
            ReadPhase::ModernSalt
        } else {
            ReadPhase::Legacy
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
}
