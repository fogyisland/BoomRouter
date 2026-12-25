//! VMess AEAD 协议的客户端实现。
//!
//! 线格式对齐 Xray-core / v2ray-core v5 的 `proxy/vmess/aead`：
//!
//! - 请求头：`authID(16) | 长度块(2+16) | nonce(8) | 载荷块(len+16)`；
//! - 请求载荷明文：`version(1) | bodyIV(16) | bodyKey(16) | responseHeader(1) |
//!   option(1) | (paddingLen<<4|security)(1) | 0(1) | command(1) |
//!   port(2 大端) | address | padding | fnv1a32(4 大端)`；
//! - 响应头：`长度块(2+16) | 载荷块(len+16)`，两块的 AAD 均为空，载荷明文为
//!   `[responseHeader, option, cmdID, cmdLen]`；
//! - 请求 / 响应载荷：分块 AEAD，帧格式为 `[u16 大端 密文长度][密文||标签]`，
//!   nonce 由 IV 的前 2 字节替换为大端计数器得到；空载荷块（长度 16）表示流结束。
//!
//! 与上游的差异：本实现不启用 `ChunkMasking`（SHAKE 掩码长度）与 `GlobalPadding`，
//! 分块长度使用明文 2 字节大端整数。服务端按请求头里的 `option` 位选择解析方式，
//! 两端保持一致即可互通。
//!
//! UDP 走经典 `Command=UDP`（v2fly 语义）：一条 TCP 隧道承载发往单个目标的
//! UDP 报文，每条报文占用一个载荷块。Xray 对非 53/443 端口默认优先 XUDP-over-Mux，
//! 但其服务端仍然接受经典 UDP 请求，因此两种服务端均可互通。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::AsyncWriteExt;

use crate::config::{NodeConfig, ProtocolAuth};
use crate::crypto::md5;
use crate::dial::{connect_transport, timeout_at};
use crate::error::{Error, Result};
use crate::outbound::BoxStream;
use crate::protocol::address::Address;
use crate::protocol::vmess_crypto::{
    aes_ecb_encrypt, crc32, fnv1a32, kdf, kdf16, sha256, Aead,
};
use crate::protocol::vmess_stream::{VmessStream, VmessUdpStream};

/// VMess 协议版本号。
pub const VMESS_VERSION: u8 = 1;
/// 请求命令：TCP。
pub const COMMAND_TCP: u8 = 0x01;
/// 请求命令：UDP。
pub const COMMAND_UDP: u8 = 0x02;
/// 载荷安全类型：AES-128-GCM（与上游 `SecurityType_AES128_GCM` 同值）。
pub const SECURITY_AES128_GCM: u8 = 0x03;
/// 载荷安全类型：ChaCha20-Poly1305（与上游 `SecurityType_CHACHA20_POLY1305` 同值）。
pub const SECURITY_CHACHA20_POLY1305: u8 = 0x04;
/// AEAD 标签长度（AES-128-GCM 与 ChaCha20-Poly1305 均为 16 字节）。
pub const TAG_LEN: usize = 16;
/// 请求头随机填充的最大长度（上游使用 `dice.Roll(16)`）。
pub const MAX_PADDING: usize = 15;

/// 载荷加密算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// AES-128-GCM（`security=auto` 的等价算法）。
    Aes128Gcm,
    /// ChaCha20-Poly1305。
    ChaCha20Poly1305,
}

impl Algorithm {
    /// 解析节点里的 `scy` 字段。
    ///
    /// `auto` 与 `aes-128-gcm` 等价；上游服务端不接受 `AUTO` 这个枚举值，
    /// 因此必须落到具体算法上。
    pub fn parse(name: &str) -> Result<Self> {
        let normalized = name.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "auto" | "aes-128-gcm" | "aes128-gcm" => Ok(Algorithm::Aes128Gcm),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => Ok(Algorithm::ChaCha20Poly1305),
            "none" | "zero" => Err(Error::unsupported(format!(
                "vmess security {name:?} is not supported (AEAD requires aes-128-gcm or chacha20-poly1305)"
            ))),
            other => Err(Error::unsupported(format!(
                "vmess security {other:?} is not supported"
            ))),
        }
    }

    /// 请求头里的安全类型字节。
    pub fn security_byte(self) -> u8 {
        match self {
            Algorithm::Aes128Gcm => SECURITY_AES128_GCM,
            Algorithm::ChaCha20Poly1305 => SECURITY_CHACHA20_POLY1305,
        }
    }

    /// 用 16 字节会话密钥构造 AEAD 实例。
    pub fn cipher(self, key: &[u8; 16]) -> Aead {
        match self {
            Algorithm::Aes128Gcm => Aead::aes128_gcm(key),
            Algorithm::ChaCha20Poly1305 => Aead::chacha20_poly1305(&chacha20_key(key)),
        }
    }
}

/// ChaCha20-Poly1305 的 32 字节密钥派生。
///
/// 对齐 Xray 的 `GenerateChacha20Poly1305Key`：`md5(key) || md5(md5(key))`。
fn chacha20_key(body_key: &[u8; 16]) -> [u8; 32] {
    let first = md5::digest(body_key);
    let second = md5::digest(&first);
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&first);
    key[16..].copy_from_slice(&second);
    key
}

/// VMess 会话：请求 / 响应载荷的密钥与 IV。
#[derive(Debug, Clone)]
pub struct Session {
    /// 载荷算法。
    pub algorithm: Algorithm,
    /// 请求载荷密钥（16 字节）。
    pub request_key: [u8; 16],
    /// 请求载荷 IV（16 字节）。
    pub request_iv: [u8; 16],
    /// 响应载荷密钥（`SHA256(request_key)` 的前 16 字节）。
    pub response_key: [u8; 16],
    /// 响应载荷 IV（`SHA256(request_iv)` 的前 16 字节）。
    pub response_iv: [u8; 16],
    /// 请求头里约定的响应头字节，服务端会原样回显。
    pub response_header: u8,
}

impl Session {
    /// 用请求密钥派生响应密钥，建立会话。
    pub fn new(
        algorithm: Algorithm,
        request_key: [u8; 16],
        request_iv: [u8; 16],
        response_header: u8,
    ) -> Self {
        let mut response_key = [0u8; 16];
        response_key.copy_from_slice(&sha256(&request_key)[..16]);
        let mut response_iv = [0u8; 16];
        response_iv.copy_from_slice(&sha256(&request_iv)[..16]);
        Self {
            algorithm,
            request_key,
            request_iv,
            response_key,
            response_iv,
            response_header,
        }
    }

    /// 上行（请求载荷）加密器。
    pub fn write_cipher(&self) -> Aead {
        self.algorithm.cipher(&self.request_key)
    }

    /// 下行（响应载荷）解密器。
    pub fn read_cipher(&self) -> Aead {
        self.algorithm.cipher(&self.response_key)
    }
}

/// 构造 VMess 请求载荷（加密前的明文部分）。
///
/// `padding` 的长度会写进请求头的填充字段，长度必须不超过 [`MAX_PADDING`]。
#[allow(clippy::too_many_arguments)]
pub fn build_request_payload(
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
    response_header: u8,
    option: u8,
    security: u8,
    command: u8,
    port: u16,
    address: &Address,
    padding: &[u8],
) -> Result<Vec<u8>> {
    if padding.len() > MAX_PADDING {
        return Err(Error::internal(format!(
            "vmess request padding is too long: {} bytes (max {MAX_PADDING})",
            padding.len()
        )));
    }
    let mut payload = Vec::with_capacity(64 + address_len_hint(address) + padding.len());
    payload.push(VMESS_VERSION);
    payload.extend_from_slice(body_iv);
    payload.extend_from_slice(body_key);
    payload.push(response_header);
    payload.push(option);
    payload.push(((padding.len() as u8) << 4) | (security & 0x0F));
    payload.push(0);
    payload.push(command);
    // VMess 的地址顺序是「端口在前、地址在后」（上游的 PortThenAddress）。
    payload.extend_from_slice(&port.to_be_bytes());
    address.encode(&mut payload)?;
    payload.extend_from_slice(padding);
    // 末尾是覆盖前面全部字节的 FNV-1a 32 位校验。
    let checksum = fnv1a32(&payload);
    payload.extend_from_slice(&checksum.to_be_bytes());
    Ok(payload)
}

/// 地址编码后的长度提示（仅用于预分配）。
fn address_len_hint(address: &Address) -> usize {
    match address {
        Address::Ip(ip) if ip.is_ipv4() => 5,
        Address::Ip(_) => 17,
        Address::Domain(domain) => 2 + domain.len(),
    }
}

/// 生成 VMess 的 `authID`。
///
/// 明文为 `时间戳(8 大端) | 随机数(4) | CRC32(4 大端)`，用 AES-ECB 加密。
pub fn create_auth_id(cmd_key: &[u8; 16], timestamp: u64, random: &[u8; 4]) -> [u8; 16] {
    let key = kdf16(cmd_key, &[b"AES Auth ID Encryption".as_slice()]);
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    plain[8..12].copy_from_slice(random);
    let checksum = crc32(&plain[..12]);
    plain[12..].copy_from_slice(&checksum.to_be_bytes());
    aes_ecb_encrypt(&key, &plain)
}

/// 用随机的 `authID` 与 `nonce` 封装请求头。
pub fn seal_request_header(cmd_key: &[u8; 16], payload: &[u8]) -> Result<Vec<u8>> {
    let mut random = [0u8; 4];
    random.copy_from_slice(&random_bytes(4)?);
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&random_bytes(8)?);
    seal_request_header_with(cmd_key, payload, &random_auth_id(cmd_key, random), &nonce)
}

/// 用随机数与当前时间生成 `authID`。
fn random_auth_id(cmd_key: &[u8; 16], random: [u8; 4]) -> [u8; 16] {
    create_auth_id(cmd_key, unix_timestamp(), &random)
}

/// 用给定的 `authID` 与 `nonce` 封装请求头（确定性版本，便于测试比对）。
pub fn seal_request_header_with(
    cmd_key: &[u8; 16],
    payload: &[u8],
    auth_id: &[u8; 16],
    nonce: &[u8; 8],
) -> Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(Error::internal(format!(
            "vmess request payload is too long: {} bytes (max {})",
            payload.len(),
            u16::MAX
        )));
    }
    let length_key = kdf16(
        cmd_key,
        &[
            b"VMess Header AEAD Key_Length".as_slice(),
            auth_id.as_slice(),
            nonce.as_slice(),
        ],
    );
    let length_nonce = kdf(
        cmd_key,
        &[
            b"VMess Header AEAD Nonce_Length".as_slice(),
            auth_id.as_slice(),
            nonce.as_slice(),
        ],
    );
    let payload_key = kdf16(
        cmd_key,
        &[
            b"VMess Header AEAD Key".as_slice(),
            auth_id.as_slice(),
            nonce.as_slice(),
        ],
    );
    let payload_nonce = kdf(
        cmd_key,
        &[
            b"VMess Header AEAD Nonce".as_slice(),
            auth_id.as_slice(),
            nonce.as_slice(),
        ],
    );

    let length_cipher = Aead::aes128_gcm(&length_key);
    let payload_cipher = Aead::aes128_gcm(&payload_key);
    let length_block = length_cipher
        .seal(
            &nonce12(&length_nonce),
            auth_id,
            &(payload.len() as u16).to_be_bytes(),
        )
        .map_err(|_| Error::internal("vmess header length seal failed"))?;
    let payload_block = payload_cipher
        .seal(&nonce12(&payload_nonce), auth_id, payload)
        .map_err(|_| Error::internal("vmess header payload seal failed"))?;

    let mut out = Vec::with_capacity(16 + length_block.len() + 8 + payload_block.len());
    out.extend_from_slice(auth_id);
    out.extend_from_slice(&length_block);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&payload_block);
    Ok(out)
}

/// 取 KDF 结果的前 12 字节作为 AEAD nonce。
fn nonce12(material: &[u8; 32]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&material[..12]);
    nonce
}

/// 解密响应头的长度块，返回载荷明文长度。
pub fn open_response_header_length(session: &Session, block: &[u8]) -> Result<usize> {
    if block.len() != 2 + TAG_LEN {
        return Err(Error::protocol(format!(
            "vmess response header length block is malformed: {} bytes",
            block.len()
        )));
    }
    let key = kdf16(&session.response_key, &[b"AEAD Resp Header Len Key".as_slice()]);
    let nonce = kdf(&session.response_iv, &[b"AEAD Resp Header Len IV".as_slice()]);
    let cipher = Aead::aes128_gcm(&key);
    let plain = cipher
        .open(&nonce12(&nonce), &[], block)
        .map_err(|_| Error::protocol("vmess response header length decryption failed"))?;
    if plain.len() != 2 {
        return Err(Error::protocol(format!(
            "vmess response header length is malformed: {} bytes",
            plain.len()
        )));
    }
    Ok(usize::from(u16::from_be_bytes([plain[0], plain[1]])))
}

/// 解密响应头的载荷块，返回明文。
pub fn open_response_header_payload(session: &Session, block: &[u8]) -> Result<Vec<u8>> {
    if block.len() < TAG_LEN {
        return Err(Error::protocol(format!(
            "vmess response header payload is too short: {} bytes",
            block.len()
        )));
    }
    let key = kdf16(&session.response_key, &[b"AEAD Resp Header Key".as_slice()]);
    let nonce = kdf(&session.response_iv, &[b"AEAD Resp Header IV".as_slice()]);
    let cipher = Aead::aes128_gcm(&key);
    cipher
        .open(&nonce12(&nonce), &[], block)
        .map_err(|_| Error::protocol("vmess response header payload decryption failed"))
}

/// 已解密的 VMess 响应头。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseHeader {
    /// 服务端回显的选项位。
    pub option: u8,
    /// 命令 ID（0 表示没有命令）。
    pub command_id: u8,
}

/// 解析响应头明文载荷。
///
/// 明文布局为 `[responseHeader, option, cmdID, cmdLen]`，`cmdID` 非 0 时后面还跟着
/// `cmdLen` 字节的命令数据。
pub fn parse_response_header(payload: &[u8], expected: u8) -> Result<ResponseHeader> {
    if payload.len() < 4 {
        return Err(Error::protocol(format!(
            "vmess response header is too short: {} bytes",
            payload.len()
        )));
    }
    if payload[0] != expected {
        return Err(Error::protocol(format!(
            "vmess response header mismatch: expected {expected:#04x}, got {:#04x}",
            payload[0]
        )));
    }
    let command_id = payload[2];
    let command_len = usize::from(payload[3]);
    if payload.len() < 4 + command_len {
        return Err(Error::protocol(format!(
            "vmess response command is truncated: expect {command_len} bytes, got {}",
            payload.len() - 4
        )));
    }
    Ok(ResponseHeader {
        option: payload[1],
        command_id,
    })
}

/// 从系统安全随机源读取字节。
pub fn random_bytes(len: usize) -> Result<Vec<u8>> {
    use ring::rand::SecureRandom;
    let mut buffer = vec![0u8; len];
    ring::rand::SystemRandom::new()
        .fill(&mut buffer)
        .map_err(|_| Error::internal("secure random source failed"))?;
    Ok(buffer)
}

/// 读取 16 字节随机密钥。
fn random_key() -> Result<[u8; 16]> {
    let mut key = [0u8; 16];
    key.copy_from_slice(&random_bytes(16)?);
    Ok(key)
}

/// 当前 Unix 时间戳（秒）。
fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default()
}

/// 经 `node` 建立 VMess 出站连接，返回已完成分块 AEAD 封装的字节流。
///
/// `timeout` 覆盖从 TCP 建连到请求头写完的整个过程。
pub async fn connect(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<BoxStream> {
    let (stream, session) = open_session(node, COMMAND_TCP, address, port, timeout).await?;
    Ok(Box::new(VmessStream::new(stream, session)))
}

/// 经 `node` 建立 VMess UDP 会话（经典 `Command=UDP`，一条隧道一个目标）。
///
/// 每条报文占用一个载荷块（上限 8174 字节）；响应头延迟到首次接收时消费，
/// 避免服务端把响应头与首个下行载荷一起刷出时死锁。
pub async fn connect_udp(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<VmessUdpStream<BoxStream>> {
    let (stream, session) = open_session(node, COMMAND_UDP, address, port, timeout).await?;
    Ok(VmessUdpStream::new(VmessStream::new(stream, session)))
}

/// 建立 VMess 会话：传输层连接 + 加密请求头。
///
/// `command` 决定 TCP 还是 UDP；返回底层字节流与会话密钥，由调用方选择
/// 字节流（[`VmessStream`]）或 UDP 报文（[`VmessUdpStream`]）封装。
async fn open_session(
    node: &NodeConfig,
    command: u8,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<(BoxStream, Session)> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = connect_transport(node, deadline).await?;
    // `alter_id` 只属于旧版 MD5 认证，AEAD 握手不使用它，因此这里只取 UUID 与加密方式。
    let (cmd_key, security) = match &node.auth {
        ProtocolAuth::Vmess { uuid, security, .. } => (*uuid, security.clone()),
        _ => return Err(Error::internal("vmess node without a uuid")),
    };
    let algorithm = Algorithm::parse(&security)?;

    // 会话密钥：请求载荷用随机密钥，响应载荷由请求密钥派生。
    let request_key = random_key()?;
    let request_iv = random_key()?;
    let response_header = random_bytes(1)?[0];
    let session = Session::new(algorithm, request_key, request_iv, response_header);

    // 随机填充长度（0..=15），与上游保持一致。
    let padding_len = usize::from(random_bytes(1)?[0] % (MAX_PADDING as u8 + 1));
    let padding = random_bytes(padding_len)?;

    let payload = build_request_payload(
        &session.request_key,
        &session.request_iv,
        session.response_header,
        0,
        algorithm.security_byte(),
        command,
        port,
        address,
        &padding,
    )?;
    let header = seal_request_header(&cmd_key, &payload)?;

    timeout_at(
        deadline,
        async {
            stream
                .write_all(&header)
                .await
                .map_err(|e| Error::Io(e).context("vmess request header write"))?;
            stream
                .flush()
                .await
                .map_err(|e| Error::Io(e).context("vmess request header flush"))
        },
        "vmess request header",
    )
    .await?;

    Ok((stream, session))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 上游（v2ray-core v5 / Xray-core）的固定测试向量。
    const CMD_KEY: [u8; 16] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10,
    ];
    const BODY_IV: [u8; 16] = [0x11; 16];
    const BODY_KEY: [u8; 16] = [0x22; 16];
    const NONCE: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

    /// 把十六进制字符串解析成字节数组。
    fn hex(text: &str) -> Vec<u8> {
        assert!(text.len() % 2 == 0, "hex string must have even length");
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("valid hex"))
            .collect()
    }

    /// 把字节数组渲染成十六进制字符串。
    fn to_hex(data: &[u8]) -> String {
        data.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn auth_id_matches_upstream_vector() {
        let auth_id = create_auth_id(&CMD_KEY, 1_700_000_000, &[0xaa, 0xbb, 0xcc, 0xdd]);
        assert_eq!(to_hex(&auth_id), "04d72fce2cf258387aa6704330472db9");
    }

    #[test]
    fn request_payload_matches_upstream_vector() {
        let payload = build_request_payload(
            &BODY_KEY,
            &BODY_IV,
            0x55,
            0,
            SECURITY_AES128_GCM,
            COMMAND_TCP,
            443,
            &Address::Domain("www.example.com".to_string()),
            &[],
        )
        .unwrap();
        assert_eq!(
            to_hex(&payload),
            "01111111111111111111111111111111112222222222222222222222222222222255\
0003000101bb020f7777772e6578616d706c652e636f6def5869b2"
                .replace(' ', "")
        );

        let payload = build_request_payload(
            &BODY_KEY,
            &BODY_IV,
            0x55,
            0,
            SECURITY_AES128_GCM,
            COMMAND_TCP,
            443,
            &Address::Ip("1.2.3.4".parse().unwrap()),
            &[],
        )
        .unwrap();
        assert_eq!(
            to_hex(&payload),
            "01111111111111111111111111111111112222222222222222222222222222222255\
0003000101bb010102030442d6b444"
                .replace(' ', "")
        );
    }

    #[test]
    fn sealed_request_header_matches_upstream_vector() {
        let payload = build_request_payload(
            &BODY_KEY,
            &BODY_IV,
            0x55,
            0,
            SECURITY_AES128_GCM,
            COMMAND_TCP,
            443,
            &Address::Domain("www.example.com".to_string()),
            &[],
        )
        .unwrap();
        let auth_id = create_auth_id(&CMD_KEY, 1_700_000_000, &[0xaa, 0xbb, 0xcc, 0xdd]);
        let sealed = seal_request_header_with(&CMD_KEY, &payload, &auth_id, &NONCE).unwrap();
        assert_eq!(
            to_hex(&sealed),
            "04d72fce2cf258387aa6704330472db95a8643dc4fb4823dcf74c919a0386f03b87e\
010203040506070852fcee93dfd5b67ef8ce40574e5148074092899c4afa05da37e48cb6d2873aa32045b82d353d30\
2684c282c715bbcd2433345bc9c6a04f8a6c6c3209c8eafe43de249e0dc82bcfae39309a272c"
                .replace(' ', "")
        );
    }
    #[test]
    fn response_header_matches_upstream_vector() {
        let session = Session::new(Algorithm::Aes128Gcm, BODY_KEY, BODY_IV, 0x55);
        assert_eq!(
            to_hex(&session.response_key),
            "3dc30fbac8417f76943e9c10e15eeacb"
        );
        assert_eq!(
            to_hex(&session.response_iv),
            "b8f12ea8c9a95d4b4641b03d9fa5a71a"
        );

        let sealed = hex("339ef2729742f306dc36165219d7df25d423cba340c6d9490405e69686d33b5b31d69b4c254c");
        let length = open_response_header_length(&session, &sealed[..18]).unwrap();
        assert_eq!(length, 4);
        let payload = open_response_header_payload(&session, &sealed[18..]).unwrap();
        assert_eq!(payload, vec![0x55, 0x00, 0x00, 0x00]);
        let header = parse_response_header(&payload, 0x55).unwrap();
        assert_eq!(header.option, 0);
        assert_eq!(header.command_id, 0);
    }

    #[test]
    fn response_header_rejects_mismatch_and_truncation() {
        assert!(parse_response_header(&[0x55, 0x00, 0x00], 0x55).is_err());
        assert!(parse_response_header(&[0x56, 0x00, 0x00, 0x00], 0x55).is_err());
        // 命令 ID 非 0 时命令数据必须完整。
        assert!(parse_response_header(&[0x55, 0x00, 0x01, 0x04], 0x55).is_err());
        assert!(parse_response_header(&[0x55, 0x00, 0x01, 0x02, 0x00, 0x00], 0x55).is_ok());
    }

    #[test]
    fn security_parsing_matches_upstream_semantics() {
        assert_eq!(Algorithm::parse("auto").unwrap(), Algorithm::Aes128Gcm);
        assert_eq!(
            Algorithm::parse("aes-128-gcm").unwrap(),
            Algorithm::Aes128Gcm
        );
        assert_eq!(
            Algorithm::parse("chacha20-poly1305").unwrap(),
            Algorithm::ChaCha20Poly1305
        );
        assert_eq!(
            Algorithm::parse("auto").unwrap().security_byte(),
            SECURITY_AES128_GCM
        );
        assert_eq!(
            Algorithm::parse("chacha20-poly1305")
                .unwrap()
                .security_byte(),
            SECURITY_CHACHA20_POLY1305
        );
        // 服务端不接受 AUTO / NONE，必须明确报不支持。
        assert!(Algorithm::parse("none").is_err());
        assert!(Algorithm::parse("zero").is_err());
        assert!(Algorithm::parse("rc4-md5").is_err());
    }

    #[test]
    fn chacha20_key_follows_upstream_derivation() {
        let key = chacha20_key(&BODY_KEY);
        let first = md5::digest(&BODY_KEY);
        assert_eq!(&key[..16], &first[..]);
        assert_eq!(&key[16..], &md5::digest(&first)[..]);
    }

    #[test]
    fn udp_request_payload_matches_upstream_vector() {
        // 由独立 Python 参考模型（pool-test/vmess_golden.py）生成，
        // 与 TCP 的差异只有 command 字节（0x02）及其覆盖的 FNV 校验。
        let payload = build_request_payload(
            &BODY_KEY,
            &BODY_IV,
            0x55,
            0,
            SECURITY_AES128_GCM,
            COMMAND_UDP,
            53,
            &Address::Domain("dns.example.com".to_string()),
            &[],
        )
        .unwrap();
        assert_eq!(
            to_hex(&payload),
            "01111111111111111111111111111111112222222222222222222222222222222255\
000300020035020f646e732e6578616d706c652e636f6d6ce9be54"
                .replace(' ', "")
        );

        let payload = build_request_payload(
            &BODY_KEY,
            &BODY_IV,
            0x55,
            0,
            SECURITY_AES128_GCM,
            COMMAND_UDP,
            53,
            &Address::Ip("8.8.8.8".parse().unwrap()),
            &[],
        )
        .unwrap();
        assert_eq!(
            to_hex(&payload),
            "01111111111111111111111111111111112222222222222222222222222222222255\
0003000200350108080808644609ea"
                .replace(' ', "")
        );
    }

    #[test]
    fn padding_length_is_encoded_in_the_security_byte() {
        let payload = build_request_payload(
            &BODY_KEY,
            &BODY_IV,
            0x55,
            0,
            SECURITY_AES128_GCM,
            COMMAND_TCP,
            443,
            &Address::Domain("example.com".to_string()),
            &[0xAA, 0xBB, 0xCC],
        )
        .unwrap();
        // 第三个字节是 version，之后 16 字节 IV、16 字节密钥、1 字节响应头、1 字节 option。
        assert_eq!(payload[35], 0x30 | SECURITY_AES128_GCM);
        assert_eq!(&payload[payload.len() - 4 - 3..payload.len() - 4], &[0xAA, 0xBB, 0xCC]);
    }

    #[test]
    fn payload_rejects_oversized_padding() {
        let padding = vec![0u8; MAX_PADDING + 1];
        assert!(build_request_payload(
            &BODY_KEY,
            &BODY_IV,
            0x55,
            0,
            SECURITY_AES128_GCM,
            COMMAND_TCP,
            443,
            &Address::Domain("example.com".to_string()),
            &padding,
        )
        .is_err());
    }
}
