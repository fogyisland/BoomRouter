//! ClientHello 构造与服务端握手报文解析。
//!
//! 支持多种浏览器指纹（`chrome` / `edge` / `firefox` / `safari` / `ios` / `android` /
//! `randomized`）。`chrome` 逐项对齐 uTLS `HelloChrome_155`（Xray 的 `chrome` 指纹）：
//! 密码套件顺序、扩展集合、扩展乱序规则、GREASE 取值方式。其余指纹按对应 uTLS
//! 轮廓的密码套件、扩展集合与 key_share 组织，保证握手中的每个字段都是合法 TLS 1.3。
//! 所有指纹都不发送 `compress_certificate`（brotli）——我们没有实现证书解压。

use ring::rand::{SecureRandom, SystemRandom};

use super::wire::{push_extension, push_u24, Reader};
use crate::error::{Error, Result};

pub const HS_CLIENT_HELLO: u8 = 1;
pub const HS_SERVER_HELLO: u8 = 2;
pub const HS_NEW_SESSION_TICKET: u8 = 4;
pub const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub const HS_CERTIFICATE: u8 = 11;
pub const HS_CERTIFICATE_REQUEST: u8 = 13;
pub const HS_CERTIFICATE_VERIFY: u8 = 15;
pub const HS_FINISHED: u8 = 20;
pub const HS_KEY_UPDATE: u8 = 24;

pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_X25519MLKEM768: u16 = 0x11ec;
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_ALPN: u16 = 0x0010;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_SCT: u16 = 0x0012;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_APPLICATION_SETTINGS_NEW: u16 = 0x44cd;
const EXT_TRUST_ANCHORS: u16 = 0xca34;
const EXT_RECORD_SIZE_LIMIT: u16 = 0x001c;
const EXT_DELEGATED_CREDENTIALS: u16 = 0x0022;

/// 支持的 TLS ClientHello 指纹。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fingerprint {
    Chrome,
    Edge,
    Firefox,
    Safari,
    Ios,
    Android,
    /// 每次连接从 Firefox / Safari / iOS / Android 中随机挑一个
    Randomized,
}

impl Fingerprint {
    pub fn as_str(self) -> &'static str {
        match self {
            Fingerprint::Chrome => "chrome",
            Fingerprint::Edge => "edge",
            Fingerprint::Firefox => "firefox",
            Fingerprint::Safari => "safari",
            Fingerprint::Ios => "ios",
            Fingerprint::Android => "android",
            Fingerprint::Randomized => "randomized",
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "chrome" | "chromium" | "google" => Ok(Fingerprint::Chrome),
            "edge" => Ok(Fingerprint::Edge),
            "firefox" => Ok(Fingerprint::Firefox),
            "safari" => Ok(Fingerprint::Safari),
            "ios" => Ok(Fingerprint::Ios),
            "android" => Ok(Fingerprint::Android),
            "random" | "randomized" => Ok(Fingerprint::Randomized),
            other => Err(Error::config(format!(
                "unsupported tls fingerprint {other:?} (expected chrome|edge|firefox|safari|ios|android|randomized)"
            ))),
        }
    }
}

/// ClientHello 握手中 session_id 的固定偏移：4 字节握手头 + 2 字节版本 + 32 字节随机数 + 1 字节长度。
pub const SESSION_ID_OFFSET: usize = 39;
pub const SESSION_ID_LEN: usize = 32;

/// HelloRetryRequest 的固定 random（RFC 8446 §4.1.3）。
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Chrome 155 Root Store 的信任锚 ID（uTLS `chrome155TrustAnchorIDs`）。
const CHROME155_TRUST_ANCHOR_IDS: [&[u8]; 28] = [
    &[0x82, 0xdf, 0x13, 0x02, 0x01],
    &[0x82, 0xdf, 0x13, 0x02, 0x06],
    &[0x82, 0xdf, 0x13, 0x02, 0x0d],
    &[0x82, 0xdf, 0x13, 0x02, 0x0e],
    &[0x82, 0xdf, 0x13, 0x02, 0x0f],
    &[0x82, 0xdf, 0x13, 0x02, 0x12],
    &[0x82, 0xdf, 0x13, 0x02, 0x13],
    &[0x82, 0xdf, 0x13, 0x02, 0x14],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13],
    &[0xd6, 0x79, 0x09, 0x01],
    &[0xd6, 0x79, 0x09, 0x04],
    &[0xd6, 0x79, 0x09, 0x05],
    &[0xd6, 0x79, 0x09, 0x06],
    &[0xd6, 0x79, 0x09, 0x07],
    &[0xd6, 0x79, 0x09, 0x08],
    &[0xd6, 0x79, 0x09, 0x0a],
    &[0xd6, 0x79, 0x09, 0x0b],
    &[0xd6, 0x79, 0x09, 0x0c],
    &[0xd6, 0x79, 0x09, 0x0d],
    &[0xd6, 0x79, 0x09, 0x0f],
];

/// 一次连接内各类 GREASE 字段的取值。
///
/// BoringSSL 对不同用途使用不同随机值；首尾两个 GREASE 扩展也必须取不同值，
/// 否则同一 ClientHello 中会出现重复扩展类型，服务端按 RFC 8446 拒绝。
#[derive(Debug, Clone, Copy)]
pub struct Grease {
    pub extension: u16,
    pub extension_last: u16,
    pub cipher: u16,
    pub group: u16,
    pub version: u16,
    pub signature_algorithm: u16,
}

impl Grease {
    fn new(rng: &SystemRandom) -> Result<Self> {
        let extension = grease_value(rng)?;
        let mut extension_last = grease_value(rng)?;
        while extension_last == extension {
            extension_last = grease_value(rng)?;
        }
        Ok(Self {
            extension,
            extension_last,
            cipher: grease_value(rng)?,
            group: grease_value(rng)?,
            version: grease_value(rng)?,
            signature_algorithm: grease_value(rng)?,
        })
    }
}

/// 生成形如 0x?a?a 的 GREASE 值。
fn grease_value(rng: &SystemRandom) -> Result<u16> {
    let mut byte = [0u8; 1];
    rng.fill(&mut byte)
        .map_err(|_| Error::tls("system random generator failed"))?;
    let low = (byte[0] & 0xf0) | 0x0a;
    Ok(u16::from(low) << 8 | u16::from(low))
}

pub struct ClientHelloInput<'a> {
    pub server_name: &'a str,
    pub alpn: &'a [String],
    pub random: [u8; 32],
    /// session_id 的初始内容；REALITY 认证时传全零，密封后再回填
    pub session_id: [u8; 32],
    /// ML-KEM-768 封装密钥（1184 字节）
    pub mlkem_encapsulation_key: &'a [u8],
    /// X25519MLKEM768 份额中附带的 X25519 公钥
    pub hybrid_x25519_public: [u8; 32],
    /// 独立 X25519 份额的公钥
    pub x25519_public: [u8; 32],
    /// 是否像 Chrome 106+ 那样打乱中间扩展的顺序
    pub shuffle_extensions: bool,
    /// ClientHello 指纹轮廓
    pub fingerprint: Fingerprint,
}

/// 构造完整的 ClientHello 握手消息（含 4 字节握手头）。
pub fn build_client_hello(input: &ClientHelloInput<'_>) -> Result<Vec<u8>> {
    match input.fingerprint {
        Fingerprint::Chrome | Fingerprint::Edge => build_chrome_hello(input),
        other => build_non_chrome_hello(input, other),
    }
}

/// 构造 Chrome 155 轮廓的 ClientHello。
fn build_chrome_hello(input: &ClientHelloInput<'_>) -> Result<Vec<u8>> {
    if input.server_name.is_empty() || input.server_name.len() > 255 {
        return Err(Error::tls("invalid server name for SNI"));
    }
    if input.mlkem_encapsulation_key.len() != MLKEM768_EK_LEN {
        return Err(Error::tls("invalid ML-KEM-768 encapsulation key length"));
    }

    let rng = SystemRandom::new();
    let grease = Grease::new(&rng)?;

    let mut body = Vec::with_capacity(2048);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&input.random);
    body.push(SESSION_ID_LEN as u8);
    body.extend_from_slice(&input.session_id);

    let suites: [u16; 16] = [
        grease.cipher,
        0x1301,
        0x1302,
        0x1303,
        0xc02b,
        0xc02f,
        0xc02c,
        0xc030,
        0xcca9,
        0xcca8,
        0xc013,
        0xc014,
        0x009c,
        0x009d,
        0x002f,
        0x0035,
    ];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for suite in suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]);

    let mut middle: Vec<(u16, Vec<u8>)> = Vec::with_capacity(18);

    // server_name
    let name = input.server_name.as_bytes();
    let mut data = Vec::with_capacity(name.len() + 5);
    data.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    data.push(0x00);
    data.extend_from_slice(&(name.len() as u16).to_be_bytes());
    data.extend_from_slice(name);
    middle.push((EXT_SERVER_NAME, data));

    // extended_master_secret
    middle.push((EXT_EXTENDED_MASTER_SECRET, Vec::new()));

    // renegotiation_info（必须为空，否则 Go 服务端会直接告警）
    middle.push((EXT_RENEGOTIATION_INFO, vec![0x00]));

    // supported_groups
    let groups: [u16; 4] = [
        grease.group,
        GROUP_X25519,
        0x0017,
        0x0018,
    ];
    let mut data = Vec::with_capacity(groups.len() * 2 + 2);
    data.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for group in groups {
        data.extend_from_slice(&group.to_be_bytes());
    }
    middle.push((EXT_SUPPORTED_GROUPS, data));

    // ec_point_formats
    middle.push((EXT_EC_POINT_FORMATS, vec![0x01, 0x00]));

    // session_ticket
    middle.push((EXT_SESSION_TICKET, Vec::new()));

    // ALPN：协议名列表不能为空，不协商时完全不发该扩展
    // （空列表会被服务端判为非法扩展并直接断开）。
    if !input.alpn.is_empty() {
        let mut list = Vec::new();
        for protocol in input.alpn {
            if protocol.is_empty() || protocol.len() > 255 {
                return Err(Error::tls("invalid ALPN protocol name"));
            }
            list.push(protocol.len() as u8);
            list.extend_from_slice(protocol.as_bytes());
        }
        let mut data = Vec::with_capacity(list.len() + 2);
        data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        data.extend_from_slice(&list);
        middle.push((EXT_ALPN, data));
    }

    // status_request（OCSP，无 responder id 与扩展）
    middle.push((EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]));

    // signature_algorithms
    let algorithms: [u16; 12] = [
        grease.signature_algorithm,
        0x0904, // ML-DSA-44
        0x0905, // ML-DSA-65
        0x0906, // ML-DSA-87
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0501, // rsa_pkcs1_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0601, // rsa_pkcs1_sha512
    ];
    let mut data = Vec::with_capacity(algorithms.len() * 2 + 2);
    data.extend_from_slice(&((algorithms.len() * 2) as u16).to_be_bytes());
    for algorithm in algorithms {
        data.extend_from_slice(&algorithm.to_be_bytes());
    }
    middle.push((EXT_SIGNATURE_ALGORITHMS, data));

    // signed_certificate_timestamp
    middle.push((EXT_SCT, Vec::new()));

    // key_share：GREASE、X25519（顺序不能变）。
    // 注：混合组 X25519MLKEM768 暂不提供份额（见 USE_HYBRID_KEY_SHARE）。
    let mut shares = Vec::with_capacity(1280);
    shares.extend_from_slice(&grease.group.to_be_bytes());
    shares.extend_from_slice(&[0x00, 0x01]);
    shares.push(0x00);
    shares.extend_from_slice(&GROUP_X25519.to_be_bytes());
    shares.extend_from_slice(&[0x00, 0x20]);
    shares.extend_from_slice(&input.x25519_public);
    let mut data = Vec::with_capacity(shares.len() + 2);
    data.extend_from_slice(&(shares.len() as u16).to_be_bytes());
    data.extend_from_slice(&shares);
    middle.push((EXT_KEY_SHARE, data));

    // psk_key_exchange_modes
    middle.push((EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]));

    // supported_versions
    let mut data = Vec::with_capacity(7);
    data.push(0x06);
    data.extend_from_slice(&grease.version.to_be_bytes());
    data.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
    middle.push((EXT_SUPPORTED_VERSIONS, data));

    // application_settings（ALPS 新码点）
    middle.push((EXT_APPLICATION_SETTINGS_NEW, vec![0x00, 0x03, 0x02, b'h', b'2']));

    // trust_anchors
    let mut list = Vec::new();
    for id in CHROME155_TRUST_ANCHOR_IDS {
        list.push(id.len() as u8);
        list.extend_from_slice(id);
    }
    let mut data = Vec::with_capacity(list.len() + 2);
    data.extend_from_slice(&(list.len() as u16).to_be_bytes());
    data.extend_from_slice(&list);
    middle.push((EXT_TRUST_ANCHORS, data));


    if input.shuffle_extensions {
        for index in (1..middle.len()).rev() {
            let swap_with = random_below(&rng, index + 1)?;
            middle.swap(index, swap_with);
        }
    }

    let mut extensions = Vec::with_capacity(2048);
    // Chrome 的第一个 GREASE 扩展没有内容，最后一个带一个零字节
    push_extension(&mut extensions, grease.extension, &[]);
    for (ext_type, data) in &middle {
        push_extension(&mut extensions, *ext_type, data);
    }
    push_extension(&mut extensions, grease.extension_last, &[0x00]);

    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut message = Vec::with_capacity(body.len() + 4);
    message.push(HS_CLIENT_HELLO);
    push_u24(&mut message, body.len());
    message.extend_from_slice(&body);
    Ok(message)
}

fn sni_extension(server_name: &str) -> Result<(u16, Vec<u8>)> {
    if server_name.is_empty() || server_name.len() > 255 {
        return Err(Error::tls("invalid server name for SNI"));
    }
    let name = server_name.as_bytes();
    let mut data = Vec::with_capacity(name.len() + 5);
    data.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    data.push(0x00);
    data.extend_from_slice(&(name.len() as u16).to_be_bytes());
    data.extend_from_slice(name);
    Ok((EXT_SERVER_NAME, data))
}

fn alpn_extension(alpn: &[String]) -> Result<(u16, Vec<u8>)> {
    let mut list = Vec::new();
    for protocol in alpn {
        if protocol.is_empty() || protocol.len() > 255 {
            return Err(Error::tls("invalid ALPN protocol name"));
        }
        list.push(protocol.len() as u8);
        list.extend_from_slice(protocol.as_bytes());
    }
    let mut data = Vec::with_capacity(list.len() + 2);
    data.extend_from_slice(&(list.len() as u16).to_be_bytes());
    data.extend_from_slice(&list);
    Ok((EXT_ALPN, data))
}

fn u16_list_extension(ext_type: u16, values: &[u16]) -> (u16, Vec<u8>) {
    let mut data = Vec::with_capacity(values.len() * 2 + 2);
    data.extend_from_slice(&((values.len() * 2) as u16).to_be_bytes());
    for value in values {
        data.extend_from_slice(&value.to_be_bytes());
    }
    (ext_type, data)
}

/// 构造 key_share 扩展：`groups` 中若有 GREASE 值则写入空 share，
/// `0x11ec` 写入混合份额，`0x001d` 写入 X25519 公钥。
///
/// 注意：混合组 `X25519MLKEM768` 的密钥交换与 Go crypto/tls、BoringSSL
/// 存在偏差（共享密钥不一致，服务端会在握手后立即断开），当前仅提供纯
/// X25519 份额；待混合组实现修正后恢复。
const USE_HYBRID_KEY_SHARE: bool = false;
fn key_share_extension(input: &ClientHelloInput<'_>, groups: &[u16]) -> Result<(u16, Vec<u8>)> {
    let mut shares = Vec::with_capacity(1400);
    for group in groups {
        shares.extend_from_slice(&group.to_be_bytes());
        if *group & 0x0f0f == 0x0a0a {
            shares.extend_from_slice(&[0x00, 0x01, 0x00]);
        } else if *group == GROUP_X25519MLKEM768 {
            if !USE_HYBRID_KEY_SHARE {
                return Err(Error::internal(
                    "hybrid key share is temporarily disabled (see USE_HYBRID_KEY_SHARE)",
                ));
            }
            if input.mlkem_encapsulation_key.len() != MLKEM768_EK_LEN {
                return Err(Error::tls("invalid ML-KEM-768 encapsulation key length"));
            }
            let hybrid_len = MLKEM768_EK_LEN + 32;
            shares.extend_from_slice(&(hybrid_len as u16).to_be_bytes());
            shares.extend_from_slice(input.mlkem_encapsulation_key);
            shares.extend_from_slice(&input.hybrid_x25519_public);
        } else if *group == GROUP_X25519 {
            shares.extend_from_slice(&[0x00, 0x20]);
            shares.extend_from_slice(&input.x25519_public);
        } else {
            return Err(Error::internal(format!(
                "no key share generator for group {group:#06x}"
            )));
        }
    }
    let mut data = Vec::with_capacity(shares.len() + 2);
    data.extend_from_slice(&(shares.len() as u16).to_be_bytes());
    data.extend_from_slice(&shares);
    Ok((EXT_KEY_SHARE, data))
}

fn supported_versions_extension(versions: &[u16]) -> (u16, Vec<u8>) {
    let mut data = Vec::with_capacity(versions.len() * 2 + 1);
    data.push((versions.len() * 2) as u8);
    for version in versions {
        data.extend_from_slice(&version.to_be_bytes());
    }
    (EXT_SUPPORTED_VERSIONS, data)
}

type HelloParts = (Vec<u16>, Vec<(u16, Vec<u8>)>);

fn firefox_parts(input: &ClientHelloInput<'_>) -> Result<HelloParts> {
    let suites = vec![
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0x009e, 0x009c,
        0xc009, 0xc013, 0xc00a, 0xc014, 0x009f, 0x009d,
    ];
    let sig_algs = [
        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        0x0202, 0x0807, 0x0808,
    ];
    let mut middle = Vec::with_capacity(18);
    middle.push(sni_extension(input.server_name)?);
    middle.push((EXT_EXTENDED_MASTER_SECRET, Vec::new()));
    middle.push((EXT_RENEGOTIATION_INFO, vec![0x00]));
    middle.push(u16_list_extension(
        EXT_SUPPORTED_GROUPS,
        &[0x001d, 0x0017, 0x0018, 0x0100, 0x0101],
    ));
    middle.push((EXT_EC_POINT_FORMATS, vec![0x01, 0x00]));
    middle.push((EXT_SESSION_TICKET, Vec::new()));
    // ALPN 列表不能为空：不协商时完全不发该扩展（空列表是非法编码）。
    if !input.alpn.is_empty() {
        middle.push(alpn_extension(input.alpn)?);
    }
    middle.push((EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]));
    middle.push(key_share_extension(input, &[GROUP_X25519])?);
    middle.push(supported_versions_extension(&[0x0304, 0x0303]));
    middle.push(u16_list_extension(EXT_SIGNATURE_ALGORITHMS, &sig_algs));
    middle.push((EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]));
    middle.push((EXT_RECORD_SIZE_LIMIT, vec![0x40, 0x01]));
    middle.push((
        EXT_DELEGATED_CREDENTIALS,
        vec![0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03],
    ));
    middle.push((
        EXT_APPLICATION_SETTINGS_NEW,
        vec![0x00, 0x03, 0x02, b'h', b'2'],
    ));
    Ok((suites, middle))
}

fn safari_parts(input: &ClientHelloInput<'_>, ios: bool) -> Result<HelloParts> {
    let rng = SystemRandom::new();
    let sig_algs = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0203, 0x0201, 0x0202,
        0x0402,
    ];
    let mut middle = Vec::with_capacity(18);
    let (suites, groups, key_share_groups, versions, first_grease, last_grease) = if ios {
        let suites = vec![
            0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0xcca9, 0xcca8, 0xc00a, 0xc009,
            0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
        ];
        (
            suites,
            vec![0x001d, 0x0017, 0x0018],
            vec![GROUP_X25519],
            vec![0x0304, 0x0303],
            None,
            None,
        )
    } else {
        let grease = Grease::new(&rng)?;
        let suites = vec![
            grease.cipher,
            0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0xcca9, 0xcca8, 0xc00a, 0xc009,
            0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
        ];
        (
            suites,
            vec![grease.group, 0x001d, 0x0017, 0x0018],
            vec![grease.group, GROUP_X25519],
            vec![grease.version, 0x0304, 0x0303],
            Some(grease.extension),
            Some(grease.extension_last),
        )
    };
    if let Some(value) = first_grease {
        middle.push((value, Vec::new()));
    }
    middle.push(sni_extension(input.server_name)?);
    middle.push((EXT_EXTENDED_MASTER_SECRET, Vec::new()));
    middle.push((EXT_RENEGOTIATION_INFO, vec![0x00]));
    middle.push(u16_list_extension(EXT_SUPPORTED_GROUPS, &groups));
    middle.push((EXT_EC_POINT_FORMATS, vec![0x01, 0x00]));
    middle.push((EXT_SESSION_TICKET, Vec::new()));
    // ALPN 列表不能为空：不协商时完全不发该扩展（空列表是非法编码）。
    if !input.alpn.is_empty() {
        middle.push(alpn_extension(input.alpn)?);
    }
    middle.push((EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]));
    middle.push(u16_list_extension(EXT_SIGNATURE_ALGORITHMS, &sig_algs));
    middle.push((EXT_SCT, Vec::new()));
    middle.push(key_share_extension(input, &key_share_groups)?);
    middle.push((EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]));
    middle.push(supported_versions_extension(&versions));
    middle.push((EXT_RECORD_SIZE_LIMIT, vec![0x40, 0x01]));
    if let Some(value) = last_grease {
        middle.push((value, vec![0x00]));
    }
    Ok((suites, middle))
}

fn android_parts(input: &ClientHelloInput<'_>) -> Result<HelloParts> {
    let rng = SystemRandom::new();
    let grease = Grease::new(&rng)?;
    let suites = vec![
        grease.cipher, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
        0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let sig_algs = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    let mut middle = Vec::with_capacity(18);
    middle.push((grease.extension_last, Vec::new()));
    middle.push(sni_extension(input.server_name)?);
    middle.push((EXT_EXTENDED_MASTER_SECRET, Vec::new()));
    middle.push((EXT_RENEGOTIATION_INFO, vec![0x00]));
    middle.push(u16_list_extension(
        EXT_SUPPORTED_GROUPS,
        &[grease.group, 0x001d, 0x0017, 0x0018],
    ));
    middle.push((EXT_EC_POINT_FORMATS, vec![0x01, 0x00]));
    middle.push((EXT_SESSION_TICKET, Vec::new()));
    // ALPN 列表不能为空：不协商时完全不发该扩展（空列表是非法编码）。
    if !input.alpn.is_empty() {
        middle.push(alpn_extension(input.alpn)?);
    }
    middle.push((EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]));
    middle.push(u16_list_extension(EXT_SIGNATURE_ALGORITHMS, &sig_algs));
    middle.push((EXT_SCT, Vec::new()));
    middle.push(key_share_extension(
        input,
        &[grease.group, GROUP_X25519],
    )?);
    middle.push((EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]));
    middle.push(supported_versions_extension(&[
        grease.version,
        0x0304,
        0x0303,
    ]));
    middle.push((
        EXT_APPLICATION_SETTINGS_NEW,
        vec![0x00, 0x03, 0x02, b'h', b'2'],
    ));
    Ok((suites, middle))
}

fn build_non_chrome_hello(input: &ClientHelloInput<'_>, fingerprint: Fingerprint) -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let resolved = match fingerprint {
        Fingerprint::Randomized => {
            let mut seed = [0u8; 1];
            rng.fill(&mut seed)
                .map_err(|_| Error::tls("system random generator failed"))?;
            match seed[0] % 4 {
                0 => Fingerprint::Firefox,
                1 => Fingerprint::Safari,
                2 => Fingerprint::Ios,
                _ => Fingerprint::Android,
            }
        }
        other => other,
    };
    let (suites, middle) = match resolved {
        Fingerprint::Firefox => firefox_parts(input)?,
        Fingerprint::Safari => safari_parts(input, false)?,
        Fingerprint::Ios => safari_parts(input, true)?,
        Fingerprint::Android => android_parts(input)?,
        Fingerprint::Chrome | Fingerprint::Edge => {
            return build_chrome_hello(input);
        }
        Fingerprint::Randomized => {
            return Err(Error::internal("randomized fingerprint was not resolved"));
        }
    };

    let mut body = Vec::with_capacity(2048);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&input.random);
    body.push(SESSION_ID_LEN as u8);
    body.extend_from_slice(&input.session_id);
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for suite in &suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]);

    let mut extensions = Vec::with_capacity(1024);
    for (ext_type, data) in &middle {
        push_extension(&mut extensions, *ext_type, data);
    }
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut message = Vec::with_capacity(body.len() + 4);
    message.push(HS_CLIENT_HELLO);
    push_u24(&mut message, body.len());
    message.extend_from_slice(&body);
    Ok(message)
}


/// [0, bound) 内的随机下标。bound 必须大于 0。
fn random_below(rng: &SystemRandom, bound: usize) -> Result<usize> {
    let mut bytes = [0u8; 8];
    rng.fill(&mut bytes)
        .map_err(|_| Error::tls("system random generator failed"))?;
    Ok((u64::from_be_bytes(bytes) % bound as u64) as usize)
}

/// 解析一条握手消息。数据不足时返回 `Ok(None)`，表示需要更多字节。
///
/// 返回 `(消息类型, 消息体, 消耗的字节数)`。
pub fn parse_handshake_message(buf: &[u8]) -> Result<Option<(u8, &[u8], usize)>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let msg_type = buf[0];
    let len = super::wire::u24(&buf[1..4]);
    if buf.len() < 4 + len {
        return Ok(None);
    }
    Ok(Some((msg_type, &buf[4..4 + len], 4 + len)))
}

#[derive(Debug, Clone)]
pub struct ServerHello {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suite: u16,
    pub supported_version: Option<u16>,
    pub key_share: Option<(u16, Vec<u8>)>,
    pub is_hello_retry_request: bool,
    /// 收到的扩展类型列表（调试与兼容性判断用）
    pub extension_types: Vec<u16>,
}

pub fn parse_server_hello(body: &[u8]) -> Result<ServerHello> {
    let mut rd = Reader::new(body);
    let _legacy_version = rd.u16()?;
    let random_bytes = rd.take(32)?;
    let mut random = [0u8; 32];
    random.copy_from_slice(random_bytes);
    let session_id = rd.bytes_u8()?.to_vec();
    let cipher_suite = rd.u16()?;
    let compression = rd.u8()?;
    if compression != 0 {
        return Err(Error::tls("server hello: non-zero compression method"));
    }
    let mut extensions = rd.sub_u16()?;
    let mut supported_version = None;
    let mut key_share = None;
    let mut extension_types = Vec::new();
    while !extensions.is_empty() {
        let ext_type = extensions.u16()?;
        extension_types.push(ext_type);
        let mut data = extensions.sub_u16()?;
        match ext_type {
            EXT_SUPPORTED_VERSIONS => supported_version = Some(data.u16()?),
            EXT_KEY_SHARE => {
                let group = data.u16()?;
                let key = data.bytes_u16()?.to_vec();
                key_share = Some((group, key));
            }
            _ => {}
        }
    }
    Ok(ServerHello {
        is_hello_retry_request: random == HELLO_RETRY_REQUEST_RANDOM,
        random,
        session_id,
        cipher_suite,
        supported_version,
        key_share,
        extension_types,
    })
}

/// EncryptedExtensions 中我们关心的内容。
#[derive(Debug, Clone, Default)]
pub struct EncryptedExtensions {
    pub alpn: Option<String>,
}

pub fn parse_encrypted_extensions(body: &[u8]) -> Result<EncryptedExtensions> {
    let mut rd = Reader::new(body);
    let mut extensions = rd.sub_u16()?;
    let mut out = EncryptedExtensions::default();
    while !extensions.is_empty() {
        let ext_type = extensions.u16()?;
        let mut data = extensions.sub_u16()?;
        if ext_type == EXT_ALPN {
            let mut list = data.sub_u16()?;
            if !list.is_empty() {
                let name = list.bytes_u8()?;
                out.alpn = Some(String::from_utf8_lossy(name).into_owned());
            }
        }
    }
    Ok(out)
}

/// Certificate 消息中的单张证书。
#[derive(Debug, Clone)]
pub struct CertificateEntry {
    pub der: Vec<u8>,
}

pub fn parse_certificate_message(body: &[u8]) -> Result<Vec<CertificateEntry>> {
    let mut rd = Reader::new(body);
    let context = rd.bytes_u8()?;
    if !context.is_empty() {
        return Err(Error::tls(
            "certificate message: unexpected certificate_request_context",
        ));
    }
    let mut list = rd.sub_u24()?;
    let mut entries = Vec::new();
    while !list.is_empty() {
        let der = list.bytes_u24()?.to_vec();
        // 每张证书的扩展（OCSP、SCT）暂不使用
        let _extensions = list.sub_u16()?;
        entries.push(CertificateEntry { der });
    }
    if entries.is_empty() {
        return Err(Error::tls("certificate message: empty certificate list"));
    }
    Ok(entries)
}

#[derive(Debug, Clone)]
pub struct CertificateVerify {
    pub scheme: u16,
    pub signature: Vec<u8>,
}

pub fn parse_certificate_verify(body: &[u8]) -> Result<CertificateVerify> {
    let mut rd = Reader::new(body);
    let scheme = rd.u16()?;
    let signature = rd.bytes_u16()?.to_vec();
    rd.expect_end()?;
    Ok(CertificateVerify { scheme, signature })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_alpn() -> [String; 2] {
        ["h2".to_string(), "http/1.1".to_string()]
    }

    fn sample_input<'a>(alpn: &'a [String]) -> ClientHelloInput<'a> {
        ClientHelloInput {
            server_name: "example.com",
            alpn,
            random: [7u8; 32],
            session_id: [9u8; 32],
            mlkem_encapsulation_key: &[0u8; MLKEM768_EK_LEN],
            hybrid_x25519_public: [1u8; 32],
            x25519_public: [2u8; 32],
            shuffle_extensions: false,
            fingerprint: Fingerprint::Chrome,
        }
    }

    #[test]
    fn client_hello_layout_is_stable() {
        let alpn = sample_alpn();
        let hello = build_client_hello(&sample_input(&alpn)).unwrap();
        assert_eq!(hello[0], HS_CLIENT_HELLO);
        let len = super::super::wire::u24(&hello[1..4]);
        assert_eq!(len + 4, hello.len());
        assert_eq!(&hello[4..6], &[0x03, 0x03]);
        assert_eq!(&hello[6..38], &[7u8; 32]);
        assert_eq!(hello[38], 32);
        assert_eq!(&hello[SESSION_ID_OFFSET..SESSION_ID_OFFSET + 32], &[9u8; 32]);
    }

    #[test]
    fn key_share_order_is_grease_then_x25519() {
        let alpn = sample_alpn();
        let hello = build_client_hello(&sample_input(&alpn)).unwrap();
        let body = &hello[4..];
        let mut rd = Reader::new(body);
        rd.take(2 + 32 + 1 + 32).unwrap();
        let suites_len = rd.u16().unwrap() as usize;
        rd.take(suites_len).unwrap();
        rd.take(1 + 1).unwrap();
        let mut extensions = rd.sub_u16().unwrap();
        let mut found = false;
        while !extensions.is_empty() {
            let ext_type = extensions.u16().unwrap();
            let data = extensions.sub_u16().unwrap();
            if ext_type == EXT_KEY_SHARE {
                let mut shares = Reader::new(data.rest());
                let total = shares.u16().unwrap() as usize;
                let mut shares = shares.sub(total).unwrap();
                let first_group = shares.u16().unwrap();
                let first_len = shares.u16().unwrap() as usize;
                assert_eq!(first_len, 1);
                shares.take(first_len).unwrap();
                let second_group = shares.u16().unwrap();
                let second_len = shares.u16().unwrap() as usize;
                assert_eq!(second_group, GROUP_X25519);
                assert_eq!(second_len, 32);
                shares.take(second_len).unwrap();
                // 混合组暂时停用：份额列表只有 GREASE 与 X25519 两项。
                assert!(shares.is_empty(), "unexpected extra key share");
                assert!(first_group & 0x0f0f == 0x0a0a);
                found = true;
            }
        }
        assert!(found, "key_share extension missing");
    }

    #[test]
    fn shuffling_keeps_grease_at_both_ends_and_all_extensions() {
        let alpn = sample_alpn();
        let mut input = sample_input(&alpn);
        input.shuffle_extensions = true;
        let hello = build_client_hello(&input).unwrap();
        let body = &hello[4..];
        let mut rd = Reader::new(body);
        rd.take(2 + 32 + 1 + 32).unwrap();
        let suites_len = rd.u16().unwrap() as usize;
        rd.take(suites_len).unwrap();
        rd.take(2).unwrap();
        let extensions = rd.sub_u16().unwrap();
        let raw = extensions.rest();
        let first_type = u16::from_be_bytes([raw[0], raw[1]]);
        assert!(first_type & 0x0f0f == 0x0a0a);
        assert_eq!(raw[2], 0);
        assert_eq!(raw[3], 0);

        let mut types = Vec::new();
        let mut cursor = Reader::new(raw);
        while !cursor.is_empty() {
            let ext_type = cursor.u16().unwrap();
            let data = cursor.sub_u16().unwrap();
            types.push(ext_type);
            let _ = data;
        }
        // 17 = 不含 ECH 占位扩展（真实 0xfe0d 会被服务端按 ECH 解析而拒绝连接）。
        assert_eq!(types.len(), 17);
        assert_ne!(
            types.first(),
            types.last(),
            "首尾两个 GREASE 扩展必须取不同的值"
        );
        assert!(types.last().unwrap() & 0x0f0f == 0x0a0a);
        let mut unique = types.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), types.len(), "扩展类型不允许重复");
        assert!(types.contains(&EXT_KEY_SHARE));
        assert!(types.contains(&EXT_SUPPORTED_VERSIONS));
    }

    #[test]
    fn non_chrome_profiles_are_valid_tls13_client_hellos() {
        for fingerprint in [
            Fingerprint::Firefox,
            Fingerprint::Safari,
            Fingerprint::Ios,
            Fingerprint::Android,
            Fingerprint::Edge,
            Fingerprint::Randomized,
        ] {
            let alpn = sample_alpn();
            let mut input = sample_input(&alpn);
            input.fingerprint = fingerprint;
            let hello = build_client_hello(&input).unwrap();
            assert_eq!(hello[0], HS_CLIENT_HELLO, "{fingerprint:?}");
            let len = super::super::wire::u24(&hello[1..4]);
            assert_eq!(len + 4, hello.len(), "{fingerprint:?}");
            let mut rd = Reader::new(&hello[4..]);
            rd.take(2 + 32 + 1 + 32).unwrap();
            let suites_len = rd.u16().unwrap() as usize;
            assert!(suites_len >= 30, "{fingerprint:?} has too few cipher suites");
            rd.take(suites_len).unwrap();
            rd.take(2).unwrap();
            let mut extensions = rd.sub_u16().unwrap();
            let mut types = Vec::new();
            let mut has_x25519_share = false;
            let mut has_tls13_version = false;
            while !extensions.is_empty() {
                let ext_type = extensions.u16().unwrap();
                let data = extensions.sub_u16().unwrap();
                if ext_type == EXT_KEY_SHARE {
                    let mut shares = Reader::new(data.rest());
                    let total = shares.u16().unwrap() as usize;
                    let mut shares = shares.sub(total).unwrap();
                    while !shares.is_empty() {
                        let group = shares.u16().unwrap();
                        let key = shares.bytes_u16().unwrap();
                        if group == GROUP_X25519 && key.len() == 32 {
                            has_x25519_share = true;
                        }
                    }
                }
                if ext_type == EXT_SUPPORTED_VERSIONS {
                    let list = data.rest();
                    if list.windows(2).any(|pair| pair == [0x03, 0x04]) {
                        has_tls13_version = true;
                    }
                }
                types.push(ext_type);
            }
            assert!(has_x25519_share, "{fingerprint:?} missing X25519 key share");
            assert!(has_tls13_version, "{fingerprint:?} missing TLS 1.3 version");
            let mut unique = types.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(unique.len(), types.len(), "{fingerprint:?} has duplicate extensions");
        }
    }

    #[test]
    fn fingerprint_parse_accepts_known_names() {
        assert_eq!(Fingerprint::parse("Chrome").unwrap(), Fingerprint::Chrome);
        assert_eq!(Fingerprint::parse("firefox").unwrap(), Fingerprint::Firefox);
        assert_eq!(Fingerprint::parse("randomized").unwrap(), Fingerprint::Randomized);
        assert_eq!(Fingerprint::parse("edge").unwrap().as_str(), "edge");
        assert!(Fingerprint::parse("opera").is_err());
    }

    #[test]
    fn handshake_message_parsing_handles_partial_input() {
        let msg = [HS_FINISHED, 0x00, 0x00, 0x02, 0xaa, 0xbb];
        assert!(parse_handshake_message(&msg[..3]).unwrap().is_none());
        assert!(parse_handshake_message(&msg[..5]).unwrap().is_none());
        let (msg_type, body, consumed) = parse_handshake_message(&msg).unwrap().unwrap();
        assert_eq!(msg_type, HS_FINISHED);
        assert_eq!(body, &[0xaa, 0xbb]);
        assert_eq!(consumed, 6);
    }

    #[test]
    fn server_hello_parsing_extracts_key_share() {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[5u8; 32]);
        body.push(32);
        body.extend_from_slice(&[9u8; 32]);
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(0);
        let mut ext = Vec::new();
        push_extension(&mut ext, EXT_SUPPORTED_VERSIONS, &0x0304u16.to_be_bytes());
        let mut share = Vec::new();
        share.extend_from_slice(&GROUP_X25519.to_be_bytes());
        share.extend_from_slice(&[0x00, 0x20]);
        share.extend_from_slice(&[3u8; 32]);
        push_extension(&mut ext, EXT_KEY_SHARE, &share);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let parsed = parse_server_hello(&body).unwrap();
        assert!(!parsed.is_hello_retry_request);
        assert_eq!(parsed.cipher_suite, 0x1301);
        assert_eq!(parsed.supported_version, Some(0x0304));
        assert_eq!(parsed.session_id, vec![9u8; 32]);
        let (group, key) = parsed.key_share.unwrap();
        assert_eq!(group, GROUP_X25519);
        assert_eq!(key, vec![3u8; 32]);
    }

    #[test]
    fn certificate_message_parsing() {
        let mut body = vec![0x00];
        let cert = vec![0x30, 0x03, 0x01, 0x02, 0x03];
        let mut list = Vec::new();
        list.push(0);
        list.push(0);
        list.push(cert.len() as u8);
        list.extend_from_slice(&cert);
        list.extend_from_slice(&[0x00, 0x00]);
        body.push(0);
        body.push(0);
        body.push(list.len() as u8);
        body.extend_from_slice(&list);
        let entries = parse_certificate_message(&body).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].der, cert);
    }
}
