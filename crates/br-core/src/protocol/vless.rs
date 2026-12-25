//! VLESS 协议：请求头、响应头与 Addons（protobuf）编解码。
//!
//! 线格式（Xray-core `proxy/vless/encoding`）：
//!
//! 请求头 = 版本(1) + UUID(16) + Addons长度(1) + Addons + 命令(1) + 端口(2) + 地址(ATYP + 本体) + 载荷
//! 响应头 = 版本(1) + Addons长度(1) + Addons + 载荷
//!
//! Addons 是 protobuf 消息：`string Flow = 1; bytes Seed = 2;`。

use tokio::io::{AsyncRead, AsyncReadExt};

use super::address::Address;
use crate::error::{Error, Result};
use crate::tls::wire::Reader;

pub const VLESS_VERSION: u8 = 0;

/// Vision 流控模式名（Xray 的 `vless.XRV`）。
pub const FLOW_VISION: &str = "xtls-rprx-vision";

/// 多路复用请求头使用的占位地址（Xray `v1.mux.cool`）。
pub const MUX_ADDRESS_PLACEHOLDER: &str = "v1.mux.cool";

/// 请求命令。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Tcp = 1,
    Udp = 2,
    Mux = 3,
}

impl Command {
    pub fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Command::Tcp),
            2 => Ok(Command::Udp),
            3 => Ok(Command::Mux),
            other => Err(Error::protocol(format!(
                "unsupported VLESS command {other}"
            ))),
        }
    }

    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// VLESS Addons。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Addons {
    pub flow: Option<String>,
    pub seed: Option<Vec<u8>>,
}

impl Addons {
    pub fn vision() -> Self {
        Self {
            flow: Some(FLOW_VISION.to_string()),
            seed: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.flow.is_none() && self.seed.is_none()
    }

    pub fn is_vision(&self) -> bool {
        self.flow.as_deref() == Some(FLOW_VISION)
    }

    /// 编码为 protobuf 消息体（不含外层长度字节）。
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        if let Some(flow) = &self.flow {
            let bytes = flow.as_bytes();
            out.push(0x0a);
            write_varint(&mut out, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        if let Some(seed) = &self.seed {
            out.push(0x12);
            write_varint(&mut out, seed.len() as u64);
            out.extend_from_slice(seed);
        }
        if out.len() > 255 {
            return Err(Error::config(format!(
                "VLESS addons too large: {} bytes",
                out.len()
            )));
        }
        Ok(out)
    }

    /// 从 protobuf 消息体解码。未知字段按线类型跳过，未知线类型直接报错。
    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut addons = Addons::default();
        let mut pos = 0usize;
        while pos < data.len() {
            let key = read_varint(data, &mut pos)?;
            let field = key >> 3;
            let wire_type = (key & 0x07) as u8;
            match (field, wire_type) {
                (1, 2) => {
                    let bytes = read_length_delimited(data, &mut pos)?;
                    let flow = std::str::from_utf8(bytes)
                        .map_err(|_| Error::protocol("VLESS addons flow is not valid UTF-8"))?;
                    addons.flow = Some(flow.to_string());
                }
                (2, 2) => {
                    let bytes = read_length_delimited(data, &mut pos)?;
                    addons.seed = Some(bytes.to_vec());
                }
                (_, 0) => {
                    read_varint(data, &mut pos)?;
                }
                (_, 1) => skip_bytes(data, &mut pos, 8)?,
                (_, 2) => {
                    let length = read_varint(data, &mut pos)? as usize;
                    skip_bytes(data, &mut pos, length)?;
                }
                (_, 5) => skip_bytes(data, &mut pos, 4)?,
                (_, other) => {
                    return Err(Error::protocol(format!(
                        "VLESS addons: unsupported protobuf wire type {other}"
                    )))
                }
            }
        }
        Ok(addons)
    }
}

/// VLESS 请求头。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeader {
    pub version: u8,
    pub uuid: [u8; 16],
    pub addons: Addons,
    pub command: Command,
    pub address: Address,
    pub port: u16,
}

impl RequestHeader {
    pub fn new(uuid: [u8; 16], addons: Addons, command: Command, address: Address, port: u16) -> Self {
        Self {
            version: VLESS_VERSION,
            uuid,
            addons,
            command,
            address,
            port,
        }
    }

    /// 多路复用请求头：`Command=Mux` 时不携带目标地址（Xray 用 `v1.mux.cool` 占位）。
    pub fn mux(uuid: [u8; 16], addons: Addons) -> Self {
        Self {
            version: VLESS_VERSION,
            uuid,
            addons,
            command: Command::Mux,
            address: Address::Domain(MUX_ADDRESS_PLACEHOLDER.to_string()),
            port: 0,
        }
    }

    /// 追加编码到 `out`（头部之后的数据由调用方紧接写入）。
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        let addons = self.addons.encode()?;
        out.push(self.version);
        out.extend_from_slice(&self.uuid);
        out.push(addons.len() as u8);
        out.extend_from_slice(&addons);
        out.push(self.command.to_u8());
        if self.command == Command::Mux {
            // 多路复用请求头不含目标地址（Xray `EncodeRequestHeader`）。
            return Ok(());
        }
        out.extend_from_slice(&self.port.to_be_bytes());
        self.address.encode(out)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(64);
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// 从缓冲区解码请求头，返回 `(头部, 已消耗字节数)`。
    ///
    /// 数据不足时返回 `Ok(None)`（调用方继续读取后再试）。
    pub fn decode(buf: &[u8]) -> Result<Option<(Self, usize)>> {
        if buf.len() < 18 {
            return Ok(None);
        }
        let version = buf[0];
        if version != VLESS_VERSION {
            return Err(Error::protocol(format!(
                "unsupported VLESS request version {version}"
            )));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[1..17]);
        let addons_len = buf[17] as usize;
        let fixed = 17 + 1 + addons_len;
        if buf.len() < fixed + 1 {
            return Ok(None);
        }
        let addons = Addons::decode(&buf[18..18 + addons_len])?;
        let command = Command::from_u8(buf[18 + addons_len])?;
        if command == Command::Mux {
            // 多路复用请求头不含目标地址。
            return Ok(Some((
                Self {
                    version,
                    uuid,
                    addons,
                    command,
                    address: Address::Domain(MUX_ADDRESS_PLACEHOLDER.to_string()),
                    port: 0,
                },
                fixed + 1,
            )));
        }
        let mut cursor = fixed + 1;
        if buf.len() < cursor + 2 {
            return Ok(None);
        }
        let port = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
        cursor += 2;
        let atyp = match buf.get(cursor) {
            Some(value) => *value,
            None => return Ok(None),
        };
        let needed = match atyp {
            super::address::ATYP_IPV4 => 1 + 4,
            super::address::ATYP_IPV6 => 1 + 16,
            super::address::ATYP_DOMAIN => match buf.get(cursor + 1) {
                Some(length) => 2 + *length as usize,
                None => return Ok(None),
            },
            other => {
                return Err(Error::protocol(format!(
                    "unsupported VLESS address type {other:#04x}"
                )))
            }
        };
        if buf.len() < cursor + needed {
            return Ok(None);
        }
        let mut rd = Reader::new(&buf[cursor..cursor + needed]);
        let address = Address::decode(&mut rd)?;
        cursor += needed;
        Ok(Some((
            Self {
                version,
                uuid,
                addons,
                command,
                address,
                port,
            },
            cursor,
        )))
    }
}

/// 从流中读取 VLESS 响应头，返回其中的 Addons。
///
/// 响应头没有长度字段，必须按"版本(1) + Addons长度(1) + Addons"精确读取，
/// 不能多读，否则会吞掉后续载荷。
pub async fn read_response_header<S>(io: &mut S, expected_version: u8) -> Result<Addons>
where
    S: AsyncRead + Unpin,
{
    let mut head = [0u8; 2];
    io.read_exact(&mut head)
        .await
        .map_err(|e| Error::Io(e).context("VLESS response header"))?;
    if head[0] != expected_version {
        return Err(Error::protocol(format!(
            "unexpected VLESS response version {}, expected {expected_version}",
            head[0]
        )));
    }
    let addons_len = head[1] as usize;
    if addons_len == 0 {
        return Ok(Addons::default());
    }
    let mut body = vec![0u8; addons_len];
    io.read_exact(&mut body)
        .await
        .map_err(|e| Error::Io(e).context("VLESS response addons"))?;
    Addons::decode(&body)
}

/// 解析 UUID 文本，行为与 Xray-core `common/uuid.ParseString` 一致：
///
/// - 标准 32~36 字符的十六进制 UUID（可带连字符）；
/// - 长度 1~30 的任意字符串按 UUID v5 方式映射：`SHA1(全零16字节 || 文本)` 取前 16 字节。
pub fn parse_uuid(text: &str) -> Result<[u8; 16]> {
    use sha1::{Digest, Sha1};

    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err(Error::config("uuid must not be empty"));
    }
    if bytes.len() < 32 || bytes.len() > 36 {
        if bytes.len() > 30 {
            return Err(Error::config(format!("invalid uuid: {text}")));
        }
        let mut hasher = Sha1::new();
        hasher.update([0u8; 16]);
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        out[6] = (out[6] & 0x0f) | 0x50;
        out[8] = (out[8] & 0x3f) | 0x80;
        return Ok(out);
    }

    const GROUPS: [usize; 5] = [8, 4, 4, 4, 12];
    let mut out = [0u8; 16];
    let mut out_pos = 0usize;
    let mut rest = bytes;
    for group in GROUPS {
        if rest.first() == Some(&b'-') {
            rest = &rest[1..];
        }
        if rest.len() < group {
            return Err(Error::config(format!("invalid uuid: {text}")));
        }
        for pair in rest[..group].chunks_exact(2) {
            let hi = hex_digit(pair[0])
                .ok_or_else(|| Error::config(format!("invalid uuid: {text}")))?;
            let lo = hex_digit(pair[1])
                .ok_or_else(|| Error::config(format!("invalid uuid: {text}")))?;
            out[out_pos] = (hi << 4) | lo;
            out_pos += 1;
        }
        rest = &rest[group..];
    }
    if !rest.is_empty() {
        return Err(Error::config(format!("invalid uuid: {text}")));
    }
    Ok(out)
}

/// 把 16 字节 UUID 格式化为标准带连字符的小写字符串。
pub fn format_uuid(uuid: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in uuid.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = match data.get(*pos) {
            Some(value) => *value,
            None => return Err(Error::protocol("truncated protobuf varint")),
        };
        *pos += 1;
        if shift == 63 && byte > 1 {
            return Err(Error::protocol("protobuf varint overflow"));
        }
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift > 63 {
            return Err(Error::protocol("protobuf varint too long"));
        }
    }
}

fn read_length_delimited<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let length = read_varint(data, pos)?;
    let length = usize::try_from(length)
        .map_err(|_| Error::protocol("protobuf length field overflow"))?;
    let end = pos
        .checked_add(length)
        .ok_or_else(|| Error::protocol("protobuf length overflow"))?;
    if end > data.len() {
        return Err(Error::protocol("truncated protobuf field"));
    }
    let slice = &data[*pos..end];
    *pos = end;
    Ok(slice)
}

fn skip_bytes(data: &[u8], pos: &mut usize, count: usize) -> Result<()> {
    let end = pos
        .checked_add(count)
        .ok_or_else(|| Error::protocol("protobuf skip overflow"))?;
    if end > data.len() {
        return Err(Error::protocol("truncated protobuf field"));
    }
    *pos = end;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_uuid() -> [u8; 16] {
        [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ]
    }

    #[test]
    fn addons_vision_protobuf_matches_xray_layout() {
        let encoded = Addons::vision().encode().unwrap();
        let mut expected = vec![0x0a, 16];
        expected.extend_from_slice(b"xtls-rprx-vision");
        assert_eq!(encoded, expected);
        assert_eq!(Addons::decode(&encoded).unwrap(), Addons::vision());
        assert!(Addons::default().encode().unwrap().is_empty());
        assert_eq!(Addons::decode(&[]).unwrap(), Addons::default());
    }

    #[test]
    fn addons_round_trips_seed_and_skips_unknown_fields() {
        let addons = Addons {
            flow: Some("xtls-rprx-vision".to_string()),
            seed: Some(vec![1, 2, 3]),
        };
        let encoded = addons.encode().unwrap();
        assert_eq!(Addons::decode(&encoded).unwrap(), addons);

        // 未知字段：field 9 varint、field 10 fixed64、field 11 length-delimited、field 12 fixed32
        let mut unknown = vec![0x48, 0x2a, 0x51];
        unknown.extend_from_slice(&[0u8; 8]);
        unknown.extend_from_slice(&[0x5a, 0x02, 0xaa, 0xbb]);
        unknown.extend_from_slice(&[0x65, 0, 0, 0, 0]);
        assert_eq!(Addons::decode(&unknown).unwrap(), Addons::default());
    }

    #[test]
    fn addons_reject_malformed_input() {
        assert!(Addons::decode(&[0x0a, 0x05, b'a']).is_err());
        assert!(Addons::decode(&[0x0a, 0x02, 0xff, 0xfe]).is_err());
        assert!(Addons::decode(&[0x0b]).is_err());
        assert!(Addons::decode(&[0x80]).is_err());
    }

    #[test]
    fn request_header_round_trips() {
        let cases = [
            (Address::Domain("example.com".to_string()), 443u16),
            (Address::Ip("10.0.0.1".parse().unwrap()), 80),
            (Address::Ip("2001:db8::1".parse().unwrap()), 8443),
        ];
        for (address, port) in cases {
            let header = RequestHeader::new(
                sample_uuid(),
                Addons::vision(),
                Command::Tcp,
                address.clone(),
                port,
            );
            let encoded = header.encode().unwrap();
            let (decoded, consumed) = RequestHeader::decode(&encoded).unwrap().unwrap();
            assert_eq!(consumed, encoded.len());
            assert_eq!(decoded, header);
        }
    }

    #[test]
    fn request_header_decode_reports_incomplete_input() {
        let header = RequestHeader::new(
            sample_uuid(),
            Addons::default(),
            Command::Tcp,
            Address::Domain("example.com".to_string()),
            443,
        );
        let encoded = header.encode().unwrap();
        for cut in 0..encoded.len() {
            assert!(
                RequestHeader::decode(&encoded[..cut]).unwrap().is_none(),
                "cut at {cut} should be incomplete"
            );
        }
        let (decoded, consumed) = RequestHeader::decode(&encoded).unwrap().unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded.uuid, sample_uuid());
    }

    #[test]
    fn request_header_rejects_bad_version_and_encodes_mux() {
        let header = RequestHeader::new(
            sample_uuid(),
            Addons::default(),
            Command::Tcp,
            Address::Domain("example.com".to_string()),
            443,
        );
        let mut encoded = header.encode().unwrap();
        encoded[0] = 1;
        assert!(RequestHeader::decode(&encoded).is_err());

        // 多路复用请求头只有版本 + UUID + Addons 长度 + 命令，不含地址。
        let mux = RequestHeader::mux(sample_uuid(), Addons::default());
        let encoded = mux.encode().unwrap();
        assert_eq!(encoded.len(), 19);
        assert_eq!(encoded[18], Command::Mux.to_u8());
        let (decoded, consumed) = RequestHeader::decode(&encoded).unwrap().unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded.command, Command::Mux);
        assert_eq!(decoded.address, Address::Domain(MUX_ADDRESS_PLACEHOLDER.to_string()));
        assert_eq!(decoded.port, 0);
    }

    #[test]
    fn uuid_parses_standard_and_maps_short_strings() {
        let parsed = parse_uuid("01020304-0506-0708-090a-0b0c0d0e0f10").unwrap();
        assert_eq!(parsed, sample_uuid());
        assert_eq!(
            format_uuid(&parsed),
            "01020304-0506-0708-090a-0b0c0d0e0f10"
        );
        assert_eq!(
            parse_uuid("0102030405060708090a0b0c0d0e0f10").unwrap(),
            sample_uuid()
        );
        // 短字符串走 UUID v5 映射，与 Xray 一致：结果稳定且带版本/变体位
        let mapped = parse_uuid("user-1").unwrap();
        assert_eq!(mapped, parse_uuid("user-1").unwrap());
        assert_eq!(mapped[6] & 0xf0, 0x50);
        assert_eq!(mapped[8] & 0xc0, 0x80);
        assert!(parse_uuid("").is_err());
        assert!(parse_uuid("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz").is_err());
        assert!(parse_uuid(&"a".repeat(31)).is_err());
    }

    #[tokio::test]
    async fn response_header_reads_exact_bytes() {
        let mut data: Vec<u8> = vec![0x00, 0x00];
        data.extend_from_slice(b"payload");
        let mut cursor = std::io::Cursor::new(data);
        let addons = read_response_header(&mut cursor, VLESS_VERSION).await.unwrap();
        assert!(addons.is_empty());
        let mut rest = Vec::new();
        cursor.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"payload");

        let addons = Addons::vision();
        let body = addons.encode().unwrap();
        let mut data = vec![0x00, body.len() as u8];
        data.extend_from_slice(&body);
        data.extend_from_slice(b"xy");
        let mut cursor = std::io::Cursor::new(data);
        assert_eq!(
            read_response_header(&mut cursor, VLESS_VERSION).await.unwrap(),
            addons
        );
        let mut rest = Vec::new();
        cursor.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"xy");
    }

    #[tokio::test]
    async fn response_header_rejects_version_mismatch() {
        let mut cursor = std::io::Cursor::new(vec![0x01, 0x00]);
        assert!(read_response_header(&mut cursor, VLESS_VERSION).await.is_err());
    }
}
