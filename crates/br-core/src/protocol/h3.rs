//! 自研最小 HTTP/3 认证客户端（仅覆盖 Hysteria2 认证路径）。
//!
//! 不引入完整 h3 协议栈：认证只需「控制流 SETTINGS + 一条请求流的
//! HEADERS 帧」。实现依据：
//!
//! - HTTP/3 帧格式：RFC 9114 §7.4（DATA=0x0 / HEADERS=0x1 / SETTINGS=0x0）
//! - SETTINGS 参数：`SETTINGS_QPACK_MAX_TABLE_CAPACITY=0x1`、
//!   `SETTINGS_QPACK_BLOCKED_STREAMS=0x7`
//! - QPACK 字段行编码：RFC 9204 §4.5（编码只用「字面量字面名」，
//!   解码支持静态表引用 + Huffman 字符串；动态表容量为 0，收到动态引用即协议错误）
//! - HPACK Huffman：RFC 7541 Appendix B（见 [`huffman_table`]）

use std::io;
use std::sync::OnceLock;

use quinn::RecvStream;

use crate::error::{Error, Result};
use crate::protocol::huffman_table::HPACK_HUFFMAN_TABLE;
use crate::protocol::qpack_static_table::QPACK_STATIC_TABLE;

/// HTTP/3 帧类型：HEADERS。
const FRAME_HEADERS: u64 = 0x1;

/// HTTP/3 帧类型：SETTINGS（控制流）。
const FRAME_SETTINGS: u64 = 0x0;

/// SETTINGS 参数：QPACK 最大动态表容量。
const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x1;

/// SETTINGS 参数：QPACK 阻塞流上限。
const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x7;

/// 单帧载荷上限（认证路径远用不到这么大，防恶意/异常对端）。
const MAX_FRAME_PAYLOAD: usize = 256 * 1024;

/// 响应流上最多跳过的非 HEADERS 帧数。
const MAX_FRAMES_BEFORE_HEADERS: usize = 16;

/// 认证请求描述。
pub struct AuthRequest<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub authority: &'a str,
    pub path: &'a str,
    /// 附加请求头（如 `hysteria-auth` / `hysteria-cc-rx` / `hysteria-padding`）。
    pub headers: Vec<(String, String)>,
}

/// HTTP/3 响应（状态码 + 字段列表）。
pub struct H3Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

impl H3Response {
    /// 取第一个同名响应头的值。
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// 把 quinn 写错误映射为 [`Error`]。
pub fn write_error(error: quinn::WriteError, what: &str) -> Error {
    Error::Io(io::Error::other(format!("{what}: {error}")))
        .context(what)
}

/// 把 quinn 读错误映射为 [`Error`]。
fn read_error(error: quinn::ReadError, what: &str) -> Error {
    Error::Io(error.into()).context(what)
}

/// 把 quinn `read_exact` 错误映射为 [`Error`]。
pub fn read_exact_error(error: quinn::ReadExactError, what: &str) -> Error {
    match error {
        quinn::ReadExactError::FinishedEarly(bytes) => Error::Protocol(format!(
            "{what}: stream finished early ({bytes} bytes read)"
        )),
        quinn::ReadExactError::ReadError(inner) => read_error(inner, what),
    }
}

/// 执行 HTTP/3 认证：打开控制流 + QPACK 流，发送 HEADERS 请求并解析响应。
///
/// 连接的 ALPN 必须已协商为 `h3`（见 hysteria2 出站的 TLS 配置）。
pub async fn authenticate(
    connection: &quinn::Connection,
    request: &AuthRequest<'_>,
) -> Result<H3Response> {
    // 1. 客户端控制流：流类型 varint(0x0) + SETTINGS 帧。
    let mut control = connection
        .open_uni()
        .await
        .map_err(|error| Error::Protocol(format!("h3 open control stream: {error}")))?;
    let mut settings_payload = Vec::new();
    put_varint(&mut settings_payload, SETTINGS_QPACK_MAX_TABLE_CAPACITY);
    put_varint(&mut settings_payload, 0);
    put_varint(&mut settings_payload, SETTINGS_QPACK_BLOCKED_STREAMS);
    put_varint(&mut settings_payload, 0);
    let mut control_data = Vec::new();
    put_varint(&mut control_data, 0); // 流类型：control
    append_frame(&mut control_data, FRAME_SETTINGS, &settings_payload);
    control
        .write_all(&control_data)
        .await
        .map_err(|error| write_error(error, "h3 settings write"))?;

    // 2. QPACK 编码 / 解码流（声明后保持打开；我们不用动态表，无需指令）。
    for stream_type in [0x2u64, 0x3] {
        let mut stream = connection
            .open_uni()
            .await
            .map_err(|error| Error::Protocol(format!("h3 open qpack stream: {error}")))?;
        let mut data = Vec::new();
        put_varint(&mut data, stream_type);
        stream
            .write_all(&data)
            .await
            .map_err(|error| write_error(error, "h3 qpack stream write"))?;
    }

    // 3. 请求流：HEADERS 帧（QPACK 编码），随后发送侧 FIN。
    let mut fields: Vec<(&str, &str)> = vec![
        (":method", request.method),
        (":scheme", request.scheme),
        (":authority", request.authority),
        (":path", request.path),
    ];
    let extra: Vec<(String, String)> = request.headers.clone();
    // 附加头借用到请求块编码完成即可。
    let borrowed: Vec<(&str, &str)> = extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fields.extend(borrowed);
    let block = encode_request_block(&fields);

    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|error| Error::Protocol(format!("h3 open request stream: {error}")))?;
    let mut head = Vec::new();
    append_frame(&mut head, FRAME_HEADERS, &block);
    send.write_all(&head)
        .await
        .map_err(|error| write_error(error, "h3 request headers write"))?;
    send.finish()
        .map_err(|error| Error::Protocol(format!("h3 request finish: {error}")))?;

    // 4. 读响应：跳过非 HEADERS 帧，解析字段块。
    let mut frames_read = 0usize;
    loop {
        let (frame_type, payload) = read_frame(&mut recv).await?;
        if frame_type == FRAME_HEADERS {
            let headers = decode_field_block(&payload)?;
            let status = headers
                .iter()
                .find(|(name, _)| name == ":status")
                .and_then(|(_, value)| value.parse::<u16>().ok())
                .ok_or_else(|| Error::Protocol("h3 response missing :status".to_string()))?;
            return Ok(H3Response { status, headers });
        }
        frames_read += 1;
        if frames_read > MAX_FRAMES_BEFORE_HEADERS {
            return Err(Error::Protocol(
                "h3 response did not contain headers".to_string(),
            ));
        }
    }
}

/// 追加一个 HTTP/3 帧：`类型 varint + 长度 varint + 载荷`。
fn append_frame(out: &mut Vec<u8>, frame_type: u64, payload: &[u8]) {
    put_varint(out, frame_type);
    put_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

/// 从 QUIC 流读取一个帧，返回 `(类型, 载荷)`。
async fn read_frame(stream: &mut RecvStream) -> Result<(u64, Vec<u8>)> {
    let frame_type = read_varint_from_stream(stream).await?;
    let length = read_varint_from_stream(stream).await?;
    if length as usize > MAX_FRAME_PAYLOAD {
        return Err(Error::Protocol(format!(
            "h3 frame too large: {length} bytes"
        )));
    }
    let mut payload = vec![0u8; length as usize];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|error| read_exact_error(error, "h3 frame payload read"))?;
    Ok((frame_type, payload))
}

/// 编码 QPACK 字段块（仅「字面量字面名」，无 Huffman，无动态表）。
///
/// 前缀：Required Insert Count = 0、Base = 0。
pub fn encode_request_block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x00); // Required Insert Count = 0
    out.push(0x00); // Base = 0（符号位 0 + 增量 0）
    for (name, value) in fields {
        // 4.5.6 字面量字面名：001 N=0 H=0 NameLen(3+)。
        push_prefixed_int(&mut out, 0b0010_0000, name.len(), 3);
        out.extend_from_slice(name.as_bytes());
        // 值：H=0 + 长度（7 位前缀）。
        push_prefixed_int(&mut out, 0b0000_0000, value.len(), 7);
        out.extend_from_slice(value.as_bytes());
    }
    out
}

/// 解码 QPACK 字段块（静态表引用 + Huffman；动态引用视为协议错误）。
pub fn decode_field_block(data: &[u8]) -> Result<Vec<(String, String)>> {
    let mut pos = 0usize;
    // 前缀：Required Insert Count 与 Base。
    let (required_insert_count, consumed) = read_prefixed_int(data, pos, 8)?;
    pos += consumed;
    if required_insert_count != 0 {
        return Err(Error::Protocol(format!(
            "qpack field block references a dynamic table we did not negotiate (insert count {required_insert_count})"
        )));
    }
    let (_base, consumed) = read_prefixed_int(data, pos, 8)?;
    pos += consumed;

    let mut fields = Vec::new();
    while pos < data.len() {
        let first = data[pos];
        if first & 0x80 != 0 {
            // 4.5.2 索引字段行：1 T Index(6+)。
            let (index, consumed) = read_prefixed_int(data, pos, 6)?;
            pos += consumed;
            let (name, value) = static_entry(first & 0x40 != 0, index)?;
            fields.push((name.to_string(), value.to_string()));
        } else if first & 0xC0 == 0x40 {
            // 4.5.4 字面量（名称引用）：01 N T NameIndex(4+) + H 值(7+)。
            let (index, consumed) = read_prefixed_int(data, pos, 4)?;
            pos += consumed;
            let (name, _) = static_entry(first & 0x10 != 0, index)?;
            let (value, consumed) = read_string(data, pos, 7)?;
            pos += consumed;
            fields.push((name.to_string(), value));
        } else if first & 0xE0 == 0x20 {
            // 4.5.6 字面量（字面名）：001 N H NameLen(3+) + 值。
            let name_huffman = first & 0x08 != 0;
            let (name_len, consumed) = read_prefixed_int(data, pos, 3)?;
            pos += consumed;
            let name_end = pos + name_len as usize;
            let raw_name = data
                .get(pos..name_end)
                .ok_or_else(|| Error::Protocol("qpack name truncated".to_string()))?;
            pos = name_end;
            let name = if name_huffman {
                String::from_utf8(huffman_decode(raw_name)?)
                    .map_err(|error| Error::Protocol(format!("qpack name not utf-8: {error}")))?
            } else {
                String::from_utf8(raw_name.to_vec())
                    .map_err(|error| Error::Protocol(format!("qpack name not utf-8: {error}")))?
            };
            let (value, consumed) = read_string(data, pos, 7)?;
            pos += consumed;
            fields.push((name, value));
        } else {
            // 0001：post-base 索引（4.5.3）；0000：post-base 名称引用（4.5.5）。
            // 两者都只作用于动态表，而我们容量为 0。
            return Err(Error::Protocol(
                "qpack field block uses post-base (dynamic) representation".to_string(),
            ));
        }
    }
    Ok(fields)
}

/// 查静态表；`static_table=false`（动态引用）直接报协议错误。
fn static_entry(is_static: bool, index: u64) -> Result<(&'static str, &'static str)> {
    if !is_static {
        return Err(Error::Protocol(
            "qpack field block references a dynamic entry".to_string(),
        ));
    }
    let entry = QPACK_STATIC_TABLE
        .get(index as usize)
        .ok_or_else(|| Error::Protocol(format!("qpack static index out of range: {index}")))?;
    Ok((entry.1, entry.2))
}

/// 读取字符串字面量：`H 位 + 长度（prefix_bits 前缀）+ 字节`。
fn read_string(data: &[u8], pos: usize, prefix_bits: u8) -> Result<(String, usize)> {
    let huffman = data
        .get(pos)
        .map(|byte| byte & 0x80 != 0)
        .ok_or_else(|| Error::Protocol("qpack string truncated".to_string()))?;
    let (length, consumed) = read_prefixed_int(data, pos, prefix_bits)?;
    let start = pos + consumed;
    let end = start + length as usize;
    let raw = data
        .get(start..end)
        .ok_or_else(|| Error::Protocol("qpack string truncated".to_string()))?;
    let bytes = if huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    let text = String::from_utf8(bytes)
        .map_err(|error| Error::Protocol(format!("qpack string not utf-8: {error}")))?;
    Ok((text, consumed + length as usize))
}

/// HPACK / QPACK 带前缀整数解码（RFC 7541 §5.1 / RFC 9204 §4.1.1）。
///
/// 返回 `(值, 消耗字节数)`；首字节的低位 `prefix_bits` 为前缀部分。
fn read_prefixed_int(data: &[u8], pos: usize, prefix_bits: u8) -> Result<(u64, usize)> {
    let max = (1u64 << prefix_bits) - 1;
    let first = u64::from(
        *data
            .get(pos)
            .ok_or_else(|| Error::Protocol("qpack integer truncated".to_string()))?,
    ) & max;
    if first < max {
        return Ok((first, 1));
    }
    let mut value = max;
    let mut shift = 0u32;
    let mut offset = pos + 1;
    loop {
        let byte = *data
            .get(offset)
            .ok_or_else(|| Error::Protocol("qpack integer truncated".to_string()))?;
        offset += 1;
        value += u64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
        if shift > 56 {
            return Err(Error::Protocol("qpack integer overflow".to_string()));
        }
    }
    Ok((value, offset - pos))
}

/// HPACK / QPACK 带前缀整数编码（首字节高位为模式位）。
fn push_prefixed_int(out: &mut Vec<u8>, first_byte_flags: u8, value: usize, prefix_bits: u8) {
    let max = (1usize << prefix_bits) - 1;
    if value < max {
        out.push(first_byte_flags | value as u8);
        return;
    }
    out.push(first_byte_flags | max as u8);
    let mut rest = value - max;
    while rest >= 0x80 {
        out.push((rest as u8 & 0x7f) | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// Huffman 树节点：`children[0/1]` 为子节点下标（`usize::MAX` 表示空）。
struct HuffmanNode {
    children: [usize; 2],
    symbol: Option<u8>,
}

impl HuffmanNode {
    const EMPTY: HuffmanNode = HuffmanNode {
        children: [usize::MAX; 2],
        symbol: None,
    };
}

/// 全局 Huffman 解码树（首次使用时构建）。
fn huffman_tree() -> &'static Vec<HuffmanNode> {
    static TREE: OnceLock<Vec<HuffmanNode>> = OnceLock::new();
    TREE.get_or_init(|| {
        let mut tree = vec![HuffmanNode::EMPTY];
        for &(code, bits, symbol) in HPACK_HUFFMAN_TABLE {
            // 符号 256 是 EOS，不出现在合法字符串中。
            if symbol == 256 {
                continue;
            }
            let mut index = 0usize;
            for depth in (0..bits).rev() {
                let bit = ((code >> depth) & 1) as usize;
                let child = tree[index].children[bit];
                if child == usize::MAX {
                    tree.push(HuffmanNode::EMPTY);
                    let new_index = tree.len() - 1;
                    tree[index].children[bit] = new_index;
                    index = new_index;
                } else {
                    index = child;
                }
            }
            tree[index].symbol = Some(symbol as u8);
        }
        tree
    })
}

/// HPACK Huffman 解码（RFC 7541 §5.2）。
///
/// 尾部填充必须是 EOS 前缀（全 1 位）；若残留位构成非 EOS 的未完成码，
/// 视为非法输入报错。
pub fn huffman_decode(data: &[u8]) -> Result<Vec<u8>> {
    let tree = huffman_tree();
    let mut out = Vec::with_capacity(data.len() * 2);
    let mut index = 0usize;
    // 自上一个完整符号以来是否只出现过 1 位（EOS 填充特征）。
    let mut padding_all_ones = true;
    for &byte in data {
        for bit_pos in (0..8).rev() {
            let bit = ((byte >> bit_pos) & 1) as usize;
            if bit == 0 {
                padding_all_ones = false;
            }
            index = tree[index].children[bit];
            if index == usize::MAX {
                return Err(Error::Tls("huffman string contains an invalid prefix".to_string()));
            }
            if let Some(symbol) = tree[index].symbol {
                out.push(symbol);
                index = 0;
                padding_all_ones = true;
            }
        }
    }
    // 恰好对齐，或残留位为纯 1（EOS 填充）均视为合法。
    if index != 0 && !padding_all_ones {
        return Err(Error::Tls(
            "huffman string ends with an incomplete symbol".to_string(),
        ));
    }
    Ok(out)
}

/// QUIC varint 编码（RFC 9000 §16）。
pub fn put_varint(buffer: &mut Vec<u8>, value: u64) {
    if value <= 63 {
        buffer.push(value as u8);
    } else if value <= 16_383 {
        buffer.push((value >> 8) as u8 | 0x40);
        buffer.push(value as u8);
    } else if value <= 1_073_741_823 {
        buffer.push((value >> 24) as u8 | 0x80);
        buffer.extend_from_slice(&(value as u32).to_be_bytes()[1..]);
    } else {
        buffer.push((value >> 56) as u8 | 0xc0);
        buffer.extend_from_slice(&value.to_be_bytes()[1..]);
    }
}

/// varint 编码后的字节长度。
pub fn varint_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// 从字节切片解码 varint，返回 `(值, 消耗字节数)`。
pub fn read_varint(data: &[u8]) -> std::result::Result<(u64, usize), &'static str> {
    if data.is_empty() {
        return Err("varint truncated");
    }
    let length = match data[0] >> 6 {
        0 => 1usize,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if data.len() < length {
        return Err("varint truncated");
    }
    let mut value = u64::from(data[0] & 0x3f);
    for byte in &data[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok((value, length))
}

/// 从 QUIC 流逐字节读取一个 varint。
pub async fn read_varint_from_stream(stream: &mut RecvStream) -> Result<u64> {
    let mut first = [0u8; 1];
    stream
        .read_exact(&mut first)
        .await
        .map_err(|error| read_exact_error(error, "h3 varint read"))?;
    let length = match first[0] >> 6 {
        0 => 1usize,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let mut data = vec![first[0]];
    if length > 1 {
        let mut rest = vec![0u8; length - 1];
        stream
            .read_exact(&mut rest)
            .await
            .map_err(|error| read_exact_error(error, "h3 varint read"))?;
        data.extend_from_slice(&rest);
    }
    read_varint(&data)
        .map(|(value, _)| value)
        .map_err(|error| Error::Protocol(format!("h3 varint: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trips_all_widths() {
        for value in [0u64, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, (1u64 << 62) - 1] {
            let mut buffer = Vec::new();
            put_varint(&mut buffer, value);
            let (decoded, consumed) = read_varint(&buffer).unwrap();
            assert_eq!(decoded, value, "value {value}");
            assert_eq!(consumed, buffer.len());
            assert_eq!(consumed, varint_len(value), "encoded length for {value}");
        }
        // QUIC varint 两字节形 = 0x4000 + 值：0x401 → 0x44 0x01。
        let mut buffer = Vec::new();
        put_varint(&mut buffer, 0x401);
        assert_eq!(buffer, vec![0x44, 0x01]);
    }

    #[test]
    fn huffman_decodes_reference_vectors() {
        // RFC 7541 附录 C 样例（经 Python hpack 参考实现交叉验证）。
        let cases: Vec<(&str, &[u8])> = vec![
            ("302", &[0x64, 0x02]),
            ("private", &[0xae, 0xc3, 0x77, 0x1a, 0x4b]),
            ("gzip", &[0x9b, 0xd9, 0xab]),
            ("233", &[0x13, 0x2c, 0xff]),
            ("233 HyOK", &[0x13, 0x2c, 0xa9, 0x8f, 0xd6, 0xac, 0xdf]),
            ("hysteria", &[0x9f, 0xd2, 0x12, 0x5b, 0x0c, 0x3f]),
            ("true", &[0x4d, 0x96, 0x97]),
            ("false", &[0x94, 0x74, 0x20, 0xbf]),
            ("POST", &[0xd7, 0xab, 0x76, 0xff]),
            ("/auth", &[0x60, 0x76, 0xa6, 0x7f]),
            (
                "content-length",
                &[0x21, 0xea, 0x49, 0x6a, 0x4a, 0xd4, 0x16, 0xa9, 0x93, 0x3f],
            ),
            (
                "www.example.com",
                &[0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff],
            ),
        ];
        for (text, encoded) in cases {
            let decoded = huffman_decode(encoded).unwrap();
            assert_eq!(decoded, text.as_bytes(), "huffman {text:?}");
        }
    }

    #[test]
    fn huffman_rejects_invalid_prefix() {
        // 全 0 字节：RFC 表中 0x0 开头的最短码是 5 位（'0'=00000），
        // 单字节 0x00 表示前 5 位 '0'，剩余 3 个 0 位走不到合法路径。
        assert!(huffman_decode(&[0x00]).is_err());
    }

    #[test]
    fn request_block_round_trips_through_decoder() {
        let block = encode_request_block(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "hysteria"),
            (":path", "/auth"),
            ("hysteria-auth", "secret-pass"),
            ("hysteria-cc-rx", "125000"),
            ("hysteria-padding", "abcdefghijklmnopqrstuvwxyz0123456789"),
        ]);
        let headers = decode_field_block(&block).unwrap();
        assert_eq!(
            headers,
            vec![
                (":method".to_string(), "POST".to_string()),
                (":scheme".to_string(), "https".to_string()),
                (":authority".to_string(), "hysteria".to_string()),
                (":path".to_string(), "/auth".to_string()),
                ("hysteria-auth".to_string(), "secret-pass".to_string()),
                ("hysteria-cc-rx".to_string(), "125000".to_string()),
                (
                    "hysteria-padding".to_string(),
                    "abcdefghijklmnopqrstuvwxyz0123456789".to_string()
                ),
            ]
        );
    }

    #[test]
    fn decoder_handles_static_name_reference_and_huffman_value() {
        // 模拟服务端响应：:status 经静态表名称引用（名字取索引 24 = ":status"，
        // 4 位前缀装不下 24 → 0x5F 续 varint 9）；值 "233" 用 Huffman；
        // 随后一条字面量字面名（名称也用 Huffman）。
        let mut block = vec![
            0x00, // Required Insert Count = 0
            0x00, // Base = 0
            0x5F, // 4.5.4：01 N=0 T=1 idx(4位前缀满 15)
            0x09, // 续 varint：24 - 15 = 9 → 静态索引 24（名字 ":status"）
        ];
        // 值：H=1，长度 3 → 0x80 | 3
        block.push(0x83);
        block.extend_from_slice(&[0x13, 0x2c, 0xff]); // huffman "233"
        // 4.5.6：001 N=0 H=1 NameLen=6 → 0b0010_1110 = 0x2e
        //（Huffman 编码后的字节长度为 6，3 位前缀直编，无续字节）
        block.push(0x2e);
        block.extend_from_slice(&[0x9f, 0xd2, 0x12, 0x5b, 0x0c, 0x3f]); // huffman "hysteria"（6 字节）
        // 值：H=1，长度 3 → 0x83；huffman "true"
        block.push(0x83);
        block.extend_from_slice(&[0x4d, 0x96, 0x97]);
        let headers = decode_field_block(&block).unwrap();
        assert_eq!(
            headers,
            vec![
                (":status".to_string(), "233".to_string()),
                ("hysteria".to_string(), "true".to_string()),
            ]
        );
    }

    #[test]
    fn decoder_rejects_dynamic_references() {
        // 索引字段行 T=0（动态表）：我们没有协商动态表容量。
        let block = vec![0x00, 0x00, 0x80];
        assert!(decode_field_block(&block).is_err());
        // post-base 表示同样拒绝。
        let block = vec![0x00, 0x00, 0x10];
        assert!(decode_field_block(&block).is_err());
    }

    #[test]
    fn prefixed_int_round_trips_boundary_values() {
        // 与 RFC 7541 §C.1 样例对齐：10（5 位前缀）→ 0x0a；1337 → 0x1f 0x9a 0x0a。
        let mut out = Vec::new();
        push_prefixed_int(&mut out, 0x00, 10, 5);
        assert_eq!(out, vec![0x0a]);
        out.clear();
        push_prefixed_int(&mut out, 0x00, 1337, 5);
        assert_eq!(out, vec![0x1f, 0x9a, 0x0a]);
        let (value, consumed) = read_prefixed_int(&out, 0, 5).unwrap();
        assert_eq!((value, consumed), (1337, 3));
    }
}
