//! ANYTLS 填充方案（按官方 `proxy/padding/padding.go` 实现）。
//!
//! 认证包之后的前 `stop` 个 TLS 记录必须按方案的尺寸分包/填充，
//! 否则服务端有权直接拒绝连接（v2 服务端会检查填充特征）。

use crate::error::{Error, Result};

/// 检查符号：若此前用户数据已发完，则不再产生后续填充包。
pub const CHECK_MARK: i32 = -1;

/// 默认填充方案（协议文档附录）。
pub const DEFAULT_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

/// 单帧头部长度：`cmd(1) + streamId(4) + dataLen(2)`。
pub const HEADER_OVERHEAD: usize = 7;

/// 解析后的填充方案。
pub struct PaddingScheme {
    /// 只处理前 `stop` 个会话包（序号 0 属于认证包）。
    stop: u32,
    /// 每个包序号对应的分包尺寸序列（`CHECK_MARK` 表示检查点）。
    rules: Vec<(u32, Vec<i32>)>,
}

impl PaddingScheme {
    /// 解析原始方案字符串。
    pub fn parse(raw: &str) -> Result<Self> {
        let mut stop = None;
        let mut rules = Vec::new();
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| Error::protocol("invalid padding scheme line"))?;
            if key == "stop" {
                stop = Some(
                    value
                        .parse::<u32>()
                        .map_err(|_| Error::protocol("invalid padding scheme stop"))?,
                );
                continue;
            }
            let index = key
                .parse::<u32>()
                .map_err(|_| Error::protocol("invalid padding scheme index"))?;
            let mut sizes = Vec::new();
            for item in value.split(',') {
                let item = item.trim();
                if item == "c" {
                    sizes.push(CHECK_MARK);
                } else if let Some((min, max)) = item.split_once('-') {
                    let min = min
                        .parse::<i32>()
                        .map_err(|_| Error::protocol("invalid padding range"))?;
                    let max = max
                        .parse::<i32>()
                        .map_err(|_| Error::protocol("invalid padding range"))?;
                    let (min, max) = (min.min(max), min.max(max));
                    if min <= 0 || max <= 0 {
                        return Err(Error::protocol("padding range must be positive"));
                    }
                    // 帧头 dataLen 是 u16：上界超过 65535 无法编码，也会导致巨量分配。
                    if max > i32::from(u16::MAX) {
                        return Err(Error::protocol(
                            "padding range exceeds the maximum frame size (65535)",
                        ));
                    }
                    sizes.push(random_in_range(min, max)?);
                }
            }
            rules.push((index, sizes));
        }
        Ok(Self {
            stop: stop.ok_or_else(|| Error::protocol("padding scheme missing stop"))?,
            rules,
        })
    }

    /// 默认填充方案。
    pub fn default_scheme() -> Self {
        Self::parse(DEFAULT_SCHEME).expect("default padding scheme is valid")
    }

    /// 当前包序号是否需要按方案处理。
    pub fn is_active(&self, packet_index: u32) -> bool {
        packet_index < self.stop
    }

    /// 为指定包序号产生分包尺寸序列。
    pub fn record_sizes(&self, packet_index: u32) -> &[i32] {
        for (index, sizes) in &self.rules {
            if *index == packet_index {
                return sizes;
            }
        }
        &[]
    }
}

/// 生成 `[min, max]` 内的随机整数（含两端）。
fn random_in_range(min: i32, max: i32) -> Result<i32> {
    use ring::rand::{SecureRandom, SystemRandom};
    let span = (max as i64 - min as i64 + 1) as u64;
    let limit = u64::MAX - (u64::MAX % span);
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 8];
    loop {
        rng.fill(&mut bytes)
            .map_err(|_| Error::tls("system random generator failed"))?;
        let value = u64::from_le_bytes(bytes);
        if value < limit {
            return Ok((min as i64 + (value % span) as i64) as i32);
        }
    }
}

/// 按填充方案把要发送的一批数据切分成若干 TLS 记录（明文）。
///
/// 与官方 `writeConn` 一致：数据不足时追加 `cmdWaste` 填充帧；
/// 遇到 `CHECK_MARK` 且数据已发完则提前结束。
pub fn split_records(
    scheme: &PaddingScheme,
    packet_index: u32,
    payload: &[u8],
) -> Result<Vec<Vec<u8>>> {
    if !scheme.is_active(packet_index) {
        return Ok(vec![payload.to_vec()]);
    }
    let sizes = scheme.record_sizes(packet_index);
    let mut records = Vec::new();
    let mut remaining = payload;
    for &size in sizes {
        let size = if size == CHECK_MARK {
            if remaining.is_empty() {
                break;
            }
            continue;
        } else {
            size as usize
        };
        if size == 0 {
            return Err(Error::protocol("padding record size must be positive"));
        }
        if remaining.len() > size {
            records.push(remaining[..size].to_vec());
            remaining = &remaining[size..];
        } else if !remaining.is_empty() {
            let mut record = remaining.to_vec();
            // waste 帧头（7 字节）装得下才填充；装不下则按剩余数据原样发出。
            // anytls 填充是可选混淆，接收端按帧解析，无填充同样合法。
            if let Some(padding_len) = (size - remaining.len()).checked_sub(HEADER_OVERHEAD) {
                if padding_len > 0 && padding_len <= u16::MAX as usize {
                    record.push(0); // cmdWaste
                    record.extend_from_slice(&0u32.to_be_bytes());
                    record.extend_from_slice(&(padding_len as u16).to_be_bytes());
                    record.resize(record.len() + padding_len, 0u8);
                }
            }
            records.push(record);
            remaining = &[];
        } else {
            let mut record = vec![0u8; HEADER_OVERHEAD + size];
            record[0] = 0; // cmdWaste
            record[5..7].copy_from_slice(&(size as u16).to_be_bytes());
            records.push(record);
        }
    }
    if !remaining.is_empty() {
        records.push(remaining.to_vec());
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_scheme_parses_stop_and_rules() {
        let scheme = PaddingScheme::default_scheme();
        assert_eq!(scheme.stop, 8);
        assert_eq!(scheme.record_sizes(0).len(), 1);
        assert_eq!(scheme.record_sizes(1).len(), 1);
        assert_eq!(scheme.record_sizes(2).len(), 9);
    }

    #[test]
    fn split_records_pads_short_payload() {
        let scheme = PaddingScheme::parse("stop=2\n0=30-30\n1=40-40,c,40-40").unwrap();
        let records = split_records(&scheme, 1, b"hello").unwrap();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.len(), 40);
        assert_eq!(&record[..5], b"hello");
        assert_eq!(record[5], 0);
        assert_eq!(u16::from_be_bytes([record[10], record[11]]) as usize, 40 - 5 - 7);
    }

    #[test]
    fn split_records_check_mark_stops_when_drained() {
        let scheme = PaddingScheme::parse("stop=2\n0=30-30\n1=40-40,c,40-40").unwrap();
        let records = split_records(&scheme, 1, b"x".repeat(30).as_slice()).unwrap();
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn split_records_splits_large_payload() {
        let scheme = PaddingScheme::parse("stop=2\n0=30-30\n1=10-10,c,10-10").unwrap();
        let records = split_records(&scheme, 1, b"abcdefghijklmnopqrstuvwxyz").unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0], b"abcdefghij");
        assert_eq!(records[1], b"klmnopqrst");
        assert_eq!(records[2], b"uvwxyz");
    }

    #[test]
    fn inactive_packet_passes_through() {
        let scheme = PaddingScheme::default_scheme();
        let records = split_records(&scheme, 9, b"hello").unwrap();
        assert_eq!(records, vec![b"hello".to_vec()]);
    }
}
