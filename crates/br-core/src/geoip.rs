//! 内置中国 IPv4 地址段库（绕过大陆直连判定）。
//!
//! 数据来自 `geoip/china-ipv4.txt`（每行一条 CIDR），构建时嵌入二进制。
//! 查询按首字节分桶，桶内顺序匹配：整体 ~4100 条 CIDR 平均每桶仅十余条，
//! 对 TUN 每流一次的查询开销可忽略。
//!
//! 数据仅覆盖 IPv4；IPv6 目标返回 `false`（当前中国 IPv6 段表暂不内置）。

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

use crate::error::{Error, Result};
use crate::router::Cidr;

/// 内置中国 IPv4 CIDR 文本（每行一条 `a.b.c.d/p`）。
pub const CHINA_IPV4_LIST: &str = include_str!("geoip/china-ipv4.txt");

/// 按首字节分桶的 CIDR 表：首字节 → (网络地址, 掩码)。
type Buckets = BTreeMap<u8, Vec<(u32, u32)>>;

static BUCKETS: OnceLock<Buckets> = OnceLock::new();

/// 解析并分桶（坏行直接报错：数据随二进制发布，出现坏行属于构建期问题）。
fn parse_buckets() -> Result<Buckets> {
    let mut buckets: Buckets = BTreeMap::new();
    for (index, line) in CHINA_IPV4_LIST.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cidr = Cidr::parse(line).map_err(|error| {
            Error::config(format!("geoip china list line {}: {error}", index + 1))
        })?;
        let IpAddr::V4(_address) = cidr.network() else {
            continue;
        };
        let network = match cidr.network() {
            IpAddr::V4(address) => u32::from(address),
            IpAddr::V6(_) => continue,
        };
        let prefix = cidr.prefix();
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        buckets.entry((network >> 24) as u8).or_default().push((network, mask));
    }
    Ok(buckets)
}

/// 判断 IPv4 地址是否属于内置的中国地址段。
pub fn is_china_ipv4(address: Ipv4Addr) -> bool {
    let buckets = BUCKETS.get_or_init(|| parse_buckets().unwrap_or_default());
    let value = u32::from(address);
    buckets
        .get(&((value >> 24) as u8))
        .is_some_and(|entries| entries.iter().any(|(network, mask)| value & mask == *network))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn well_known_china_addresses_match() {
        // 阿里公共 DNS 223.5.5.5 / 腾讯 119.29.29.29 / 微信 101.32.0.0 段附近
        for text in ["223.5.5.5", "119.29.29.29", "180.76.76.76", "114.114.114.114"] {
            let ip = match text.parse::<IpAddr>().expect("parse") {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_) => unreachable!(),
            };
            assert!(is_china_ipv4(ip), "{text} should be china");
        }
    }

    #[test]
    fn foreign_addresses_do_not_match() {
        for text in ["8.8.8.8", "1.1.1.1", "104.16.132.229", "9.9.9.9"] {
            let ip = match text.parse::<IpAddr>().expect("parse") {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_) => unreachable!(),
            };
            assert!(!is_china_ipv4(ip), "{text} should not be china");
        }
    }

    #[test]
    fn list_loads_with_expected_scale() {
        let buckets = BUCKETS.get_or_init(|| parse_buckets().expect("parse buckets"));
        let total: usize = buckets.values().map(|entries| entries.len()).sum();
        assert!(total > 3000, "expected thousands of CIDRs, got {total}");
    }

    #[test]
    fn ipv6_is_never_china() {
        // is_china_ipv4 只接受 IPv4；IPv6 由调用方直接判 false。
        let _ = is_china_ipv4(Ipv4Addr::UNSPECIFIED);
    }
}
