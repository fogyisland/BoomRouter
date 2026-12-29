//! 内置中国地址段库（绕过大陆直连判定）。
//!
//! 数据来自 `geoip/china-ipv4.txt` 与 `geoip/china-ipv6.txt`（每行一条 CIDR），
//! 构建时嵌入二进制；也可以用配置项 `geoip_file <路径>` 在运行时加载**外部文件**
//! （格式相同，IPv4 / IPv6 混排），**更新数据不必重新编译**。
//!
//! 查询：IPv4 按首字节分桶（整体数千条，平均每桶十余条），IPv6 顺序匹配；
//! 对 TUN 每流一次的查询开销可忽略。

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, OnceLock, RwLock};

use crate::error::{Error, Result};
use crate::router::Cidr;

/// 内置中国 IPv4 CIDR 文本（每行一条 `a.b.c.d/p`）。
pub const CHINA_IPV4_LIST: &str = include_str!("geoip/china-ipv4.txt");
/// 内置中国 IPv6 CIDR 文本（每行一条 `xxxx::/p`）。
pub const CHINA_IPV6_LIST: &str = include_str!("geoip/china-ipv6.txt");

/// 按首字节分桶的 IPv4 CIDR 表：首字节 → (网络地址, 掩码)。
type V4Buckets = BTreeMap<u8, Vec<(u32, u32)>>;

/// 中国地址段表（IPv4 分桶 + IPv6 段列表）。
#[derive(Debug, Default, Clone)]
pub struct ChinaGeoip {
    v4: V4Buckets,
    /// IPv6 段（网络地址 + 前缀长度）。
    v6: Vec<(u128, u8)>,
}

impl ChinaGeoip {
    /// 解析 CIDR 文本（每行一条；空行与 `#` 注释忽略）。
    ///
    /// IPv4 与 IPv6 可以混排在同一份文件里。
    pub fn parse(text: &str) -> Result<Self> {
        let mut table = ChinaGeoip::default();
        for (index, raw_line) in text.lines().enumerate() {
            // 去掉 UTF-8 BOM：PowerShell 的 `Set-Content -Encoding utf8` 会写 BOM，
            // 带 BOM 的首行既不是注释也不是合法 CIDR → 整张表解析失败（表变成 0 条）。
            let line = raw_line.trim().trim_start_matches('\u{feff}').trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cidr = Cidr::parse(line).map_err(|error| {
                Error::config(format!("geoip china list line {}: {error}", index + 1))
            })?;
            match cidr.network() {
                IpAddr::V4(address) => {
                    let network = u32::from(address);
                    let prefix = cidr.prefix();
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    table.v4.entry((network >> 24) as u8).or_default().push((network, mask));
                }
                IpAddr::V6(address) => {
                    table.v6.push((u128::from(address), cidr.prefix()));
                }
            }
        }
        Ok(table)
    }

    /// 表内段数（IPv4 + IPv6）。
    pub fn len(&self) -> usize {
        self.v4.values().map(|entries| entries.len()).sum::<usize>() + self.v6.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 判断地址是否属于中国段。
    pub fn contains(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(address) => {
                let value = u32::from(address);
                self.v4
                    .get(&((value >> 24) as u8))
                    .is_some_and(|entries| entries.iter().any(|(network, mask)| value & mask == *network))
            }
            IpAddr::V6(address) => {
                let value = u128::from(address);
                self.v6.iter().any(|(network, prefix)| {
                    let bits = *prefix as u32;
                    let mask = if bits == 0 {
                        0
                    } else {
                        u128::MAX << (128 - bits)
                    };
                    value & mask == *network
                })
            }
        }
    }
}

/// 内置表（懒加载一次）。
fn embedded() -> &'static ChinaGeoip {
    static EMBEDDED: OnceLock<ChinaGeoip> = OnceLock::new();
    EMBEDDED.get_or_init(|| {
        // 内置的两份文件都解析；坏行忽略（数据随二进制发布，构建期已有测试兜底）。
        let mut table = ChinaGeoip::parse(CHINA_IPV4_LIST).unwrap_or_default();
        if let Ok(extra) = ChinaGeoip::parse(CHINA_IPV6_LIST) {
            table.v4.extend(extra.v4);
            table.v6.extend(extra.v6);
        }
        table
    })
}

/// 生效表的存储（外部文件覆盖内置表）。
fn active_store() -> &'static RwLock<Arc<ChinaGeoip>> {
    static ACTIVE: OnceLock<RwLock<Arc<ChinaGeoip>>> = OnceLock::new();
    ACTIVE.get_or_init(|| RwLock::new(Arc::new(embedded().clone())))
}

/// 载入外部数据文件并覆盖内置表；返回表内段数。
///
/// 文件格式与内置表相同（每行一条 CIDR，IPv4 / IPv6 可混排）。
pub fn load_external(path: &Path) -> Result<usize> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("read geoip file {}: {error}", path.display()),
        ))
    })?;
    let table = ChinaGeoip::parse(&text)?;
    let count = table.len();
    let mut guard = match active_store().write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = Arc::new(table);
    Ok(count)
}

/// 恢复内置表（外部文件失效时用）。
pub fn use_embedded() {
    let mut guard = match active_store().write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = Arc::new(embedded().clone());
}

/// 判断 IPv4 地址是否属于中国段。
pub fn is_china_ipv4(address: Ipv4Addr) -> bool {
    is_china_ip(IpAddr::V4(address))
}

/// 判断地址（IPv4 / IPv6）是否属于中国段。
pub fn is_china_ip(address: IpAddr) -> bool {
    let table = match active_store().read() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    table.contains(address)
}

/// 测试用：全局表锁。
///
/// 改表的测试（外部文件覆盖）与读表的测试（路由匹配）必须串行，
/// 否则会偶发互相干扰（读表测试看到被替换掉的表）。
#[cfg(test)]
pub(crate) fn table_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    match LOCK.get_or_init(|| std::sync::Mutex::new(())).lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::sync::MutexGuard;

    /// 全局表锁：改表的测试与读表的测试必须串行，否则会偶发互相干扰。
    fn table_lock() -> MutexGuard<'static, ()> {
        super::table_lock()
    }

    #[test]
    fn well_known_china_addresses_match() {
        let _guard = table_lock();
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
        let _guard = table_lock();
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
        let _guard = table_lock();
        let table = embedded();
        let total = table.len();
        assert!(total > 3000, "expected thousands of CIDRs, got {total}");
    }

    #[test]
    fn ipv6_segments_are_matched() {
        // 解析含 IPv6 段的表并验证匹配。
        let table = ChinaGeoip::parse("2400:3200::/32\n240e::/16\n223.5.5.0/24\n").expect("parse");
        assert!(table.contains("2400:3200::1".parse::<IpAddr>().expect("parse")));
        assert!(table.contains("240e::1".parse::<IpAddr>().expect("parse")));
        assert!(!table.contains("2001:4860::1".parse::<IpAddr>().expect("parse")));
        assert!(table.contains("223.5.5.5".parse::<IpAddr>().expect("parse")));
        assert!(!table.contains("8.8.8.8".parse::<IpAddr>().expect("parse")));
    }

    #[test]
    fn external_file_overrides_the_builtin_table() {
        let _guard = table_lock();
        let path = std::env::temp_dir().join(format!("br-geoip-{}.txt", std::process::id()));
        std::fs::write(&path, "203.0.113.0/24\n").expect("write");
        let count = load_external(&path).expect("load");
        assert_eq!(count, 1);
        assert!(is_china_ip("203.0.113.7".parse::<IpAddr>().expect("parse")));
        // 内置表里的地址此时不再命中。
        assert!(!is_china_ip("223.5.5.5".parse::<IpAddr>().expect("parse")));
        // 还原成内置表。
        use_embedded();
        assert!(is_china_ip("223.5.5.5".parse::<IpAddr>().expect("parse")));
        let _ = std::fs::remove_file(&path);
    }
}
