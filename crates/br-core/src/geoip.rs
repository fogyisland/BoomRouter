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

/// 内置中国域名后缀文本（每行一条后缀，`#` 注释）。
///
/// 约 10 万条，来自社区维护的中国域名表（见文件头注释）。
/// 内核规则（`geosite:cn`）、DNS 劫持判定与 PAC 脚本共用这一份数据，
/// 避免「规则判定」与「脚本判定」两套表漂移。
pub const CHINA_DOMAIN_LIST: &str = include_str!("geoip/china-domains.txt");

/// 解析域名后缀文本：忽略空行与 `#` 注释，统一小写。
fn parse_domain_suffixes(text: &'static str) -> Vec<&'static str> {
    let mut suffixes: Vec<&'static str> = Vec::new();
    for raw_line in text.lines() {
        // 去 BOM：带 BOM 的首行会被当成一条非法后缀（与 geoip 表同一坑）。
        let line = raw_line.trim().trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let suffix = line.to_ascii_lowercase();
        // 借不到静态字符串（小写化后是新串）；大小写变体在数据里不存在，
        // 这里只在原本已是小写时直接借用，否则跳过（数据文件由脚本生成，必然小写）。
        if suffix == line {
            suffixes.push(line);
        }
    }
    suffixes
}

/// 内置中国域名后缀表（懒解析一次）。
pub fn china_domain_suffixes() -> &'static [&'static str] {
    static SUFFIXES: OnceLock<Vec<&'static str>> = OnceLock::new();
    SUFFIXES
        .get_or_init(|| parse_domain_suffixes(CHINA_DOMAIN_LIST))
        .as_slice()
}

/// 后缀哈希集合：`is_china_domain` 每次查询只需按标签数查几次哈希。
fn china_domain_set() -> &'static std::collections::HashSet<&'static str> {
    static SET: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| china_domain_suffixes().iter().copied().collect())
}

/// 判断域名是否属于中国域名后缀（如 `weixin.qq.com` 命中 `qq.com`）。
pub fn is_china_domain(domain: &str) -> bool {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return false;
    }
    let set = china_domain_set();
    // 逐级后缀查找：`a.b.c` 依次查 `a.b.c`、`b.c`、`c`（O(标签数) 次哈希查找）。
    if set.contains(domain.as_str()) {
        return true;
    }
    let mut rest = domain.as_str();
    while let Some(index) = rest.find('.') {
        rest = &rest[index + 1..];
        if rest.is_empty() {
            break;
        }
        if set.contains(rest) {
            return true;
        }
    }
    false
}

/// 运行时学到的中国 IP 上限（防御异常增长）。
const MAX_LEARNED_IPS: usize = 8192;

/// 运行时学到的中国 IP（来自国内域名的解析结果）。
///
/// 内置表覆盖不到的新 CDN 段常常是「国内域名 + 境外段 IP」（腾讯云海外段就是），
/// 一旦我们解析过这个域名，就把它的 IP 记下来 → 后续按国内流量直连。
/// 这样即便 Android 的 netd 命中了 DNS 缓存（没走我们的劫持），分流依然正确。
static LEARNED_CHINA_IPS: std::sync::RwLock<Option<std::collections::HashSet<IpAddr>>> =
    std::sync::RwLock::new(None);

/// 记录一个「从国内域名解析到的 IP」→ 后续按国内流量处理。
pub fn learn_china_ip(address: IpAddr) {
    let mut guard = match LEARNED_CHINA_IPS.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let set = guard.get_or_insert_with(std::collections::HashSet::new);
    if set.len() >= MAX_LEARNED_IPS {
        // 超上限就整体清空（旧的解析结果早已过期）。
        set.clear();
    }
    set.insert(address);
}

/// 判断地址是否是运行时学到的中国 IP。
fn is_learned_china_ip(address: IpAddr) -> bool {
    let guard = match LEARNED_CHINA_IPS.read() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard
        .as_ref()
        .is_some_and(|set| set.contains(&address))
}

/// 清空运行时学到的中国 IP（配置重载时用）。
pub fn clear_learned_china_ips() {
    let mut guard = match LEARNED_CHINA_IPS.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(set) = guard.as_mut() {
        set.clear();
    }
}

/// 判断 IPv4 地址是否属于中国段。
pub fn is_china_ipv4(address: Ipv4Addr) -> bool {
    is_china_ip(IpAddr::V4(address))
}

/// 判断地址（IPv4 / IPv6）是否属于中国段。
pub fn is_china_ip(address: IpAddr) -> bool {
    // 运行时学到的（国内域名解析出来的）IP 也算国内。
    if is_learned_china_ip(address) {
        return true;
    }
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
    fn china_domain_suffixes_are_matched() {
        // 微信 / 淘宝这类国内域名必须命中（否则会被当成国外流量走代理）。
        for domain in [
            "weixin.qq.com",
            "szminorshort.weixin.qq.com",
            "apd-pcdnwxstat.teg.tencent-cloud.net",
            "www.taobao.com",
            "cdn.example.cn",
            "MIUI.COM",
            "example.cn.",
            "www.bilibili.com",
        ] {
            assert!(is_china_domain(domain), "{domain} should be a china domain");
        }
        for domain in ["google.com", "www.facebook.com", "notqq.com", "example.org", "github.com"] {
            assert!(!is_china_domain(domain), "{domain} should not be a china domain");
        }
    }

    #[test]
    fn china_domain_library_is_sane() {
        let suffixes = china_domain_suffixes();
        // 收集到的域名表应当有足够规模（社区表约 10 万条），且不含空的/带注释的行。
        assert!(suffixes.len() > 50_000, "domain library too small: {}", suffixes.len());
        assert!(suffixes.iter().all(|entry| !entry.is_empty() && !entry.starts_with('#')));
        // 通用顶级域不能整条收录（否则 *.top / *.com 全被判成国内）。
        for generic in ["com", "net", "org", "top", "wang", "me", "xyz", "shop"] {
            assert!(!suffixes.contains(&generic), "{generic} must not be a suffix entry");
        }
        // .cn 整域直连是刻意为之（国家顶级域）。
        assert!(suffixes.contains(&"cn"));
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
