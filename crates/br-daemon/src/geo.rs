//! GEO 模式 PAC 脚本生成：中国域名与中国 IP 直连，其余走代理。
//!
//! 内嵌聚合的中国 IPv4 段表（来源 `gaoyifan/china-operator-ip`，每行一条
//! `a.b.c.d/p`，已按首段分桶生成 JS 查找表）。域名先按内置中国域名后缀表
//! 判断，未命中的再 `dnsResolve` 后按 IP 段判断——未收录的国内站点靠 IP 段兜底。
//!
//! 脚本注释与字符串全部使用纯 ASCII，避免浏览器按错误编码解析 PAC。

use std::collections::BTreeMap;

/// 内嵌中国 IPv4 CIDR 表（聚合格式）。
///
/// 与内核路由的 `geoip:cn` 判定**共用同一份数据**（br-core/src/geoip/china-ipv4.txt），
/// 避免「规则判定」与「PAC 脚本判定」两套表漂移。
const CHINA_IPV4_LIST: &str = br_core::geoip::CHINA_IPV4_LIST;

/// GEO 模式直连的常见中国域名后缀（裸域名，生成脚本时补点号边界）。
const CHINA_DOMAIN_SUFFIXES: [&str; 79] = [
    "cn", "baidu.com", "qq.com", "weibo.com", "weibo.cn", "sina.com.cn", "sina.cn", "taobao.com",
    "tmall.com", "alipay.com", "alibaba.com", "jd.com", "163.com", "126.com", "netease.com",
    "youdao.com", "bilibili.com", "bilivideo.com", "hdslb.com", "zhihu.com", "douyin.com",
    "bytedance.com", "toutiao.com", "byteimg.com", "iqiyi.com", "youku.com", "sohu.com",
    "sogou.com", "so.com", "360.cn", "qihoo.com", "360buyimg.com", "xiaomi.com", "mi.com",
    "miui.com", "huawei.com", "tencent.com", "gtimg.com", "qpic.cn", "aliyun.com", "alicdn.com",
    "taobaocdn.com", "meituan.com", "dianping.com", "ctrip.com", "qunar.com", "ele.me", "ke.com",
    "lianjia.com", "58.com", "ganji.com", "csdn.net", "oschina.net", "cnblogs.com", "gitee.com",
    "12306.cn", "10086.cn", "189.cn", "10010.com", "icbc.com.cn", "ccb.com", "abchina.com",
    "boc.cn", "bocom.com", "psbc.com", "cmbchina.com", "aliyundrive.com", "alipan.com",
    "douban.com", "doubanio.com", "xinhuanet.com", "people.com.cn", "chinadaily.com.cn",
    "thepaper.cn", "ifeng.com", "acfun.cn", "kuaishou.com", "kugou.com", "xueqiu.com",
];

/// 生成 GEO 模式 PAC 脚本。
///
/// - `proxy`：代理监听地址（如 `127.0.0.1:10810`）；
/// - `bypass`：代理例外列表（归一化条目）——命中的目标始终直连，
///   优先级高于 GEO 中国表判断。
pub fn generate_geo(proxy: &str, bypass: &[String]) -> String {
    let buckets = china_cidr_buckets(CHINA_IPV4_LIST);
    let mut script = String::with_capacity(160 * 1024);
    script.push_str("// BOOMRouter GEO PAC script (auto-generated, do not edit)\n");
    script.push_str("// China domains and China IPs go DIRECT; everything else goes through the proxy. User bypass entries always go DIRECT.\n");
    script.push_str(&format!("var PROXY = \"PROXY {proxy}\";\n"));
    script.push_str("var DIRECT = \"DIRECT\";\n");
    push_bypass_tables(&mut script, bypass);
    push_domain_table(&mut script);
    push_ip_table(&mut script, &buckets);
    push_helpers(&mut script, bypass);
    script
}

/// 把例外条目拆成（域名后缀表, CIDR 列表）。
fn split_bypass(bypass: &[String]) -> (Vec<&str>, Vec<(u32, u32)>) {
    let mut suffixes = Vec::new();
    let mut cidrs = Vec::new();
    for entry in bypass {
        if let Some(cidr) = entry.strip_prefix("ip:") {
            if let Some((network, mask)) = parse_cidr(cidr) {
                cidrs.push((network, mask));
            }
        } else {
            suffixes.push(entry.as_str());
        }
    }
    (suffixes, cidrs)
}

/// 生成例外查找表（纯 ASCII）。
fn push_bypass_tables(script: &mut String, bypass: &[String]) {
    let (suffixes, cidrs) = split_bypass(bypass);
    script.push_str("var BYPASS_SUFFIXES = [");
    for (index, suffix) in suffixes.iter().enumerate() {
        if index > 0 {
            script.push(',');
        }
        script.push_str(&format!("\".{suffix}\""));
    }
    script.push_str("];\n");
    // 扁平数组：[net0, mask0, net1, mask1, ...]。
    // 脚本里按 i += 2 遍历；若多嵌一层，取到的就是数组 → 判定恒为 false。
    script.push_str("var BYPASS_IPS = [");
    for (index, (network, mask)) in cidrs.iter().enumerate() {
        if index > 0 {
            script.push(',');
        }
        script.push_str(&format!("{},{}", *network as i32, *mask as i32));
    }
    script.push_str("];\n");
}

/// 生成中国域名后缀表（全部带前导点，配合边界匹配）。
fn push_domain_table(script: &mut String) {
    script.push_str("var CN_SUFFIXES = [");
    for (index, suffix) in CHINA_DOMAIN_SUFFIXES.iter().enumerate() {
        if index > 0 {
            script.push(',');
        }
        script.push_str(&format!("\".{suffix}\""));
    }
    script.push_str("];\n");
}

/// 把 CIDR 表按首段分桶后生成 JS 对象（var CN_IPS = {1:[net,mask,...],...};）。
///
/// 每个分桶都是**扁平**数组：脚本里按 i += 2 成对取（网络地址, 掩码）。
fn push_ip_table(script: &mut String, buckets: &BTreeMap<u8, Vec<(u32, u32)>>) {
    script.push_str("var CN_IPS = {");
    for (octet, pairs) in buckets {
        script.push_str(&format!("{octet}:["));
        // 扁平数组：[net0, mask0, net1, mask1, ...]（脚本按 i += 2 成对取）。
        for (index, (network, mask)) in pairs.iter().enumerate() {
            if index > 0 {
                script.push(',');
            }
            script.push_str(&format!("{},{}", *network as i32, *mask as i32));
        }
        script.push_str("],");
    }
    script.push_str("};\n");
}

/// 生成辅助函数与 `FindProxyForURL`。
fn push_helpers(script: &mut String, bypass: &[String]) {
    let (_, cidrs) = split_bypass(bypass);
    // 静态助手函数：无插值，直接原样输出（花括号无需转义）。
    script.push_str(
        r#"
function isChinaDomain(host) {
  for (var i = 0; i < CN_SUFFIXES.length; i++) {
    var suffix = CN_SUFFIXES[i];
    if (host.length >= suffix.length && host.indexOf(suffix, host.length - suffix.length) !== -1) return true;
  }
  return false;
}
function ipToInt(s) {
  var parts = s.split(".");
  var value = 0;
  for (var i = 0; i < 4; i++) {
    var part = parseInt(parts[i], 10);
    if (isNaN(part) || part < 0 || part > 255) return -1;
    value = value * 256 + part;
  }
  return value;
}
function isPrivateIp(ip) {
  var value = ipToInt(ip);
  if (value < 0) return false;
  return (value >= 167772160 && value <= 184549375)
      || (value >= 2130706432 && value <= 2147483647)
      || (value >= 2886729728 && value <= 2887778303)
      || (value >= 3232235520 && value <= 3232301055)
      || (value >= 2851995648 && value <= 2852061183);
}
function isIpv4(host) {
  var parts = host.split(".");
  if (parts.length !== 4) return false;
  for (var i = 0; i < 4; i++) {
    var part = parseInt(parts[i], 10);
    if (isNaN(part) || part < 0 || part > 255 || !/^\d{1,3}$/.test(parts[i])) return false;
  }
  return true;
}
function inChina(ip) {
  var value = ipToInt(ip);
  if (value < 0) return false;
  var bucket = CN_IPS[value >>> 24];
  if (!bucket) return false;
  for (var i = 0; i < bucket.length; i += 2) {
    if ((value & bucket[i + 1]) === bucket[i]) return true;
  }
  return false;
}
"#,
    );
    // 例外助手仅在条目存在时输出（避免空表循环）。
    if bypass.iter().any(|entry| !entry.starts_with("ip:")) {
        script.push_str(
            r#"
function isBypassDomain(host) {
  for (var i = 0; i < BYPASS_SUFFIXES.length; i++) {
    var suffix = BYPASS_SUFFIXES[i];
    if (host.length >= suffix.length && host.indexOf(suffix, host.length - suffix.length) !== -1) return true;
  }
  return false;
}
"#,
        );
    }
    if !cidrs.is_empty() {
        script.push_str(
            r#"
function isBypassIp(ip) {
  var value = ipToInt(ip);
  if (value < 0) return false;
  for (var i = 0; i < BYPASS_IPS.length; i += 2) {
    if ((value & BYPASS_IPS[i + 1]) === BYPASS_IPS[i]) return true;
  }
  return false;
}
"#,
        );
    }
    // FindProxyForURL：按例外是否配置选择检查行。
    let suffix_check = if bypass.iter().any(|entry| !entry.starts_with("ip:")) {
        "  if (isBypassDomain(host)) return DIRECT;\n"
    } else {
        ""
    };
    let cidr_check = if cidrs.is_empty() {
        ""
    } else {
        "  if (isBypassIp(ip)) return DIRECT;\n"
    };
    script.push_str(&format!(
        r#"
function FindProxyForURL(url, host) {{
  host = String(host).toLowerCase();
  if (isPlainHostName(host) || host === "localhost" || host === "::1") return DIRECT;
  var ip = host;
  if (!isIpv4(host)) {{
{suffix_check}    if (isChinaDomain(host)) return DIRECT;
    ip = dnsResolve(host);
    if (!ip) return PROXY;
  }}
  if (ip.indexOf(":") !== -1) return PROXY;
  if (isPrivateIp(ip)) return DIRECT;
{cidr_check}  if (inChina(ip)) return DIRECT;
  return PROXY;
}}
"#,
    ));
}

/// 解析内嵌 CIDR 表并按首段分桶；非法行跳过（构建期数据，格式受控）。
fn china_cidr_buckets(text: &str) -> BTreeMap<u8, Vec<(u32, u32)>> {
    let mut buckets: BTreeMap<u8, Vec<(u32, u32)>> = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((network, mask)) = parse_cidr(line) {
            buckets.entry((network >> 24) as u8).or_default().push((network, mask));
        }
    }
    buckets
}

/// 解析单条 `a.b.c.d/p` 为（网络地址, 掩码），非法输入返回 `None`。
fn parse_cidr(line: &str) -> Option<(u32, u32)> {
    let (address, prefix) = line.split_once('/')?;
    let prefix: u32 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let octets: Vec<u32> = address
        .split('.')
        .map(|part| part.parse::<u32>().ok())
        .collect::<Option<Vec<u32>>>()?;
    if octets.len() != 4 || octets.iter().any(|octet| *octet > 255) {
        return None;
    }
    let value = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Some((value & mask, mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parsing_matches_expected_ranges() {
        assert_eq!(parse_cidr("1.12.0.0/14"), Some((0x010C_0000, 0xFFFC_0000)));
        assert_eq!(parse_cidr("0.0.0.0/0"), Some((0, 0)));
        assert_eq!(parse_cidr("1.2.3.4"), None);
        assert_eq!(parse_cidr("1.2.3.256/24"), None);
        assert_eq!(parse_cidr("1.2.3.0/33"), None);
    }

    #[test]
    fn buckets_group_by_first_octet() {
        let text = "1.2.3.0/24\n1.12.0.0/14\n223.104.0.0/14\n";
        let buckets = china_cidr_buckets(text);
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[&1].len(), 2);
        assert_eq!(buckets[&223].len(), 1);
    }

    #[test]
    fn script_contains_proxy_and_lookup_tables() {
        let script = generate_geo("127.0.0.1:10810", &[]);
        assert!(script.contains("var PROXY = \"PROXY 127.0.0.1:10810\";"));
        assert!(script.contains("function FindProxyForURL"));
        assert!(script.contains("var CN_IPS = {"));
        // 域名表带点号边界。
        assert!(script.contains(".baidu.com"));
        // 分桶表中至少包含 1.x 与 223.x 两个桶（真实数据）。
        assert!(script.contains("1:["));
        assert!(script.contains("223:["));
        // 脚本不含非 ASCII 字符（浏览器编码安全）。
        assert!(script.is_ascii(), "geo pac script must be pure ascii");
    }

    #[test]
    fn bypass_entries_go_direct_before_china_checks() {
        let bypass = vec![
            "my-bank.example".to_string(),
            "ip:10.50.0.0/16".to_string(),
            "ip:bad".to_string(),
        ];
        let script = generate_geo("127.0.0.1:10810", &bypass);
        assert!(script.contains("var BYPASS_SUFFIXES = [\".my-bank.example\"];"));
        // 扁平格式：[net,mask]（不是嵌套的 [[net,mask]]）。
        let table = script
            .split_once("var BYPASS_IPS = [")
            .unwrap()
            .1
            .split_once(']')
            .unwrap()
            .0;
        assert!(!table.contains('['), "BYPASS_IPS 必须扁平：{table}");
        assert_eq!(table.split(',').count(), 2, "一个网段应是 net, mask 两项");
        assert!(script.contains("if (isBypassDomain(host)) return DIRECT;"));
        assert!(script.contains("if (isBypassIp(ip)) return DIRECT;"));
        // 非法条目静默跳过。
        assert!(!script.contains("bad"));
        // 例外判断必须先于中国域名判断（比较 FindProxyForURL 里的调用行）。
        let bypass_pos = script.find("if (isBypassDomain(host))").unwrap();
        let china_pos = script.find("if (isChinaDomain(host))").unwrap();
        assert!(bypass_pos < china_pos);
        // 纯 ASCII。
        assert!(script.is_ascii(), "geo pac script must be pure ascii");
    }

    #[test]
    fn ip_tables_are_flat_arrays() {
        // 脚本里按 i += 2 成对取（网络地址, 掩码）；多嵌一层会让
        // inChina() / isBypassIp() 恒为 false → 「非国内」模式变成「全部走代理」。
        let bypass = vec!["ip:203.0.113.7/32".to_string()];
        let script = generate_geo("127.0.0.1:10810", &bypass);
        let table = script
            .split_once("var BYPASS_IPS = [")
            .unwrap()
            .1
            .split_once(']')
            .unwrap()
            .0;
        assert!(!table.contains('['), "BYPASS_IPS 必须是扁平数组：{table}");
        assert_eq!(table.split(',').count(), 2, "一个网段应是 net, mask 两项");
        // 中国 IP 表同样必须扁平。
        let cn = script.split_once("var CN_IPS = {").unwrap().1;
        assert!(!cn.contains("[["), "CN_IPS 的分桶必须是扁平数组");
    }

    #[test]
    fn flat_ip_tables_pair_up_network_and_mask() {
        // 扁平表的元素数必须是偶数（成对出现），否则遍历会取到错位的掩码。
        let bypass = vec![
            "ip:203.0.113.7/32".to_string(),
            "ip:10.0.0.0/8".to_string(),
        ];
        let script = generate_geo("127.0.0.1:10810", &bypass);
        let table = script
            .split_once("var BYPASS_IPS = [")
            .unwrap()
            .1
            .split_once(']')
            .unwrap()
            .0;
        let items: Vec<&str> = table.split(',').collect();
        assert_eq!(items.len(), 4, "两个网段应是 net,mask,net,mask 四项");
        // 末项必须是掩码（/32 → -1，/8 → -16777216）。
        assert_eq!(items[1], "-1");
        assert_eq!(items[3], "-16777216");    }

    #[test]
    fn embedded_china_list_is_loaded() {
        let buckets = china_cidr_buckets(CHINA_IPV4_LIST);
        // 真实聚合表应有数千条、覆盖几十个首段。
        let total: usize = buckets.values().map(Vec::len).sum();
        assert!(total > 3000, "china cidr list looks truncated: {total}");
        assert!(buckets.len() > 50);
    }
}
