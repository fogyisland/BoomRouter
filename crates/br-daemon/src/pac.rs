//! PAC（Proxy Auto-Config）脚本生成。
//!
//! 把配置里的分流规则编译成 `FindProxyForURL` JavaScript：浏览器在 PAC 模式下
//! 对每个请求先执行这段脚本，命中规则的按规则动作返回，未命中走默认动作。
//!
//! 与内核路由的差异（PAC 脚本环境的固有限制，逐条注释在脚本里）：
//!
//! - `process:` 规则无法表达（浏览器不提供进程信息）——跳过；
//! - `port:` 规则需要解析 URL 端口，收益低——跳过；
//! - IPv6 CIDR 无法用标准 `isInNet`（仅支持 IPv4 点分十进制）——跳过。
//!
//! 动作映射：`direct` → `DIRECT`；`proxy` → `PROXY <listen>`；
//! `block` → `PROXY 127.0.0.1:9`（discard 端口，连接被立即拒绝，等效拦截）。

use br_core::router::{Action, Matcher, Rule};

/// PAC 脚本里表示「拦截」的假代理地址（discard 端口）。
const BLOCK_PROXY: &str = "PROXY 127.0.0.1:9";

/// 把字符串转义成可安全嵌入 JS 双引号字符串字面量的形式。
///
/// 规则值来自用户配置：未转义的 `"` / `\` / 换行会打破 PAC 脚本语法（最坏整段
/// 脚本失效，浏览器连不上任何站点），`<` `>` 转义避免 HTML 上下文的潜在闭合。
pub fn escape_js_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '<' => out.push_str("\\x3c"),
            '>' => out.push_str("\\x3e"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if other.is_control() => out.push_str(&format!("\\u{:04x}", other as u32)),
            other => out.push(other),
        }
    }
    out
}

/// 生成 PAC 脚本。
///
/// - `bypass`：代理例外列表（归一化条目，见 [`crate::config` 相关函数]）——
///   命中的目标**始终直连**，优先级高于所有分流规则。裸域名按后缀匹配，
///   `ip:` 前缀按 IPv4 CIDR 匹配；
/// - `rules`：按配置顺序参与匹配（首个命中生效）；
/// - `default_action`：未命中任何规则时的动作；
/// - `proxy`：代理监听地址（如 `127.0.0.1:10810`）。
pub fn generate(rules: &[Rule], bypass: &[String], default_action: Action, proxy: &str) -> String {
    let mut script = String::with_capacity(2048);
    script.push_str("// BOOMRouter PAC script (auto-generated, do not edit)\n");
    script.push_str("// Rules come from BOOMRouter.conf 'rule' directives; 'bypass' entries always go DIRECT. port:/process:/IPv6 CIDR rules are skipped (PAC limitations).\n");
    // DIRECT 必须是字符串字面量：PAC 里 "DIRECT" 是特殊返回值，裸标识符未定义，
    // 一旦命中就抛 ReferenceError，整段 PAC 评估失败 → 浏览器连不上任何站点。
    script.push_str("var DIRECT = \"DIRECT\";\n");
    // IP 字面量判定：某些浏览器对 IP 调用 dnsResolve 会抛异常（同样导致整段评估失败），
    // 因此字面量必须走短路分支，直接把 host 当 IP 用。
    script.push_str("function isIPv4Literal(host) {\n");
    script.push_str("  var parts = host.split(\".\");\n");
    script.push_str("  if (parts.length !== 4) return false;\n");
    script.push_str("  for (var i = 0; i < 4; i++) {\n");
    script.push_str("    if (!/^\\d{1,3}$/.test(parts[i])) return false;\n");
    script.push_str("    var n = parseInt(parts[i], 10);\n");
    script.push_str("    if (n < 0 || n > 255) return false;\n");
    script.push_str("  }\n");
    script.push_str("  return true;\n");
    script.push_str("}\n");
    script.push_str("function FindProxyForURL(url, host) {\n");
    script.push_str("  host = String(host).toLowerCase();\n");
    // 本地地址一律直连（回环 + 私网）：浏览器访问本机控制接口（127.0.0.1:19091）的请求
    // 若被导进代理，代理会按规则把它送到远端节点，节点访问不到本机 → 面板与「地区评估」
    // 拿不到正确结果。与 geo 脚本的 isPrivateIp、全局模式的 ProxyOverride 保持一致。
    script.push_str("  if (isPlainHostName(host) || host === \"localhost\" || host === \"::1\") return DIRECT;\n");
    // 字面量直接当 IP 用；域名只解析一次（原来对每个私网段各调一次 dnsResolve）。
    script.push_str("  var ip = isIPv4Literal(host) ? host : dnsResolve(host);\n");
    script.push_str("  if (ip) {\n");
    script.push_str("    if (isInNet(ip, \"127.0.0.0\", \"255.0.0.0\")) return DIRECT;\n");
    script.push_str("    if (isInNet(ip, \"10.0.0.0\", \"255.0.0.0\")) return DIRECT;\n");
    script.push_str("    if (isInNet(ip, \"172.16.0.0\", \"255.240.0.0\")) return DIRECT;\n");
    script.push_str("    if (isInNet(ip, \"192.168.0.0\", \"255.255.0.0\")) return DIRECT;\n");
    script.push_str("  }\n");
    // 例外条目最先输出：用户明确要求不走代理的目标压过一切规则。
    // `ip:` 条目解析失败时静默跳过（配置端 normalize_bypass 已拦截，防御性处理）。
    for entry in bypass {
        if entry.starts_with("ip:") {
            if let Some((network, mask)) = bypass_cidr_parts(entry) {
                script.push_str(&format!(
                    "  if (ip && isInNet(ip, \"{network}\", \"{mask}\")) {{ return DIRECT; }}\n"
                ));
            }
        } else {
            let entry = escape_js_string(entry);
            script.push_str(&format!(
                "  if (host === \"{entry}\" || dnsDomainIs(host, \".{entry}\")) {{ return DIRECT; }}\n"
            ));
        }
    }
    for rule in rules {
        let outcome = action_js(rule.action, proxy);
        match &rule.matcher {
            Matcher::DomainFull(domain) => {
                let domain = escape_js_string(domain);
                script.push_str(&format!(
                    "  if (host === \"{domain}\") {{ return {outcome}; }}\n"
                ));
            }
            Matcher::DomainSuffix(suffix) => {
                let suffix = escape_js_string(suffix);
                script.push_str(&format!(
                    "  if (host === \"{suffix}\" || dnsDomainIs(host, \".{suffix}\")) {{ return {outcome}; }}\n"
                ));
            }
            Matcher::DomainKeyword(keyword) => {
                let keyword = escape_js_string(keyword);
                script.push_str(&format!(
                    "  if (host.indexOf(\"{keyword}\") !== -1) {{ return {outcome}; }}\n"
                ));
            }
            Matcher::Ip(cidr) => {
                let address = cidr.network().to_string();
                if let Some((network, mask)) = ipv4_netmask(&address, cidr.prefix()) {
                    script.push_str(&format!(
                        "  if (ip && isInNet(ip, \"{network}\", \"{mask}\")) {{ return {outcome}; }}\n"
                    ));
                } else {
                    script.push_str(&format!(
                        "  // IPv6 CIDR {address}/{} skipped: PAC isInNet only supports IPv4.\n",
                        cidr.prefix()
                    ));
                }
            }
            Matcher::Port { .. } => {
                script.push_str("  // port: rule skipped: target port is not reliably available in PAC.\n");
            }
            Matcher::Process(_) => {
                script.push_str("  // process: rule skipped: browsers do not expose client process info.\n");
            }
            Matcher::GeoCn => {
                script.push_str("  // geoip: rule skipped: PAC cannot evaluate server-side geo tables.\n");
            }
            Matcher::GeoSiteCn => {
                script.push_str(
                    "  // geosite: rule skipped: PAC cannot evaluate the server-side domain table.\n",
                );
            }
        }
    }
    script.push_str(&format!(
        "  return {};\n}}\n",
        action_js(default_action, proxy)
    ));
    script
}

/// 解析例外条目里的 `ip:<IPv4 CIDR>`，返回 `isInNet` 需要的（网络地址, 子网掩码）。
///
/// 非网段条目（域名）返回 `None`。
fn bypass_cidr_parts(entry: &str) -> Option<(String, String)> {
    let cidr = entry.strip_prefix("ip:")?;
    let (network, prefix) = cidr.split_once('/')?;
    ipv4_netmask(network, prefix.parse::<u8>().ok()?)
}

/// 把动作渲染成 PAC 返回值。
fn action_js(action: Action, proxy: &str) -> String {
    match action {
        Action::Direct => "DIRECT".to_string(),
        Action::Proxy => format!("\"PROXY {}\"", escape_js_string(proxy)),
        Action::Block => format!("\"{BLOCK_PROXY}\""),
    }
}

/// 把 IPv4 网络地址与前缀长度换算成 `isInNet` 需要的（网络地址, 子网掩码）。
///
/// 仅接受 IPv4 地址；前缀越界（>32）返回 `None`。
fn ipv4_netmask(network: &str, prefix: u8) -> Option<(String, String)> {
    let octets: Vec<u8> = network
        .split('.')
        .map(|part| part.parse::<u8>().ok())
        .collect::<Option<Vec<u8>>>()?;
    if octets.len() != 4 || prefix > 32 {
        return None;
    }
    let mask_bits = u32::MAX << (32 - prefix as u32);
    let mask_octets = [
        ((mask_bits >> 24) & 0xff) as u8,
        ((mask_bits >> 16) & 0xff) as u8,
        ((mask_bits >> 8) & 0xff) as u8,
        (mask_bits & 0xff) as u8,
    ];
    let mask = mask_octets
        .iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(".");
    Some((network.to_string(), mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造规则的小工具。
    fn rule(matcher: Matcher, action: Action) -> Rule {
        Rule::new(matcher, action)
    }

    #[test]
    fn domain_rules_translate_in_order() {
        let rules = vec![
            rule(
                Matcher::DomainFull("www.example.com".to_string()),
                Action::Direct,
            ),
            rule(
                Matcher::DomainSuffix("google.com".to_string()),
                Action::Proxy,
            ),
            rule(
                Matcher::DomainKeyword("tracker".to_string()),
                Action::Block,
            ),
        ];
        let script = generate(&rules, &[], Action::Proxy, "127.0.0.1:10810");
        assert!(script.contains("if (host === \"www.example.com\") { return DIRECT; }"));
        assert!(script.contains("dnsDomainIs(host, \".google.com\")"));
        assert!(script.contains("\"PROXY 127.0.0.1:10810\""));
        assert!(script.contains("host.indexOf(\"tracker\")"));
        // 默认动作在脚本末尾。
        assert!(script.contains("  return \"PROXY 127.0.0.1:10810\";\n}"));
    }

    #[test]
    fn ipv4_cidr_translates_and_ipv6_is_commented() {
        let rules = vec![
            rule(
                Matcher::parse("ip:10.0.0.0/8").unwrap(),
                Action::Direct,
            ),
            rule(
                Matcher::parse("ip:fd00::/8").unwrap(),
                Action::Proxy,
            ),
        ];
        let script = generate(&rules, &[], Action::Direct, "127.0.0.1:10810");
        assert!(script.contains("isInNet(ip, \"10.0.0.0\", \"255.0.0.0\")"));
        assert!(script.contains("IPv6 CIDR fd00::/8"));
    }

    #[test]
    fn unsupported_matchers_are_commented_out() {
        let rules = vec![
            rule(Matcher::parse("process:chrome.exe").unwrap(), Action::Direct),
            rule(Matcher::parse("port:443").unwrap(), Action::Direct),
        ];
        let script = generate(&rules, &[], Action::Proxy, "127.0.0.1:10810");
        assert!(script.contains("process: rule skipped"));
        assert!(script.contains("port: rule skipped"));
        // 跳过的规则不能产生 return。
        // 只统计 FindProxyForURL 函数体内的 if 行（isIPv4Literal 辅助函数不算）。
        let body = script
            .split_once("function FindProxyForURL")
            .map(|(_, tail)| tail)
            .unwrap_or("");
        let count = body
            .lines()
            // 本地地址直连是固定前缀（不算规则产生的 if）。
            .filter(|line| {
                let trimmed = line.trim_start();
                trimmed.starts_with("if (")
                    && !line.contains("isPlainHostName")
                    && !line.contains("isInNet(ip,")
                    && !trimmed.starts_with("if (ip) {")
            })
            .count();
        assert_eq!(count, 0);
    }

    #[test]
    fn default_action_maps_all_kinds() {
        // 默认动作：直连 / 代理 / 拦截。按性质断言，不硬编码整段脚本文本。
        let direct = generate(&[], &[], Action::Direct, "127.0.0.1:10810");
        assert!(direct.trim_end().ends_with("return DIRECT;\n}"));
        assert!(!direct.contains("PROXY"));

        let proxy = generate(&[], &[], Action::Proxy, "127.0.0.1:10810");
        assert!(proxy.trim_end().ends_with("return \"PROXY 127.0.0.1:10810\";\n}"));

        let blocked = generate(&[], &[], Action::Block, "127.0.0.1:10810");
        assert!(blocked.contains("return \"PROXY 127.0.0.1:9\";"));
    }

    #[test]
    fn local_addresses_bypass_the_proxy() {
        let script = generate(&[], &[], Action::Proxy, "127.0.0.1:10810");
        assert!(script.contains("host === \"localhost\""));
        assert!(script.contains("isInNet(ip, \"127.0.0.0\", \"255.0.0.0\")"));
        assert!(script.contains("isInNet(ip, \"192.168.0.0\", \"255.255.0.0\")"));
        // 本地直连判定必须排在用户规则之前，避免被规则改写。
        let local_pos = script.find("127.0.0.0").unwrap();
        let rule_pos = script.find("return \"PROXY").unwrap();
        assert!(local_pos < rule_pos);
    }

    #[test]
    fn bypass_entries_go_direct_before_rules() {
        let bypass = vec![
            "bank.example.cn".to_string(),
            "ip:192.168.0.0/16".to_string(),
            "ip:300.0.0.0/8".to_string(),
        ];
        let rules = vec![rule(Matcher::DomainSuffix("example.cn".into()), Action::Proxy)];
        let script = generate(&rules, &bypass, Action::Proxy, "127.0.0.1:10810");
        assert!(script.contains("if (host === \"bank.example.cn\" || dnsDomainIs(host, \".bank.example.cn\")) { return DIRECT; }"));
        assert!(script.contains("isInNet(ip, \"192.168.0.0\", \"255.255.0.0\")"));
        // 例外先于分流规则出现（顺序优先级）。
        let bypass_pos = script.find("bank.example.cn").unwrap();
        let rule_pos = script.find("dnsDomainIs(host, \".example.cn\")").unwrap();
        assert!(bypass_pos < rule_pos);
        // 非法网段条目被静默跳过（不产出 isInNet，也不误当域名）。
        assert!(!script.contains("300.0.0.0"));
    }

    #[test]
    fn netmask_helpers_reject_bad_input() {
        assert_eq!(
            ipv4_netmask("192.168.1.0", 24),
            Some(("192.168.1.0".to_string(), "255.255.255.0".to_string()))
        );
        assert_eq!(ipv4_netmask("fd00::", 8), None);
        assert_eq!(ipv4_netmask("10.0.0.0", 33), None);
    }

    #[test]
    fn rule_pac_declares_the_direct_constant() {
        // PAC 里 "DIRECT" 是特殊返回值；脚本里必须显式声明成字符串，
        // 否则裸标识符 DIRECT 未定义 → ReferenceError → 整段 PAC 评估失败。
        let script = generate(&[], &[], Action::Proxy, "127.0.0.1:10810");
        assert!(script.contains("var DIRECT = \"DIRECT\";"));
    }

    #[test]
    fn rule_pac_never_resolves_ip_literals() {
        // IP 字面量必须走短路分支：部分浏览器对 IP 调用 dnsResolve 会抛异常，
        // 同样会让整段 PAC 评估失败（表现：启用代理后 IP 一律连不上）。
        let script = generate(&[], &[], Action::Proxy, "127.0.0.1:10810");
        assert!(script.contains("isIPv4Literal(host) ? host : dnsResolve(host)"));
        // 整个脚本只允许出现一次 dnsResolve（原来对每个私网段各调一次）。
        assert_eq!(script.matches("dnsResolve(").count(), 1);
    }

    #[test]
    fn rule_pac_has_no_undeclared_return_identifiers() {
        // 通用防回归：脚本里 `return <标识符>;` 的标识符必须都已声明。
        let rules = vec![rule(Matcher::parse("ip:1.2.3.0/24").unwrap(), Action::Direct)];
        let bypass = vec!["example.com".to_string(), "ip:10.0.0.0/8".to_string()];
        let script = generate(&rules, &bypass, Action::Proxy, "127.0.0.1:10810");
        let declared: Vec<String> = script
            .lines()
            .filter_map(|line| line.trim().strip_prefix("var "))
            .filter_map(|rest| rest.split_once('=').map(|(name, _)| name.trim().to_string()))
            .collect();
        let mut rest = script.as_str();
        while let Some(position) = rest.find("return ") {
            rest = &rest[position + "return ".len()..];
            let end = rest.find(';').unwrap_or(rest.len());
            let value = rest[..end].trim();
            rest = &rest[end..];
            if value.starts_with('"') || value.is_empty() {
                continue;
            }
            if !value
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            {
                continue;
            }
            // JS 关键字不是标识符引用。
            if matches!(value, "true" | "false" | "null" | "undefined" | "NaN") {
                continue;
            }
            assert!(
                declared.iter().any(|name| name == value),
                "PAC 脚本返回了未声明的标识符 {value:?}（ReferenceError → 全部连不上）"
            );
        }
    }
}
