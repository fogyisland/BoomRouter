//! 节点配置、节点链接解析与配置文件读写。
//!
//! 节点模型（协议、凭据、传输层、安全层）与链接解析位于 [`crate::node`]；
//! 本模块负责配置文件（行式指令）、分流规则与节点集合。
//!
//! 配置文件为纯文本、每行一条指令，便于人工编辑：
//!
//! ```text
//! listen 127.0.0.1:10808
//! api 127.0.0.1:49090
//! selected 香港-01
//! subscription https://example.com/sub
//! default proxy
//! node vless://uuid@host:443?encryption=none&security=tls&sni=example.com#香港-01
//! rule domain:cn direct
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use base64::Engine;

use crate::error::{Error, Result};

use crate::router::{Action, AddressForm, Rule};

// 节点模型与 URI 工具已拆分到 `node` 模块，这里保留兼容导出。
pub use crate::node::uri::{parse_host_port, percent_decode, percent_encode, preview};
pub use crate::node::{NodeConfig, Params, ProtocolAuth, ProtocolKind, Security, Transport};




fn parse_u64_directive(value: &str, name: &str, min: u64, max: u64) -> Result<u64> {
    let parsed: u64 = value
        .parse()
        .map_err(|_| Error::config(format!("invalid {name} {value:?}: expected integer")))?;
    if parsed < min || parsed > max {
        return Err(Error::config(format!(
            "invalid {name} {parsed}: expected {min}..={max}"
        )));
    }
    Ok(parsed)
}

fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// 单台主机的前缀长度（IPv4 → 32，IPv6 → 128）。
fn host_prefix_len(address: &std::net::IpAddr) -> u8 {
    if address.is_ipv4() {
        32
    } else {
        128
    }
}

/// 归一化代理例外条目。
///
/// - 裸域名（`example.com`）→ 按后缀匹配，保留小写原样；
/// - `domain:example.com` → 去掉 `domain:` 前缀按后缀匹配；
/// - `ip:10.0.0.0/8` → CIDR 网段（校验格式）；
/// - 裸 IP（`45.197.12.253`）与裸网段（`45.197.12.253/32`、`10.0.0.0/8`）→
///   统一归一成 `ip:<地址>/<前缀>`（**不带 `ip:` 前缀的 IP 写法此前被当域名接受，
///   永远匹配不上，用户以为加上了其实没生效**）；
/// - 其余（带路径、空格、协议前缀等）→ 拒绝。
pub fn normalize_bypass(value: &str) -> Result<String> {
    let entry = value.trim().to_ascii_lowercase();
    if entry.is_empty() {
        return Err(Error::config("bypass entry must not be empty"));
    }
    if entry.chars().any(|ch| ch.is_whitespace()) {
        return Err(Error::config(format!(
            "bypass entry {value:?} must not contain whitespace"
        )));
    }
    // 引号 / 反斜杠 / 控制字符会破坏嵌入 PAC 脚本的 JS 字符串字面量，直接拒绝。
    if entry
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '"' | '\'' | '\\'))
    {
        return Err(Error::config(format!(
            "bypass entry {value:?} must not contain quotes, backslashes or control characters"
        )));
    }
    if let Some(cidr) = entry.strip_prefix("ip:") {
        // 网段写法（ip:10.0.0.0/8）直接用。
        if crate::router::Matcher::parse(&format!("ip:{cidr}")).is_ok() {
            return Ok(entry);
        }
        // 单机写法（ip:45.197.12.253）→ 补成 /32（IPv6 是 /128）。
        if let Ok(address) = cidr.parse::<std::net::IpAddr>() {
            return Ok(format!("ip:{}/{}", address, host_prefix_len(&address)));
        }
        // 网段写法但写错了（ip:999.1.1.1/8）→ 明确报错，别当域名。
        return Err(Error::config(format!(
            "bypass entry {value:?} is not a valid IP address or CIDR"
        )));
    }
    // 裸 IP / 裸网段（没写 ip: 前缀）：按 IP 处理，别当域名——
    // 当域名会「接受但永远匹配不上」，用户以为加上了其实没生效。
    if let Ok(address) = entry.parse::<std::net::IpAddr>() {
        return Ok(format!("ip:{}/{}", address, host_prefix_len(&address)));
    }
    if entry.contains('/') {
        // 带前缀的写法只当网段处理；非法就报错（不要退回域名分支）。
        let Some((address_text, prefix_text)) = entry.split_once('/') else {
            return Err(Error::config(format!(
                "bypass entry {value:?} is not a valid CIDR"
            )));
        };
        let Ok(address) = address_text.trim().parse::<std::net::IpAddr>() else {
            return Err(Error::config(format!(
                "bypass entry {value:?} is not a valid IP address or CIDR"
            )));
        };
        let Ok(prefix) = prefix_text.trim().parse::<u8>() else {
            return Err(Error::config(format!(
                "bypass entry {value:?} has an invalid prefix length"
            )));
        };
        let max_prefix = if address.is_ipv4() { 32 } else { 128 };
        if prefix > max_prefix {
            return Err(Error::config(format!(
                "bypass entry {value:?} has a prefix longer than /{max_prefix}"
            )));
        }
        return Ok(format!("ip:{address}/{prefix}"));
    }
    let domain = entry.strip_prefix("domain:").unwrap_or(&entry);
    let domain = domain
        .strip_prefix('.')
        .unwrap_or(domain)
        .trim_end_matches('.')
        .trim_start_matches("www.");
    if domain.is_empty() || !domain.contains('.') {
        return Err(Error::config(format!(
            "bypass entry {value:?} is not a valid domain (expected like example.com)"
        )));
    }
    Ok(domain.to_string())
}

/// 解析 TUN 绕过目标（CIDR），返回 (地址, 前缀长度)。
///
/// - `192.168.10.0/24` → 整段网段，流量直接走物理网卡，不进 TUN 设备；
/// - `10.0.0.5` → 单台主机（IPv4 `/32`、IPv6 `/128`）。
pub fn parse_tun_bypass(value: &str) -> Result<(IpAddr, u8)> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Error::config("tun_bypass entry must not be empty"));
    }
    let (address_text, prefix_text) = match trimmed.split_once('/') {
        Some((address, prefix)) => (address.trim(), Some(prefix.trim())),
        None => (trimmed, None),
    };
    let address: IpAddr = address_text.parse().map_err(|_| {
        Error::config(format!(
            "tun_bypass entry {value:?} is not a valid IP address"
        ))
    })?;
    let Some(prefix_text) = prefix_text else {
        let prefix_len = if address.is_ipv4() { 32 } else { 128 };
        return Ok((address, prefix_len));
    };
    let prefix_len: u8 = prefix_text.parse().map_err(|_| {
        Error::config(format!(
            "tun_bypass entry {value:?} has an invalid prefix length"
        ))
    })?;
    let max = if address.is_ipv4() { 32 } else { 128 };
    if prefix_len > max {
        return Err(Error::config(format!(
            "tun_bypass entry {value:?}: prefix {prefix_len} exceeds {max}"
        )));
    }
    Ok((address, prefix_len))
}

fn validate_pool_url(url: &str) -> Result<()> {
    if url.chars().any(char::is_whitespace) {
        return Err(Error::config("pool_url must not contain whitespace"));
    }
    if url.starts_with("http://") || url.starts_with("https://") {
        Ok(())
    } else {
        Err(Error::config(format!(
            "pool_url {url:?} must start with http:// or https://"
        )))
    }
}



/// 节点选择策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    /// 使用配置中 `selected` 指定的节点
    Manual,
    /// 后台定期测速，自动选择延迟最低的可用节点，并在失败时切换
    Auto,
}

impl Strategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Strategy::Manual => "manual",
            Strategy::Auto => "auto",
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "manual" | "fixed" => Ok(Strategy::Manual),
            "auto" | "latency" => Ok(Strategy::Auto),
            other => Err(Error::config(format!(
                "unknown strategy {other:?} (expected manual|auto)"
            ))),
        }
    }
}

/// 代理模式：决定流量怎么分流。
///
/// 这是**内核路由**层面的模式（TUN / SOCKS5 / HTTP 入站都按它分流），
/// 与 Windows 的「系统代理」开关是两件事：前者决定本机怎么走，后者决定浏览器走不走本机代理。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyMode {
    /// 全部直连（不代理任何流量）。
    Direct,
    /// 按规则分流：例外条目 + 用户规则，其余走默认动作。
    Rules,
    /// 全部走代理（不分流，忽略用户规则）。
    Global,
    /// 非国内：国内地址直连，其余走代理。
    Geo,
}

impl ProxyMode {
    /// 配置文件里的取值。
    pub fn as_str(self) -> &'static str {
        match self {
            ProxyMode::Direct => "direct",
            ProxyMode::Rules => "rules",
            ProxyMode::Global => "global",
            ProxyMode::Geo => "geo",
        }
    }

    /// 界面上的中文名。
    pub fn label(self) -> &'static str {
        match self {
            ProxyMode::Direct => "直连",
            ProxyMode::Rules => "规则分流",
            ProxyMode::Global => "全局代理",
            ProxyMode::Geo => "非国内",
        }
    }

    /// 解析配置值（兼容常见别名）。
    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "direct" | "off" | "none" => Ok(ProxyMode::Direct),
            "rules" | "rule" | "pac" => Ok(ProxyMode::Rules),
            "global" | "all" | "proxy" => Ok(ProxyMode::Global),
            "geo" | "cn" => Ok(ProxyMode::Geo),
            other => Err(Error::config(format!(
                "unknown proxy mode {other:?} (expected direct|rules|global|geo)"
            ))),
        }
    }
}

impl fmt::Display for ProxyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// DNS 查询是否经代理节点发出。
///
/// - `auto`（默认）：**除直连模式外都走代理**——国内网络里直连 DNS 会被污染
///   （google.com 会被解析成 Facebook 的 IP），分流判断随之失真；
/// - `on`：始终走代理；
/// - `off`：始终直连。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsProxy {
    Auto,
    On,
    Off,
}

impl DnsProxy {
    /// 配置文件里的取值。
    pub fn as_str(self) -> &'static str {
        match self {
            DnsProxy::Auto => "auto",
            DnsProxy::On => "on",
            DnsProxy::Off => "off",
        }
    }

    /// 解析配置值。
    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(DnsProxy::Auto),
            "on" | "true" | "1" | "yes" => Ok(DnsProxy::On),
            "off" | "false" | "0" | "no" => Ok(DnsProxy::Off),
            other => Err(Error::config(format!(
                "unknown dns_proxy {other:?} (expected auto|on|off)"
            ))),
        }
    }

    /// 在给定代理模式下，DNS 是否实际走代理。
    pub fn enabled_for(self, mode: ProxyMode) -> bool {
        match self {
            DnsProxy::On => true,
            DnsProxy::Off => false,
            DnsProxy::Auto => !matches!(mode, ProxyMode::Direct),
        }
    }
}

impl fmt::Display for DnsProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 全局配置。
#[derive(Debug, Clone)]
pub struct Config {
    /// 本地 SOCKS5 / HTTP 混合入站监听地址
    pub listen: String,
    /// 本地控制接口监听地址
    pub api: String,
    /// 当前选中节点名
    pub selected: Option<String>,
    /// 订阅地址（第一条，兼容旧配置与命令行工具）
    pub subscription: Option<String>,
    /// 全部订阅地址（可来自多个来源，按顺序合并节点）
    pub subscriptions: Vec<String>,
    /// 节点列表（生效的全集：订阅节点 + 手动节点）
    pub nodes: Vec<NodeConfig>,
    /// 手动添加的节点（归一化 URI 文本）。
    ///
    /// 单独记一份是为了让订阅刷新时**保留**手动节点——
    /// 订阅刷新会整体替换节点列表，手动节点必须重新追加回来。
    pub manual_nodes: Vec<String>,
    /// 分流规则（顺序匹配）
    pub rules: Vec<Rule>,
    /// 代理例外（不走代理的目标：裸域名按后缀匹配，`ip:` 前缀为 CIDR）
    pub bypass: Vec<String>,
    /// TUN 绕过网段（CIDR）：这些目标的流量用主机路由直接走物理网卡，不进 TUN 设备。
    pub tun_bypass: Vec<String>,
    /// 是否启用 TUN 的 fake-ip（DNS 劫持时答假 IP，出站用域名连接）。
    pub fakeip: bool,
    /// 未命中任何规则时的动作
    pub default_action: Action,
    /// 代理模式：直连 / 规则分流 / 全局代理 / 非国内
    pub mode: ProxyMode,
    /// 控制接口访问令牌（为空表示不校验，仅接受回环连接）
    pub api_token: Option<String>,
    /// 是否启用本地历史数据库（默认启用）
    pub db_enabled: bool,
    /// 历史数据库路径（为空表示与配置文件同目录的 `<配置名>.db`）
    pub db_path: Option<String>,
    /// 历史数据保留天数（0 表示不自动清理）
    pub history_days: u32,
    /// 日志保留时长（分钟，0 表示不自动清理）。
    ///
    /// 与 `history_days` 分开：日志是秒级产生的明细，保留期必须按分钟计，
    /// 否则落库日志会在几分钟内把设备存储写满。
    pub log_retention_minutes: u32,
    /// 数据库体积上限（MB，0 表示不限制）。
    ///
    /// 超出上限时按「占用最大的表先删最旧记录」回收空间，保证文件不再继续增长。
    pub max_db_mb: u32,
    /// 节点选择策略
    pub strategy: Strategy,
    /// 自动测速目标 `host:port`
    pub probe_target: String,
    /// 自动测速间隔秒数（0 表示关闭后台测速）
    pub probe_interval: u64,
    /// 单次测速超时秒数
    pub probe_timeout: u64,
    /// 订阅自动更新间隔秒数（0 表示只手动更新）
    pub sub_interval: u64,
    /// 是否显示系统托盘图标
    pub tray: bool,
    /// 是否启用 TUN 透明代理
    pub tun: bool,
    /// TUN 适配器名称
    pub tun_adapter: String,
    /// DNS 上游服务器列表（**国际 / 代理解析用**：域名走代理解析时由节点发出；
    /// 为空用内置默认 8.8.4.4 / 1.1.1.1）
    pub dns_servers: Vec<String>,
    /// 国内 DNS 上游（**直连解析用**：国内域名直连解析、Android VPN 交给系统的 DNS）。
    ///
    /// 与 `dns_servers` 分开配置：境内可用的解析器（223.5.5.5 / 114.114.114.114 等）
    /// 和境外可用的解析器（8.8.4.4 / 1.1.1.1）在不同地区可达性完全不同。
    /// 为空时用内置默认（见 `br-daemon` 的 `CHINA_DNS_SERVERS`）。
    pub dns_domestic: Vec<String>,
    /// DNS 查询是否经代理节点发出（UDP over 节点，由节点在境外解析，避开本地污染）。
    pub dns_proxy: DnsProxy,
    /// 外部中国地址段表路径（每行一条 CIDR，IPv4 / IPv6 可混排）。
    ///
    /// 留空用内置表；指定后覆盖内置表，**更新数据不必重新编译**。
    pub geoip_file: Option<String>,
    /// 是否启用 IPv6 双栈（TUN 网卡 IPv6 地址与 ::/0 路由；默认关闭）
    pub ipv6: bool,
    /// 出站地址族：交给远端节点的目标地址用哪个族（**只影响出站，不影响客户端侧**）。
    ///
    /// 与客户端侧的地址族**解耦**：客户端照样用 IPv4 连接（DNS 照样只答 A），
    /// 守护进程把目标换成该域名的 IPv6 地址交给节点，于是流量从节点的 IPv6 出口出去。
    /// 出口 IP 的归属地随之改变 —— 同一个节点 IPv4 出口在坏区、IPv6 出口在支持区时，
    /// 这一项就是把「流从 IPv4 转成 IPv6 出去」的开关。
    ///
    /// `auto`（默认）保留客户端选定的地址族；`ipv4` / `ipv6` 强制出站族。
    pub egress_family: AddressForm,
    /// **按节点覆盖**的出站地址族（节点名 → `ipv4` / `ipv6`）。
    ///
    /// 粒度比全局 `egress_family` 更细：只有列出的节点换族，其余节点照旧
    /// （跟随全局设置）。典型用法是「只有个别节点的 IPv6 出口落在支持区」，
    /// 就只给这几个节点写 `node_egress ipv6 <节点名>`，其余节点保持默认不转换。
    ///
    /// 表里没有的节点 = 不覆盖（跟随全局）；写 `auto` 等同于删除该覆盖。
    pub node_egress: BTreeMap<String, AddressForm>,
    /// 是否启用内置的默认 AI 规则（**默认关闭**，`ai_rules on` 开启）。
    ///
    /// 内置规则覆盖当前这些 AI 服务的域名（Gemini / Antigravity / ChatGPT /
    /// Claude / Grok），命中后走 `proxy node:auto` —— 自动挑选对该服务可用且
    /// 延迟最低的节点。这组规则**默认只作为默认规则库存在**（规则页可见），
    /// 不参与路由；打开后才生效，且排在用户规则之后（用户同名规则优先）。
    pub ai_rules: bool,
    /// 内置 AI 默认规则的**当前内容**（可在规则页逐条修改 / 删除）。
    ///
    /// 默认是 [`crate::router::default_ai_rules`] 的 14 条 `proxy node:auto` 规则；
    /// 用户在规则页改过之后以这里为准（`to_text()` 写成 `ai_rule` 行落盘）。
    /// 配置文件里**没有** `ai_rules` / `ai_rule` 指令（旧版配置）时，按默认列表补齐；
    /// 有 `ai_rules` 但没有 `ai_rule` 行 = 用户把默认规则全删了（空列表，不再补）。
    pub ai_rule_entries: Vec<Rule>,
    /// 是否允许作为跳板节点注册到云端节点池（默认关闭）
    pub pool_enabled: bool,
    /// 节点池 API 根地址（如 `https://pool.example.com`）
    pub pool_url: Option<String>,
    /// 节点池设备令牌（注册接口使用，需妥善保管）
    pub pool_token: Option<String>,
    /// 节点池中展示的名称（为空时由调用方取主机名）
    pub pool_name: Option<String>,
    /// 节点池 agent 稳定标识（为空时由调用方生成并回写）
    pub pool_agent_id: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:10808".to_string(),
            api: "127.0.0.1:49090".to_string(),
            selected: None,
            subscription: None,
            subscriptions: Vec::new(),
            nodes: Vec::new(),
            manual_nodes: Vec::new(),
            rules: Vec::new(),
            bypass: Vec::new(),
            tun_bypass: Vec::new(),
            fakeip: false,
            default_action: Action::Proxy,
            mode: ProxyMode::Rules,
            api_token: None,
            db_enabled: true,
            db_path: None,
            history_days: 7,
            log_retention_minutes: 10,
            max_db_mb: 0,
            strategy: Strategy::Manual,
            probe_target: "www.gstatic.com:80".to_string(),
            probe_interval: 60,
            probe_timeout: 8,
            sub_interval: 0,
            tray: false,
            tun: false,
            tun_adapter: "BOOMRouter".to_string(),
            dns_servers: Vec::new(),
            dns_domestic: Vec::new(),
            dns_proxy: DnsProxy::Auto,
            geoip_file: None,
            ipv6: false,
            egress_family: AddressForm::Auto,
            node_egress: BTreeMap::new(),
            ai_rules: false,
            ai_rule_entries: crate::router::default_ai_rules(),
            pool_enabled: false,
            pool_url: None,
            pool_token: None,
            pool_name: None,
            pool_agent_id: None,
        }
    }
}

/// 校验监听地址（`listen` / `api`）：必须是 `host:port`，端口是数字。
///
/// 刻意比 [`parse_host_port`] 宽松：允许空主机（`:10808` 等价 `0.0.0.0`）与端口 0，
/// 只拦「明显写错」的情况（缺端口、端口不是数字），避免把历史可用配置判为非法。
fn validate_bind_address(value: &str, field: &str) -> Result<()> {
    let text = value.trim();
    if text.is_empty() {
        return Ok(());
    }
    let (_, port_text) = text.rsplit_once(':').ok_or_else(|| {
        Error::config(format!("{field} {text:?} must be host:port"))
    })?;
    if port_text.is_empty() || !port_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::config(format!(
            "{field} {text:?} has an invalid port"
        )));
    }
    match port_text.parse::<u32>() {
        Ok(port) if port <= 65535 => Ok(()),
        _ => Err(Error::config(format!(
            "{field} {text:?} has an invalid port"
        ))),
    }
}

impl Config {
    /// 生效规则 = 例外条目（永远直连，优先级最高）+ 用户规则 + 内置默认 AI 规则。
    ///
    /// 例外名单（`bypass`）此前只在 PAC / GEO 脚本与全局模式的 Windows
    /// `ProxyOverride` 里生效，**内核路由路径（SOCKS5 / HTTP 入站 / TUN）完全无视它**——
    /// 用户配了例外却照样走代理。这里把例外折算成「直连」规则并放到最前面，
    /// 与 PAC 脚本「例外条目最先输出」的优先级保持一致。
    ///
    /// 内置默认 AI 规则（[`crate::router::default_ai_rules`]）**默认不启用**
    /// （配置项 `ai_rules` 默认关闭）：它们只是规则页里的一组默认规则库；
    /// 写 `ai_rules on` 打开后才参与路由，且排在用户规则**之后** ——
    /// 用户自己写的同名规则优先。
    ///
    /// 代理模式会改变参与分流的规则：
    /// - `direct` / `global`：不分流（全部直连 / 全部走代理）；
    /// - `geo`：只保留例外 + `geosite:cn` / `geoip:cn` 直连（其余走代理）；
    /// - `rules`：例外 + 用户规则。
    ///
    /// 只要不是直连 / 全局模式，且 `ai_rules` 开启，最后会追加内置默认 AI 规则：
    /// 这些域名命中后走 `proxy node:auto`，自动挑选对该服务可用且最快的节点。
    pub fn effective_rules(&self) -> Vec<Rule> {
        let mut rules = match self.mode {
            ProxyMode::Direct | ProxyMode::Global => Vec::new(),
            ProxyMode::Geo => {
                let mut rules = self.bypass_rules();
                // 国内域名库直连（`geosite:cn`）：IP 表覆盖不到的新 CDN（微信 / 淘宝这类）
                // 也能直连。单条规则在路由时做后缀哈希查找，不必把十万条后缀摊成规则。
                if let Ok(matcher) = crate::router::Matcher::parse("geosite:cn") {
                    rules.push(Rule::new(matcher, Action::Direct));
                }
                if let Ok(matcher) = crate::router::Matcher::parse("geoip:cn") {
                    rules.push(Rule::new(matcher, Action::Direct));
                }
                rules
            }
            ProxyMode::Rules => {
                let mut rules = self.bypass_rules();
                rules.extend(self.rules.iter().cloned());
                rules
            }
        };
        // 内置默认 AI 规则放在最后：优先级低于用户规则。
        // 直连 / 全局模式不加 —— 这两种模式本来就不做分流。
        if self.ai_rules && !matches!(self.mode, ProxyMode::Direct | ProxyMode::Global) {
            rules.extend(self.ai_rule_entries.iter().cloned());
        }
        rules
    }

    /// 例外条目折算成的「永远直连」规则。
    fn bypass_rules(&self) -> Vec<Rule> {
        let mut rules: Vec<Rule> = Vec::with_capacity(self.bypass.len());
        for entry in &self.bypass {
            let matcher = if let Some(cidr) = entry.strip_prefix("ip:") {
                crate::router::Matcher::parse(&format!("ip:{cidr}")).ok()
            } else {
                crate::router::Matcher::parse(&format!("domain:{entry}")).ok()
            };
            match matcher {
                Some(matcher) => rules.push(Rule::new(matcher, Action::Direct)),
                None => {
                    // 归一化阶段已经拦过非法条目，这里只是防御性跳过。
                    crate::debug!("skip invalid bypass entry {entry:?}");
                }
            }
        }
        rules
    }

    /// 生效的默认动作（代理模式决定：直连模式强制直连，全局/非国内强制走代理）。
    pub fn effective_default_action(&self) -> Action {
        match self.mode {
            ProxyMode::Direct => Action::Direct,
            ProxyMode::Global | ProxyMode::Geo => Action::Proxy,
            ProxyMode::Rules => self.default_action,
        }
    }

    /// 参与分流的用户规则（不含例外条目与内置 AI 规则；非「规则分流」模式不参与）。
    pub fn mode_rules(&self) -> Vec<Rule> {
        match self.mode {
            ProxyMode::Rules => self.rules.clone(),
            _ => Vec::new(),
        }
    }

    /// 内置默认 AI 规则（**默认规则库**，与是否启用无关）。
    ///
    /// 规则页要能看到这些默认规则（即使 `ai_rules` 关闭、它们不参与路由），
    /// 所以这里始终返回当前的内置规则列表（默认 63 条，可在规则页逐条改/删）；
    /// 是否参与路由看 `ai_rules`。
    pub fn builtin_ai_rules(&self) -> Vec<Rule> {
        self.ai_rule_entries.clone()
    }

    /// 内置默认 AI 规则当前是否真的参与路由（`ai_rules` 开启且不是直连/全局模式）。
    pub fn builtin_ai_rules_active(&self) -> bool {
        self.ai_rules && !matches!(self.mode, ProxyMode::Direct | ProxyMode::Global)
    }


    /// 从文件加载；文件不存在时返回默认配置。
    pub fn load_or_default(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).map_err(|e| e.context(&format!("config {}", path.display()))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(Error::Io(std::io::Error::new(
                error.kind(),
                format!("read config {}: {error}", path.display()),
            ))),
        }
    }

    /// 从文件加载；文件不存在时报错。
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(|error| {
            Error::Io(std::io::Error::new(
                error.kind(),
                format!("read config {}: {error}", path.display()),
            ))
        })?;
        Self::parse(&text).map_err(|e| e.context(&format!("config {}", path.display())))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut config = Config::default();
        // 是否已经见到过内置 AI 规则相关指令（`ai_rules` / `ai_rule`）。
        // 见到了就以文件内容为准（默认列表不再补齐）；没见到则保留默认的 14 条。
        let mut ai_rules_defined = false;
        // 兼容带 UTF-8 BOM 的配置文件（部分 Windows 编辑器会写入 BOM）。
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (index, raw_line) in text.lines().enumerate() {
            let line_number = index + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once(char::is_whitespace)
                .map(|(key, value)| (key.to_ascii_lowercase(), value.trim()))
                .ok_or_else(|| {
                    Error::config(format!("line {line_number}: expected 'key value'"))
                })?;
            let wrap = |error: Error| error.context(&format!("line {line_number}"));
            match key.as_str() {
                "listen" => config.listen = value.to_string(),
                "api" => config.api = value.to_string(),
                "selected" => {
                    config.selected = if value.is_empty() {
                        None
                    } else {
                        Some(value.to_string())
                    }
                }
                "subscription" => {
                    let url = non_empty(value);
                    if let Some(url) = &url {
                        if !config.subscriptions.iter().any(|item| item == url) {
                            config.subscriptions.push(url.clone());
                        }
                    }
                    config.subscription = url;
                }
                "default" => config.default_action = Action::parse(value).map_err(wrap)?,
                "mode" => config.mode = ProxyMode::parse(value).map_err(wrap)?,
                "api_token" => {
                    config.api_token = if value.is_empty() {
                        None
                    } else {
                        Some(value.to_string())
                    }
                }
                "db" => {
                    let lower = value.to_ascii_lowercase();
                    if lower == "off" || lower == "none" || lower == "disabled" {
                        config.db_enabled = false;
                        config.db_path = None;
                    } else if lower == "default" || lower == "on" || value.is_empty() {
                        config.db_enabled = true;
                        config.db_path = None;
                    } else {
                        config.db_enabled = true;
                        config.db_path = Some(value.to_string());
                    }
                }
                "history_days" => {
                    let days: u32 = value.parse().map_err(|_| {
                        Error::config(format!(
                            "line {line_number}: invalid history_days {value:?} (expected 0-3650)"
                        ))
                    })?;
                    if days > 3650 {
                        return Err(Error::config(format!(
                            "line {line_number}: history_days {days} is too large (max 3650)"
                        )));
                    }
                    config.history_days = days;
                }
                "log_retention_minutes" => {
                    let minutes: u32 = value.parse().map_err(|_| {
                        Error::config(format!(
                            "line {line_number}: invalid log_retention_minutes {value:?} \
                             (expected 0-10080)"
                        ))
                    })?;
                    if minutes > 10_080 {
                        return Err(Error::config(format!(
                            "line {line_number}: log_retention_minutes {minutes} is too large \
                             (max 10080, i.e. 7 days)"
                        )));
                    }
                    config.log_retention_minutes = minutes;
                }
                "max_db_mb" => {
                    let megabytes: u32 = value.parse().map_err(|_| {
                        Error::config(format!(
                            "line {line_number}: invalid max_db_mb {value:?} (expected 0-4096)"
                        ))
                    })?;
                    if megabytes > 4096 {
                        return Err(Error::config(format!(
                            "line {line_number}: max_db_mb {megabytes} is too large (max 4096)"
                        )));
                    }
                    config.max_db_mb = megabytes;
                }
                "strategy" => config.strategy = Strategy::parse(value).map_err(wrap)?,
                "probe_target" => {
                    parse_host_port(value).map_err(wrap)?;
                    config.probe_target = value.to_string();
                }
                "probe_interval" => {
                    config.probe_interval = parse_u64_directive(value, "probe_interval", 0, 86_400)
                        .map_err(wrap)?;
                }
                "probe_timeout" => {
                    config.probe_timeout = parse_u64_directive(value, "probe_timeout", 1, 60)
                        .map_err(wrap)?;
                }
                "sub_interval" => {
                    config.sub_interval = parse_u64_directive(value, "sub_interval", 0, 30 * 86_400)
                        .map_err(wrap)?;
                }
                "tray" => {
                    config.tray = matches!(
                        value.trim().to_ascii_lowercase().as_str(),
                        "1" | "on" | "true" | "yes"
                    );
                }
                "tun" => {
                    let text = value.trim();
                    if text.eq_ignore_ascii_case("off")
                        || text.eq_ignore_ascii_case("0")
                        || text.eq_ignore_ascii_case("false")
                        || text.eq_ignore_ascii_case("no")
                    {
                        config.tun = false;
                    } else if text.eq_ignore_ascii_case("on")
                        || text.eq_ignore_ascii_case("1")
                        || text.eq_ignore_ascii_case("true")
                        || text.eq_ignore_ascii_case("yes")
                    {
                        config.tun = true;
                    } else if !text.is_empty() {
                        // `tun <适配器名>`：启用并指定适配器名称。
                        config.tun = true;
                        config.tun_adapter = text.to_string();
                    }
                }
                "dns" => {
                    let entry = value.trim().trim_end_matches('.').to_string();
                    if entry.is_empty() {
                        return Err(Error::config(format!(
                            "line {line_number}: dns server must not be empty"
                        )));
                    }
                    if entry.parse::<std::net::IpAddr>().is_err() {
                        return Err(Error::config(format!(
                            "line {line_number}: dns server {entry:?} must be an IP address"
                        )));
                    }
                    if !config.dns_servers.contains(&entry) {
                        config.dns_servers.push(entry);
                    }
                }
                "dns_domestic" => {
                    let entry = value.trim().trim_end_matches('.').to_string();
                    if entry.is_empty() {
                        return Err(Error::config(format!(
                            "line {line_number}: dns_domestic server must not be empty"
                        )));
                    }
                    if entry.parse::<std::net::IpAddr>().is_err() {
                        return Err(Error::config(format!(
                            "line {line_number}: dns_domestic server {entry:?} must be an IP address"
                        )));
                    }
                    if !config.dns_domestic.contains(&entry) {
                        config.dns_domestic.push(entry);
                    }
                }
                "ipv6" => {
                    config.ipv6 = match value.trim().to_ascii_lowercase().as_str() {
                        "1" | "on" | "true" | "yes" => true,
                        "0" | "off" | "false" | "no" => false,
                        other => {
                            return Err(Error::config(format!(
                                "line {line_number}: invalid ipv6 switch {other:?} (expected on|off)"
                            )))
                        }
                    };
                }
                "egress_family" => {
                    // 出站地址族：auto / ipv4 / ipv6（只影响交给节点的目标地址）。
                    config.egress_family =
                        AddressForm::parse(value).map_err(wrap)?;
                }
                "node_egress" => {
                    // 按节点覆盖出站地址族：`node_egress <auto|ipv4|ipv6> <节点名>`。
                    // 族写在前、节点名写在后 —— 节点名里可能带空格，这样才不会被截断。
                    let (family, name) = value.split_once(char::is_whitespace).ok_or_else(|| {
                        wrap(Error::config(
                            "node_egress needs '<auto|ipv4|ipv6> <node name>'".to_string(),
                        ))
                    })?;
                    let family = AddressForm::parse(family.trim()).map_err(wrap)?;
                    let name = name.trim();
                    if name.is_empty() {
                        return Err(wrap(Error::config(
                            "node_egress node name must not be empty".to_string(),
                        )));
                    }
                    if family == AddressForm::Auto {
                        // auto = 取消覆盖，跟随全局 egress_family。
                        config.node_egress.remove(name);
                    } else {
                        config.node_egress.insert(name.to_string(), family);
                    }
                }
                "ai_rules" => {
                    // 内置默认 AI 规则开关（默认关闭，写 `ai_rules on` 开启）。
                    // 只改开关，不动规则列表：没有 `ai_rule` 行的配置沿用默认 63 条。
                    config.ai_rules = matches!(
                        value.to_ascii_lowercase().as_str(),
                        "on" | "true" | "1" | "yes"
                    );
                }
                "ai_rule" => {
                    // 内置默认 AI 规则的一条（规则页可逐条改 / 删）：
                    // `ai_rule <matcher> <action> [address_form] [node:<name|auto>]`。
                    // 第一条 `ai_rule` 行出现时清掉默认列表（以文件内容为准）；
                    // 特殊值 `ai_rule off` 表示「内置规则列表为空」（全部删掉了）。
                    if !ai_rules_defined {
                        config.ai_rule_entries.clear();
                        ai_rules_defined = true;
                    }
                    if !value.eq_ignore_ascii_case("off") {
                        config.ai_rule_entries.push(Rule::parse(value).map_err(wrap)?);
                    }
                }
                "manual_node" => {
                    // 手动节点：既进生效列表，也单独留一份 URI（订阅刷新时补回来）。
                    let node = NodeConfig::parse_uri(value).map_err(wrap)?;
                    let uri = node.to_uri();
                    if !config.manual_nodes.contains(&uri) {
                        config.manual_nodes.push(uri);
                    }
                    if !config.nodes.iter().any(|item| item.name == node.name) {
                        config.nodes.push(node);
                    }
                }
                "node" => {
                    let node = NodeConfig::parse_uri(value).map_err(wrap)?;
                    if config.nodes.iter().any(|existing| existing.name == node.name) {
                        return Err(Error::config(format!(
                            "line {line_number}: duplicate node name {:?}",
                            node.name
                        )));
                    }
                    config.nodes.push(node);
                }
                "pool" => {
                    config.pool_enabled = match value.trim().to_ascii_lowercase().as_str() {
                        "1" | "on" | "true" | "yes" => true,
                        "0" | "off" | "false" | "no" => false,
                        other => {
                            return Err(Error::config(format!(
                                "line {line_number}: invalid pool switch {other:?} (expected on|off)"
                            )))
                        }
                    };
                }
                "pool_url" => config.pool_url = non_empty(value),
                "pool_token" => config.pool_token = non_empty(value),
                "pool_name" => config.pool_name = non_empty(value),
                "pool_agent_id" => config.pool_agent_id = non_empty(value),
                "rule" => {
                    config.rules.push(Rule::parse(value).map_err(wrap)?);
                }
                "bypass" => {
                    let entry = normalize_bypass(value).map_err(wrap)?;
                    if !config.bypass.contains(&entry) {
                        config.bypass.push(entry);
                    }
                }
                "geoip_file" => {
                    config.geoip_file = non_empty(value);
                }
                "dns_proxy" => {
                    config.dns_proxy = DnsProxy::parse(value).map_err(wrap)?;
                }
                "fakeip" => {
                    config.fakeip = matches!(
                        value.to_ascii_lowercase().as_str(),
                        "on" | "true" | "1" | "yes"
                    );
                }
                "tun_bypass" => {
                    // TUN 绕过网段：先校验 CIDR 再原样保存，由守护进程解析成路由条目。
                    let entry = value.trim();
                    parse_tun_bypass(entry).map_err(wrap)?;
                    if !config.tun_bypass.iter().any(|existing| existing == entry) {
                        config.tun_bypass.push(entry.to_string());
                    }
                }
                other => {
                    return Err(Error::config(format!(
                        "line {line_number}: unknown directive {other:?}"
                    )))
                }
            }
        }
        config.validate().map_err(|e| e.context("config"))?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        // 监听地址与控制接口必须是 host:port（写错时守护进程启动才会报错，很难定位）。
        // 校验刻意比 `parse_host_port` 宽松：允许空主机（`:10808` 等价 0.0.0.0）与端口 0，
        // 避免把历史上能跑的配置判为非法。
        validate_bind_address(&self.listen, "listen")?;
        validate_bind_address(&self.api, "api")?;
        for node in &self.nodes {
            node.validate()?;
        }
        if let Some(selected) = &self.selected {
            if !self.nodes.iter().any(|node| &node.name == selected) {
                return Err(Error::config(format!(
                    "selected node {selected:?} does not exist"
                )));
            }
        }
        if let Some(token) = &self.api_token {
            if token.chars().any(|ch| ch.is_whitespace()) {
                return Err(Error::config(
                    "api_token must not contain whitespace",
                ));
            }
        }
        if self.probe_interval > 0 {
            parse_host_port(&self.probe_target)
                .map_err(|error| error.context("probe_target"))?;
        }
        if let Some(url) = &self.pool_url {
            validate_pool_url(url)?;
        }
        if let Some(token) = &self.pool_token {
            if token.chars().any(char::is_whitespace) {
                return Err(Error::config("pool_token must not contain whitespace"));
            }
        }
        for entry in &self.tun_bypass {
            parse_tun_bypass(entry).map_err(|error| error.context("tun_bypass"))?;
        }
        if self.pool_enabled {
            if self.pool_url.is_none() {
                return Err(Error::config(
                    "pool is enabled but pool_url is not set",
                ));
            }
            if self.pool_token.is_none() {
                return Err(Error::config(
                    "pool is enabled but pool_token is not set",
                ));
            }
        }
        Ok(())
    }

    /// 解析历史数据库文件路径；`None` 表示数据库被关闭。
    /// 把改名前的配置文件/数据库迁移到 BOOMRouter 新名（目标已存在则不动）。
    ///
    /// 改名前配置文件叫 `br.conf`、数据库叫 `br.db`；改名后若不迁移，老用户的节点列表
    /// （写在配置里）会看起来「消失」。返回被迁移的旧文件路径。
    pub fn migrate_legacy_files(new_config_path: &Path) -> Vec<std::path::PathBuf> {
        let mut moved = Vec::new();
        let Some(dir) = new_config_path.parent() else {
            return moved;
        };
        let legacy_config = dir.join("br.conf");
        if legacy_config.exists()
            && !new_config_path.exists()
            && std::fs::rename(&legacy_config, new_config_path).is_ok()
        {
            moved.push(legacy_config);
        }
        let legacy_db = dir.join("br.db");
        let new_db = new_config_path.with_extension("db");
        if legacy_db.exists()
            && !new_db.exists()
            && std::fs::rename(&legacy_db, &new_db).is_ok()
        {
            moved.push(legacy_db);
        }
        moved
    }

    pub fn resolve_db_path(&self, config_path: &Path) -> Option<std::path::PathBuf> {
        if !self.db_enabled {
            return None;
        }
        if let Some(path) = &self.db_path {
            let candidate = std::path::PathBuf::from(path);
            if candidate.is_absolute() {
                return Some(candidate);
            }
            return Some(
                config_path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .join(candidate),
            );
        }
        let mut db_path = config_path.to_path_buf();
        db_path.set_extension("db");
        Some(db_path)
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("# BOOMRouter 配置文件\n");
        out.push_str(&format!("listen {}\n", self.listen));
        out.push_str(&format!("api {}\n", self.api));
        out.push_str(&format!("default {}\n", self.default_action));
        if self.mode != ProxyMode::Rules {
            out.push_str(&format!("mode {}\n", self.mode.as_str()));
        }
        if let Some(token) = &self.api_token {
            out.push_str(&format!("api_token {token}\n"));
        }
        if !self.db_enabled {
            out.push_str("db off\n");
        } else if let Some(path) = &self.db_path {
            out.push_str(&format!("db {path}\n"));
        }
        if self.history_days != 7 {
            out.push_str(&format!("history_days {}\n", self.history_days));
        }
        if self.log_retention_minutes != 10 {
            out.push_str(&format!(
                "log_retention_minutes {}\n",
                self.log_retention_minutes
            ));
        }
        if self.max_db_mb != 0 {
            out.push_str(&format!("max_db_mb {}\n", self.max_db_mb));
        }
        if self.strategy != Strategy::Manual {
            out.push_str(&format!("strategy {}\n", self.strategy.as_str()));
        }
        if self.probe_interval > 0 {
            out.push_str(&format!("probe_interval {}\n", self.probe_interval));
        }
        if self.probe_target != "www.gstatic.com:80" {
            out.push_str(&format!("probe_target {}\n", self.probe_target));
        }
        if self.probe_timeout != 8 {
            out.push_str(&format!("probe_timeout {}\n", self.probe_timeout));
        }
        if self.sub_interval > 0 {
            out.push_str(&format!("sub_interval {}\n", self.sub_interval));
        }
        if self.tray {
            out.push_str("tray on\n");
        }
        if self.tun {
            if self.tun_adapter == "BOOMRouter" {
                out.push_str("tun on\n");
            } else {
                out.push_str(&format!("tun {}\n", self.tun_adapter));
            }
        }
        if self.ipv6 {
            out.push_str("ipv6 on\n");
        }
        if self.egress_family != AddressForm::Auto {
            out.push_str(&format!("egress_family {}\n", self.egress_family.as_str()));
        }
        // 按节点覆盖的出站地址族：族在前、节点名在后（与解析格式一致）。
        for (name, family) in &self.node_egress {
            out.push_str(&format!("node_egress {} {}\n", family.as_str(), name));
        }
        // 内置 AI 规则：开关 + 当前规则列表（规则页可逐条改 / 删）。
        // - 开关只在开启时写 `ai_rules on`（默认关闭）；
        // - 列表非空时逐条写 `ai_rule`；列表为空（用户把内置规则全删了）写 `ai_rule off`。
        if self.ai_rules {
            out.push_str("ai_rules on\n");
        }
        if self.ai_rule_entries.is_empty() {
            out.push_str("ai_rule off\n");
        } else {
            for rule in &self.ai_rule_entries {
                out.push_str(&format!("ai_rule {rule}\n"));
            }
        }
        for server in &self.dns_servers {
            out.push_str(&format!("dns {server}\n"));
        }
        for server in &self.dns_domestic {
            out.push_str(&format!("dns_domestic {server}\n"));
        }
        if self.pool_enabled {
            out.push_str("pool on\n");
        }
        if let Some(url) = &self.pool_url {
            out.push_str(&format!("pool_url {url}\n"));
        }
        if let Some(token) = &self.pool_token {
            out.push_str(&format!("pool_token {token}\n"));
        }
        if let Some(name) = &self.pool_name {
            out.push_str(&format!("pool_name {name}\n"));
        }
        if let Some(agent_id) = &self.pool_agent_id {
            out.push_str(&format!("pool_agent_id {agent_id}\n"));
        }
        // 逐条写出全部订阅来源。`subscription` 只是兼容字段（旧配置 / 命令行工具
        // 读第一条），解析时每行都会推进 `subscriptions`，因此以 `subscriptions`
        // 为准顺序写出，避免 skip(1) 丢掉第一条。
        for url in &self.subscriptions {
            out.push_str(&format!("subscription {url}\n"));
        }
        if let Some(subscription) = &self.subscription {
            if !self.subscriptions.iter().any(|item| item == subscription) {
                out.push_str(&format!("subscription {subscription}\n"));
            }
        }
        if let Some(selected) = &self.selected {
            out.push_str(&format!("selected {selected}\n"));
        }
        for node in &self.nodes {
            let uri = node.to_uri();
            if self.manual_nodes.iter().any(|item| item == &uri) {
                // 手动节点单独写 manual_node（避免重复）。
                out.push_str(&format!("manual_node {uri}\n"));
            } else {
                out.push_str(&format!("node {uri}\n"));
            }
        }
        // 手动节点里若有不在生效列表中的（例如被手动删除过），也补写出来。
        for uri in &self.manual_nodes {
            if !self.nodes.iter().any(|node| &node.to_uri() == uri) {
                out.push_str(&format!("manual_node {uri}\n"));
            }
        }
        for rule in &self.rules {
            out.push_str(&format!("rule {rule}\n"));
        }
        for entry in &self.bypass {
            out.push_str(&format!("bypass {entry}\n"));
        }
        for entry in &self.tun_bypass {
            out.push_str(&format!("tun_bypass {entry}\n"));
        }
        if self.fakeip {
            out.push_str("fakeip on\n");
        }
        if self.dns_proxy != DnsProxy::Auto {
            out.push_str(&format!("dns_proxy {}\n", self.dns_proxy.as_str()));
        }
        if let Some(path) = &self.geoip_file {
            out.push_str(&format!("geoip_file {path}\n"));
        }
        out
    }

    /// 原子写入：先写临时文件再改名，避免半截配置。
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| {
                    Error::Io(std::io::Error::new(
                        error.kind(),
                        format!("create config dir {}: {error}", parent.display()),
                    ))
                })?;
            }
        }
        let temp = path.with_extension("tmp");
        fs::write(&temp, self.to_text()).map_err(|error| {
            Error::Io(std::io::Error::new(
                error.kind(),
                format!("write config {}: {error}", temp.display()),
            ))
        })?;
        fs::rename(&temp, path).map_err(|error| {
            Error::Io(std::io::Error::new(
                error.kind(),
                format!("replace config {}: {error}", path.display()),
            ))
        })?;
        Ok(())
    }

    pub fn find_node(&self, name: &str) -> Option<&NodeConfig> {
        self.nodes.iter().find(|node| node.name == name)
    }

    pub fn selected_node(&self) -> Option<&NodeConfig> {
        self.selected
            .as_deref()
            .and_then(|name| self.find_node(name))
    }

    /// 取某节点的出站地址族**覆盖值**。
    ///
    /// 没有覆盖时返回 [`AddressForm::Auto`]，表示「跟随全局 `egress_family`」。
    pub fn node_egress_family(&self, node_name: &str) -> AddressForm {
        self.node_egress
            .get(node_name)
            .copied()
            .unwrap_or(AddressForm::Auto)
    }

    /// 某节点**实际生效**的出站地址族：覆盖值优先，没有覆盖时用全局设置。
    pub fn effective_egress_family(&self, node_name: &str) -> AddressForm {
        match self.node_egress_family(node_name) {
            AddressForm::Auto => self.egress_family,
            form => form,
        }
    }

    /// 丢掉已经不存在节点的覆盖项（订阅刷新后调用）。
    ///
    /// 节点名是覆盖项的键，节点被删掉后覆盖项留着只会变成永远不生效的垃圾，
    /// 还会被写回配置文件。
    pub fn prune_node_egress(&mut self) {
        let names: Vec<String> = self.nodes.iter().map(|node| node.name.clone()).collect();
        self.node_egress
            .retain(|name, _| names.iter().any(|item| item == name));
    }

    /// 用订阅内容替换节点列表：保留同名节点的选中状态。
    pub fn replace_nodes_from_subscription(&mut self, body: &str) -> Result<usize> {
        self.replace_nodes_from_subscription_detailed(body)
            .map(|(count, _skipped)| count)
    }

    /// 用订阅内容替换节点列表（完整版）：额外返回被跳过的条目，
    /// 供调用方写日志或向用户展示「哪些节点因协议不支持被忽略」。
    pub fn replace_nodes_from_subscription_detailed(
        &mut self,
        body: &str,
    ) -> Result<(usize, Vec<SkippedProxy>)> {
        let parsed = parse_subscription_detailed(body)?;
        if let Some(selected) = &self.selected {
            if !parsed.nodes.iter().any(|node| &node.name == selected) {
                self.selected = None;
            }
        }
        let count = parsed.nodes.len();
        // 订阅刷新只替换订阅来的节点，**手动节点保留**。
        self.nodes = parsed.nodes;
        self.append_manual_nodes();
        // 节点被换掉后，指向已消失节点的出站族覆盖项不再有意义。
        self.prune_node_egress();
        Ok((count, parsed.skipped))
    }

    /// 把手动节点追加到生效节点列表末尾（重名跳过）。
    ///
    /// 订阅刷新后调用，保证手动节点不被冲掉。
    pub fn append_manual_nodes(&mut self) {
        let uris = self.manual_nodes.clone();
        for uri in uris {
            match NodeConfig::parse_uri(&uri) {
                Ok(node) => {
                    if !self.nodes.iter().any(|item| item.name == node.name) {
                        self.nodes.push(node);
                    }
                }
                Err(error) => {
                    crate::debug!("manual node {uri:?} is no longer parsable: {error}");
                }
            }
        }
    }

    /// 手动添加一个节点（按 URI）；返回落地的节点。
    ///
    /// 重名节点自动加序号后缀；URI 重复则直接返回已存在的节点。
    pub fn add_manual_node(&mut self, uri: &str) -> Result<NodeConfig> {
        let node = NodeConfig::parse_uri(uri)?;
        let normalized = node.to_uri();
        // 去重按「去片段指纹」：节点改名（例如重名加序号）不应导致重复添加。
        let fingerprint = uri_fingerprint(&normalized);
        if self
            .manual_nodes
            .iter()
            .any(|item| uri_fingerprint(item) == fingerprint)
        {
            // 已经加过：返回现有节点，不重复添加。
            let existing = self
                .nodes
                .iter()
                .find(|item| uri_fingerprint(&item.to_uri()) == fingerprint)
                .cloned();
            if let Some(existing) = existing {
                return Ok(existing);
            }
        }
        let mut node = node;
        let base = node.name.clone();
        let mut unique = base.clone();
        let mut suffix = 2usize;
        while self.nodes.iter().any(|item| item.name == unique) {
            unique = format!("{base} ({suffix})");
            suffix += 1;
        }
        node.name = unique;
        let normalized = node.to_uri();
        self.manual_nodes.push(normalized);
        self.nodes.push(node.clone());
        Ok(node)
    }

    /// 从一段文本批量导入节点（明文链接列表 / 整段 base64 / Clash YAML 都支持）。
    ///
    /// 全部按「手动节点」落地，订阅刷新不会冲掉。返回导入条数与被跳过的条目。
    pub fn import_manual_nodes(&mut self, body: &str) -> Result<(usize, Vec<SkippedProxy>)> {
        let parsed = parse_manual_node_links(body);
        if parsed.nodes.is_empty() {
            return Err(Error::config(match parsed.skipped.first() {
                Some(item) => format!("no node could be imported: {}", item.reason),
                None => "no supported node link found in the imported text".to_string(),
            }));
        }
        let mut added = 0usize;
        let skipped = parsed.skipped;
        for node in parsed.nodes {
            let uri = node.to_uri();
            // 去重看「去片段指纹」：节点改名不应导致重复添加。
            let fingerprint = uri_fingerprint(&uri);
            if self
                .manual_nodes
                .iter()
                .any(|item| uri_fingerprint(item) == fingerprint)
            {
                continue;
            }
            let mut node = node;
            let base = node.name.clone();
            let mut unique = base.clone();
            let mut suffix = 2usize;
            while self.nodes.iter().any(|item| item.name == unique) {
                unique = format!("{base} ({suffix})");
                suffix += 1;
            }
            node.name = unique;
            let normalized = node.to_uri();
            self.manual_nodes.push(normalized);
            self.nodes.push(node);
            added += 1;
        }
        Ok((added, skipped))
    }

    /// 删除一个节点（按名字）；手动节点同时从手动列表里移除。
    pub fn remove_node(&mut self, name: &str) -> Result<bool> {
        let index = self.nodes.iter().position(|node| node.name == name);
        let Some(index) = index else {
            return Ok(false);
        };
        let removed = self.nodes.remove(index);
        let uri = removed.to_uri();
        self.manual_nodes.retain(|item| item != &uri);
        if self.selected.as_deref() == Some(name) {
            self.selected = None;
        }
        Ok(true)
    }
}

/// 订阅解析结果：成功落地的节点与被跳过的条目。
#[derive(Debug, Clone)]
pub struct SubscriptionParse {
    /// 成功解析出的节点。
    pub nodes: Vec<NodeConfig>,
    /// 因协议不支持或字段缺失而跳过的条目（Clash YAML 订阅使用）。
    pub skipped: Vec<SkippedProxy>,
}

/// 被跳过的订阅条目。
#[derive(Debug, Clone)]
pub struct SkippedProxy {
    /// 条目名（缺失时为空串）。
    pub name: String,
    /// 条目协议类型（如 `anytls`）。
    pub proxy_type: String,
    /// 跳过原因。
    pub reason: String,
}

/// 解析订阅内容：支持明文链接列表，也支持整段 base64 编码的列表。
pub fn parse_subscription(body: &str) -> Result<Vec<NodeConfig>> {
    Ok(parse_subscription_detailed(body)?.nodes)
}

/// 节点链接的协议前缀（用于判断一段文本是不是「链接列表」）。
///
/// 不含 http:// 与 https://：普通网页链接太常见，误判会让无关文本被当成节点列表。
const NODE_LINK_PREFIXES: &[&str] = &[
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "anytls://",
    "socks://",
    "socks5://",
    "socks5h://",
    "wireguard://",
    "wg://",
    "naive://",
    "naive+https://",
    "naive+http://",
];

/// 判断文本里是否至少有一行是节点链接。
///
/// HTTP 代理节点（http:// / https://）必须同时含 `@` 才算节点，
/// 否则 `https://example.com/subscribe` 这类订阅地址会被误判成节点。
fn has_node_link_line(text: &str) -> bool {
    text.lines().map(str::trim).any(|line| {
        NODE_LINK_PREFIXES
            .iter()
            .any(|prefix| line.starts_with(prefix))
            || ((line.starts_with("http://") || line.starts_with("https://")) && line.contains('@'))
    })
}

/// 去重指纹：去掉 `#节点名` 片段的 URI。
///
/// 节点改名（例如重名自动加序号）不应导致「同一个节点被添加两次」。
fn uri_fingerprint(uri: &str) -> String {
    match uri.split_once('#') {
        Some((head, _)) => head.to_string(),
        None => uri.to_string(),
    }
}

/// 取链接的协议名（用于报告被跳过的条目类型）。
fn link_scheme(line: &str) -> String {
    match line.split_once("://") {
        Some((scheme, _)) => scheme.to_ascii_lowercase(),
        None => "unknown".to_string(),
    }
}

/// 解析订阅内容（完整版）：额外返回被跳过的条目。
///
/// 识别两种格式：
///
/// - **Clash / Clash Meta YAML**：以顶层 `proxies:` 段为特征，逐条转换
///   `proxies` 列表；不支持的协议（如 anytls）进入 `skipped`，不会让整份订阅失败。
/// - **链接列表**：明文或整段 base64 编码，每行一条 `vless://` 等链接。
pub fn parse_subscription_detailed(body: &str) -> Result<SubscriptionParse> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(Error::config("subscription is empty"));
    }
    if trimmed.lines().any(|line| line.trim() == "proxies:") {
        return parse_clash_subscription(trimmed);
    }
    let text = if has_node_link_line(trimmed) {
        trimmed.to_string()
    } else {
        match decode_subscription_base64(trimmed) {
            Some(decoded) if has_node_link_line(&decoded) => decoded,
            _ => {
                return Err(Error::config(
                    "subscription does not contain any supported node link",
                ))
            }
        }
    };

    let mut nodes: Vec<NodeConfig> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let node = NodeConfig::parse_uri(line)
            .map_err(|e| e.context(&format!("subscription line {:?}", preview(line))))?;
        // 订阅里重名节点自动加序号后缀，避免整份订阅因个别重名失败
        let mut name = node.name.clone();
        let mut suffix = 2usize;
        while nodes.iter().any(|existing| existing.name == name) {
            name = format!("{} ({suffix})", node.name);
            suffix += 1;
        }
        let mut node = node;
        node.name = name;
        nodes.push(node);
    }
    if nodes.is_empty() {
        return Err(Error::config(
            "subscription does not contain any supported node link",
        ));
    }
    Ok(SubscriptionParse {
        nodes,
        skipped: Vec::new(),
    })
}

/// 宽松解析一段文本里的节点链接。
///
/// 与 `parse_subscription_detailed` 的差别：**单条坏链接只跳过该行**，
/// 不让整份导入失败。被跳过的条目带原因，供界面展示。
///
/// 支持明文链接列表、整段 base64 编码的链接列表、Clash YAML。
pub fn parse_manual_node_links(body: &str) -> SubscriptionParse {
    let mut result = SubscriptionParse {
        nodes: Vec::new(),
        skipped: Vec::new(),
    };
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return result;
    }
    // 混合内容要能同时吃下：顶层 `proxies:` 段按 Clash YAML 解析，
    // 其余行按链接解析（每行还可能是一整段 base64）。
    let (yaml_block, link_lines) = split_clash_block(trimmed);
    if let Some(block) = yaml_block {
        match parse_clash_subscription(&block) {
            Ok(parsed) => {
                for node in parsed.nodes {
                    push_unique_node(&mut result, node);
                }
                result.skipped.extend(parsed.skipped);
            }
            Err(error) => result.skipped.push(SkippedProxy {
                name: String::new(),
                proxy_type: "clash".to_string(),
                reason: error.to_string(),
            }),
        }
    }
    collect_links(&link_lines.join("\n"), &mut result);
    result
}

/// 把文本切成「Clash YAML 段」与「其余行」。
///
/// YAML 段从顶层 `proxies:` 行开始，到下一个顶层键为止；
/// 顶层列表项（`- name: ...`，列 0）仍属于该段。
fn split_clash_block(text: &str) -> (Option<String>, Vec<String>) {
    let mut yaml: Vec<&str> = Vec::new();
    let mut links: Vec<String> = Vec::new();
    let mut in_yaml = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if !in_yaml {
            if trimmed == "proxies:" && !line.starts_with(char::is_whitespace) {
                in_yaml = true;
                yaml.push(line);
                continue;
            }
            links.push(line.to_string());
            continue;
        }
        // 顶层新键（缩进行与 `- ` 开头的列表项除外）→ YAML 段结束。
        if !trimmed.is_empty()
            && !line.starts_with(char::is_whitespace)
            && !trimmed.starts_with("- ")
        {
            in_yaml = false;
            links.push(line.to_string());
            continue;
        }
        yaml.push(line);
    }
    let block = if yaml.is_empty() {
        None
    } else {
        Some(yaml.join("\n"))
    };
    (block, links)
}

/// 收下所有能解析的链接；坏行进 `skipped`。
///
/// 某一整行解析失败时，再试它是不是 base64 编码的链接列表。
fn collect_links(text: &str, result: &mut SubscriptionParse) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match NodeConfig::parse_uri(line) {
            Ok(node) => push_unique_node(result, node),
            Err(error) => match decode_subscription_base64(line) {
                Some(decoded) if has_node_link_line(&decoded) => collect_links(&decoded, result),
                _ => result.skipped.push(SkippedProxy {
                    name: String::new(),
                    proxy_type: link_scheme(line),
                    reason: error.to_string(),
                }),
            },
        }
    }
}

/// 追加节点并处理重名（同名自动加序号后缀）。
fn push_unique_node(result: &mut SubscriptionParse, node: NodeConfig) {
    let base = node.name.clone();
    let mut name = base.clone();
    let mut suffix = 2usize;
    while result.nodes.iter().any(|existing| existing.name == name) {
        name = format!("{base} ({suffix})");
        suffix += 1;
    }
    let mut node = node;
    node.name = name;
    result.nodes.push(node);
}

fn decode_subscription_base64(text: &str) -> Option<String> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let engines: [&base64::engine::general_purpose::GeneralPurpose; 4] = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

/// 解析 Clash / Clash Meta YAML 订阅。
///
/// `proxies:` 下每个条目独立转换：协议不支持或字段缺失的条目记入 `skipped`
/// （带明确原因），不影响其余节点；全部不可用时才整体报错。
fn parse_clash_subscription(body: &str) -> Result<SubscriptionParse> {
    let mut result = SubscriptionParse {
        nodes: Vec::new(),
        skipped: Vec::new(),
    };
    for entry in crate::yaml::parse_proxies(body) {
        let name = get_field(&entry, "name").unwrap_or_default().to_string();
        let proxy_type = get_field(&entry, "type").unwrap_or_default().to_string();
        match clash_entry_to_node(&entry) {
            Ok(mut node) => {
                // 与链接列表一致：重名节点自动加序号后缀。
                let mut unique = node.name.clone();
                let mut suffix = 2usize;
                while result.nodes.iter().any(|existing| existing.name == unique) {
                    unique = format!("{} ({suffix})", node.name);
                    suffix += 1;
                }
                node.name = unique;
                result.nodes.push(node);
            }
            Err(error) => result.skipped.push(SkippedProxy {
                name,
                proxy_type,
                reason: error.to_string(),
            }),
        }
    }
    if result.nodes.is_empty() {
        let detail = if result.skipped.is_empty() {
            "no proxies found under 'proxies:'".to_string()
        } else {
            format!(
                "all {} proxies are unsupported or malformed, first reason: {}",
                result.skipped.len(),
                result.skipped[0].reason
            )
        };
        return Err(Error::config(format!(
            "clash subscription has no usable nodes: {detail}"
        )));
    }
    Ok(result)
}

/// 把一个 Clash `proxies:` 条目转换成节点。
///
/// 支持的类型：`vless` / `vmess` / `trojan` / `ss`（本内核已实现的协议）；
/// 传输层支持 `tcp` / `ws` / `grpc` / `httpupgrade`；安全层支持 TLS 与 REALITY。
/// 其余类型（anytls / hysteria2 / tuic / wireguard / socks5 / http 等）返回
/// 明确的「不支持」错误，由调用方记入跳过列表。
fn clash_entry_to_node(entry: &[(String, String)]) -> Result<NodeConfig> {
    let proxy_type = get_field(entry, "type").unwrap_or_default().trim().to_ascii_lowercase();
    let name = non_empty_field(entry, "name")
        .ok_or_else(|| Error::config("proxy has no name"))?;
    let server = non_empty_field(entry, "server")
        .ok_or_else(|| Error::config("proxy has no server"))?;
    let port: u16 = get_field(entry, "port")
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(|| Error::config("proxy has no valid port"))?;
    let transport = clash_transport(entry)?;
    let security = clash_security(entry, &server)?;

    let auth = match proxy_type.as_str() {
        "vless" => ProtocolAuth::Vless {
            uuid: crate::protocol::vless::parse_uuid(
                non_empty_field(entry, "uuid")
                    .ok_or_else(|| Error::config("vless proxy has no uuid"))?
                    .as_str(),
            )?,
            flow: non_empty_field(entry, "flow"),
            encryption: None,
        },
        "vmess" => ProtocolAuth::Vmess {
            uuid: crate::protocol::vless::parse_uuid(
                non_empty_field(entry, "uuid")
                    .ok_or_else(|| Error::config("vmess proxy has no uuid"))?
                    .as_str(),
            )?,
            alter_id: get_field(entry, "alterId")
                .or_else(|| get_field(entry, "alter-id"))
                .and_then(|value| value.trim().parse().ok())
                .unwrap_or(0),
            security: non_empty_field(entry, "cipher").unwrap_or_else(|| "auto".to_string()),
        },
        "trojan" => ProtocolAuth::Trojan {
            password: non_empty_field(entry, "password")
                .ok_or_else(|| Error::config("trojan proxy has no password"))?,
        },
        "anytls" => ProtocolAuth::AnyTls {
            password: non_empty_field(entry, "password")
                .ok_or_else(|| Error::config("anytls proxy has no password"))?,
        },
        "ss" => {
            if get_field(entry, "plugin").is_some() {
                return Err(Error::unsupported(
                    "shadowsocks plugins are not supported",
                ));
            }
            ProtocolAuth::Shadowsocks {
                method: non_empty_field(entry, "cipher")
                    .ok_or_else(|| Error::config("ss proxy has no cipher"))?,
                password: non_empty_field(entry, "password")
                    .ok_or_else(|| Error::config("ss proxy has no password"))?,
            }
        }
        "hysteria2" => {
            let password = non_empty_field(entry, "password")
                .ok_or_else(|| Error::config("hysteria2 proxy has no password"))?;
            let allow_insecure = get_field(entry, "skip-cert-verify")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            ProtocolAuth::Hysteria2(crate::node::QuicConfig {
                auth: password,
                obfs: non_empty_field(entry, "obfs"),
                obfs_password: non_empty_field(entry, "obfs-password"),
                up_mbps: non_empty_field(entry, "up").and_then(|v| v.trim_end_matches(" Mbps").trim().parse().ok()),
                down_mbps: non_empty_field(entry, "down").and_then(|v| v.trim_end_matches(" Mbps").trim().parse().ok()),
                congestion_control: None,
                alpn: Vec::new(),
                sni: non_empty_field(entry, "sni").or_else(|| non_empty_field(entry, "servername")),
                allow_insecure,
                ports: non_empty_field(entry, "ports"),
            })
        }
        "tuic" => {
            let uuid = non_empty_field(entry, "uuid")
                .ok_or_else(|| Error::config("tuic proxy has no uuid"))?;
            let password = non_empty_field(entry, "password")
                .ok_or_else(|| Error::config("tuic proxy has no password"))?;
            let allow_insecure = get_field(entry, "skip-cert-verify")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let alpn = non_empty_field(entry, "alpn")
                .map(|v| {
                    v.trim_matches(|c| c == '[' || c == ']')
                        .split(',')
                        .map(|s| s.trim().trim_matches(|c| c == '\'' || c == '"').to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_else(|| vec!["h3".to_string()]);
            ProtocolAuth::Tuic(crate::node::QuicConfig {
                auth: format!("{uuid}:{password}"),
                obfs: None,
                obfs_password: None,
                up_mbps: None,
                down_mbps: None,
                congestion_control: non_empty_field(entry, "congestion-controller"),
                alpn,
                sni: non_empty_field(entry, "sni").or_else(|| non_empty_field(entry, "servername")),
                allow_insecure,
                ports: None,
            })
        }
        "naive" => ProtocolAuth::Naive {
            username: non_empty_field(entry, "username"),
            password: non_empty_field(entry, "password"),
            padding: !matches!(
                non_empty_field(entry, "padding").as_deref(),
                Some("false") | Some("0")
            ),
        },
        other => {
            return Err(Error::unsupported(format!(
                "clash proxy type {other:?} is not supported"
            )))
        }
    };
    let protocol = match &auth {
        ProtocolAuth::Vless { .. } => ProtocolKind::Vless,
        ProtocolAuth::Vmess { .. } => ProtocolKind::Vmess,
        ProtocolAuth::Trojan { .. } => ProtocolKind::Trojan,
        ProtocolAuth::AnyTls { .. } => ProtocolKind::AnyTls,
        ProtocolAuth::Shadowsocks { .. } => ProtocolKind::Shadowsocks,
        ProtocolAuth::Hysteria2(_) => ProtocolKind::Hysteria2,
        ProtocolAuth::Tuic(_) => ProtocolKind::Tuic,
        ProtocolAuth::Naive { .. } => ProtocolKind::Naive,
        _ => return Err(Error::internal("clash proxy auth has no protocol kind")),
    };
    Ok(NodeConfig {
        name,
        server,
        port,
        protocol,
        auth,
        transport,
        security,
        mux: None,
    })
}

/// Clash 条目的传输层：`network` 字段（缺省 `tcp`）加各自的 opts。
fn clash_transport(entry: &[(String, String)]) -> Result<Transport> {
    let network = get_field(entry, "network")
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();
    match network.as_str() {
        "tcp" | "raw" | "" => Ok(Transport::Tcp),
        "ws" | "websocket" => {
            let path = non_empty_field(entry, "ws-opts.path").unwrap_or_else(|| "/".to_string());
            if !path.starts_with('/') {
                return Err(Error::config(format!(
                    "websocket path {path:?} must start with '/'"
                )));
            }
            let host = get_field(entry, "ws-opts.headers.Host")
                .or_else(|| get_field(entry, "ws-opts.headers.host"))
                .filter(|value| !value.is_empty())
                .map(str::to_string);
            Ok(Transport::Ws { path, host })
        }
        "grpc" => Ok(Transport::Grpc {
            service_name: get_field(entry, "grpc-opts.grpc-service-name")
                .unwrap_or_default()
                .to_string(),
            authority: None,
            multi_mode: false,
        }),
        "httpupgrade" | "http-upgrade" => {
            let path = non_empty_field(entry, "httpupgrade-opts.path")
                .unwrap_or_else(|| "/".to_string());
            if !path.starts_with('/') {
                return Err(Error::config(format!(
                    "httpupgrade path {path:?} must start with '/'"
                )));
            }
            let host = non_empty_field(entry, "httpupgrade-opts.host");
            Ok(Transport::HttpUpgrade { path, host })
        }
        other => Err(Error::unsupported(format!(
            "clash network {other:?} is not supported"
        ))),
    }
}

/// Clash 条目的安全层：`reality-opts` 优先，其次 `tls`，都没有就是明文。
///
/// `servername` / `sni` 缺省回落到服务器地址；`skip-cert-verify` 映射为
/// `allow_insecure`；`client-fingerprint` 缺省与链接解析一致（chrome）。
fn clash_security(entry: &[(String, String)], server: &str) -> Result<Security> {
    let fingerprint = crate::node::params::normalize_fingerprint(get_field(entry, "client-fingerprint"))?;
    let sni = get_field(entry, "sni")
        .or_else(|| get_field(entry, "servername"))
        .filter(|value| !value.is_empty())
        .unwrap_or(server)
        .to_string();
    let allow_insecure = truthy(get_field(entry, "skip-cert-verify"));

    if let Some(public_key_text) = non_empty_field(entry, "reality-opts.public-key") {
        let public_key = crate::node::params::decode_public_key(&public_key_text)?;
        let short_id = match non_empty_field(entry, "reality-opts.short-id") {
            Some(text) => crate::node::params::decode_short_id(&text)?,
            None => [0u8; 8],
        };
        return Ok(Security::Reality {
            sni,
            public_key,
            short_id,
            fingerprint,
        });
    }
    if truthy(get_field(entry, "tls")) {
        return Ok(Security::Tls {
            sni,
            alpn: Vec::new(),
            allow_insecure,
            fingerprint,
        });
    }
    // ANYTLS 协议本身以 TLS 为前提：即使 Clash 条目没写 tls 字段也按 TLS 处理。
    if get_field(entry, "type") == Some("anytls") {
        return Ok(Security::Tls {
            sni,
            alpn: Vec::new(),
            allow_insecure,
            fingerprint,
        });
    }
    Ok(Security::None)
}

/// 取 Clash 条目里的一个字段值。
fn get_field<'a>(entry: &'a [(String, String)], path: &str) -> Option<&'a str> {
    entry
        .iter()
        .find(|(key, _)| key == path)
        .map(|(_, value)| value.as_str())
}

/// 取 Clash 条目里的一个非空字段值。
fn non_empty_field(entry: &[(String, String)], path: &str) -> Option<String> {
    get_field(entry, path)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// 解析 YAML 布尔标量（`true` / `1` / `yes`）。
fn truthy(value: Option<&str>) -> bool {
    value.map(|value| {
        matches!(value.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")
    })
    .unwrap_or(false)
}

impl fmt::Display for NodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}:{})", self.name, self.server, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mux::MuxConfig;
    use crate::protocol::vless::FLOW_VISION;

    fn sample_pbk() -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x11u8; 32])
    }

    #[test]
    fn parses_tcp_tls_link() {
        let uri = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?encryption=none&security=tls&sni=cdn.example.com&type=tcp#%E9%A6%99%E6%B8%AF-01";
        let node = NodeConfig::parse_uri(uri).unwrap();
        assert_eq!(node.name, "香港-01");
        assert_eq!(node.server, "example.com");
        assert_eq!(node.port, 443);
        assert_eq!(node.flow(), None);
        assert_eq!(node.transport, Transport::Tcp);
        assert_eq!(
            node.security,
            Security::Tls {
                sni: "cdn.example.com".to_string(),
                alpn: Vec::new(),
                allow_insecure: false,
                fingerprint: "chrome".to_string(),
            }
        );
        // 往返保持一致
        let reparsed = NodeConfig::parse_uri(&node.to_uri()).unwrap();
        assert_eq!(reparsed, node);
    }

    #[test]
    fn parses_reality_vision_link_with_ipv6() {
        let pbk = sample_pbk();
        let uri = format!(
            "vless://0102030405060708090a0b0c0d0e0f10@[2001:db8::1]:8443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.apple.com&fp=chrome&pbk={pbk}&sid=ab12&type=tcp&headerType=none#reality"
        );
        let node = NodeConfig::parse_uri(&uri).unwrap();
        assert_eq!(node.server, "2001:db8::1");
        assert_eq!(node.port, 8443);
        assert!(node.is_vision());
        assert_eq!(
            node.security,
            Security::Reality {
                sni: "www.apple.com".to_string(),
                public_key: [0x11u8; 32],
                short_id: [0xab, 0x12, 0, 0, 0, 0, 0, 0],
                fingerprint: "chrome".to_string(),
            }
        );
        let reparsed = NodeConfig::parse_uri(&node.to_uri()).unwrap();
        assert_eq!(reparsed, node);
        // 短 id 的零填充不应写回成尾随零
        assert!(node.to_uri().contains("&sid=ab12&"));
    }

    #[test]
    fn parses_vision_udp443_alias_and_common_provider_params() {
        let pbk = sample_pbk();
        // 典型机场链接：额外参数 spx/pqv/mode/packetEncoding 忽略，udp443 别名归一化为 Vision
        let uri = format!(
            "vless://01020304-0506-0708-090a-0b0c0d0e0f10@node.example.com:443?encryption=none&flow=xtls-rprx-vision-udp443&security=reality&sni=www.microsoft.com&fp=chrome&pbk={pbk}&sid=9f&spx=%2F&pqv=test&type=tcp&headerType=none&packetEncoding=xudp#%F0%9F%87%AD%F0%9F%87%B0%20HK-01"
        );
        let node = NodeConfig::parse_uri(&uri).unwrap();
        assert_eq!(node.name, "🇭🇰 HK-01");
        assert_eq!(node.flow(), Some(FLOW_VISION));
        assert!(node.is_vision());
        assert_eq!(node.transport, Transport::Tcp);
        assert!(node.to_uri().contains("flow=xtls-rprx-vision"));
        assert!(!node.to_uri().contains("udp443"));

        // 常见 TLS 链接：sni / alpn / fp / allowInsecure / headerType=none
        let tls_uri = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?encryption=none&security=tls&sni=cdn.example.com&alpn=h2%2Chttp%2F1.1&fp=chrome&allowInsecure=1&type=tcp&headerType=none#tls";
        let tls = NodeConfig::parse_uri(tls_uri).unwrap();
        assert_eq!(
            tls.security,
            Security::Tls {
                sni: "cdn.example.com".to_string(),
                alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                allow_insecure: true,
                fingerprint: "chrome".to_string(),
            }
        );
    }

    #[test]
    fn parses_httpupgrade_link_and_defaults_path() {
        let uri = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=tls&type=httpupgrade&path=%2Fup%3Fed%3D2048&host=cdn.example.com#hu";
        let node = NodeConfig::parse_uri(uri).unwrap();
        assert_eq!(
            node.transport,
            Transport::HttpUpgrade {
                path: "/up?ed=2048".to_string(),
                host: Some("cdn.example.com".to_string()),
            }
        );
        let reparsed = NodeConfig::parse_uri(&node.to_uri()).unwrap();
        assert_eq!(reparsed, node);
        assert!(node.to_uri().contains("type=httpupgrade"));

        let minimal = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=tls&type=httpupgrade&host=cdn.example.com#hu2";
        let node = NodeConfig::parse_uri(minimal).unwrap();
        assert_eq!(
            node.transport,
            Transport::HttpUpgrade {
                path: "/".to_string(),
                host: Some("cdn.example.com".to_string()),
            }
        );
        assert!(NodeConfig::parse_uri("vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=tls&type=httpupgrade&path=up#hu3")
        .is_err());
    }

    #[test]
    fn parses_ws_tls_link_with_encoded_path() {
        let uri = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=tls&type=ws&path=%2Fchat%3Fed%3D2048&host=ws.example.com&alpn=http%2F1.1#ws";
        let node = NodeConfig::parse_uri(uri).unwrap();
        assert_eq!(
            node.transport,
            Transport::Ws {
                path: "/chat?ed=2048".to_string(),
                host: Some("ws.example.com".to_string()),
            }
        );
        assert_eq!(
            node.security,
            Security::Tls {
                sni: "example.com".to_string(),
                alpn: vec!["http/1.1".to_string()],
                allow_insecure: false,
                fingerprint: "chrome".to_string(),
            }
        );
        let reparsed = NodeConfig::parse_uri(&node.to_uri()).unwrap();
        assert_eq!(reparsed, node);
    }

    #[test]
    fn rejects_unsupported_or_malformed_links() {
        let base = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?";
        // 不支持的传输/安全层/流控
        assert!(matches!(
            NodeConfig::parse_uri(&format!("{base}type=kcp#a")),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            NodeConfig::parse_uri(&format!("{base}security=xtls#a")),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            NodeConfig::parse_uri(&format!("{base}flow=xtls-rprx-direct#a")),
            Err(Error::Unsupported(_))
        ));
        // Vision 必须跑在 TCP + TLS/REALITY 上
        assert!(matches!(
            NodeConfig::parse_uri(&format!("{base}flow=xtls-rprx-vision#a")),
            Err(Error::Config(_))
        ));
        assert!(matches!(
            NodeConfig::parse_uri(&format!("{base}type=ws&flow=xtls-rprx-vision&security=tls#a")),
            Err(Error::Config(_))
        ));
        // 缺 pbk / 非法 pbk / 非法 sid
        assert!(NodeConfig::parse_uri(&format!("{base}security=reality&sni=a.com#a")).is_err());
        assert!(NodeConfig::parse_uri(&format!(
            "{base}security=reality&sni=a.com&pbk=AAAA#a"
        ))
        .is_err());
        assert!(NodeConfig::parse_uri(&format!(
            "{base}security=reality&sni=a.com&pbk={}&sid=zz#a",
            sample_pbk()
        ))
        .is_err());
        // 语法错误
        assert!(NodeConfig::parse_uri("vmess://abc").is_err());
        assert!(NodeConfig::parse_uri("vless://@example.com:443").is_err());
        assert!(NodeConfig::parse_uri("vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com#a").is_err());
        assert!(NodeConfig::parse_uri("vless://01020304-0506-0708-090a-0b0c0d0e0f10@[::1:443#a").is_err());
    }

    #[test]
    fn parses_grpc_xhttp_and_mux_parameters() {
        let base = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=tls";

        let grpc = NodeConfig::parse_uri(&format!(
            "{base}&type=grpc&serviceName=GunService&authority=grpc.example.com#g"
        ))
        .unwrap();
        assert_eq!(
            grpc.transport,
            Transport::Grpc {
                service_name: "GunService".to_string(),
                authority: Some("grpc.example.com".to_string()),
                multi_mode: false,
            }
        );
        assert_eq!(grpc.to_uri(), grpc.to_uri());
        let reparsed = NodeConfig::parse_uri(&grpc.to_uri()).unwrap();
        assert_eq!(reparsed, grpc);

        let xhttp = NodeConfig::parse_uri(&format!(
            "{base}&type=xhttp&path=%2Fdownload&host=x.example.com#x"
        ))
        .unwrap();
        assert_eq!(
            xhttp.transport,
            Transport::XHttp {
                path: "/download".to_string(),
                host: Some("x.example.com".to_string()),
            }
        );
        let reparsed = NodeConfig::parse_uri(&xhttp.to_uri()).unwrap();
        assert_eq!(reparsed, xhttp);

        // xhttp 目前只支持 stream-one 模式
        assert!(matches!(
            NodeConfig::parse_uri(&format!("{base}&type=xhttp&mode=packet-up#x")),
            Err(Error::Unsupported(_))
        ));

        let muxed = NodeConfig::parse_uri(&format!("{base}&type=tcp&mux=1&muxConcurrency=32#m"))
            .unwrap();
        assert_eq!(
            muxed.mux,
            Some(MuxConfig {
                concurrency: 32,
                max_conns: MuxConfig::default().max_conns,
                max_reuse: 0,
            })
        );
        let reparsed = NodeConfig::parse_uri(&muxed.to_uri()).unwrap();
        assert_eq!(reparsed, muxed);

        // Vision 不能与 mux 组合
        assert!(matches!(
            NodeConfig::parse_uri(&format!(
                "{base}&type=tcp&mux=1&flow=xtls-rprx-vision#m"
            )),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn bypass_entries_normalize() {
        assert_eq!(normalize_bypass("Example.COM").unwrap(), "example.com");
        assert_eq!(normalize_bypass("domain:www.Example.com").unwrap(), "example.com");
        assert_eq!(normalize_bypass(".example.com").unwrap(), "example.com");
        assert_eq!(normalize_bypass("ip:192.168.0.0/16").unwrap(), "ip:192.168.0.0/16");
        // 单机 IP：各种写法都归一成 /32（IPv6 是 /128）。
        assert_eq!(
            normalize_bypass("45.197.12.253").unwrap(),
            "ip:45.197.12.253/32"
        );
        assert_eq!(
            normalize_bypass("ip:45.197.12.253").unwrap(),
            "ip:45.197.12.253/32"
        );
        // 裸网段（不带 ip: 前缀）此前被当域名接受 → 永远匹配不上。
        assert_eq!(
            normalize_bypass("45.197.12.253/32").unwrap(),
            "ip:45.197.12.253/32"
        );
        assert_eq!(
            normalize_bypass("10.0.0.0/8").unwrap(),
            "ip:10.0.0.0/8"
        );
        assert_eq!(
            normalize_bypass("ip:2606:4700::1111").unwrap(),
            "ip:2606:4700::1111/128"
        );
        // 非法的网段要明确报错，不能悄悄当成域名。
        assert!(normalize_bypass("999.1.1.1/32").is_err());
        assert!(normalize_bypass("45.197.12.253/40").is_err());
        assert!(normalize_bypass("").is_err());
        assert!(normalize_bypass("two words").is_err());
        assert!(normalize_bypass("localhost").is_err());
        assert!(normalize_bypass("ip:999.1.1.1/8").is_err());
    }

    /// 全字段往返：任何一个字段在 to_text() 里漏写，这个测试就会红。
    /// 例外名单（bypass）必须在内核路由里生效，且优先级高于同名用户规则。
    #[test]
    fn ai_rules_directive_toggles_builtin_rules() {
        // 默认关闭：默认规则库始终可见（规则页要展示），但默认不参与路由。
        let config = Config::default();
        assert!(!config.ai_rules);
        assert!(!config.builtin_ai_rules().is_empty());
        assert!(!config.builtin_ai_rules_active());
        assert!(config
            .effective_rules()
            .iter()
            .all(|rule| rule.node.is_none()));
        // 默认关闭时不写 `ai_rules on`（但内置规则列表会以 `ai_rule` 行落盘）。
        assert!(!Config::default().to_text().contains("ai_rules on"));
        assert!(Config::default().to_text().contains("ai_rule "));

        // `ai_rules on` 开启：配置文件往返后仍开启，生效规则里带上内置规则。
        let parsed = Config::parse("ai_rules on\n").unwrap();
        assert!(parsed.ai_rules);
        assert!(parsed.builtin_ai_rules_active());
        let rules = parsed.effective_rules();
        let builtin = crate::router::default_ai_rules();
        assert!(rules.len() >= builtin.len());
        assert_eq!(&rules[rules.len() - builtin.len()..], &builtin[..]);
        assert!(parsed.to_text().contains("ai_rules on"));

        // 显式 off 也能解析（并与默认一致）。
        let off = Config::parse("ai_rules off\n").unwrap();
        assert!(!off.ai_rules);
        assert!(off
            .effective_rules()
            .iter()
            .all(|rule| rule.node.is_none()));

        // 直连 / 全局模式不追加内置规则（这两种模式本来就不做分流）。
        let direct = Config {
            ai_rules: true,
            mode: ProxyMode::Direct,
            ..Config::default()
        };
        assert!(direct.effective_rules().is_empty());
        let global = Config {
            ai_rules: true,
            mode: ProxyMode::Global,
            ..Config::default()
        };
        assert!(global.effective_rules().is_empty());
    }

    /// 内置 AI 规则可逐条改 / 删：`ai_rule` 行是唯一来源，全删后写 `ai_rule off`。
    #[test]
    fn ai_rule_entries_round_trip_and_can_be_emptied() {
        // 默认 63 条 → 改一条 + 删一条 → 落盘再解析应一致。
        let mut config = Config {
            ai_rules: true,
            ..Config::default()
        };
        config.ai_rule_entries.retain(|rule| {
            rule.matcher != crate::router::Matcher::DomainSuffix("claude.ai".to_string())
        });
        config.ai_rule_entries.push(
            Rule::parse("domain:claude.ai proxy node:我的节点").unwrap(),
        );
        let text = config.to_text();
        let parsed = Config::parse(&text).unwrap();
        assert_eq!(parsed.ai_rule_entries, config.ai_rule_entries);
        assert!(parsed.ai_rules);
        // 生效规则里用的是改后的那条（不再是默认的 node:auto）。
        assert!(parsed.effective_rules().iter().any(|rule| {
            rule.matcher == crate::router::Matcher::DomainSuffix("claude.ai".to_string())
                && rule.node == Some(crate::router::NodeSelector::Fixed("我的节点".to_string()))
        }));

        // 全部删掉：写 `ai_rule off`，解析回来是空列表（不再补默认 63 条）。
        let mut empty = Config::default();
        empty.ai_rule_entries.clear();
        let text = empty.to_text();
        assert!(text.contains("ai_rule off"));
        let parsed = Config::parse(&text).unwrap();
        assert!(parsed.ai_rule_entries.is_empty());
        assert!(parsed.builtin_ai_rules().is_empty());
        // 空列表 + ai_rules on：生效规则里没有任何内置规则（用户规则除外）。
        let mut enabled = Config {
            ai_rules: true,
            ..Config::default()
        };
        enabled.ai_rule_entries.clear();
        assert!(enabled
            .effective_rules()
            .iter()
            .all(|rule| rule.node.is_none()));

        // 旧配置（既没有 ai_rules 也没有 ai_rule）：按默认 63 条补齐。
        let legacy = Config::parse("listen 127.0.0.1:10808\n").unwrap();
        assert_eq!(legacy.ai_rule_entries.len(), crate::router::default_ai_rules().len());
    }

    /// 用户规则优先于内置 AI 规则：同名域名用户写的规则先命中。
    #[test]
    fn user_rules_override_the_builtin_ai_rules() {
        let config = Config {
            mode: ProxyMode::Rules,
            ai_rules: true,
            rules: vec![Rule::parse("domain:claude.ai proxy node:我的节点").unwrap()],
            ..Config::default()
        };
        let router = crate::router::Router::new(
            config.effective_rules(),
            config.effective_default_action(),
        );
        let decision = router.route_decision(&crate::router::Target {
            host: Some("claude.ai"),
            ip: None,
            port: 443,
            process: None,
        });
        assert_eq!(
            decision.node,
            Some(crate::router::NodeSelector::Fixed("我的节点".to_string()))
        );
        // 没被用户规则覆盖的其它 AI 域名仍命中内置规则（node:auto）。
        let decision = router.route_decision(&crate::router::Target {
            host: Some("gemini.google.com"),
            ip: None,
            port: 443,
            process: None,
        });
        assert_eq!(decision.node, Some(crate::router::NodeSelector::Auto));
    }

    #[test]
    fn bypass_entries_become_direct_rules_with_top_priority() {
        let config = Config {
            rules: vec![Rule::parse("domain:example.com proxy").unwrap()],
            bypass: vec!["example.com".to_string(), "ip:10.0.0.0/8".to_string()],
            default_action: Action::Proxy,
            ..Config::default()
        };
        let effective = config.effective_rules();
        // 例外两条排在最前，用户规则在后（内置 AI 规则默认关闭，不参与）。
        assert_eq!(effective.len(), 3);
        assert_eq!(effective[0].action, Action::Direct);
        assert_eq!(effective[1].action, Action::Direct);
        assert_eq!(effective[2].action, Action::Proxy);

        let router = crate::router::Router::new(effective, Action::Proxy);
        // 例外域名直连（即便存在同名的 proxy 规则）。
        let exact = crate::router::Target {
            host: Some("example.com"),
            ip: None,
            port: 443,
            process: None,
        };
        assert_eq!(router.route(&exact), Action::Direct);
        // 子域名按后缀匹配同样直连。
        let sub = crate::router::Target {
            host: Some("a.example.com"),
            ip: None,
            port: 443,
            process: None,
        };
        assert_eq!(router.route(&sub), Action::Direct);
        // 例外网段直连。
        let in_net = crate::router::Target {
            host: None,
            ip: Some("10.1.2.3".parse().unwrap()),
            port: 443,
            process: None,
        };
        assert_eq!(router.route(&in_net), Action::Direct);
        // 不在例外里的照常走默认动作。
        let other = crate::router::Target {
            host: Some("other.com"),
            ip: None,
            port: 443,
            process: None,
        };
        assert_eq!(router.route(&other), Action::Proxy);
    }

    #[test]
    fn every_config_field_survives_a_save_and_reload() {
        let node = NodeConfig::parse_uri(&format!(
            "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=reality&sni=a.com&pbk={}&sid=01&type=tcp#n1",
            sample_pbk()
        ))
        .unwrap();
        let config = Config {
            listen: "127.0.0.1:20808".to_string(),
            api: "127.0.0.1:20909".to_string(),
            selected: Some("n1".to_string()),
            subscription: Some("https://example.com/sub?token=abc".to_string()),
            subscriptions: vec!["https://example.com/sub?token=abc".to_string()],
            nodes: vec![node.clone()],
            manual_nodes: vec![node.to_uri()],
            rules: vec![Rule::parse("domain:example.cn direct").unwrap()],
            bypass: vec!["bank.example.cn".to_string(), "ip:192.168.0.0/16".to_string()],
            tun_bypass: vec!["10.0.0.0/8".to_string(), "203.0.113.7/32".to_string()],
            fakeip: true,
            default_action: Action::Direct,
            mode: ProxyMode::Geo,
            api_token: Some("tok-123".to_string()),
            db_enabled: true,
            db_path: Some("custom.db".to_string()),
            history_days: 30,
            log_retention_minutes: 25,
            max_db_mb: 32,
            strategy: Strategy::Auto,
            probe_target: "example.com:443".to_string(),
            probe_interval: 120,
            probe_timeout: 9,
            sub_interval: 3600,
            tray: true,
            tun: true,
            tun_adapter: "MyTunnel".to_string(),
            dns_servers: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            dns_domestic: vec!["223.5.5.5".to_string(), "114.114.114.114".to_string()],
            dns_proxy: DnsProxy::On,
            geoip_file: Some("C:/geoip/china.txt".to_string()),
            ipv6: true,
            egress_family: AddressForm::IPv6,
            node_egress: BTreeMap::from([("n1".to_string(), AddressForm::IPv6)]),
            ai_rules: true,
            ai_rule_entries: vec![Rule::parse("domain:claude.ai proxy node:auto").unwrap()],
            pool_enabled: true,
            pool_url: Some("https://pool.example.com".to_string()),
            pool_token: Some("pool-token".to_string()),
            pool_name: Some("my-box".to_string()),
            pool_agent_id: Some("agent-1".to_string()),
        };

        let text = config.to_text();
        let parsed = Config::parse(&text).expect("reparse");

        assert_eq!(parsed.listen, config.listen, "listen");
        assert_eq!(parsed.api, config.api, "api");
        assert_eq!(parsed.selected, config.selected, "selected");
        assert_eq!(parsed.subscription, config.subscription, "subscription");
        assert_eq!(parsed.subscriptions, config.subscriptions, "subscriptions");
        assert_eq!(parsed.nodes, config.nodes, "nodes");
        assert_eq!(parsed.rules, config.rules, "rules");
        assert_eq!(parsed.bypass, config.bypass, "bypass");
        assert_eq!(parsed.tun_bypass, config.tun_bypass, "tun_bypass");
        assert_eq!(parsed.fakeip, config.fakeip, "fakeip");
        assert_eq!(parsed.default_action, config.default_action, "default_action");
        assert_eq!(parsed.mode, config.mode, "mode");
        assert_eq!(parsed.api_token, config.api_token, "api_token");
        assert_eq!(parsed.db_enabled, config.db_enabled, "db_enabled");
        assert_eq!(parsed.db_path, config.db_path, "db_path");
        assert_eq!(parsed.history_days, config.history_days, "history_days");
        assert_eq!(
            parsed.log_retention_minutes, config.log_retention_minutes,
            "log_retention_minutes"
        );
        assert_eq!(parsed.max_db_mb, config.max_db_mb, "max_db_mb");
        assert_eq!(parsed.strategy, config.strategy, "strategy");
        assert_eq!(parsed.probe_target, config.probe_target, "probe_target");
        assert_eq!(parsed.probe_interval, config.probe_interval, "probe_interval");
        assert_eq!(parsed.probe_timeout, config.probe_timeout, "probe_timeout");
        assert_eq!(parsed.sub_interval, config.sub_interval, "sub_interval");
        assert_eq!(parsed.tray, config.tray, "tray");
        assert_eq!(parsed.tun, config.tun, "tun");
        assert_eq!(parsed.tun_adapter, config.tun_adapter, "tun_adapter");
        assert_eq!(parsed.dns_servers, config.dns_servers, "dns_servers");
        assert_eq!(parsed.dns_domestic, config.dns_domestic, "dns_domestic");
        assert_eq!(parsed.dns_proxy, config.dns_proxy, "dns_proxy");
        assert_eq!(parsed.geoip_file, config.geoip_file, "geoip_file");
        assert_eq!(parsed.ipv6, config.ipv6, "ipv6");
        assert_eq!(parsed.egress_family, config.egress_family, "egress_family");
        assert_eq!(parsed.node_egress, config.node_egress, "node_egress");
        assert_eq!(parsed.ai_rules, config.ai_rules, "ai_rules");
        assert_eq!(
            parsed.ai_rule_entries, config.ai_rule_entries,
            "ai_rule_entries"
        );
        assert_eq!(parsed.pool_enabled, config.pool_enabled, "pool_enabled");
        assert_eq!(parsed.pool_url, config.pool_url, "pool_url");
        assert_eq!(parsed.pool_token, config.pool_token, "pool_token");
        assert_eq!(parsed.pool_name, config.pool_name, "pool_name");
        assert_eq!(parsed.pool_agent_id, config.pool_agent_id, "pool_agent_id");
    }

    /// 按节点的出站地址族覆盖：解析、往返、优先级。
    #[test]
    fn node_egress_overrides_are_parsed_and_round_trip() {
        let text = "node_egress ipv6 香港 01\nnode_egress ipv4 hk-02\n";
        let config = Config::parse(text).unwrap();
        assert_eq!(config.node_egress.get("香港 01"), Some(&AddressForm::IPv6));
        assert_eq!(config.node_egress.get("hk-02"), Some(&AddressForm::IPv4));
        // 没有覆盖的节点跟随全局设置。
        assert_eq!(config.node_egress_family("other"), AddressForm::Auto);
        assert_eq!(
            config.effective_egress_family("other"),
            config.egress_family
        );
        // 覆盖优先于全局。
        assert_eq!(
            config.effective_egress_family("香港 01"),
            AddressForm::IPv6
        );
        // 写回配置文件后仍能解析出来。
        let reparsed = Config::parse(&config.to_text()).unwrap();
        assert_eq!(reparsed.node_egress, config.node_egress);
    }

    /// `auto` 表示取消该节点的覆盖（跟随全局设置）。
    #[test]
    fn node_egress_auto_clears_the_override() {
        let config = Config::parse("node_egress ipv6 hk-01\nnode_egress auto hk-01\n").unwrap();
        assert!(config.node_egress.is_empty());
    }

    /// 缺节点名、族名非法都要报错（不静默忽略）。
    #[test]
    fn node_egress_rejects_bad_input() {
        assert!(Config::parse("node_egress ipv6\n").is_err());
        assert!(Config::parse("node_egress ipv6   \n").is_err());
        assert!(Config::parse("node_egress nope hk-01\n").is_err());
    }

    /// 节点被删掉后，对应的覆盖项一并清掉（不写回配置文件）。
    #[test]
    fn prune_node_egress_drops_overrides_of_missing_nodes() {
        let mut config = Config::parse(
            "node vless://11111111-1111-1111-1111-111111111111@example.com:443?encryption=none&security=none#hk-01\n\
             node_egress ipv6 hk-01\n\
             node_egress ipv6 gone-01\n",
        )
        .unwrap();
        assert_eq!(config.node_egress.len(), 2);
        config.prune_node_egress();
        assert_eq!(config.node_egress.len(), 1);
        assert!(config.node_egress.contains_key("hk-01"));
    }

    /// `db off` 语义上就是「不要数据库」，此时自定义路径不再有意义（会一并丢弃）。
    #[test]
    fn db_off_disables_the_database() {
        let mut config = Config {
            db_enabled: true,
            db_path: Some("custom.db".to_string()),
            ..Config::default()
        };
        assert!(config.to_text().contains("db custom.db"));
        config.db_enabled = false;
        let text = config.to_text();
        assert!(text.contains("db off"));
        let parsed = Config::parse(&text).unwrap();
        assert!(!parsed.db_enabled);
        assert!(parsed.db_path.is_none());
    }

    #[test]
    fn geo_mode_routes_wechat_domains_direct_by_name() {
        // 内核路由按域名判定：微信的域名必须直连（它的 IP 不在国内表里）。
        let config = Config {
            mode: ProxyMode::Geo,
            ..Config::default()
        };
        let router = crate::router::Router::new(
            config.effective_rules(),
            config.effective_default_action(),
        );
        for host in [
            "szminorshort.weixin.qq.com",
            "long.weixin.qq.com",
            "res.wx.qq.com",
            "news.qq.com",
            "www.taobao.com",
        ] {
            let action = router.route(&crate::router::Target {
                host: Some(host),
                ip: None,
                port: 443,
                process: None,
            });
            assert_eq!(action, Action::Direct, "{host} should go direct");
        }
        // 境外域名仍然走代理。
        let action = router.route(&crate::router::Target {
            host: Some("www.google.com"),
            ip: None,
            port: 443,
            process: None,
        });
        assert_eq!(action, Action::Proxy);
    }

    #[test]
    fn geo_mode_routes_china_domains_direct() {
        let config = Config {
            mode: ProxyMode::Geo,
            ..Config::default()
        };
        let rules = config.effective_rules();
        // 国内域名库以单条 `geosite:cn` 规则参与直连（十万条后缀不必摊成十万条规则）。
        let has_geosite = rules.iter().any(|rule| {
            rule.matcher == crate::router::Matcher::GeoSiteCn && rule.action == Action::Direct
        });
        assert!(has_geosite, "geo mode should include geosite:cn direct rule");
        // 域名库生效：国内域名直连、境外域名走默认代理。
        let router = crate::router::Router::new(rules, config.effective_default_action());
        let route = |host: &str| {
            router.route(&crate::router::Target {
                host: Some(host),
                ip: None,
                port: 443,
                process: None,
            })
        };
        assert_eq!(route("szminorshort.weixin.qq.com"), Action::Direct);
        assert_eq!(route("www.taobao.com"), Action::Direct);
        assert_eq!(route("www.google.com"), Action::Proxy);
        // geo 模式的默认动作仍是代理（境外流量走代理）。
        assert_eq!(config.effective_default_action(), Action::Proxy);
    }

    #[test]
    fn config_round_trips_through_text() {
        let mut config = Config {
            listen: "127.0.0.1:20808".to_string(),
            api: "127.0.0.1:20909".to_string(),
            subscription: Some("https://example.com/sub?token=abc".to_string()),
            default_action: Action::Direct,
            ..Config::default()
        };
        let node = NodeConfig::parse_uri(&format!(
            "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=reality&sni=a.com&pbk={}&sid=01&flow=xtls-rprx-vision&type=tcp#node%201",
            sample_pbk()
        ))
        .unwrap();
        config.nodes.push(node.clone());
        config.selected = Some(node.name.clone());
        config.rules.push(Rule::parse("domain:cn direct").unwrap());
        config.rules.push(Rule::parse("ip:10.0.0.0/8 direct").unwrap());
        config.bypass.push("bank.example.cn".to_string());
        config.bypass.push("ip:192.168.0.0/16".to_string());
        config.tun_bypass.push("192.168.10.0/24".to_string());
        config.tun_bypass.push("10.0.0.5".to_string());

        let text = config.to_text();
        let parsed = Config::parse(&text).unwrap();
        assert_eq!(parsed.listen, config.listen);
        assert_eq!(parsed.api, config.api);
        assert_eq!(parsed.subscription, config.subscription);
        assert_eq!(parsed.selected, config.selected);
        assert_eq!(parsed.default_action, config.default_action);
        assert_eq!(parsed.nodes, config.nodes);
        assert_eq!(parsed.rules, config.rules);
        assert_eq!(parsed.bypass, config.bypass);
        assert_eq!(parsed.tun_bypass, config.tun_bypass);
    }

    #[test]
    fn tun_bypass_entries_parse_and_validate() {
        let parsed = Config::parse(
            "tun_bypass 192.168.10.0/24\ntun_bypass 10.0.0.5\ntun_bypass fd00::/64\n",
        )
        .unwrap();
        assert_eq!(parsed.tun_bypass.len(), 3);
        assert_eq!(parsed.tun_bypass[0], "192.168.10.0/24");
        assert_eq!(parsed.tun_bypass[1], "10.0.0.5");
        assert_eq!(parsed.tun_bypass[2], "fd00::/64");

        // 重复条目只保留一份。
        let duplicated = Config::parse("tun_bypass 192.168.10.0/24\ntun_bypass 192.168.10.0/24\n")
            .unwrap();
        assert_eq!(duplicated.tun_bypass.len(), 1);

        // 非法地址 / 非法前缀一律拒绝，并带上行号上下文。
        let error = Config::parse("tun_bypass not-an-ip\n").unwrap_err();
        assert!(error.to_string().contains("not a valid IP address"));
        let error = Config::parse("tun_bypass 10.0.0.0/40\n").unwrap_err();
        assert!(error.to_string().contains("exceeds 32"));
    }

    #[test]
    fn proxy_mode_changes_the_effective_routing() {
        let mut config = Config {
            rules: vec![Rule::parse("domain:example.com proxy").unwrap()],
            bypass: vec!["bank.example.cn".to_string()],
            default_action: Action::Direct,
            ..Config::default()
        };

        // 规则分流：例外 + 用户规则（内置 AI 规则默认关闭，不参与），默认动作照旧。
        config.mode = ProxyMode::Rules;
        let rules = config.effective_rules();
        assert_eq!(rules.len(), 2);
        assert_eq!(config.effective_default_action(), Action::Direct);
        assert_eq!(config.mode_rules().len(), 1);

        // 直连：不分流、默认直连。
        config.mode = ProxyMode::Direct;
        assert!(config.effective_rules().is_empty());
        assert_eq!(config.effective_default_action(), Action::Direct);

        // 全局：不分流、默认走代理。
        config.mode = ProxyMode::Global;
        assert!(config.effective_rules().is_empty());
        assert_eq!(config.effective_default_action(), Action::Proxy);
        assert!(config.mode_rules().is_empty());

        // 非国内：例外 + 国内域名库直连（geosite:cn）+ geoip:cn 直连，默认走代理。
        config.mode = ProxyMode::Geo;
        let rules = config.effective_rules();
        // 例外 1 条 + geosite:cn 1 条 + geoip:cn 1 条。
        assert_eq!(rules.len(), 3);
        assert!(matches!(
            rules[1].matcher,
            crate::router::Matcher::GeoSiteCn
        ));
        // 第 3 条（下标 2）是 geoip:cn；前 3 条全部直连。
        assert!(matches!(
            rules[2].matcher,
            crate::router::Matcher::GeoCn
        ));
        assert!(rules[..3]
            .iter()
            .all(|rule| rule.action == Action::Direct));
        // 域名库生效：国内域名直连、国外域名走默认代理。
        let router = crate::router::Router::new(rules.clone(), config.effective_default_action());
        assert_eq!(
            router.route(&crate::router::Target {
                host: Some("szminorshort.weixin.qq.com"),
                ip: None,
                port: 443,
                process: None,
            }),
            Action::Direct
        );
        assert_eq!(
            router.route(&crate::router::Target {
                host: Some("www.google.com"),
                ip: None,
                port: 443,
                process: None,
            }),
            Action::Proxy
        );
        assert_eq!(config.effective_default_action(), Action::Proxy);

        // 配置文件往返：非默认模式要写进文件。
        config.mode = ProxyMode::Geo;
        let text = config.to_text();
        assert!(text.contains("mode geo"));
        assert_eq!(Config::parse(&text).unwrap().mode, ProxyMode::Geo);

        // 非法取值一律拒绝。
        assert!(ProxyMode::parse("nonsense").is_err());
        assert_eq!(ProxyMode::parse("off").unwrap(), ProxyMode::Direct);
        assert_eq!(ProxyMode::parse("all").unwrap(), ProxyMode::Global);
    }

    #[test]
    fn listen_and_api_addresses_are_validated() {
        // 正常写法（含 IPv6 与空主机）都应通过。
        for text in [
            "listen 127.0.0.1:10808\n",
            "listen 0.0.0.0:10808\n",
            "listen :10808\n",
            "listen [::1]:10808\n",
            "api 127.0.0.1:9090\n",
        ] {
            let parsed = Config::parse(text).unwrap();
            parsed.validate().unwrap();
        }

        // 明显写错（缺端口 / 端口不是数字 / 端口越界）一律拒绝。
        let error = Config::parse("listen not-an-address\n").unwrap_err();
        assert!(error.to_string().contains("must be host:port"));
        let error = Config::parse("api 127.0.0.1:not-a-port\n").unwrap_err();
        assert!(error.to_string().contains("invalid port"));
        let error = Config::parse("api 127.0.0.1:70000\n").unwrap_err();
        assert!(error.to_string().contains("invalid port"));
    }

    #[test]
    fn parse_tun_bypass_defaults_to_host_routes() {
        assert_eq!(
            parse_tun_bypass("192.168.1.1").unwrap(),
            ("192.168.1.1".parse::<IpAddr>().unwrap(), 32)
        );
        assert_eq!(
            parse_tun_bypass("fd00::1").unwrap(),
            ("fd00::1".parse::<IpAddr>().unwrap(), 128)
        );
        assert_eq!(
            parse_tun_bypass(" 10.0.0.0/8 ").unwrap(),
            ("10.0.0.0".parse::<IpAddr>().unwrap(), 8)
        );
        assert!(parse_tun_bypass("").is_err());
        assert!(parse_tun_bypass("10.0.0.0/33").is_err());
        assert!(parse_tun_bypass("fd00::/129").is_err());
        assert!(parse_tun_bypass("10.0.0.0/abc").is_err());
    }

    #[test]
    fn config_parses_tun_and_tray_options() {
        let parsed = Config::parse("tun on\ntray on\n").unwrap();
        assert!(parsed.tun);
        assert!(parsed.tray);
        assert_eq!(parsed.tun_adapter, "BOOMRouter");

        // `tun <适配器名>`：启用并指定适配器名称。
        let named = Config::parse("tun MyTunnel\n").unwrap();
        assert!(named.tun);
        assert_eq!(named.tun_adapter, "MyTunnel");

        // 关闭写法。
        let off = Config::parse("tun off\n").unwrap();
        assert!(!off.tun);

        // 往返保持一致。
        let config = Config {
            tun: true,
            tun_adapter: "RoundTrip".to_string(),
            tray: true,
            ..Config::default()
        };
        let reparsed = Config::parse(&config.to_text()).unwrap();
        assert!(reparsed.tun);
        assert!(reparsed.tray);
        assert_eq!(reparsed.tun_adapter, "RoundTrip");
    }

    #[test]
    fn parses_dns_and_ipv6_directives() {
        let parsed = Config::parse("dns 223.5.5.5\ndns 2606:4700::1111\nipv6 on\n").unwrap();
        assert_eq!(
            parsed.dns_servers,
            vec![
                "223.5.5.5".to_string(),
                "2606:4700::1111".to_string()
            ]
        );
        assert!(parsed.ipv6);

        // 非法值拒绝。
        assert!(Config::parse("dns not-an-ip\n").is_err());
        assert!(Config::parse("dns\n").is_err());
        assert!(Config::parse("ipv6 maybe\n").is_err());
        // 重复条目去重。
        let deduped = Config::parse("dns 1.1.1.1\ndns 1.1.1.1\n").unwrap();
        assert_eq!(deduped.dns_servers, vec!["1.1.1.1".to_string()]);

        // 国内 DNS 与「国际 DNS」分开配置，互不混淆。
        let split = Config::parse("dns 8.8.4.4\ndns_domestic 114.114.114.114\n").unwrap();
        assert_eq!(split.dns_servers, vec!["8.8.4.4".to_string()]);
        assert_eq!(split.dns_domestic, vec!["114.114.114.114".to_string()]);
        assert!(Config::parse("dns_domestic not-an-ip\n").is_err());
        assert!(Config::parse("dns_domestic\n").is_err());

        // 往返保持一致。
        let config = Config {
            dns_servers: vec!["1.1.1.1".to_string()],
            ipv6: true,
            ..Config::default()
        };
        let text = config.to_text();
        assert!(text.contains("dns 1.1.1.1\n"));
        assert!(text.contains("ipv6 on\n"));
        let reparsed = Config::parse(&text).unwrap();
        assert!(reparsed.ipv6);
        assert_eq!(reparsed.dns_servers, config.dns_servers);
    }

    #[test]
    fn config_parses_pool_options_and_validates() {
        // 默认关闭，且关闭时不要求 url/token。
        let default = Config::default();
        assert!(!default.pool_enabled);
        assert!(Config::parse("pool off\n").is_ok());
        assert!(Config::parse("pool maybe\n").is_err());

        // 开启但缺少 url / token 应报错。
        assert!(Config::parse("pool on\n").is_err());
        assert!(Config::parse("pool on\npool_url https://pool.example.com\n").is_err());
        assert!(Config::parse("pool on\npool_token abc\n").is_err());
        assert!(Config::parse("pool on\npool_url ftp://pool.example.com\npool_token abc\n").is_err());
        assert!(Config::parse("pool_url https://pool.example.com\npool_token a b\n").is_err());

        // 完整配置可往返。
        let text = "pool on\npool_url https://pool.example.com/\npool_token dev-token\npool_name 客厅主机\npool_agent_id agent-123\n";
        let parsed = Config::parse(text).unwrap();
        assert!(parsed.pool_enabled);
        assert_eq!(parsed.pool_url.as_deref(), Some("https://pool.example.com/"));
        assert_eq!(parsed.pool_token.as_deref(), Some("dev-token"));
        assert_eq!(parsed.pool_name.as_deref(), Some("客厅主机"));
        assert_eq!(parsed.pool_agent_id.as_deref(), Some("agent-123"));
        let reparsed = Config::parse(&parsed.to_text()).unwrap();
        assert!(reparsed.pool_enabled);
        assert_eq!(reparsed.pool_url, parsed.pool_url);
        assert_eq!(reparsed.pool_token, parsed.pool_token);
        assert_eq!(reparsed.pool_name, parsed.pool_name);
        assert_eq!(reparsed.pool_agent_id, parsed.pool_agent_id);
    }

    #[test]
    fn config_reports_bad_lines_and_duplicates() {
        assert!(Config::parse("unknown value").is_err());
        assert!(Config::parse("default bounce").is_err());
        assert!(Config::parse("selected missing").is_err());
        let uri = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=tls#same";
        let text = format!("node {uri}\nnode {uri}\n");
        let error = Config::parse(&text).unwrap_err();
        assert!(error.to_string().contains("duplicate"));
    }

    #[test]
    fn subscription_accepts_plain_and_base64_lists() {
        let line1 = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@a.example.com:443?security=tls#A";
        let line2 = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@b.example.com:443?security=tls#B";
        let plain = format!("# comment\n{line1}\n{line2}\n");
        let nodes = parse_subscription(&plain).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "A");
        assert_eq!(nodes[1].name, "B");

        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{line1}\n{line2}"));
        let nodes = parse_subscription(&encoded).unwrap();
        assert_eq!(nodes.len(), 2);

        // 重名自动加序号
        let duplicated = format!("{line1}\n{line1}");
        let nodes = parse_subscription(&duplicated).unwrap();
        assert_eq!(nodes[0].name, "A");
        assert_eq!(nodes[1].name, "A (2)");

        assert!(parse_subscription("").is_err());
        assert!(parse_subscription("hello world").is_err());
        assert!(parse_subscription("vmess://abc").is_err());
    }

    #[test]
    fn subscription_parses_clash_yaml_with_reality_vless() {
        // 节点结构取自真实订阅（Clash Meta YAML）：TCP + REALITY + Vision。
        let yaml = r#"---
port: 7890
proxies:
- name: 1 官网 tcp.bet
  type: vless
  server: 148.113.144.107
  port: 443
  uuid: 7dc8a919-c1e0-3b6a-bd9f-f72f090c6a91
  udp: true
  network: tcp
  flow: xtls-rprx-vision
  tls: true
  servername: www.apple.com
  client-fingerprint: chrome
  reality-opts:
    public-key: IIFjQVKMxCFlSAdhfdcgZjAAq0mTKAQUCRNTwLcRF0c
    short-id: 3c1acf45ef1c2b
  skip-cert-verify: false
- name: TLS 节点
  type: vless
  server: diz01.bofua.com
  port: 443
  uuid: 7dc8a919-c1e0-3b6a-bd9f-f72f090c6a91
  network: ws
  tls: true
  servername: cdn.example.net
  client-fingerprint: edge
  ws-opts:
    path: /ws
    headers:
      Host: cdn.example.net
"#;
        let parsed = parse_subscription_detailed(yaml).unwrap();
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes.len(), 2);

        let reality = &parsed.nodes[0];
        assert_eq!(reality.name, "1 官网 tcp.bet");
        assert_eq!(reality.server, "148.113.144.107");
        assert_eq!(reality.port, 443);
        assert_eq!(reality.protocol, ProtocolKind::Vless);
        assert!(matches!(
            &reality.security,
            Security::Reality { sni, short_id, .. }
                if sni == "www.apple.com" && hex_short_id(short_id) == "3c1acf45ef1c2b00"
        ));
        let ProtocolAuth::Vless { flow, .. } = &reality.auth else {
            panic!("expected vless auth");
        };
        assert_eq!(flow.as_deref(), Some("xtls-rprx-vision"));
        assert!(matches!(reality.transport, Transport::Tcp));

        let ws = &parsed.nodes[1];
        assert!(matches!(
            &ws.security,
            Security::Tls { sni, fingerprint, .. }
                if sni == "cdn.example.net" && fingerprint == "edge"
        ));
        assert!(matches!(
            &ws.transport,
            Transport::Ws { path, host } if path == "/ws" && host.as_deref() == Some("cdn.example.net")
        ));
    }

    #[test]
    fn subscription_clash_yaml_parses_anytls_and_skips_unsupported_types() {
        let yaml = r#"proxies:
- name: 加拿大
  type: anytls
  server: ca01.accuhearts.com
  port: 8443
  password: 78a05dea32cb7f0d
  sni: edge.akamaiglobalcdn.com
- name: SS 节点
  type: ss
  server: ss.example.com
  port: 8388
  cipher: aes-256-gcm
  password: secret
- name: 坏节点
  type: vless
  server: bad.example.com
  port: 443
"#;
        let parsed = parse_subscription_detailed(yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        // anytls 节点现在可以被解析（此前因协议不支持被跳过）。
        assert_eq!(parsed.nodes[0].name, "加拿大");
        assert_eq!(parsed.nodes[0].protocol, ProtocolKind::AnyTls);
        let ProtocolAuth::AnyTls { password } = &parsed.nodes[0].auth else {
            panic!("expected anytls auth");
        };
        assert_eq!(password, "78a05dea32cb7f0d");
        assert_eq!(parsed.nodes[1].name, "SS 节点");
        let ProtocolAuth::Shadowsocks { method, .. } = &parsed.nodes[1].auth else {
            panic!("expected shadowsocks auth");
        };
        assert_eq!(method, "aes-256-gcm");
        // 仍然只有 vless 缺 uuid 的那个被跳过。
        assert_eq!(parsed.skipped.len(), 1);
        assert_eq!(parsed.skipped[0].name, "坏节点");
        assert!(parsed.skipped[0].reason.contains("uuid"));
    }

    #[test]
    fn subscription_clash_yaml_errors_when_nothing_usable() {
        let yaml = r#"proxies:
- name: 不支持
  type: snell
  server: snell.example.com
  port: 8443
  psk: 78a05dea32cb7f0d
"#;
        let error = parse_subscription(yaml).unwrap_err();
        assert!(error.to_string().contains("no usable nodes"));
        // 没有 proxies 段的 YAML 仍然走链接列表逻辑并报错。
        assert!(parse_subscription("mode: Rule\nrules:\n- MATCH,DIRECT\n").is_err());

        // hysteria2 与 tuic 现在均可正常解析
        let quic_yaml = r#"proxies:
- name: hy2
  type: hysteria2
  server: hy2.example.com
  port: 8443
  password: secret
  ports: 20000-30000
- name: tuic
  type: tuic
  server: tuic.example.com
  port: 443
  uuid: 11111111-2222-3333-4444-555555555555
  password: secret
"#;
        let parsed = parse_subscription(quic_yaml).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].protocol, ProtocolKind::Hysteria2);
        assert_eq!(parsed[1].protocol, ProtocolKind::Tuic);
    }

    #[test]
    fn subscription_clash_yaml_vmess_trojan_and_duplicate_names() {
        let yaml = r#"proxies:
- name: 节点
  type: vmess
  server: vm.example.com
  port: 443
  uuid: 01020304-0506-0708-090a-0b0c0d0e0f10
  alterId: 0
  cipher: auto
  tls: true
  servername: vm.example.com
- name: 节点
  type: trojan
  server: tj.example.com
  port: 443
  password: hunter2
  sni: tj.example.com
"#;
        let parsed = parse_subscription_detailed(yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert_eq!(parsed.nodes[0].name, "节点");
        assert_eq!(parsed.nodes[1].name, "节点 (2)");
        assert_eq!(parsed.nodes[0].protocol, ProtocolKind::Vmess);
        assert_eq!(parsed.nodes[1].protocol, ProtocolKind::Trojan);
        let ProtocolAuth::Vmess { alter_id, security, .. } = &parsed.nodes[0].auth else {
            panic!("expected vmess auth");
        };
        assert_eq!(*alter_id, 0);
        assert_eq!(security, "auto");
    }

    #[test]
    fn manual_node_add_is_idempotent_and_survives_subscription_refresh() {
        let mut config = Config::default();
        let node = config
            .add_manual_node("trojan://secret@a.example.com:443#manual-a")
            .unwrap();
        assert_eq!(node.name, "manual-a");
        assert_eq!(config.manual_nodes.len(), 1);
        assert_eq!(config.nodes.len(), 1);

        // 重复添加同一条链接：不产生第二个节点。
        let again = config
            .add_manual_node("trojan://secret@a.example.com:443#manual-a")
            .unwrap();
        assert_eq!(again.name, "manual-a");
        assert_eq!(config.nodes.len(), 1);
        assert_eq!(config.manual_nodes.len(), 1);

        // 订阅刷新：订阅节点被替换，手动节点必须留下。
        let (count, _skipped) = config
            .replace_nodes_from_subscription_detailed("trojan://secret@sub.example.com:443#sub-node")
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(config.nodes.len(), 2);
        assert!(config.nodes.iter().any(|item| item.name == "manual-a"));
        assert!(config.nodes.iter().any(|item| item.name == "sub-node"));
    }

    #[test]
    fn manual_node_import_accepts_mixed_schemes_and_skips_bad_lines() {
        let mut config = Config::default();
        let body = "trojan://secret@a.example.com:443#manual-a\n\
                    this-is-not-a-link\n\
                    vless://01020304-0506-0708-090a-0b0c0d0e0f10@b.example.com:443?security=none&type=tcp#manual-b\n";
        let (added, skipped) = config.import_manual_nodes(body).unwrap();
        assert_eq!(added, 2);
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].reason.contains("invalid node link"));
        assert_eq!(config.nodes.len(), 2);

        // base64 整段内容同样可导入。
        let encoded = base64::engine::general_purpose::STANDARD
            .encode("trojan://secret@c.example.com:443#manual-c\n");
        let (added, skipped) = config.import_manual_nodes(&encoded).unwrap();
        assert_eq!(added, 1);
        assert!(skipped.is_empty());
        assert_eq!(config.nodes.len(), 3);

        // 重复导入同一批：不产生新节点。
        let (added, _skipped) = config.import_manual_nodes(body).unwrap();
        assert_eq!(added, 0);
        assert_eq!(config.nodes.len(), 3);
    }

    #[test]
    fn manual_node_import_handles_mixed_links_base64_and_clash_yaml() {
        let mut config = Config::default();
        let base64 = base64::engine::general_purpose::STANDARD
            .encode("trojan://secret@c.example.com:443#manual-c\n");
        // 一份粘贴内容里同时有：明文链接、坏链接、base64 行、Clash YAML 段。
        let body = [
            "trojan://secret@a.example.com:443#manual-a".to_string(),
            "not-a-node-link".to_string(),
            base64,
            "proxies:".to_string(),
            "  - name: manual-d".to_string(),
            "    type: trojan".to_string(),
            "    server: d.example.com".to_string(),
            "    port: 443".to_string(),
            "    password: pw".to_string(),
        ]
        .join("\n");
        let (added, skipped) = config.import_manual_nodes(&body).unwrap();
        assert_eq!(added, 3);
        assert_eq!(skipped.len(), 1);
        let names: Vec<&str> = config.nodes.iter().map(|node| node.name.as_str()).collect();
        assert!(names.contains(&"manual-a"));
        assert!(names.contains(&"manual-c"));
        assert!(names.contains(&"manual-d"));
    }

    #[test]
    fn manual_node_config_round_trip_keeps_manual_flag() {
        let mut config = Config::default();
        config
            .add_manual_node("trojan://secret@a.example.com:443#manual-a")
            .unwrap();
        let text = config.to_text();
        assert!(text.contains("manual_node "));
        assert!(!text.contains("\nnode "));

        let reparsed = Config::parse(&text).unwrap();
        assert_eq!(reparsed.manual_nodes.len(), 1);
        assert_eq!(reparsed.nodes.len(), 1);
        assert_eq!(reparsed.nodes[0].name, "manual-a");
    }

    #[test]
    fn subscription_parser_recognizes_non_vless_schemes() {
        // 纯 trojan 列表（此前只认 vless://，会直接报错）。
        let parsed = parse_subscription("trojan://secret@a.example.com:443#t1\n").unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, ProtocolKind::Trojan);

        // ss 链接同样可识别。
        let parsed = parse_subscription("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@192.0.2.10:8388#s1\n").unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, ProtocolKind::Shadowsocks);

        // 纯网页链接不算节点列表。
        assert!(parse_subscription("https://example.com/subscribe").is_err());
    }

    #[test]
    fn remove_node_also_drops_manual_entry() {
        let mut config = Config::default();
        config
            .add_manual_node("trojan://secret@a.example.com:443#manual-a")
            .unwrap();
        assert!(config.remove_node("manual-a").unwrap());
        assert!(config.manual_nodes.is_empty());
        assert!(config.nodes.is_empty());
        // 再删一次返回 false（不报错）。
        assert!(!config.remove_node("manual-a").unwrap());
    }


    /// 把 REALITY short-id 渲染成十六进制（测试断言用）。
    fn hex_short_id(short_id: &[u8; 8]) -> String {
        short_id.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn percent_encoding_round_trips_unicode() {
        let text = "香港 节点 / path?x=1&y=2";
        let encoded = percent_encode(text);
        assert!(!encoded.contains(' '));
        assert!(!encoded.contains('#'));
        assert_eq!(percent_decode(&encoded).unwrap(), text);
        assert!(percent_decode("%zz").is_err());
        assert!(percent_decode("%2").is_err());
    }

    #[test]
    fn log_retention_and_db_limit_directives_are_parsed() {
        let config = Config::parse("log_retention_minutes 15\nmax_db_mb 32\n").expect("parse");
        assert_eq!(config.log_retention_minutes, 15);
        assert_eq!(config.max_db_mb, 32);
        // 非法值必须报错，不能静默截断。
        assert!(Config::parse("log_retention_minutes abc\n").is_err());
        assert!(Config::parse("max_db_mb abc\n").is_err());
        assert!(Config::parse("log_retention_minutes 100000\n").is_err());
        assert!(Config::parse("max_db_mb 100000\n").is_err());
    }

    #[test]
    fn default_config_keeps_logs_short_and_db_unlimited() {
        let config = Config::default();
        assert_eq!(config.log_retention_minutes, 10);
        assert_eq!(config.max_db_mb, 0);
    }
}
