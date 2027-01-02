//! 分流规则：按域名 / IP / 端口决定直连、走代理还是拦截。
//!
//! 规则按声明顺序匹配，命中第一条即返回其动作；全部未命中时返回默认动作。
//! 支持的匹配器（与常见代理客户端写法一致）：
//!
//! - `domain:example.com`：匹配 `example.com` 及其子域
//! - `full:example.com`：仅精确匹配
//! - `keyword:google`：包含子串（大小写不敏感）
//! - `ip:10.0.0.0/8`、`ip:2001:db8::/32`：CIDR 匹配目标 IP
//! - `port:443`、`port:8000-9000`：端口或闭区间匹配
//! - `geoip:cn`：内置中国 IPv4 地址段（见 [`crate::geoip`]，数据随二进制发布）
//!
//! 规则可带第三段「出站地址形态」：`auto`（默认，保留客户端选定的地址族）、
//! `ipv4`、`ipv6`。例如 `rule domain:antigravity.google.com proxy ipv4`。
//!
//! 规则还可带第四段「节点选择器」：`node:<节点名>`（固定走该节点）或
//! `node:auto`（自动挑选对该服务可用且最快的节点）。第四段必须写在最后 ——
//! 节点名里可能带空格，`node:` 之后的全部内容都算节点名。
//! 例如 `rule domain:claude.ai proxy node:新加坡-01` 或
//! `rule domain:claude.ai proxy node:auto`。没写第四段的规则照旧按全局选节点。
//!
//! 内置了一组默认 AI 规则（[`default_ai_rules`]）：当前这些 AI 服务的域名
//! 默认走 `proxy node:auto`，让它们自动落到可用且最快的节点上。
//!
//! 该形态只在 TUN 出站时生效：节点收到域名会自行解析并按自己的偏好挑地址族，
//! 客户端选定的 IPv4 可能被改写成 IPv6 —— 出口 IP 随之漂移，
//! 按出口 IP 判定的服务（地域限制）会给出与预期不同的结论。
//!
//! 不支持 `regexp:` / `geosite:` 及其他 `geoip:` 国家等需要外部数据源的写法，
//! 遇到时在解析阶段直接报错，避免运行期静默失效。

use std::fmt;
use std::net::IpAddr;

use crate::error::{Error, Result};

/// 路由动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// 直接连接目标
    Direct,
    /// 经代理节点转发
    Proxy,
    /// 拒绝连接
    Block,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Direct => "direct",
            Action::Proxy => "proxy",
            Action::Block => "block",
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "direct" => Ok(Action::Direct),
            "proxy" => Ok(Action::Proxy),
            "block" | "reject" => Ok(Action::Block),
            other => Err(Error::config(format!(
                "unknown route action {other:?} (expected direct|proxy|block)"
            ))),
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 出站地址形态：决定把目标交给远端节点时用哪种地址。
///
/// 背景：节点收到**域名**后会自行解析，并按自己的偏好挑地址族（多半是 AAAA）。
/// 于是客户端明明连的是 IPv4，出口却成了 IPv6 —— 出口 IP 就此漂移，
/// 按出口 IP 判定的服务（地域限制）给出的结论与预期不符。
///
/// 该维度只在 TUN 出站时生效：命中规则没写地址形态时为 [`AddressForm::Auto`]，
/// 表示**保留客户端选定的地址族**，绝不静默改写。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddressForm {
    /// 保留客户端选定的地址族（默认）。
    #[default]
    Auto,
    /// 强制使用 IPv4 地址。
    IPv4,
    /// 强制使用 IPv6 地址。
    IPv6,
}

impl AddressForm {
    pub fn as_str(self) -> &'static str {
        match self {
            AddressForm::Auto => "auto",
            AddressForm::IPv4 => "ipv4",
            AddressForm::IPv6 => "ipv6",
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(AddressForm::Auto),
            "ipv4" | "v4" | "4" => Ok(AddressForm::IPv4),
            "ipv6" | "v6" | "6" => Ok(AddressForm::IPv6),
            other => Err(Error::config(format!(
                "unknown address form {other:?} (expected auto|ipv4|ipv6)"
            ))),
        }
    }

    /// 该形态允许的地址族：`None` 表示不限制（两个族都允许）。
    pub fn allowed_family(self) -> Option<bool> {
        match self {
            AddressForm::Auto => None,
            AddressForm::IPv4 => Some(false),
            AddressForm::IPv6 => Some(true),
        }
    }
}

impl fmt::Display for AddressForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 解析后的 CIDR 网段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// 网络地址。
    pub fn network(&self) -> IpAddr {
        self.network
    }

    /// 前缀长度。
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn parse(text: &str) -> Result<Self> {
        let (address_text, prefix_text) = text
            .split_once('/')
            .ok_or_else(|| Error::config(format!("invalid CIDR {text:?}: missing '/prefix'")))?;
        let address: IpAddr = address_text
            .trim()
            .parse()
            .map_err(|_| Error::config(format!("invalid CIDR {text:?}: bad IP address")))?;
        let prefix: u8 = prefix_text
            .trim()
            .parse()
            .map_err(|_| Error::config(format!("invalid CIDR {text:?}: bad prefix length")))?;
        let max_prefix = if address.is_ipv4() { 32 } else { 128 };
        if prefix > max_prefix {
            return Err(Error::config(format!(
                "invalid CIDR {text:?}: prefix /{prefix} exceeds /{max_prefix}"
            )));
        }
        Ok(Self {
            network: address,
            prefix,
        })
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = v4_mask(self.prefix);
                (u32::from(network) & mask) == (u32::from(address) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = v6_mask(self.prefix);
                (u128::from(network) & mask) == (u128::from(address) & mask)
            }
            _ => false,
        }
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// 单条规则的匹配条件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Matcher {
    DomainFull(String),
    DomainSuffix(String),
    DomainKeyword(String),
    Ip(Cidr),
    Port { start: u16, end: u16 },
    /// 按客户端进程名匹配（`process:chrome.exe`）
    Process(String),
    /// 按内置国家地址段匹配（当前仅支持 `geoip:cn`，数据见 [`crate::geoip`]）
    GeoCn,
    /// 按内置中国域名库匹配（当前仅支持 `geosite:cn`，数据见 [`crate::geoip`]）
    GeoSiteCn,
}

/// 域名 / 关键词规则会原样嵌入 PAC 脚本的 JS 字符串字面量：
/// 引号、反斜杠与控制字符直接拒绝（PAC 生成侧另有转义兜底）。
fn validate_js_safe(value: &str, text: &str) -> Result<()> {
    if value
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '"' | '\'' | '\\'))
    {
        return Err(Error::config(format!(
            "invalid route matcher {text:?}: must not contain quotes, backslashes or control characters"
        )));
    }
    Ok(())
}

impl Matcher {
    /// 解析 `domain:` / `full:` / `keyword:` / `ip:` / `port:` 形式的条件。
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        if text.is_empty() {
            return Err(Error::config("empty route matcher"));
        }
        let (kind, value) = text.split_once(':').ok_or_else(|| {
            Error::config(format!(
                "invalid route matcher {text:?}: expected kind:value"
            ))
        })?;
        let value = value.trim();
        if value.is_empty() {
            return Err(Error::config(format!(
                "invalid route matcher {text:?}: empty value"
            )));
        }
        match kind.trim().to_ascii_lowercase().as_str() {
            "domain" => {
                let domain = value.trim_end_matches('.').to_ascii_lowercase();
                if domain.is_empty() {
                    return Err(Error::config(format!(
                        "invalid route matcher {text:?}: empty domain"
                    )));
                }
                validate_js_safe(&domain, text)?;
                Ok(Matcher::DomainSuffix(domain))
            }
            "full" => {
                let domain = value.trim_end_matches('.').to_ascii_lowercase();
                if domain.is_empty() {
                    return Err(Error::config(format!(
                        "invalid route matcher {text:?}: empty domain"
                    )));
                }
                validate_js_safe(&domain, text)?;
                Ok(Matcher::DomainFull(domain))
            }
            "keyword" => {
                let keyword = value.to_ascii_lowercase();
                validate_js_safe(&keyword, text)?;
                Ok(Matcher::DomainKeyword(keyword))
            }
            "ip" => Ok(Matcher::Ip(Cidr::parse(value)?)),
            "port" => {
                let (start, end) = match value.split_once('-') {
                    Some((start, end)) => (
                        start.trim().parse::<u16>().map_err(|_| {
                            Error::config(format!("invalid port range {text:?}: bad start"))
                        })?,
                        end.trim().parse::<u16>().map_err(|_| {
                            Error::config(format!("invalid port range {text:?}: bad end"))
                        })?,
                    ),
                    None => {
                        let port = value.trim().parse::<u16>().map_err(|_| {
                            Error::config(format!("invalid port {text:?}"))
                        })?;
                        (port, port)
                    }
                };
                if start > end {
                    return Err(Error::config(format!(
                        "invalid port range {text:?}: start > end"
                    )));
                }
                Ok(Matcher::Port { start, end })
            }
            "process" | "proc" => Ok(Matcher::Process(value.to_ascii_lowercase())),
            "geoip" => {
                if value.eq_ignore_ascii_case("cn") {
                    Ok(Matcher::GeoCn)
                } else {
                    Err(Error::unsupported(format!(
                        "route matcher {text:?}: only geoip:cn is supported"
                    )))
                }
            }
            "geosite" => {
                if value.eq_ignore_ascii_case("cn") {
                    Ok(Matcher::GeoSiteCn)
                } else {
                    Err(Error::unsupported(format!(
                        "route matcher {text:?}: only geosite:cn is supported"
                    )))
                }
            }
            other => Err(Error::unsupported(format!(
                "route matcher kind {other:?} is not supported"
            ))),
        }
    }

    fn matches_domain(&self, host: &str) -> bool {
        match self {
            Matcher::DomainFull(domain) => host == domain,
            Matcher::DomainSuffix(domain) => {
                host == domain
                    || (host.len() > domain.len()
                        && host.ends_with(domain.as_str())
                        && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
            }
            Matcher::DomainKeyword(keyword) => host.contains(keyword.as_str()),
            Matcher::GeoSiteCn => crate::geoip::is_china_domain(host),
            Matcher::Ip(_) | Matcher::Port { .. } | Matcher::Process(_) | Matcher::GeoCn => false,
        }
    }

    fn matches_ip(&self, address: IpAddr) -> bool {
        match self {
            Matcher::Ip(cidr) => cidr.contains(address),
            Matcher::GeoCn => match address {
                IpAddr::V4(ip) => crate::geoip::is_china_ipv4(ip),
                IpAddr::V6(ip) => crate::geoip::is_china_ip(IpAddr::V6(ip)),
            },
            _ => false,
        }
    }

    fn matches_port(&self, port: u16) -> bool {
        match self {
            Matcher::Port { start, end } => port >= *start && port <= *end,
            _ => false,
        }
    }

    fn matches_process(&self, process: &str) -> bool {
        match self {
            Matcher::Process(name) => process.to_ascii_lowercase() == *name,
            _ => false,
        }
    }
}

impl fmt::Display for Matcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Matcher::DomainFull(value) => write!(f, "full:{value}"),
            Matcher::DomainSuffix(value) => write!(f, "domain:{value}"),
            Matcher::DomainKeyword(value) => write!(f, "keyword:{value}"),
            Matcher::Ip(cidr) => write!(
                f,
                "ip:{}/{}",
                cidr.network,
                cidr.prefix
            ),
            Matcher::Port { start, end } if start == end => write!(f, "port:{start}"),
            Matcher::Port { start, end } => write!(f, "port:{start}-{end}"),
            Matcher::Process(value) => write!(f, "process:{value}"),
            Matcher::GeoCn => write!(f, "geoip:cn"),
            Matcher::GeoSiteCn => write!(f, "geosite:cn"),
        }
    }
}

/// 规则的节点选择器（第四段 `node:`）。
///
/// 让某条规则命中的目标不按全局策略选节点，而是：
/// - `node:<节点名>`：固定走某个节点；
/// - `node:auto`：自动挑选 —— 目标是已知 AI 服务时，优先「对该服务可用 +
///   延迟最低」的节点（数据来自地区可用性评估与后台测速）。
///
/// 规则没写这一段时保持原有的全局选节点逻辑（当前节点 / 自动选择策略）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeSelector {
    /// 固定节点名。
    Fixed(String),
    /// 自动挑选。
    Auto,
}

impl NodeSelector {
    pub fn parse(text: &str) -> Result<Self> {
        let name = text.trim();
        if name.is_empty() {
            return Err(Error::config(
                "node selector must not be empty (use node:auto or node:<name>)",
            ));
        }
        if name.eq_ignore_ascii_case("auto") {
            Ok(NodeSelector::Auto)
        } else {
            Ok(NodeSelector::Fixed(name.to_string()))
        }
    }
}

impl fmt::Display for NodeSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeSelector::Fixed(name) => write!(f, "node:{name}"),
            NodeSelector::Auto => write!(f, "node:auto"),
        }
    }
}

/// 内置的 AI 服务（用于默认规则与 `node:auto` 的可用性判定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AiService {
    Gemini,
    Antigravity,
    ChatGpt,
    Claude,
    Grok,
}

impl AiService {
    pub fn as_str(self) -> &'static str {
        match self {
            AiService::Gemini => "gemini",
            AiService::Antigravity => "antigravity",
            AiService::ChatGpt => "chatgpt",
            AiService::Claude => "claude",
            AiService::Grok => "grok",
        }
    }
}

/// 内置 AI 服务域名表：域名（后缀匹配）→ 所属服务。
///
/// 默认规则（[`default_ai_rules`]）与 `node:auto` 的服务归属都用这张表，
/// 后续需要新增 AI 域名就改这里。
///
/// 清单参考公开规则集（v2fly/domain-list-community 的 `google-deepmind` /
/// `openai` / `anthropic` / `xai`，MetaCubeX/meta-rules-dat 的
/// `category-ai-!cn`，blackmatrix7/ios_rule_script 的 OpenAI / Claude / Gemini），
/// 并实测过域名可解析；只保留**访问与地区判定真正会用到**的入口
/// （网页、API、-pa 后端、静态资源），不含遥测/统计类域名。
pub const AI_SERVICE_DOMAINS: &[(&str, AiService)] = &[
    // ---- Gemini / Google AI Studio / NotebookLM / Jules / Labs ----
    ("gemini.google.com", AiService::Gemini),
    ("gemini.google", AiService::Gemini),
    ("aistudio.google.com", AiService::Gemini),
    ("ai.google.dev", AiService::Gemini),
    ("ai.studio", AiService::Gemini),
    ("makersuite.google.com", AiService::Gemini),
    ("bard.google.com", AiService::Gemini),
    ("generativelanguage.googleapis.com", AiService::Gemini),
    ("gemini.gstatic.com", AiService::Gemini),
    ("geller-pa.googleapis.com", AiService::Gemini),
    ("robinfrontend-pa.googleapis.com", AiService::Gemini),
    ("proactivebackend-pa.googleapis.com", AiService::Gemini),
    ("geminiweb-pa.clients.google.com", AiService::Gemini),
    ("geminiweb-pa.clients6.google.com", AiService::Gemini),
    ("alkalimakersuite-pa.clients.google.com", AiService::Gemini),
    ("alkalimakersuite-pa.clients6.google.com", AiService::Gemini),
    ("appsgenaiserver-pa.googleapis.com", AiService::Gemini),
    ("labstailwind.pa.googleapis.com", AiService::Gemini),
    ("notebooklm.google.com", AiService::Gemini),
    ("notebooklm.googleapis.com", AiService::Gemini),
    ("jules.google.com", AiService::Gemini),
    ("flow.google.com", AiService::Gemini),
    ("labs.google.com", AiService::Gemini),
    ("aisandbox-pa.googleapis.com", AiService::Gemini),
    ("stitch.google.com", AiService::Gemini),
    // ---- Antigravity（含 CLI 实际调用的 cloudcode 后端）----
    ("antigravity.google.com", AiService::Antigravity),
    ("antigravity.google", AiService::Antigravity),
    ("antigravity-pa.googleapis.com", AiService::Antigravity),
    ("antigravity.googleapis.com", AiService::Antigravity),
    ("antigravity.static.usercontent.goog", AiService::Antigravity),
    ("aicode.googleapis.com", AiService::Antigravity),
    ("aicode.clients.google.com", AiService::Antigravity),
    ("aicode.clients6.google.com", AiService::Antigravity),
    ("aida.googleapis.com", AiService::Antigravity),
    // Antigravity CLI（agy）真正调用的后端：`/v1internal:fetch` / `/v1internal:load`
    // 都走 daily-cloudcode-pa；漏掉它们会让 agy 的请求落到全局节点（HK → 地区被拒）。
    ("cloudcode-pa.googleapis.com", AiService::Antigravity),
    ("daily-cloudcode-pa.googleapis.com", AiService::Antigravity),
    ("cloudaicompanion.googleapis.com", AiService::Antigravity),
    // ---- ChatGPT / OpenAI ----
    ("chatgpt.com", AiService::ChatGpt),
    ("chat.com", AiService::ChatGpt),
    ("chatgpt.site", AiService::ChatGpt),
    ("sora.com", AiService::ChatGpt),
    ("openai.com", AiService::ChatGpt),
    ("oaistatic.com", AiService::ChatGpt),
    ("oaiusercontent.com", AiService::ChatGpt),
    ("chatgpt.livekit.cloud", AiService::ChatGpt),
    ("searchgpt.com", AiService::ChatGpt),
    // ---- Claude / Anthropic ----
    ("claude.ai", AiService::Claude),
    ("claude.com", AiService::Claude),
    ("anthropic.com", AiService::Claude),
    ("claudeusercontent.com", AiService::Claude),
    ("claude.app", AiService::Claude),
    ("claude.dev", AiService::Claude),
    ("claude.site", AiService::Claude),
    ("claude.new", AiService::Claude),
    ("claudepages.dev", AiService::Claude),
    ("claudestudio.com", AiService::Claude),
    ("claudemcpcontent.com", AiService::Claude),
    ("clau.de", AiService::Claude),
    // ---- Grok / xAI ----
    ("grok.com", AiService::Grok),
    ("grok.x.com", AiService::Grok),
    ("x.ai", AiService::Grok),
    ("grokbot.com", AiService::Grok),
    ("grokipedia.com", AiService::Grok),
];

/// 按域名后缀判断它属于哪个内置 AI 服务（不在表里返回 `None`）。
pub fn ai_service_for_host(host: &str) -> Option<AiService> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    AI_SERVICE_DOMAINS.iter().find_map(|(domain, service)| {
        let matched = host == *domain
            || (host.len() > domain.len()
                && host.ends_with(domain)
                && host.as_bytes()[host.len() - domain.len() - 1] == b'.');
        matched.then_some(*service)
    })
}

/// 内置的默认 AI 服务规则：当前这些 AI 域名走代理并自动挑选节点
/// （`proxy node:auto`）—— 自动落到对该服务可用且最快的节点上。
///
/// 这组规则**默认不启用**（配置项 `ai_rules` 默认关闭）：它们作为默认规则库
/// 出现在规则页里，用户打开 `ai_rules on` 后才参与路由。启用时排在用户规则
/// 之后，用户自己写的同名规则优先。
pub fn default_ai_rules() -> Vec<Rule> {
    AI_SERVICE_DOMAINS
        .iter()
        .map(|(domain, _)| Rule {
            matcher: Matcher::DomainSuffix((*domain).to_string()),
            action: Action::Proxy,
            address_form: AddressForm::Auto,
            node: Some(NodeSelector::Auto),
        })
        .collect()
}

/// 一条路由规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub matcher: Matcher,
    pub action: Action,
    /// 出站地址形态（默认 [`AddressForm::Auto`]：保留客户端选定的地址族）。
    pub address_form: AddressForm,
    /// 节点选择器（第四段 `node:`，默认 `None`：跟随全局选节点）。
    pub node: Option<NodeSelector>,
}

impl Rule {
    pub fn new(matcher: Matcher, action: Action) -> Self {
        Self {
            matcher,
            action,
            address_form: AddressForm::Auto,
            node: None,
        }
    }

    /// 构造带出站地址形态的规则。
    pub fn with_address_form(matcher: Matcher, action: Action, address_form: AddressForm) -> Self {
        Self {
            matcher,
            action,
            address_form,
            node: None,
        }
    }

    /// 解析 `kind:value action [address_form] [node:<name|auto>]` 形式的规则文本。
    ///
    /// 第三段可省略（省略时地址形态为 [`AddressForm::Auto`]）；
    /// 第四段 `node:` 必须放在最后 —— 节点名里可能带空格（如「香港 B10 高松灯」），
    /// `node:` 之后的全部文本都算节点名。`node:auto` 表示自动挑选节点。
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        let (matcher_text, rest) =
            split_first_token(text).ok_or_else(|| Error::config("empty route rule"))?;
        let (action_text, rest) = split_first_token(rest)
            .ok_or_else(|| Error::config(format!("route rule {text:?} is missing an action")))?;
        let mut address_form = AddressForm::Auto;
        let mut node: Option<NodeSelector> = None;
        let rest = rest.trim();
        if !rest.is_empty() {
            if let Some(name) = strip_node_prefix(rest) {
                // 第三段省略，直接写第四段：`domain:x proxy node:auto`。
                node = Some(NodeSelector::parse(name)?);
            } else {
                let (form_text, tail) = split_first_token(rest)
                    .map(|(first, tail)| (first, tail.trim()))
                    .unwrap_or((rest, ""));
                address_form = AddressForm::parse(form_text)?;
                if !tail.is_empty() {
                    match strip_node_prefix(tail) {
                        Some(name) => node = Some(NodeSelector::parse(name)?),
                        None => {
                            return Err(Error::config(format!(
                                "route rule {text:?} has unexpected trailing tokens"
                            )));
                        }
                    }
                }
            }
        }
        Ok(Self {
            matcher: Matcher::parse(matcher_text)?,
            action: Action::parse(action_text)?,
            address_form,
            node,
        })
    }
}

/// 拆出第一个空白分隔的 token 与剩余文本（去掉了前导空白）。
fn split_first_token(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    match text.find(char::is_whitespace) {
        Some(index) => Some((&text[..index], &text[index..])),
        None => Some((text, "")),
    }
}

/// 若文本以 `node:` 开头（忽略大小写），返回冒号之后的节点名部分。
fn strip_node_prefix(text: &str) -> Option<&str> {
    let prefix = text.get(..5)?;
    if prefix.eq_ignore_ascii_case("node:") {
        Some(&text[5..])
    } else {
        None
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.matcher, self.action)?;
        // 自动形态不落盘：省略第三段与显式写 auto 语义相同。
        if self.address_form != AddressForm::Auto {
            write!(f, " {}", self.address_form)?;
        }
        if let Some(node) = &self.node {
            write!(f, " {node}")?;
        }
        Ok(())
    }
}

/// 目标是否为本机回环地址。
fn is_loopback(host: Option<&str>, ip: Option<IpAddr>) -> bool {
    if let Some(address) = ip {
        if address.is_loopback() {
            return true;
        }
    }
    let Some(name) = host else {
        return false;
    };
    if name == "localhost" || name == "localhost.localdomain" {
        return true;
    }
    match name.parse::<IpAddr>() {
        Ok(address) => address.is_loopback(),
        Err(_) => false,
    }
}

/// 一次分流查询的目标描述。
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// 域名（若目标是域名）；纯 IP 目标时为 `None`
    pub host: Option<&'a str>,
    /// 已知的目标 IP（若目标是 IP 字面量或已完成解析）
    pub ip: Option<IpAddr>,
    pub port: u16,
    /// 客户端进程名（小写文件名，若能识别）
    pub process: Option<&'a str>,
}

/// 一次分流决策：动作 + 出站地址形态 + 节点选择器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// 命中的动作（未命中任何规则时为默认动作）。
    pub action: Action,
    /// 出站地址形态：决定交给远端节点的是 IPv4、IPv6 还是域名。
    pub address_form: AddressForm,
    /// 命中的规则指定的节点选择器（第四段 `node:`）；没命中或规则没写时为 `None`。
    pub node: Option<NodeSelector>,
}

impl Decision {
    /// 直连决策（本机地址 / 回环地址用）：动作直连、形态自动、不指定节点。
    pub fn direct() -> Self {
        Self {
            action: Action::Direct,
            address_form: AddressForm::Auto,
            node: None,
        }
    }
}

/// 规则集合 + 默认动作。
#[derive(Debug, Clone)]
pub struct Router {
    rules: Vec<Rule>,
    default_action: Action,
}

impl Router {
    pub fn new(rules: Vec<Rule>, default_action: Action) -> Self {
        Self {
            rules,
            default_action,
        }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// 规则里是否存在需要「目标 IP」的匹配条件（`ip:` / `geoip:cn`）。
    ///
    /// 入站路径（SOCKS5 / HTTP）拿到的是**域名**而不是 IP，这类规则匹配不上；
    /// 调用方据此决定要不要**按需解析**域名后再判定。
    pub fn needs_ip(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| matches!(rule.matcher, Matcher::Ip(_) | Matcher::GeoCn))
    }

    /// 规则里是否存在需要「目标域名」的匹配条件（`domain:` / `full:` / `keyword:`）。
    ///
    /// TUN 路径只拿到 IP，这类规则匹配不上；调用方据此决定要不要**嗅探**域名。
    pub fn needs_host(&self) -> bool {
        self.rules.iter().any(|rule| {
            matches!(
                rule.matcher,
                Matcher::DomainFull(_)
                    | Matcher::DomainSuffix(_)
                    | Matcher::DomainKeyword(_)
                    | Matcher::GeoSiteCn
            )
        })
    }

    pub fn default_action(&self) -> Action {
        self.default_action
    }

    /// 按顺序匹配，返回第一个命中的动作，否则返回默认动作。
    ///
    /// 回环地址（127.0.0.0/8 / ::1 / localhost）一律直连：把本机回环目标送进远端节点
    /// 必然失败（浏览器访问本机控制接口时若被规则导进代理，会形成自环）。
    pub fn route(&self, target: &Target<'_>) -> Action {
        self.route_decision(target).action
    }

    /// 按顺序匹配，返回动作、出站地址形态与节点选择器。
    ///
    /// 地址形态与节点选择器取自命中的规则；没命中任何规则时分别为
    /// [`AddressForm::Auto`] 与 `None`（跟随全局选节点）。
    pub fn route_decision(&self, target: &Target<'_>) -> Decision {
        let host = target.host.map(|value| value.trim_end_matches('.').to_ascii_lowercase());
        if is_loopback(host.as_deref(), target.ip) {
            return Decision::direct();
        }
        for rule in &self.rules {
            let hit = match &rule.matcher {
                Matcher::DomainFull(_)
                | Matcher::DomainSuffix(_)
                | Matcher::DomainKeyword(_)
                | Matcher::GeoSiteCn => {
                    host.as_deref()
                        .map(|value| rule.matcher.matches_domain(value))
                        .unwrap_or(false)
                }
                Matcher::Ip(_) | Matcher::GeoCn => target
                    .ip
                    .map(|address| rule.matcher.matches_ip(address))
                    .unwrap_or(false),
                Matcher::Port { .. } => rule.matcher.matches_port(target.port),
                Matcher::Process(_) => target
                    .process
                    .map(|process| rule.matcher.matches_process(process))
                    .unwrap_or(false),
            };
            if hit {
                return Decision {
                    action: rule.action,
                    address_form: rule.address_form,
                    node: rule.node.clone(),
                };
            }
        }
        Decision {
            action: self.default_action,
            address_form: AddressForm::Auto,
            node: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn cidr_matches_ipv4_and_ipv6_ranges() {
        let cidr = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(cidr.contains(ip("10.1.2.3")));
        assert!(cidr.contains(ip("10.255.255.255")));
        assert!(!cidr.contains(ip("11.0.0.1")));
        assert!(!cidr.contains(ip("::1")));

        let host = Cidr::parse("192.168.1.7/32").unwrap();
        assert!(host.contains(ip("192.168.1.7")));
        assert!(!host.contains(ip("192.168.1.8")));

        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains(ip("2001:db8:1::1")));
        assert!(!v6.contains(ip("2001:db9::1")));
        assert!(!v6.contains(ip("10.0.0.1")));

        let all = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(all.contains(ip("8.8.8.8")));
        let all6 = Cidr::parse("::/0").unwrap();
        assert!(all6.contains(ip("2001:db8::1")));
    }

    #[test]
    fn process_matcher_selects_by_client_process() {
        let rule = Rule::parse("process:chrome.exe direct").unwrap();
        assert_eq!(rule.matcher, Matcher::Process("chrome.exe".to_string()));
        assert_eq!(rule.to_string(), "process:chrome.exe direct");

        let router = Router::new(vec![rule], Action::Proxy);
        assert_eq!(
            router.route(&Target {
                host: Some("example.com"),
                ip: None,
                port: 443,
                process: Some("chrome.exe"),
            }),
            Action::Direct
        );
        // 进程名大小写不敏感
        assert_eq!(
            router.route(&Target {
                host: Some("example.com"),
                ip: None,
                port: 443,
                process: Some("CHROME.EXE"),
            }),
            Action::Direct
        );
        // 其他进程不命中
        assert_eq!(
            router.route(&Target {
                host: Some("example.com"),
                ip: None,
                port: 443,
                process: Some("firefox.exe"),
            }),
            Action::Proxy
        );
        // 无法识别进程时不命中
        assert_eq!(
            router.route(&Target {
                host: Some("example.com"),
                ip: None,
                port: 443,
                process: None,
            }),
            Action::Proxy
        );
    }

    #[test]
    fn cidr_rejects_malformed_input() {        assert!(Cidr::parse("10.0.0.0").is_err());
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("::1/129").is_err());
        assert!(Cidr::parse("not-an-ip/8").is_err());
        assert!(Cidr::parse("10.0.0.0/x").is_err());
    }

    #[test]
    fn matcher_parses_supported_kinds_and_rejects_others() {
        assert_eq!(
            Matcher::parse("domain:Example.COM").unwrap(),
            Matcher::DomainSuffix("example.com".to_string())
        );
        assert_eq!(
            Matcher::parse("full:a.b.c").unwrap(),
            Matcher::DomainFull("a.b.c".to_string())
        );
        assert_eq!(
            Matcher::parse("keyword:Tracker").unwrap(),
            Matcher::DomainKeyword("tracker".to_string())
        );
        assert_eq!(
            Matcher::parse("port:443").unwrap(),
            Matcher::Port {
                start: 443,
                end: 443
            }
        );
        assert_eq!(
            Matcher::parse("port:8000-9000").unwrap(),
            Matcher::Port {
                start: 8000,
                end: 9000
            }
        );
        assert!(matches!(
            Matcher::parse("regexp:.*\\.cn$"),
            Err(Error::Unsupported(_))
        ));
        // geosite:cn 是内置中国域名库（支持），其它地区不支持。
        assert_eq!(Matcher::parse("geosite:cn").unwrap(), Matcher::GeoSiteCn);
        assert!(matches!(
            Matcher::parse("geosite:jp"),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            Matcher::parse("geoip:jp"),
            Err(Error::Unsupported(_))
        ));
        assert_eq!(Matcher::parse("geoip:cn").unwrap(), Matcher::GeoCn);
        assert!(Matcher::parse("port:9000-8000").is_err());
        assert!(Matcher::parse("port:70000").is_err());
        assert!(Matcher::parse("domain:").is_err());
        assert!(Matcher::parse("domain").is_err());
    }

    #[test]
    fn geoip_cn_routes_china_ipv4_direct() {
        // 与 geoip 的改表测试串行（否则会读到被替换掉的表）。
        let _guard = crate::geoip::table_lock();
        let router = Router::new(
            vec![Rule::new(Matcher::GeoCn, Action::Direct)],
            Action::Proxy,
        );
        let china: IpAddr = "223.5.5.5".parse().unwrap();
        let foreign: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(
            router.route(&Target {
                host: None,
                ip: Some(china),
                port: 443,
                process: None,
            }),
            Action::Direct
        );
        assert_eq!(
            router.route(&Target {
                host: None,
                ip: Some(foreign),
                port: 443,
                process: None,
            }),
            Action::Proxy
        );
        // IPv6 目标不命中 geoip:cn，落到默认动作。
        let v6: IpAddr = "2606:4700::1111".parse().unwrap();
        assert_eq!(
            router.route(&Target {
                host: None,
                ip: Some(v6),
                port: 443,
                process: None,
            }),
            Action::Proxy
        );
    }

    #[test]
    fn geoip_cn_display_round_trips() {
        let rule = Rule::parse("geoip:cn direct").unwrap();
        assert_eq!(rule.to_string(), "geoip:cn direct");
    }

    #[test]
    fn suffix_matching_respects_domain_boundaries() {
        let matcher = Matcher::DomainSuffix("example.com".to_string());
        assert!(matcher.matches_domain("example.com"));
        assert!(matcher.matches_domain("www.example.com"));
        assert!(matcher.matches_domain("a.b.example.com"));
        assert!(!matcher.matches_domain("notexample.com"));
        assert!(!matcher.matches_domain("example.com.evil.net"));

        let keyword = Matcher::DomainKeyword("google".to_string());
        assert!(keyword.matches_domain("www.google.com"));
        assert!(keyword.matches_domain("googleapis.com"));
        assert!(!keyword.matches_domain("example.com"));
    }

    #[test]
    fn loopback_targets_always_go_direct() {
        let router = Router::new(vec![], Action::Proxy);
        let literal = Target {
            host: Some("127.0.0.1"),
            ip: None,
            port: 19091,
            process: None,
        };
        assert_eq!(router.route(&literal), Action::Direct);
        let named = Target {
            host: Some("localhost"),
            ip: None,
            port: 19091,
            process: None,
        };
        assert_eq!(router.route(&named), Action::Direct);
        let remote = Target {
            host: Some("www.example.com"),
            ip: None,
            port: 443,
            process: None,
        };
        assert_eq!(router.route(&remote), Action::Proxy);
    }

    #[test]
    fn router_reports_whether_it_needs_ip_or_host() {
        let ip_only = Router::new(
            vec![Rule::new(Matcher::Ip(Cidr::parse("10.0.0.0/8").unwrap()), Action::Direct)],
            Action::Proxy,
        );
        assert!(ip_only.needs_ip());
        assert!(!ip_only.needs_host());

        let host_only = Router::new(
            vec![Rule::new(
                Matcher::DomainSuffix("example.com".to_string()),
                Action::Direct,
            )],
            Action::Proxy,
        );
        assert!(!host_only.needs_ip());
        assert!(host_only.needs_host());

        let geo_only = Router::new(
            vec![Rule::new(Matcher::GeoCn, Action::Direct)],
            Action::Proxy,
        );
        assert!(geo_only.needs_ip());

        let empty = Router::new(vec![], Action::Proxy);
        assert!(!empty.needs_ip());
        assert!(!empty.needs_host());
    }

    #[test]
    fn router_returns_first_match_and_falls_back_to_default() {
        let router = Router::new(
            vec![
                Rule::parse("domain:cn direct").unwrap(),
                Rule::parse("ip:10.0.0.0/8 direct").unwrap(),
                Rule::parse("port:25 block").unwrap(),
                Rule::parse("full:blocked.example proxy").unwrap(),
            ],
            Action::Proxy,
        );

        // 域名规则
        assert_eq!(
            router.route(&Target {
                host: Some("www.qq.cn"),
                ip: None,
                port: 443,
                process: None,
            }),
            Action::Direct
        );
        // 域名规则大小写不敏感、末尾点忽略
        assert_eq!(
            router.route(&Target {
                host: Some("WWW.QQ.CN."),
                ip: None,
                port: 443,
                process: None,
            }),
            Action::Direct
        );
        // IP 规则
        assert_eq!(
            router.route(&Target {
                host: None,
                ip: Some(ip("10.1.1.1")),
                port: 80,
                process: None,
            }),
            Action::Direct
        );
        // 端口规则对域名与 IP 都生效
        assert_eq!(
            router.route(&Target {
                host: Some("mail.example.com"),
                ip: None,
                port: 25,
                process: None,
            }),
            Action::Block
        );
        // 默认动作
        assert_eq!(
            router.route(&Target {
                host: Some("example.com"),
                ip: None,
                port: 443,
                process: None,
            }),
            Action::Proxy
        );
        assert_eq!(
            router.route(&Target {
                host: None,
                ip: Some(ip("8.8.8.8")),
                port: 53,
                process: None,
            }),
            Action::Proxy
        );
    }

    #[test]
    fn rule_display_round_trips() {
        let cases = [
            "domain:example.com direct",
            "full:a.example.com proxy",
            "keyword:ads block",
            "ip:192.168.0.0/16 direct",
            "ip:2001:db8::/32 direct",
            "port:443 proxy",
            "port:8000-9000 block",
        ];
        for text in cases {
            let rule = Rule::parse(text).unwrap();
            assert_eq!(rule.to_string(), text);
            assert_eq!(Rule::parse(&rule.to_string()).unwrap(), rule);
        }
        assert!(Rule::parse("domain:example.com").is_err());
        assert!(Rule::parse("domain:example.com direct extra").is_err());
        assert!(Rule::parse("domain:example.com bounce").is_err());
        assert!(Rule::parse("").is_err());
    }

    #[test]
    fn rule_accepts_optional_address_form() {
        // 第三段缺省：自动形态（保留客户端选定的地址族）。
        let plain = Rule::parse("domain:example.com proxy").unwrap();
        assert_eq!(plain.address_form, AddressForm::Auto);
        assert_eq!(plain.to_string(), "domain:example.com proxy");

        // 显式指定地址族。
        let v4 = Rule::parse("domain:example.com proxy ipv4").unwrap();
        assert_eq!(v4.address_form, AddressForm::IPv4);
        assert_eq!(v4.to_string(), "domain:example.com proxy ipv4");

        let v6 = Rule::parse("domain:example.com proxy ipv6").unwrap();
        assert_eq!(v6.address_form, AddressForm::IPv6);
        assert_eq!(v6.to_string(), "domain:example.com proxy ipv6");

        // 别名写法。
        assert_eq!(
            Rule::parse("domain:example.com proxy v4").unwrap().address_form,
            AddressForm::IPv4
        );
        assert_eq!(
            Rule::parse("domain:example.com proxy v6").unwrap().address_form,
            AddressForm::IPv6
        );
        assert_eq!(
            Rule::parse("domain:example.com proxy auto").unwrap().address_form,
            AddressForm::Auto
        );

        // 非法地址族、缺动作、多余 token 都要报错。
        assert!(Rule::parse("domain:example.com proxy ipv5").is_err());
        assert!(Rule::parse("domain:example.com proxy ipv4 extra").is_err());
    }

    #[test]
    fn rule_accepts_optional_node_selector() {
        // 第四段：固定节点名（节点名可带空格，node: 之后的全部内容都算节点名）。
        let fixed = Rule::parse("domain:claude.ai proxy node:新加坡-01").unwrap();
        assert_eq!(fixed.node, Some(NodeSelector::Fixed("新加坡-01".to_string())));
        assert_eq!(fixed.to_string(), "domain:claude.ai proxy node:新加坡-01");
        assert_eq!(Rule::parse(&fixed.to_string()).unwrap(), fixed);

        // 带空格的节点名。
        let spaced = Rule::parse("domain:claude.ai proxy node:香港 B10 高松灯").unwrap();
        assert_eq!(
            spaced.node,
            Some(NodeSelector::Fixed("香港 B10 高松灯".to_string()))
        );
        assert_eq!(
            spaced.to_string(),
            "domain:claude.ai proxy node:香港 B10 高松灯"
        );

        // 自动挑选。
        let auto = Rule::parse("domain:claude.ai proxy node:auto").unwrap();
        assert_eq!(auto.node, Some(NodeSelector::Auto));
        assert_eq!(auto.to_string(), "domain:claude.ai proxy node:auto");
        // 大小写不敏感。
        assert_eq!(
            Rule::parse("domain:claude.ai proxy node:AUTO").unwrap().node,
            Some(NodeSelector::Auto)
        );

        // 第三段与第四段同时出现。
        let both = Rule::parse("domain:claude.ai proxy ipv6 node:新加坡-01").unwrap();
        assert_eq!(both.address_form, AddressForm::IPv6);
        assert_eq!(both.node, Some(NodeSelector::Fixed("新加坡-01".to_string())));
        assert_eq!(
            both.to_string(),
            "domain:claude.ai proxy ipv6 node:新加坡-01"
        );
        // 省略第三段直接写第四段也合法。
        let only_selector = Rule::parse("domain:claude.ai proxy node:auto").unwrap();
        assert_eq!(only_selector.address_form, AddressForm::Auto);

        // 空节点名、把 node: 写成第三段之后的多余 token 都要报错。
        assert!(Rule::parse("domain:example.com proxy node:").is_err());
        assert!(Rule::parse("domain:example.com proxy node:   ").is_err());
        assert!(Rule::parse("domain:example.com proxy ipv4 stuff").is_err());
        // node: 之后的全部内容都算节点名（节点名里可能带空格），
        // 所以 `node:auto extra` 是一个叫「auto extra」的固定节点，不是语法错误。
        assert_eq!(
            Rule::parse("domain:example.com proxy node:auto extra").unwrap().node,
            Some(NodeSelector::Fixed("auto extra".to_string()))
        );
    }

    #[test]
    fn route_decision_carries_node_selector() {
        let router = Router::new(
            vec![
                Rule::parse("domain:claude.ai proxy node:新加坡-01").unwrap(),
                Rule::parse("domain:chatgpt.com proxy node:auto").unwrap(),
                Rule::parse("domain:example.com proxy").unwrap(),
            ],
            Action::Proxy,
        );
        let decision = router.route_decision(&Target {
            host: Some("claude.ai"),
            ip: None,
            port: 443,
            process: None,
        });
        assert_eq!(decision.node, Some(NodeSelector::Fixed("新加坡-01".to_string())));

        let decision = router.route_decision(&Target {
            host: Some("chatgpt.com"),
            ip: None,
            port: 443,
            process: None,
        });
        assert_eq!(decision.node, Some(NodeSelector::Auto));

        // 没写第四段的规则：node 为 None（跟随全局选节点）。
        let decision = router.route_decision(&Target {
            host: Some("example.com"),
            ip: None,
            port: 443,
            process: None,
        });
        assert_eq!(decision.node, None);

        // 没命中任何规则：node 为 None。
        let decision = router.route_decision(&Target {
            host: Some("other.com"),
            ip: None,
            port: 443,
            process: None,
        });
        assert_eq!(decision.node, None);
    }

    #[test]
    fn default_ai_rules_cover_the_ai_domains() {
        let rules = default_ai_rules();
        assert_eq!(rules.len(), AI_SERVICE_DOMAINS.len());
        assert!(rules.iter().all(|rule| rule.action == Action::Proxy
            && rule.node == Some(NodeSelector::Auto)
            && rule.address_form == AddressForm::Auto));
        // 各服务都能按域名归属识别出来。
        assert_eq!(ai_service_for_host("gemini.google.com"), Some(AiService::Gemini));
        assert_eq!(ai_service_for_host("claude.ai"), Some(AiService::Claude));
        assert_eq!(ai_service_for_host("api.anthropic.com"), Some(AiService::Claude));
        assert_eq!(ai_service_for_host("chatgpt.com"), Some(AiService::ChatGpt));
        assert_eq!(ai_service_for_host("api.openai.com"), Some(AiService::ChatGpt));
        assert_eq!(ai_service_for_host("grok.com"), Some(AiService::Grok));
        assert_eq!(ai_service_for_host("api.x.ai"), Some(AiService::Grok));
        assert_eq!(ai_service_for_host("antigravity.google.com"), Some(AiService::Antigravity));
        assert_eq!(ai_service_for_host("aicode.googleapis.com"), Some(AiService::Antigravity));
        // Antigravity CLI 实际调用的 cloudcode 后端也在表里。
        assert_eq!(
            ai_service_for_host("daily-cloudcode-pa.googleapis.com"),
            Some(AiService::Antigravity)
        );
        assert_eq!(
            ai_service_for_host("cloudcode-pa.googleapis.com"),
            Some(AiService::Antigravity)
        );
        assert_eq!(
            ai_service_for_host("cloudaicompanion.googleapis.com"),
            Some(AiService::Antigravity)
        );
        // Gemini 网页/API 家族。
        assert_eq!(ai_service_for_host("ai.google.dev"), Some(AiService::Gemini));
        assert_eq!(ai_service_for_host("generativelanguage.googleapis.com"), Some(AiService::Gemini));
        assert_eq!(ai_service_for_host("geller-pa.googleapis.com"), Some(AiService::Gemini));
        // Claude / ChatGPT / Grok 家族。
        assert_eq!(ai_service_for_host("claude.com"), Some(AiService::Claude));
        assert_eq!(ai_service_for_host("claudeusercontent.com"), Some(AiService::Claude));
        assert_eq!(ai_service_for_host("chat.com"), Some(AiService::ChatGpt));
        assert_eq!(ai_service_for_host("oaistatic.com"), Some(AiService::ChatGpt));
        assert_eq!(ai_service_for_host("oaiusercontent.com"), Some(AiService::ChatGpt));
        assert_eq!(ai_service_for_host("grok.x.com"), Some(AiService::Grok));
        // 子域名按后缀匹配；无关域名不匹配。
        assert_eq!(ai_service_for_host("a.claude.ai"), Some(AiService::Claude));
        assert_eq!(ai_service_for_host("www.google.com"), None);
        assert_eq!(ai_service_for_host("example.com"), None);
        // 表内域名不重复（重复会让规则重复、且难以发现）。
        let mut seen = std::collections::HashSet::new();
        for (domain, _) in AI_SERVICE_DOMAINS {
            assert!(seen.insert(*domain), "duplicate ai domain: {domain}");
        }
        // 规则文本往返（含 node:auto）。
        for rule in &rules {
            assert_eq!(Rule::parse(&rule.to_string()).unwrap(), *rule);
            assert!(rule.to_string().ends_with(" proxy node:auto"));
        }
    }

    #[test]
    fn route_decision_carries_address_form() {
        let router = Router::new(
            vec![
                Rule::parse("domain:antigravity.google.com proxy ipv4").unwrap(),
                Rule::parse("domain:example.com proxy").unwrap(),
            ],
            Action::Proxy,
        );

        // 命中强制 IPv4 的规则：动作与地址形态一起返回。
        let decision = router.route_decision(&Target {
            host: Some("antigravity.google.com"),
            ip: Some(ip("142.251.151.119")),
            port: 443,
            process: None,
        });
        assert_eq!(decision.action, Action::Proxy);
        assert_eq!(decision.address_form, AddressForm::IPv4);

        // 命中普通规则：地址形态保持自动。
        let decision = router.route_decision(&Target {
            host: Some("example.com"),
            ip: Some(ip("142.251.151.120")),
            port: 443,
            process: None,
        });
        assert_eq!(decision.action, Action::Proxy);
        assert_eq!(decision.address_form, AddressForm::Auto);

        // 没命中任何规则：默认动作 + 自动形态。
        let decision = router.route_decision(&Target {
            host: Some("other.com"),
            ip: Some(ip("142.251.151.121")),
            port: 443,
            process: None,
        });
        assert_eq!(decision.action, Action::Proxy);
        assert_eq!(decision.address_form, AddressForm::Auto);

        // 回环一律直连，形态自动。
        let decision = router.route_decision(&Target {
            host: Some("localhost"),
            ip: Some(ip("127.0.0.1")),
            port: 80,
            process: None,
        });
        assert_eq!(decision.action, Action::Direct);
        assert_eq!(decision.address_form, AddressForm::Auto);

        // route() 仍然只返回动作，行为不变。
        assert_eq!(
            router.route(&Target {
                host: Some("antigravity.google.com"),
                ip: Some(ip("142.251.151.119")),
                port: 443,
                process: None,
            }),
            Action::Proxy
        );
    }
}
