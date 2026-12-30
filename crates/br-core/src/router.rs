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

/// 一条路由规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub matcher: Matcher,
    pub action: Action,
}

impl Rule {
    pub fn new(matcher: Matcher, action: Action) -> Self {
        Self { matcher, action }
    }

    /// 解析 `kind:value action` 形式的规则文本。
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        let mut parts = text.split_whitespace();
        let matcher_text = parts
            .next()
            .ok_or_else(|| Error::config("empty route rule"))?;
        let action_text = parts
            .next()
            .ok_or_else(|| Error::config(format!("route rule {text:?} is missing an action")))?;
        if parts.next().is_some() {
            return Err(Error::config(format!(
                "route rule {text:?} has unexpected trailing tokens"
            )));
        }
        Ok(Self {
            matcher: Matcher::parse(matcher_text)?,
            action: Action::parse(action_text)?,
        })
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.matcher, self.action)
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
        let host = target.host.map(|value| value.trim_end_matches('.').to_ascii_lowercase());
        if is_loopback(host.as_deref(), target.ip) {
            return Action::Direct;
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
                return rule.action;
            }
        }
        self.default_action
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
}
