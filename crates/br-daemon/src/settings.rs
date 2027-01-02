//! 配置读写、多配置（profiles）管理与按进程分流规则表。
//!
//! 分为两类字段：
//! - **热生效**（`probe_target` / `probe_interval` / `probe_timeout` /
//!   `strategy` / `subscription` / `selected`）：保存后立即替换运行期快照；
//! - **需重启**（`listen` / `api`）：只写配置文件，daemon 重启后生效
//!   （监听地址不能在运行期热改，否则控制接口与代理口会与实际不符）。

use std::path::PathBuf;

use br_core::config::{Config, Strategy};
use br_core::error::{Error, Result};
use br_core::router::{Action, Matcher, Rule};

use crate::state::AppState;

/// 可热生效的字段名。
pub const HOT_FIELDS: &[&str] = &[
    "probe_target",
    "probe_interval",
    "probe_timeout",
    "strategy",
    "subscription",
    "selected",
    "dns",
    "dns_domestic",
    "tun_bypass",
    "mode",
    "dns_proxy",
    "log_retention_minutes",
    "max_db_mb",
    "egress_family",
    "node_egress",
    "ai_rules",
];

/// 需要重启 daemon 才生效的字段名。
pub const RESTART_FIELDS: &[&str] = &["listen", "api", "tun", "ipv6"];

/// 按进程分流的规则（进程名 → 动作）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRule {
    /// 客户端进程名（小写文件名，如 `youtube-dl.exe`）。
    pub process: String,
    /// 命中后的动作。
    pub action: Action,
}

impl ProcessRule {
    /// 序列化为 `进程名:动作` 形式。
    pub fn to_entry(&self) -> String {
        format!("{}:{}", self.process, self.action.as_str())
    }
}

/// 配置快照（供控制接口返回）。
#[derive(Debug, Clone)]
pub struct ConfigView {
    pub listen: String,
    pub api: String,
    pub tun: bool,
    pub ipv6: bool,
    /// 代理模式（direct / rules / global / geo）。
    pub mode: String,
    /// DNS 是否走代理（auto / on / off）。
    pub dns_proxy: String,
    /// 出站地址族（auto / ipv4 / ipv6）：交给节点的目标地址用哪个族，
    /// 决定出口 IP 落在哪个地区（与客户端侧地址族解耦）。
    pub egress_family: String,
    /// 是否启用内置默认 AI 规则（**默认关闭**，`ai_rules on` 开启）。
    pub ai_rules: bool,
    /// 内置默认 AI 规则（文本形式；**默认规则库，始终返回**，与是否启用无关）。
    pub builtin_ai_rules: Vec<String>,
    pub probe_target: String,
    pub probe_interval: u64,
    pub probe_timeout: u64,
    pub strategy: String,
    pub subscription: Option<String>,
    pub selected: Option<String>,
    /// 日志保留时长（分钟，0 表示不自动清理）。
    pub log_retention_minutes: u32,
    /// 数据库体积上限（MB，0 表示不限制）。
    pub max_db_mb: u32,
    pub rules: Vec<String>,
    pub process_rules: Vec<ProcessRule>,
    pub bypass: Vec<String>,
    /// TUN 绕过网段（CIDR）：这些目标的流量直接走物理网卡，不进 TUN 设备。
    pub tun_bypass: Vec<String>,
    pub dns_servers: Vec<String>,
    /// 国内 DNS 上游（直连解析 / Android VPN 交给系统的 DNS）。
    pub dns_domestic: Vec<String>,
    pub config_path: String,
    pub profiles: Vec<String>,
    pub current_profile: String,
}

/// 字段更新结果：是否需要重启 daemon 才生效。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOutcome {
    /// 已热生效。
    Applied,
    /// 已写入配置文件，重启 daemon 后生效。
    NeedsRestart,
}

/// 构造配置快照。
pub fn config_view(state: &AppState) -> ConfigView {
    let config = &state.runtime().config;
    ConfigView {
        listen: config.listen.clone(),
        api: config.api.clone(),
        tun: config.tun,
        ipv6: config.ipv6,
        mode: config.mode.as_str().to_string(),
        dns_proxy: config.dns_proxy.as_str().to_string(),
        egress_family: config.egress_family.as_str().to_string(),
        ai_rules: config.ai_rules,
        builtin_ai_rules: config
            .builtin_ai_rules()
            .iter()
            .map(|rule| rule.to_string())
            .collect(),
        probe_target: config.probe_target.clone(),
        probe_interval: config.probe_interval,
        probe_timeout: config.probe_timeout,
        strategy: config.strategy.as_str().to_string(),
        subscription: config.subscription.clone(),
        selected: config.selected.clone(),
        log_retention_minutes: config.log_retention_minutes,
        max_db_mb: config.max_db_mb,
        rules: config.rules.iter().map(|rule| rule.to_string()).collect(),
        process_rules: extract_process_rules(&config.rules),
        bypass: config.bypass.clone(),
        tun_bypass: config.tun_bypass.clone(),
        dns_servers: config.dns_servers.clone(),
        dns_domestic: config.dns_domestic.clone(),
        config_path: state.config_path.display().to_string(),
        profiles: list_profiles(state).unwrap_or_default(),
        current_profile: state.current_profile().to_string(),
    }
}

/// 更新单个配置字段。
pub fn set_field(state: &AppState, key: &str, value: &str) -> Result<SetOutcome> {
    let key = key.trim().to_ascii_lowercase();
    let value = value.trim();
    if HOT_FIELDS.contains(&key.as_str()) {
        validate_hot_value(state, &key, value)?;
        state.update_config(|config| apply_hot_value(config, &key, value))?;
        return Ok(SetOutcome::Applied);
    }
    if RESTART_FIELDS.contains(&key.as_str()) {
        if value.is_empty() {
            return Err(Error::config(format!("{key} must not be empty")));
        }
        // 端口由 `.env` 管理时，改 BOOMRouter.conf 不生效，直接提示去改 `.env`。
        let env = state.env_overrides();
        if (key == "api" && env.api.is_some()) || (key == "listen" && env.listen.is_some()) {
            return Err(Error::config(format!(
                "{key} 端口由 .env 管理，请修改 .env 后重启"
            )));
        }
        // 只写盘：不替换运行期快照（监听地址无法热改）。
        let mut config = Config::load(&state.config_path)?;
        match key.as_str() {
            "listen" => config.listen = value.to_string(),
            "api" => config.api = value.to_string(),
            "tun" => {
                config.tun = matches!(value.to_ascii_lowercase().as_str(), "on" | "true" | "1");
            }
            "ipv6" => {
                config.ipv6 = matches!(value.to_ascii_lowercase().as_str(), "on" | "true" | "1");
            }
            _ => unreachable!("key 已白名单校验"),
        }
        config.validate()?;
        config.save(&state.config_path)?;
        return Ok(SetOutcome::NeedsRestart);
    }
    Err(Error::unsupported(format!(
        "unknown config field {key:?} (supported: {})",
        HOT_FIELDS
            .iter()
            .chain(RESTART_FIELDS.iter())
            .copied()
            .collect::<Vec<_>>()
            .join(", ")
    )))
}

/// 校验热生效字段的取值（避免把非法值写进配置）。
fn validate_hot_value(state: &AppState, key: &str, value: &str) -> Result<()> {
    match key {
        "probe_target" => {
            if value.is_empty() {
                return Err(Error::config("probe_target must not be empty"));
            }
            if !value.contains(':') {
                return Err(Error::config(format!(
                    "probe_target {value:?} must be host:port"
                )));
            }
        }
        "probe_interval" | "probe_timeout" => {
            value.parse::<u64>().map_err(|_| {
                Error::config(format!("{key} {value:?} must be a non-negative integer"))
            })?;
        }
        "log_retention_minutes" => {
            let minutes = value.parse::<u32>().map_err(|_| {
                Error::config(format!(
                    "log_retention_minutes {value:?} must be a non-negative integer"
                ))
            })?;
            if minutes > 10_080 {
                return Err(Error::config(format!(
                    "log_retention_minutes {minutes} is too large (max 10080, i.e. 7 days)"
                )));
            }
        }
        "max_db_mb" => {
            let megabytes = value.parse::<u32>().map_err(|_| {
                Error::config(format!("max_db_mb {value:?} must be a non-negative integer"))
            })?;
            if megabytes > 4096 {
                return Err(Error::config(format!(
                    "max_db_mb {megabytes} is too large (max 4096)"
                )));
            }
        }
        "strategy" => {
            Strategy::parse(value)?;
        }
        "mode" => {
            br_core::config::ProxyMode::parse(value)?;
        }
        "dns_proxy" => {
            br_core::config::DnsProxy::parse(value)?;
        }
        "egress_family" => {
            br_core::router::AddressForm::parse(value)?;
        }
        "node_egress" => {
            // 按节点覆盖出站地址族：`<auto|ipv4|ipv6> <节点名>`，节点必须存在。
            let (_, name) = parse_node_egress_value(value)?;
            if state.runtime().config.find_node(&name).is_none() {
                return Err(Error::not_found(format!("node {name:?} does not exist")));
            }
        }
        "ai_rules" => {
            // 内置默认 AI 规则开关：只接受 on / off（与其它布尔指令一致）。
            if !matches!(
                value.to_ascii_lowercase().as_str(),
                "on" | "off" | "true" | "false" | "1" | "0"
            ) {
                return Err(Error::config("ai_rules must be 'on' or 'off'"));
            }
        }
        "tun" => {
            if !matches!(value.to_ascii_lowercase().as_str(), "on" | "off" | "true" | "false" | "1" | "0") {
                return Err(Error::config("tun must be 'on' or 'off'"));
            }
        }
        "selected" => {
            if !value.is_empty() {
                let exists = state
                    .runtime()
                    .config
                    .find_node(value)
                    .is_some();
                if !exists {
                    return Err(Error::not_found(format!(
                        "node {value:?} does not exist"
                    )));
                }
            }
        }
        "tun_bypass" => {
            // 逗号/空白分隔的 CIDR 列表；空值表示清空。
            parse_tun_bypass_list(value)?;
        }
        "dns" | "dns_domestic" => {
            // 逗号分隔的上游列表；空值表示清空（回退内置默认）。
            for server in parse_dns_servers(value)? {
                if server.parse::<std::net::IpAddr>().is_err() {
                    return Err(Error::config(format!(
                        "dns server {server:?} must be an IP address"
                    )));
                }
            }
        }
        "subscription" => {}
        _ => {}
    }
    Ok(())
}

/// 把逗号/空白分隔的 DNS 上游列表拆成去重后的条目。
fn parse_dns_servers(value: &str) -> Result<Vec<String>> {
    let mut servers = Vec::new();
    for item in value.split([',', ' ']) {
        let server = item.trim().trim_end_matches('.');
        if server.is_empty() {
            continue;
        }
        if !servers.iter().any(|existing| existing == server) {
            servers.push(server.to_string());
        }
    }
    Ok(servers)
}

/// 解析逗号/空白分隔的 TUN 绕过网段列表（CIDR）。
fn parse_tun_bypass_list(value: &str) -> Result<Vec<String>> {
    let mut entries: Vec<String> = Vec::new();
    for item in value.split([',', ' ', ';', '\n']) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        br_core::config::parse_tun_bypass(item)?;
        if !entries.iter().any(|existing| existing == item) {
            entries.push(item.to_string());
        }
    }
    Ok(entries)
}

/// 解析 `node_egress` 的取值：`<auto|ipv4|ipv6> <节点名>`。
///
/// 返回 `(族, 节点名)`：`auto` 表示**取消**该节点的覆盖（跟随全局设置）。
/// 族写在前面、节点名写在后面 —— 节点名里可能带空格，这样才不会被截断。
fn parse_node_egress_value(value: &str) -> Result<(br_core::router::AddressForm, String)> {
    let (family, name) = value.split_once(char::is_whitespace).ok_or_else(|| {
        Error::config("node_egress needs '<auto|ipv4|ipv6> <node name>'".to_string())
    })?;
    let family = br_core::router::AddressForm::parse(family.trim())?;
    let name = name.trim();
    if name.is_empty() {
        return Err(Error::config("node_egress node name must not be empty".to_string()));
    }
    Ok((family, name.to_string()))
}

/// 把热生效字段写进配置对象。
fn apply_hot_value(config: &mut Config, key: &str, value: &str) {
    match key {
        "probe_target" => config.probe_target = value.to_string(),
        "probe_interval" => config.probe_interval = value.parse().unwrap_or(0),
        "probe_timeout" => config.probe_timeout = value.parse().unwrap_or(0),
        "log_retention_minutes" => config.log_retention_minutes = value.parse().unwrap_or(0),
        "max_db_mb" => config.max_db_mb = value.parse().unwrap_or(0),
        "strategy" => {
            if let Ok(strategy) = Strategy::parse(value) {
                config.strategy = strategy;
            }
        }
        "tun" => {
            config.tun = matches!(value.to_ascii_lowercase().as_str(), "on" | "true" | "1");
        }
        "subscription" => {
            config.subscription = if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            };
        }
        "selected" => {
            config.selected = if value.is_empty() {
                None
            } else {
                Some(value.to_string())
            };
        }
        "dns" => {
            config.dns_servers = parse_dns_servers(value).unwrap_or_default();
        }
        "dns_domestic" => {
            config.dns_domestic = parse_dns_servers(value).unwrap_or_default();
        }
        "tun_bypass" => {
            config.tun_bypass = parse_tun_bypass_list(value).unwrap_or_default();
        }
        "mode" => {
            if let Ok(mode) = br_core::config::ProxyMode::parse(value) {
                config.mode = mode;
            }
        }
        "dns_proxy" => {
            if let Ok(dns_proxy) = br_core::config::DnsProxy::parse(value) {
                config.dns_proxy = dns_proxy;
            }
        }
        "egress_family" => {
            if let Ok(family) = br_core::router::AddressForm::parse(value) {
                config.egress_family = family;
            }
        }
        "node_egress" => {
            if let Ok((family, name)) = parse_node_egress_value(value) {
                if family == br_core::router::AddressForm::Auto {
                    // auto = 取消覆盖，跟随全局 egress_family。
                    config.node_egress.remove(&name);
                } else {
                    config.node_egress.insert(name, family);
                }
            }
        }
        "ai_rules" => {
            config.ai_rules = matches!(
                value.to_ascii_lowercase().as_str(),
                "on" | "true" | "1"
            );
        }
        _ => {}
    }
}

/// 追加一条用户规则（热生效；写回配置并重载运行期路由表）。
///
/// 校验：规则本身由调用方解析；这里检查 `node:` 指定的固定节点必须存在
/// （`node:auto` 不需要）；重复规则直接报错，避免越加越长。
pub fn add_rule(state: &AppState, rule: Rule) -> Result<()> {
    validate_rule_nodes(state, &rule)?;
    let runtime_state = state.runtime();
    if runtime_state
        .config
        .rules
        .iter()
        .any(|existing| existing.to_string() == rule.to_string())
    {
        return Err(Error::config(format!("rule {rule} already exists")));
    }
    drop(runtime_state);
    state.update_config(|config| config.rules.push(rule))
}

/// 删除一条用户规则（`index` 为 1 起的序号）。返回被删掉的规则文本。
pub fn remove_rule(state: &AppState, index: usize) -> Result<Rule> {
    let count = state.runtime().config.rules.len();
    if index == 0 || index > count {
        return Err(Error::not_found(format!(
            "rule index {index} is out of range (1..={count})"
        )));
    }
    let mut removed: Option<Rule> = None;
    state.update_config(|config| {
        if index <= config.rules.len() {
            removed = Some(config.rules.remove(index - 1));
        }
    })?;
    removed.ok_or_else(|| Error::not_found(format!("rule index {index} disappeared")))
}

/// 修改一条用户规则（`index` 为 1 起的序号，热生效）。返回修改前的规则。
pub fn update_rule(state: &AppState, index: usize, rule: Rule) -> Result<Rule> {
    validate_rule_nodes(state, &rule)?;
    let count = state.runtime().config.rules.len();
    if index == 0 || index > count {
        return Err(Error::not_found(format!(
            "rule index {index} is out of range (1..={count})"
        )));
    }
    let mut previous: Option<Rule> = None;
    state.update_config(|config| {
        if index <= config.rules.len() {
            let old = config.rules[index - 1].clone();
            if old != rule {
                config.rules[index - 1] = rule.clone();
                previous = Some(old);
            }
        }
    })?;
    previous.ok_or_else(|| Error::not_found(format!("rule index {index} disappeared")))
}

/// 追加一条内置 AI 规则（热生效；`ai_rule` 列表可逐条增删改）。
pub fn add_ai_rule(state: &AppState, rule: Rule) -> Result<()> {
    validate_rule_nodes(state, &rule)?;
    let runtime_state = state.runtime();
    if runtime_state
        .config
        .ai_rule_entries
        .iter()
        .any(|existing| existing.to_string() == rule.to_string())
    {
        return Err(Error::config(format!("ai rule {rule} already exists")));
    }
    drop(runtime_state);
    state.update_config(|config| config.ai_rule_entries.push(rule))
}

/// 删除一条内置 AI 规则（`index` 为 1 起的序号）。返回被删掉的规则。
pub fn remove_ai_rule(state: &AppState, index: usize) -> Result<Rule> {
    let count = state.runtime().config.ai_rule_entries.len();
    if index == 0 || index > count {
        return Err(Error::not_found(format!(
            "ai rule index {index} is out of range (1..={count})"
        )));
    }
    let mut removed: Option<Rule> = None;
    state.update_config(|config| {
        if index <= config.ai_rule_entries.len() {
            removed = Some(config.ai_rule_entries.remove(index - 1));
        }
    })?;
    removed.ok_or_else(|| Error::not_found(format!("ai rule index {index} disappeared")))
}

/// 修改一条内置 AI 规则（`index` 为 1 起的序号，热生效）。返回修改前的规则。
pub fn update_ai_rule(state: &AppState, index: usize, rule: Rule) -> Result<Rule> {
    validate_rule_nodes(state, &rule)?;
    let count = state.runtime().config.ai_rule_entries.len();
    if index == 0 || index > count {
        return Err(Error::not_found(format!(
            "ai rule index {index} is out of range (1..={count})"
        )));
    }
    let mut previous: Option<Rule> = None;
    state.update_config(|config| {
        if index <= config.ai_rule_entries.len() {
            let old = config.ai_rule_entries[index - 1].clone();
            if old != rule {
                config.ai_rule_entries[index - 1] = rule.clone();
                previous = Some(old);
            }
        }
    })?;
    previous.ok_or_else(|| Error::not_found(format!("ai rule index {index} disappeared")))
}

/// 校验规则里 `node:` 指定的固定节点必须存在（`node:auto` 不需要）。
fn validate_rule_nodes(state: &AppState, rule: &Rule) -> Result<()> {
    if let Some(br_core::router::NodeSelector::Fixed(name)) = &rule.node {
        if state.runtime().config.find_node(name).is_none() {
            return Err(Error::not_found(format!(
                "node {name:?} specified by the rule does not exist"
            )));
        }
    }
    Ok(())
}

/// 从规则列表中提取按进程分流的规则。
pub fn extract_process_rules(rules: &[Rule]) -> Vec<ProcessRule> {
    rules
        .iter()
        .filter_map(|rule| match &rule.matcher {
            Matcher::Process(process) => Some(ProcessRule {
                process: process.clone(),
                action: rule.action,
            }),
            _ => None,
        })
        .collect()
}

/// 覆盖按进程分流的规则表。
///
/// 其它类型的规则原样保留；进程规则被替换为新的列表并放在最前
/// （用户指定的进程优先级高于通用域名规则）。
pub fn set_process_rules(state: &AppState, items: &[ProcessRule]) -> Result<()> {
    let mut rules: Vec<Rule> = Vec::new();
    for item in items {
        let process = item.process.trim().to_ascii_lowercase();
        if process.is_empty() {
            return Err(Error::config("process rule must have a process name"));
        }
        if process.contains(char::is_whitespace) || process.contains('/') || process.contains('\\') {
            return Err(Error::config(format!(
                "process rule {process:?} must be a plain process name (e.g. youtube-dl.exe)"
            )));
        }
        rules.push(Rule::new(
            Matcher::Process(process),
            item.action,
        ));
    }
    state.update_config(|config| {
        let mut kept: Vec<Rule> = config
            .rules
            .iter()
            .filter(|rule| !matches!(rule.matcher, Matcher::Process(_)))
            .cloned()
            .collect();
        kept.splice(0..0, rules.clone());
        config.rules = kept;
    })
}

/// profiles 目录（与配置文件同级）。
pub fn profiles_dir(state: &AppState) -> PathBuf {
    state
        .config_path
        .parent()
        .map(|dir| dir.join("profiles"))
        .unwrap_or_else(|| PathBuf::from("profiles"))
}

/// 列出 profiles 目录下的配置名（按名称排序）。
pub fn list_profiles(state: &AppState) -> Result<Vec<String>> {
    let dir = profiles_dir(state);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    let entries = std::fs::read_dir(&dir).map_err(|error| {
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("read profiles dir {}: {error}", dir.display()),
        ))
    })?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|ext| ext == "conf") {
            if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    Ok(names)
}

/// 校验 profile 名称（只允许安全文件名，杜绝路径穿越）。
pub fn validate_profile_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(Error::config("profile name must not be empty"));
    }
    let file = if trimmed.ends_with(".conf") {
        trimmed.to_string()
    } else {
        format!("{trimmed}.conf")
    };
    let stem = file.trim_end_matches(".conf");
    if stem.is_empty() {
        return Err(Error::config("profile name must not be empty"));
    }
    if stem.contains("..") {
        return Err(Error::config("profile name must not contain '..'"));
    }
    if !stem
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.')
    {
        return Err(Error::config(format!(
            "profile name {trimmed:?} may only contain letters, digits, '-', '_' and '.'"
        )));
    }
    Ok(file)
}

/// 把当前配置另存为 profile（同名覆盖）。
pub fn save_profile(state: &AppState, name: &str) -> Result<String> {
    let file = validate_profile_name(name)?;
    let dir = profiles_dir(state);
    std::fs::create_dir_all(&dir).map_err(|error| {
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("create profiles dir {}: {error}", dir.display()),
        ))
    })?;
    let target = dir.join(&file);
    std::fs::copy(&state.config_path, &target).map_err(|error| {
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("save profile {}: {error}", target.display()),
        ))
    })?;
    Ok(file)
}

/// 创建 profile（同名的已存在时报错，避免误覆盖）。
pub fn create_profile(state: &AppState, name: &str) -> Result<String> {
    let file = validate_profile_name(name)?;
    let target = profiles_dir(state).join(&file);
    if target.exists() {
        return Err(Error::config(format!(
            "profile {file} already exists"
        )));
    }
    save_profile(state, &file)
}

/// 切换到指定 profile：用该配置替换当前配置并热重载。
pub fn switch_profile(state: &AppState, name: &str) -> Result<String> {
    let file = validate_profile_name(name)?;
    let source = profiles_dir(state).join(&file);
    if !source.is_file() {
        return Err(Error::not_found(format!(
            "profile {file} does not exist in {}",
            profiles_dir(state).display()
        )));
    }
    let text = std::fs::read_to_string(&source).map_err(|error| {
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("read profile {}: {error}", source.display()),
        ))
    })?;
    // 先解析校验，非法配置不落盘。
    let config = Config::parse(&text)?;
    config.validate()?;
    let content = format!("# profile: {file}\n{}", config.to_text());
    write_atomic(&state.config_path, &content)?;
    state.reload()?;
    state.set_current_profile(&file);
    Ok(file)
}

/// 删除档案文件（不能删除当前正在使用的档案）。
pub fn delete_profile(state: &AppState, name: &str) -> Result<String> {
    let file = validate_profile_name(name)?;
    if state.current_profile() == file {
        return Err(Error::config(format!(
            "profile {file} is currently in use; switch to another profile first"
        )));
    }
    let target = profiles_dir(state).join(&file);
    if !target.is_file() {
        return Err(Error::not_found(format!("profile {file} does not exist")));
    }
    std::fs::remove_file(&target).map_err(|error| {
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("delete profile {}: {error}", target.display()),
        ))
    })?;
    Ok(file)
}

/// 原子写入：先写临时文件再改名。
pub fn write_atomic(path: &std::path::Path, content: &str) -> Result<()> {
    let temp = path.with_extension("tmp");
    std::fs::write(&temp, content).map_err(|error| {
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("write {}: {error}", temp.display()),
        ))
    })?;
    std::fs::rename(&temp, path).map_err(|error| {
        let _ = std::fs::remove_file(&temp);
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("rename {} -> {}: {error}", temp.display(), path.display()),
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names_are_validated() {
        assert_eq!(validate_profile_name("work").unwrap(), "work.conf");
        assert_eq!(validate_profile_name("work.conf").unwrap(), "work.conf");
        assert_eq!(
            validate_profile_name("my-config_2").unwrap(),
            "my-config_2.conf"
        );
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../evil").is_err());
        assert!(validate_profile_name("a/b").is_err());
        assert!(validate_profile_name("a\\b").is_err());
        assert!(validate_profile_name("a b").is_err());
    }

    #[test]
    fn process_rules_are_extracted_from_rules() {
        let rules = vec![
            Rule::parse("domain:cn direct").unwrap(),
            Rule::parse("process:youtube-dl.exe proxy").unwrap(),
            Rule::parse("process:curl.exe direct").unwrap(),
        ];
        let extracted = extract_process_rules(&rules);
        assert_eq!(extracted.len(), 2);
        assert_eq!(extracted[0].process, "youtube-dl.exe");
        assert_eq!(extracted[0].action, Action::Proxy);
        assert_eq!(extracted[1].action, Action::Direct);
        assert_eq!(extracted[0].to_entry(), "youtube-dl.exe:proxy");
    }

    #[test]
    fn hot_field_validation_rejects_bad_values() {
        // 校验函数只依赖状态里的节点查询，这里只测不依赖状态的部分。
        assert!(validate_hot_value(
            &dummy_state(),
            "probe_target",
            "no-port"
        )
        .is_err());
        assert!(validate_hot_value(&dummy_state(), "probe_interval", "abc").is_err());
        assert!(validate_hot_value(&dummy_state(), "strategy", "nope").is_err());
        assert!(validate_hot_value(&dummy_state(), "egress_family", "nope").is_err());
        assert!(validate_hot_value(&dummy_state(), "egress_family", "ipv6").is_ok());
    }

    /// 出站地址族是热生效字段：写进运行期配置后立即影响出站地址构造。
    #[test]
    fn egress_family_hot_value_is_applied() {
        let mut config = br_core::config::Config::default();
        apply_hot_value(&mut config, "egress_family", "ipv6");
        assert_eq!(config.egress_family, br_core::router::AddressForm::IPv6);
        // 非法值不生效（正常流程里先由 validate_hot_value 拦下）。
        let mut config = br_core::config::Config::default();
        apply_hot_value(&mut config, "egress_family", "nope");
        assert_eq!(config.egress_family, br_core::router::AddressForm::Auto);
    }

    /// 按节点的出站地址族覆盖是热生效字段：写入表里，`auto` 取消覆盖。
    #[test]
    fn node_egress_hot_value_is_applied() {
        let mut config = br_core::config::Config::default();
        apply_hot_value(&mut config, "node_egress", "ipv6 香港 01");
        assert_eq!(
            config.node_egress.get("香港 01"),
            Some(&br_core::router::AddressForm::IPv6)
        );
        // auto = 取消覆盖，跟随全局设置。
        apply_hot_value(&mut config, "node_egress", "auto 香港 01");
        assert!(config.node_egress.is_empty());
        // 非法值不生效（正常流程里先由 validate_hot_value 拦下）。
        let mut config = br_core::config::Config::default();
        apply_hot_value(&mut config, "node_egress", "nope hk-01");
        assert!(config.node_egress.is_empty());
    }

    /// `node_egress` 的取值格式：`<族> <节点名>`，缺一不可。
    #[test]
    fn node_egress_value_format_is_checked() {
        assert!(parse_node_egress_value("ipv6 hk-01").is_ok());
        assert!(parse_node_egress_value("ipv6 香港 01").is_ok());
        assert!(parse_node_egress_value("ipv6").is_err());
        assert!(parse_node_egress_value("ipv6   ").is_err());
        assert!(parse_node_egress_value("nope hk-01").is_err());
    }

    /// 内置 AI 规则开关是热生效字段：`on` / `off` 都能生效，非法值被拦。
    #[test]
    fn ai_rules_hot_value_is_applied() {
        let mut config = br_core::config::Config::default();
        // 默认关闭（只是默认规则库，不参与路由）。
        assert!(!config.ai_rules);
        apply_hot_value(&mut config, "ai_rules", "on");
        assert!(config.ai_rules);
        apply_hot_value(&mut config, "ai_rules", "off");
        assert!(!config.ai_rules);
        // 非法值按关闭处理（正常流程里先由 validate_hot_value 拦下）。
        apply_hot_value(&mut config, "ai_rules", "nope");
        assert!(!config.ai_rules);
        // 校验函数：只接受布尔开关写法。
        let state = dummy_state();
        assert!(validate_hot_value(&state, "ai_rules", "on").is_ok());
        assert!(validate_hot_value(&state, "ai_rules", "off").is_ok());
        assert!(validate_hot_value(&state, "ai_rules", "maybe").is_err());
    }

    /// 添加 / 删除用户规则：写入运行期配置并保留顺序，删除按 1 起序号。
    #[test]
    fn rules_are_added_and_removed_hot() {
        let state = fresh_state("rules-hot");
        let rule = Rule::parse("domain:claude.ai proxy node:auto").unwrap();
        add_rule(&state, rule.clone()).expect("add rule");
        assert_eq!(state.runtime().config.rules.len(), 1);
        assert_eq!(state.runtime().config.rules[0].to_string(), rule.to_string());
        // 重复添加报错。
        assert!(add_rule(&state, rule.clone()).is_err());
        // 越界删除报 NotFound。
        assert!(remove_rule(&state, 2).is_err());
        assert!(remove_rule(&state, 0).is_err());
        // 删除成功并返回被删规则。
        let removed = remove_rule(&state, 1).expect("remove rule");
        assert_eq!(removed, rule);
        assert!(state.runtime().config.rules.is_empty());
    }

    /// 规则里 `node:` 指定的固定节点必须存在（`node:auto` 不需要）。
    #[test]
    fn rule_with_unknown_fixed_node_is_rejected() {
        let state = fresh_state("rules-fixed-node");
        let rule = Rule::parse("domain:claude.ai proxy node:不存在的节点").unwrap();
        assert!(add_rule(&state, rule).is_err());
        // node:auto 不依赖节点存在。
        let auto = Rule::parse("domain:claude.ai proxy node:auto").unwrap();
        assert!(add_rule(&state, auto).is_ok());
    }

    /// 修改用户规则（按 1 起序号，热生效）。
    #[test]
    fn rules_can_be_updated_hot() {
        let state = fresh_state("rules-update");
        let first = Rule::parse("domain:claude.ai proxy node:auto").unwrap();
        add_rule(&state, first.clone()).expect("add rule");
        let replacement = Rule::parse("domain:claude.ai direct").unwrap();
        let previous = update_rule(&state, 1, replacement.clone()).expect("update rule");
        assert_eq!(previous, first);
        assert_eq!(state.runtime().config.rules.len(), 1);
        assert_eq!(state.runtime().config.rules[0], replacement);
        // 越界 / 非法节点都要报错。
        assert!(update_rule(&state, 2, replacement.clone()).is_err());
        let bad = Rule::parse("domain:claude.ai proxy node:不存在的节点").unwrap();
        assert!(update_rule(&state, 1, bad).is_err());
    }

    /// 内置 AI 规则可逐条增 / 改 / 删（热生效）。
    #[test]
    fn ai_rules_can_be_added_updated_and_removed_hot() {
        let state = fresh_state("ai-rules-edit");
        let initial = state.runtime().config.ai_rule_entries.len();
        assert!(initial > 0, "默认应有一组内置 AI 规则");

        // 删一条：列表变短，被删的规则文本返回出来。
        let removed = remove_ai_rule(&state, 1).expect("remove ai rule");
        assert_eq!(
            removed.to_string(),
            br_core::router::default_ai_rules()[0].to_string()
        );
        assert_eq!(
            state.runtime().config.ai_rule_entries.len(),
            initial - 1
        );
        assert!(remove_ai_rule(&state, 0).is_err());
        assert!(remove_ai_rule(&state, 999).is_err());

        // 改一条。
        let replacement = Rule::parse("domain:claude.ai direct").unwrap();
        let previous = update_ai_rule(&state, 1, replacement.clone()).expect("update ai rule");
        assert_ne!(previous, replacement);
        assert_eq!(state.runtime().config.ai_rule_entries[0], replacement);

        // 增一条。
        let extra = Rule::parse("domain:example.com proxy node:auto").unwrap();
        add_ai_rule(&state, extra.clone()).expect("add ai rule");
        assert_eq!(
            state.runtime().config.ai_rule_entries.last(),
            Some(&extra)
        );
        // 重复添加报错；固定节点不存在报错。
        assert!(add_ai_rule(&state, extra).is_err());
        let bad = Rule::parse("domain:example.com proxy node:不存在的节点").unwrap();
        assert!(add_ai_rule(&state, bad).is_err());
        // 被删光后列表为空，且不会补回默认。
        let remaining = state.runtime().config.ai_rule_entries.len();
        for index in (1..=remaining).rev() {
            remove_ai_rule(&state, index).expect("remove ai rule");
        }
        assert!(state.runtime().config.ai_rule_entries.is_empty());
    }

    /// 构造一个仅用于校验函数的空状态（不触碰运行时配置）。
    fn dummy_state() -> std::sync::Arc<AppState> {
        AppState::new(std::env::temp_dir().join("br-settings-test.conf")).expect("state")
    }

    /// 构造一份干净、独立的测试状态（每个测试一个独立配置文件，互不干扰）。
    fn fresh_state(name: &str) -> std::sync::Arc<AppState> {
        static COUNTER: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "br-settings-{name}-{}-{unique}.conf",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        AppState::new(path).expect("state")
    }
}
