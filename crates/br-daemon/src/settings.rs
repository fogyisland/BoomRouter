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
    pub probe_target: String,
    pub probe_interval: u64,
    pub probe_timeout: u64,
    pub strategy: String,
    pub subscription: Option<String>,
    pub selected: Option<String>,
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
        probe_target: config.probe_target.clone(),
        probe_interval: config.probe_interval,
        probe_timeout: config.probe_timeout,
        strategy: config.strategy.as_str().to_string(),
        subscription: config.subscription.clone(),
        selected: config.selected.clone(),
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
        "strategy" => {
            Strategy::parse(value)?;
        }
        "mode" => {
            br_core::config::ProxyMode::parse(value)?;
        }
        "dns_proxy" => {
            br_core::config::DnsProxy::parse(value)?;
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

/// 把热生效字段写进配置对象。
fn apply_hot_value(config: &mut Config, key: &str, value: &str) {
    match key {
        "probe_target" => config.probe_target = value.to_string(),
        "probe_interval" => config.probe_interval = value.parse().unwrap_or(0),
        "probe_timeout" => config.probe_timeout = value.parse().unwrap_or(0),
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
        _ => {}
    }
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
    }

    /// 构造一个仅用于校验函数的空状态（不触碰运行时配置）。
    fn dummy_state() -> std::sync::Arc<AppState> {
        AppState::new(std::env::temp_dir().join("br-settings-test.conf")).expect("state")
    }
}
