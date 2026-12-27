//! 极简 `.env` 解析与端口覆盖。
//!
//! `.env` 与 `BOOMRouter.conf` 同目录（Windows 默认 `%APPDATA%\BOOMRouter\.env`），
//! 作用是把「后端端口」收敛到单一来源：守护进程按它绑定控制接口与代理入站，
//! 桌面端 / 网页面板按它连接——改一处即可整体换端口。
//!
//! 支持的键（大小写不敏感）：
//! - `BR_API=host:port`      控制接口完整地址，覆盖 `BOOMRouter.conf` 的 `api`
//! - `BR_API_PORT=port`      只改控制接口端口（host 沿用 `BOOMRouter.conf`）
//! - `BR_LISTEN=host:port`   代理入站完整地址，覆盖 `BOOMRouter.conf` 的 `listen`
//! - `BR_LISTEN_PORT=port`   只改代理入站端口
//! - `BR_API_TOKEN=token`     控制接口令牌，覆盖 `BOOMRouter.conf` 的 `api_token`
//!
//! 解析规则：`KEY=VALUE`、`#` 注释、可选 `export` 前缀、值可带单/双引号。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::config::Config;

/// 解析 `.env` 文本（键统一转成大写，便于大小写不敏感匹配）。
pub fn parse(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_uppercase();
        if key.is_empty() {
            continue;
        }
        let mut value = value.trim();
        for quote in ['"', '\''] {
            if value.len() >= 2 && value.starts_with(quote) && value.ends_with(quote) {
                value = &value[1..value.len() - 1];
                break;
            }
        }
        out.insert(key, value.trim().to_string());
    }
    out
}

/// 读取 `.env` 文件；文件不存在或读失败时返回空表（等价于没有覆盖项）。
pub fn load(path: &Path) -> BTreeMap<String, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse(&text),
        Err(_) => BTreeMap::new(),
    }
}

/// `.env` 路径：与配置文件同目录同名（`BOOMRouter.conf` → `.env`）。
pub fn env_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|dir| dir.join(".env"))
        .unwrap_or_else(|| PathBuf::from(".env"))
}

/// 替换地址里的端口（`127.0.0.1:10808` + `19090` → `127.0.0.1:19090`）。
/// 供 BOOMRouter-relay 等组件复用（`.env` 里只给端口时沿用原 host）。
pub fn replace_port(address: &str, port: &str) -> Option<String> {
    let address = address.trim();
    let (host, _) = address.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    Some(format!("{host}:{port}"))
}

/// `.env` 带来的端口类覆盖项（同时记住 `BOOMRouter.conf` 的原值，便于保存配置时还原）。
#[derive(Debug, Clone, Default)]
pub struct EnvOverrides {
    /// 覆盖后的控制接口地址。
    pub api: Option<String>,
    /// 覆盖后的代理入站地址。
    pub listen: Option<String>,
    /// 覆盖后的控制接口令牌。
    pub api_token: Option<String>,
    /// `BOOMRouter.conf` 里的原始控制接口地址。
    pub base_api: String,
    /// `BOOMRouter.conf` 里的原始代理入站地址。
    pub base_listen: String,
    /// `BOOMRouter.conf` 里的原始控制接口令牌。
    pub base_api_token: Option<String>,
}

impl EnvOverrides {
    /// 根据 `.env` 内容与 `BOOMRouter.conf` 原始配置计算覆盖项。
    ///
    /// 完整地址（`BR_API` / `BR_LISTEN`）优先于只给端口（`BR_API_PORT` / `BR_LISTEN_PORT`）。
    pub fn from_env(env: &BTreeMap<String, String>, base: &Config) -> Self {
        let api = env
            .get("BR_API")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .or_else(|| {
                env.get("BR_API_PORT")
                    .map(|port| port.trim())
                    .filter(|port| !port.is_empty())
                    .and_then(|port| replace_port(&base.api, port))
            });
        let listen = env
            .get("BR_LISTEN")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .or_else(|| {
                env.get("BR_LISTEN_PORT")
                    .map(|port| port.trim())
                    .filter(|port| !port.is_empty())
                    .and_then(|port| replace_port(&base.listen, port))
            });
        let api_token = env
            .get("BR_API_TOKEN")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        Self {
            api,
            listen,
            api_token,
            base_api: base.api.clone(),
            base_listen: base.listen.clone(),
            base_api_token: base.api_token.clone(),
        }
    }

    /// 是否存在覆盖项。
    pub fn is_empty(&self) -> bool {
        self.api.is_none() && self.listen.is_none() && self.api_token.is_none()
    }

    /// 把覆盖项应用到生效配置（内存里的运行配置）。
    pub fn apply(&self, config: &mut Config) {
        if let Some(api) = &self.api {
            config.api = api.clone();
        }
        if let Some(listen) = &self.listen {
            config.listen = listen.clone();
        }
        if let Some(token) = &self.api_token {
            config.api_token = Some(token.clone());
        }
    }

    /// 保存配置前还原 `BOOMRouter.conf` 的原值：端口以 `.env` 为准，不该被回写进配置文件。
    ///
    /// **只还原 `.env` 真正接管了的字段**：没有覆盖项时必须保留运行期改过的值，
    /// 否则「改了监听地址 / 控制端口」会在下一次保存配置时被悄悄改回去。
    pub fn restore(&self, config: &mut Config) {
        if self.api.is_some() {
            config.api = self.base_api.clone();
        }
        if self.listen.is_some() {
            config.listen = self.base_listen.clone();
        }
        if self.api_token.is_some() {
            config.api_token = self.base_api_token.clone();
        }
    }

    /// 人类可读的覆盖说明（用于启动日志）。
    pub fn describe(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(api) = &self.api {
            out.push(format!("api={api}"));
        }
        if let Some(listen) = &self.listen {
            out.push(format!("listen={listen}"));
        }
        if self.api_token.is_some() {
            out.push("api_token=***".to_string());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> Config {
        Config {
            api: "127.0.0.1:19091".to_string(),
            listen: "127.0.0.1:10810".to_string(),
            api_token: None,
            ..Default::default()
        }
    }

    #[test]
    fn parses_comments_quotes_and_export() {
        let env = parse(
            "# comment\n\nBR_API=127.0.0.1:19191\nexport BR_LISTEN_PORT = 10811\nFOO=\"bar baz\"\ninvalid_line\n",
        );
        assert_eq!(env.get("BR_API").map(String::as_str), Some("127.0.0.1:19191"));
        assert_eq!(env.get("BR_LISTEN_PORT").map(String::as_str), Some("10811"));
        assert_eq!(env.get("FOO").map(String::as_str), Some("bar baz"));
        assert!(!env.contains_key("INVALID_LINE"));
    }

    #[test]
    fn port_only_override_keeps_host() {
        let mut env = BTreeMap::new();
        env.insert("BR_API_PORT".to_string(), "19999".to_string());
        env.insert(
            "BR_LISTEN".to_string(),
            "0.0.0.0:10888".to_string(),
        );
        let overrides = EnvOverrides::from_env(&env, &base_config());
        let mut config = base_config();
        overrides.apply(&mut config);
        assert_eq!(config.api, "127.0.0.1:19999");
        assert_eq!(config.listen, "0.0.0.0:10888");
    }

    #[test]
    fn full_address_wins_over_port_only() {
        let mut env = BTreeMap::new();
        env.insert("BR_API".to_string(), "0.0.0.0:12345".to_string());
        env.insert("BR_API_PORT".to_string(), "9999".to_string());
        let overrides = EnvOverrides::from_env(&env, &base_config());
        assert_eq!(overrides.api.as_deref(), Some("0.0.0.0:12345"));
    }

    #[test]
    fn restore_returns_br_conf_values() {
        let mut env = BTreeMap::new();
        env.insert("BR_API".to_string(), "127.0.0.1:19191".to_string());
        env.insert("BR_API_TOKEN".to_string(), "secret".to_string());
        let overrides = EnvOverrides::from_env(&env, &base_config());
        let mut config = base_config();
        overrides.apply(&mut config);
        assert_eq!(config.api, "127.0.0.1:19191");
        assert_eq!(config.api_token.as_deref(), Some("secret"));
        overrides.restore(&mut config);
        assert_eq!(config.api, "127.0.0.1:19091");
        assert!(config.api_token.is_none());
    }

    #[test]
    fn missing_env_yields_no_overrides() {
        let overrides = EnvOverrides::from_env(&BTreeMap::new(), &base_config());
        assert!(overrides.is_empty());
    }

    #[test]
    fn restore_keeps_runtime_changes_when_env_does_not_manage_the_field() {
        // 没有 .env 覆盖时，保存配置**不能**把运行期改过的监听地址/端口改回去。
        let overrides = EnvOverrides::from_env(&BTreeMap::new(), &base_config());
        let mut config = base_config();
        config.listen = "0.0.0.0:10808".to_string();
        config.api = "127.0.0.1:19091".to_string();
        overrides.restore(&mut config);
        assert_eq!(config.listen, "0.0.0.0:10808");
        assert_eq!(config.api, "127.0.0.1:19091");

        // 只有 .env 真的接管了 listen 时，才还原成配置文件里的原值。
        let mut env = BTreeMap::new();
        env.insert("BR_LISTEN".to_string(), "0.0.0.0:10888".to_string());
        let overrides = EnvOverrides::from_env(&env, &base_config());
        let mut config = base_config();
        overrides.apply(&mut config);
        assert_eq!(config.listen, "0.0.0.0:10888");
        overrides.restore(&mut config);
        assert_eq!(config.listen, "127.0.0.1:10810");
        // api 没被 .env 接管 → 保持运行期的值。
        assert_eq!(config.api, "127.0.0.1:19091");
    }

    #[test]
    fn env_path_is_sibling_of_config() {
        let path = env_path(Path::new("C:/Users/x/AppData/Roaming/BOOMRouter/BOOMRouter.conf"));
        assert!(path.ends_with("BOOMRouter/.env") || path.ends_with("BOOMRouter\\.env"));
    }
}
