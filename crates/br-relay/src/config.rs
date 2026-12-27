//! 中继服务配置。
//!
//! 配置为行式指令（与 BoomingRouter 其他组件一致）：
//!
//! ```text
//! listen 0.0.0.0:9090
//! tunnel 0.0.0.0:9443
//! agent_token <设备令牌>
//! api_token <客户端接口令牌>
//! ticket_key <票据签名密钥>
//! db /data/br-relay.db
//! heartbeat_timeout 120
//! max_conns_per_agent 64
//! ```

use std::path::PathBuf;

use br_core::error::{Error, Result};

/// 中继配置。
#[derive(Debug, Clone)]
pub struct Config {
    /// 控制面监听地址
    pub listen: String,
    /// 数据面监听地址（agent 反向隧道）
    pub tunnel: String,
    /// agent 注册令牌（与 agent 的 `pool_token` 一致）
    pub agent_token: String,
    /// 客户端接口令牌（`/relay/nodes` / `/relay/tickets`，空表示不鉴权，仅建议回环使用）
    pub api_token: String,
    /// 票据签名密钥
    pub ticket_key: String,
    /// 持久化数据库路径（空表示只用内存）
    pub db_path: Option<PathBuf>,
    /// 心跳超时秒数
    pub heartbeat_timeout: u64,
    /// 单个 agent 的最大并发隧道数
    pub max_conns_per_agent: u32,
    /// 是否允许跳板访问私网目标（私有部署场景，默认关闭）
    pub allow_private_targets: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:9090".to_string(),
            tunnel: "0.0.0.0:9443".to_string(),
            agent_token: String::new(),
            api_token: String::new(),
            ticket_key: String::new(),
            db_path: None,
            heartbeat_timeout: 120,
            max_conns_per_agent: 64,
            allow_private_targets: false,
        }
    }
}

impl Config {
    /// 从文本解析配置。
    pub fn parse(text: &str) -> Result<Self> {
        let mut config = Config::default();
        // 兼容带 UTF-8 BOM 的配置文件（部分 Windows 编辑器会写入 BOM）。
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (index, raw_line) in text.lines().enumerate() {
            let line_number = index + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once(char::is_whitespace).ok_or_else(|| {
                Error::config(format!("line {line_number}: expected 'key value'"))
            })?;
            let key = key.to_ascii_lowercase();
            let value = value.trim();
            match key.as_str() {
                "listen" => config.listen = value.to_string(),
                "tunnel" => config.tunnel = value.to_string(),
                "agent_token" => config.agent_token = value.to_string(),
                "api_token" => config.api_token = value.to_string(),
                "ticket_key" => config.ticket_key = value.to_string(),
                "db" => {
                    config.db_path = if value.is_empty() || value.eq_ignore_ascii_case("off") {
                        None
                    } else {
                        Some(PathBuf::from(value))
                    }
                }
                "heartbeat_timeout" => {
                    config.heartbeat_timeout = value.parse().map_err(|_| {
                        Error::config(format!("line {line_number}: invalid heartbeat_timeout"))
                    })?;
                }
                "max_conns_per_agent" => {
                    config.max_conns_per_agent = value.parse().map_err(|_| {
                        Error::config(format!("line {line_number}: invalid max_conns_per_agent"))
                    })?;
                }
                "allow_private_targets" => {
                    config.allow_private_targets = matches!(
                        value.to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    );
                }
                other => {
                    return Err(Error::config(format!(
                        "line {line_number}: unknown directive {other:?}"
                    )))
                }
            }
        }
        config.validate()?;
        Ok(config)
    }

    /// 校验必填项。
    pub fn validate(&self) -> Result<()> {
        if self.agent_token.is_empty() {
            return Err(Error::config("agent_token is required"));
        }
        if self.ticket_key.len() < 16 {
            return Err(Error::config(
                "ticket_key must be at least 16 characters",
            ));
        }
        if self.heartbeat_timeout == 0 {
            return Err(Error::config("heartbeat_timeout must be greater than 0"));
        }
        if self.max_conns_per_agent == 0 {
            return Err(Error::config("max_conns_per_agent must be greater than 0"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates() {
        let text = "listen 0.0.0.0:9090\ntunnel 0.0.0.0:9443\nagent_token abc\napi_token client-secret\nticket_key 0123456789abcdef\ndb /tmp/relay.db\nheartbeat_timeout 90\nmax_conns_per_agent 8\n";
        let config = Config::parse(text).unwrap();
        assert_eq!(config.listen, "0.0.0.0:9090");
        assert_eq!(config.tunnel, "0.0.0.0:9443");
        assert_eq!(config.agent_token, "abc");
        assert_eq!(config.api_token, "client-secret");
        assert_eq!(config.heartbeat_timeout, 90);
        assert_eq!(config.max_conns_per_agent, 8);
        assert_eq!(config.db_path, Some(PathBuf::from("/tmp/relay.db")));
    }

    #[test]
    fn api_token_is_optional() {
        let config = Config::parse("agent_token abc\nticket_key 0123456789abcdef\n").unwrap();
        assert_eq!(config.api_token, "");
    }

    #[test]
    fn rejects_missing_credentials() {
        assert!(Config::parse("ticket_key 0123456789abcdef\n").is_err());
        assert!(Config::parse("agent_token abc\n").is_err());
        assert!(Config::parse("agent_token abc\nticket_key short\n").is_err());
        assert!(Config::parse("agent_token abc\nticket_key 0123456789abcdef\nunknown x\n").is_err());
    }
}
