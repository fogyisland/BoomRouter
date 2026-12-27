//! 云端节点池（跳板）守护：把 [`PoolAgent`] 接入守护进程。
//!
//! 职责划分：
//! - [`br_core::pool::agent::PoolAgent`]：纯状态机，负责注册、心跳、退避与注销；
//! - 本模块的 [`PoolSupervisor`]：把全局配置、WiFi 状态与本地统计喂给状态机，
//!   并维护一份可对外展示的 [`PoolSnapshot`]；
//! - `tasks::pool_loop`：每秒驱动一次 supervisor，并把事件写入日志。

use std::sync::Arc;

use br_core::config::Config;
use br_core::pool::agent::{AgentStats, PoolAgent, PoolAgentConfig, PoolBackend, PoolEvent};
use br_core::pool::api::{PoolAction, PoolClient};
use tokio::time::Instant;

use crate::wifi::WifiState;

/// 节点池运行状态快照（供控制接口与界面展示）。
#[derive(Debug, Clone, Default)]
pub struct PoolSnapshot {
    /// 总开关是否打开
    pub enabled: bool,
    /// 状态机状态：`disabled` / `idle` / `active` / `fatal`
    pub state: String,
    /// WiFi 状态：`connected` / `disconnected` / `unknown`
    pub wifi: String,
    /// agent 标识
    pub agent_id: String,
    /// 云端下发的反向隧道地址
    pub relay_url: Option<String>,
    /// 是否处于 drain（不再接受新连接）
    pub draining: bool,
    /// 心跳间隔（秒）
    pub heartbeat_interval_secs: u64,
    /// 会话过期时间（Unix 秒）
    pub expires_at: i64,
    /// 累计注册次数
    pub registrations: u64,
    /// 最近一次错误
    pub last_error: Option<String>,
    /// 最近一次错误的类别（`unauthorized` / `forbidden` / `network` 等；无错误为空）
    pub last_error_kind: Option<String>,
    /// 云端下发的限流策略
    pub max_bandwidth_kbps: u32,
    pub max_conns: u32,
    pub daily_quota_mb: u32,
    pub blocked_ports: Vec<u16>,
}

/// 节点池 supervisor：驱动状态机并维护快照。
pub struct PoolSupervisor {
    /// 固定后端（单元测试注入）；生产环境为 `None`，按 URL 创建客户端。
    fixed_backend: Option<Arc<dyn PoolBackend>>,
    /// 当前客户端后端及其对应的 API 地址。
    client: Option<Arc<PoolClient>>,
    client_url: Option<String>,
    /// 客户端使用的设备令牌（令牌变化时必须重建客户端）。
    client_token: Option<String>,
    /// 当前状态机。
    agent: Option<PoolAgent>,
    /// 已应用到状态机的配置（用于检测变化）。
    applied: Option<PoolAgentConfig>,
    /// supervisor 层面的错误（例如缺少地址或令牌）。
    supervisor_error: Option<String>,
}

impl Default for PoolSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl PoolSupervisor {
    /// 创建 supervisor（生产模式：按配置动态创建 HTTP 客户端）。
    pub fn new() -> Self {
        Self {
            fixed_backend: None,
            client: None,
            client_url: None,
            client_token: None,
            agent: None,
            applied: None,
            supervisor_error: None,
        }
    }

    /// 创建 supervisor 并注入固定后端（单元测试用）。
    pub fn with_backend(backend: Arc<dyn PoolBackend>) -> Self {
        Self {
            fixed_backend: Some(backend),
            client: None,
            client_url: None,
            client_token: None,
            agent: None,
            applied: None,
            supervisor_error: None,
        }
    }

    /// 驱动一次状态机，返回本次产生的事件。
    pub async fn tick(
        &mut self,
        config: &Config,
        wifi: WifiState,
        stats: &AgentStats,
        now: Instant,
    ) -> Vec<PoolEvent> {
        let desired = agent_config_from(config);
        // 缺少地址或令牌时不注册：即使后端可用也不能凭空连接。
        if config.pool_url.is_none() || config.pool_token.is_none() {
            // 总开关关闭时不报缺失项，避免面板出现无意义的告警。
            self.supervisor_error = if config.pool_enabled {
                Some(missing_settings_message(config))
            } else {
                None
            };
            // 停止当前会话（若有），等待配置补齐后再注册。
            if let Some(mut agent) = self.agent.take() {
                self.applied = None;
                return agent.shutdown(now).await;
            }
            return Vec::new();
        }
        let Some(backend) = self.backend_for(config) else {
            self.supervisor_error = Some(missing_settings_message(config));
            if let Some(mut agent) = self.agent.take() {
                self.applied = None;
                return agent.shutdown(now).await;
            }
            return Vec::new();
        };
        self.supervisor_error = None;

        let rebuilt = self.agent.is_none();
        if rebuilt {
            let agent = PoolAgent::new(desired.clone(), backend);
            self.agent = Some(agent);
            self.applied = Some(desired);
        } else if self.applied.as_ref() != Some(&desired) {
            if let Some(agent) = self.agent.as_mut() {
                agent.set_config(desired.clone());
            }
            self.applied = Some(desired);
        }

        let Some(agent) = self.agent.as_mut() else {
            return Vec::new();
        };
        agent.tick(wifi.is_connected(), stats, now).await
    }

    /// 退出前注销当前会话。
    pub async fn shutdown(&mut self, now: Instant) -> Vec<PoolEvent> {
        let Some(mut agent) = self.agent.take() else {
            return Vec::new();
        };
        self.applied = None;
        agent.shutdown(now).await
    }

    /// 中继接入点、会话令牌与数据面 TLS 指纹（agent 侧建立反向隧道时使用）。
    pub fn relay_endpoint(&self) -> Option<(String, String, String)> {
        self.agent
            .as_ref()
            .and_then(|agent| agent.relay_endpoint())
    }

    /// 服务端策略句柄：心跳循环刷新，反向隧道任务实时读取。
    ///
    /// agent 尚未创建时返回独立的空策略句柄（等价于全部不限）。
    pub fn policy_handle(&self) -> br_core::pool::relay_agent::SharedPolicy {
        self.agent
            .as_ref()
            .map(|agent| agent.policy_handle())
            .unwrap_or_else(|| {
                Arc::new(std::sync::Mutex::new(br_core::pool::api::PoolPolicy::default()))
            })
    }

    /// 生成当前状态快照。
    pub fn snapshot(&self, wifi: WifiState) -> PoolSnapshot {
        let mut snapshot = PoolSnapshot {
            wifi: wifi.as_str().to_string(),
            ..PoolSnapshot::default()
        };
        let Some(agent) = &self.agent else {
            snapshot.state = "disabled".to_string();
            snapshot.last_error = self.supervisor_error.clone();
            return snapshot;
        };
        let config = agent.config();
        snapshot.enabled = config.enabled;
        snapshot.agent_id = config.agent_id.clone();
        snapshot.state = match agent.state() {
            br_core::pool::AgentState::Disabled => "disabled",
            br_core::pool::AgentState::Idle { .. } => "idle",
            br_core::pool::AgentState::Active(_) => "active",
            br_core::pool::AgentState::Fatal { .. } => "fatal",
        }
        .to_string();
        snapshot.registrations = agent.registrations();
        snapshot.last_error = agent.last_error().map(str::to_string);
        snapshot.last_error_kind = agent.last_error_kind().map(str::to_string);
        if snapshot.last_error.is_none() {
            // agent 无错误时回退到 supervisor 层错误（缺配置等），此类错误没有类别。
            snapshot.last_error = self.supervisor_error.clone();
            snapshot.last_error_kind = None;
        }
        if let Some(session) = agent.session() {
            snapshot.draining = session.is_draining();
            snapshot.heartbeat_interval_secs = session.heartbeat_interval().as_secs();
            snapshot.expires_at = session.expires_at();
            snapshot.relay_url = session.relay().map(|relay| relay.url.clone());
            let policy = session.policy();
            snapshot.max_bandwidth_kbps = policy.max_bandwidth_kbps;
            snapshot.max_conns = policy.max_conns;
            snapshot.daily_quota_mb = policy.daily_quota_mb;
            snapshot.blocked_ports = policy.blocked_ports.clone();
        }
        snapshot
    }

    /// 获取（或创建）与当前配置匹配的后端。
    fn backend_for(&mut self, config: &Config) -> Option<Arc<dyn PoolBackend>> {
        if let Some(backend) = &self.fixed_backend {
            return Some(backend.clone());
        }
        let url = config.pool_url.clone()?;
        let token = config.pool_token.clone()?;
        let stale = self.client.is_none()
            || self.client_url.as_deref() != Some(url.as_str())
            || self.client_token.as_deref() != Some(token.as_str());
        if stale {
            self.client = Some(Arc::new(PoolClient::new(&url, &token)));
            self.client_url = Some(url);
            self.client_token = Some(token);
            // 后端变化意味着会话需要重建。
            self.agent = None;
            self.applied = None;
        }
        self.client
            .as_ref()
            .map(|client| Arc::clone(client) as Arc<dyn PoolBackend>)
    }
}

/// 从全局配置构造 agent 配置。
fn agent_config_from(config: &Config) -> PoolAgentConfig {
    PoolAgentConfig {
        enabled: config.pool_enabled,
        agent_id: config.pool_agent_id.clone().unwrap_or_default(),
        name: config.pool_name.clone().unwrap_or_else(host_name),
        platform: platform_label().to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        nat_type: "unknown".to_string(),
        max_bandwidth_kbps: 0,
        max_conns: 0,
        daily_quota_mb: 0,
    }
}

/// 缺少必要配置时的提示。
fn missing_settings_message(config: &Config) -> String {
    if config.pool_url.is_none() && config.pool_token.is_none() {
        "缺少 pool_url 与 pool_token".to_string()
    } else if config.pool_url.is_none() {
        "缺少 pool_url".to_string()
    } else {
        "缺少 pool_token".to_string()
    }
}

/// 平台标识。
pub fn platform_label() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "other"
    }
}

/// 展示名称：优先取主机名。
pub fn host_name() -> String {
    let raw = if cfg!(target_os = "windows") {
        std::env::var("COMPUTERNAME").ok()
    } else {
        std::env::var("HOSTNAME").ok()
    };
    match raw {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ => "boomingrouter".to_string(),
    }
}

/// 生成随机的 agent 标识（持久化到配置，避免重复注册成新设备）。
pub fn generate_agent_id() -> String {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 16];
    let result = ring::rand::SystemRandom::new().fill(&mut bytes);
    if result.is_err() {
        // 随机源失败时退化为时间戳 + 进程号，保证标识唯一性。
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or_default();
        return format!("br-{stamp:x}-{:x}", std::process::id());
    }
    let mut out = String::with_capacity(35);
    out.push_str("br-");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 把事件转成可读日志。
pub fn describe_event(event: &PoolEvent) -> String {
    match event {
        PoolEvent::Registered {
            agent_id,
            heartbeat_interval_secs,
            relay_url,
        } => format!(
            "registered as {agent_id} (heartbeat {heartbeat_interval_secs}s, relay {})",
            relay_url.as_deref().unwrap_or("(none)")
        ),
        PoolEvent::Heartbeat { seq, action } => {
            format!("heartbeat #{seq} -> {}", action_name(*action))
        }
        PoolEvent::Deregistered { reason } => format!("deregistered ({reason})"),
        PoolEvent::RegisterFailed { error } => format!("register failed: {error}"),
        PoolEvent::HeartbeatFailed { error } => format!("heartbeat failed: {error}"),
        PoolEvent::Fatal { error } => format!("fatal: {error}"),
    }
}

/// 控制指令的可读名称。
fn action_name(action: PoolAction) -> &'static str {
    match action {
        PoolAction::Keep => "keep",
        PoolAction::Drain => "drain",
        PoolAction::Deregister => "deregister",
    }
}

/// 心跳间隔上限（秒），用于界面展示。
pub const MAX_HEARTBEAT_INTERVAL_SECS: u64 = 3600;

/// 心跳退避上限（秒）。
pub const MAX_BACKOFF_SECS: u64 = 300;

/// 供测试使用：构造一个最小可用配置。
#[cfg(test)]
fn test_config() -> Config {
    Config::default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use br_core::pool::api::{
        DeregisterRequest, HeartbeatRequest, HeartbeatResponse, PoolApiError, RegisterRequest,
        RegisterResponse,
    };
    use br_core::pool::agent::BoxFuture;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// 测试用后端：记录调用并返回预设响应。
    struct MockBackend {
        register: Mutex<VecDeque<Result<RegisterResponse, PoolApiError>>>,
        heartbeat: Mutex<VecDeque<Result<HeartbeatResponse, PoolApiError>>>,
        calls: Mutex<usize>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                register: Mutex::new(VecDeque::new()),
                heartbeat: Mutex::new(VecDeque::new()),
                calls: Mutex::new(0),
            }
        }

        fn call_count(&self) -> usize {
            *self.calls.lock().unwrap()
        }
    }

    impl PoolBackend for MockBackend {
        fn register<'a>(
            &'a self,
            _request: &'a RegisterRequest,
        ) -> BoxFuture<'a, Result<RegisterResponse, PoolApiError>> {
            *self.calls.lock().unwrap() += 1;
            let result = self
                .register
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| {
                    Err(PoolApiError::Protocol("no scripted register response".to_string()))
                });
            Box::pin(async move { result })
        }

        fn heartbeat<'a>(
            &'a self,
            _session_token: &'a str,
            _request: &'a HeartbeatRequest,
        ) -> BoxFuture<'a, Result<HeartbeatResponse, PoolApiError>> {
            *self.calls.lock().unwrap() += 1;
            let result = self
                .heartbeat
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| {
                    Err(PoolApiError::Protocol("no scripted heartbeat response".to_string()))
                });
            Box::pin(async move { result })
        }

        fn deregister<'a>(
            &'a self,
            _session_token: &'a str,
            _request: &'a DeregisterRequest,
        ) -> BoxFuture<'a, Result<(), PoolApiError>> {
            Box::pin(async move { Ok(()) })
        }
    }

    #[test]
    fn agent_id_and_platform_are_stable() {
        let id = generate_agent_id();
        assert!(id.starts_with("br-"));
        assert_eq!(id.len(), 35);
        assert_ne!(id, generate_agent_id());
        assert!(!platform_label().is_empty());
        assert!(!host_name().is_empty());
    }

    #[test]
    fn snapshot_reports_disabled_without_agent() {
        let supervisor = PoolSupervisor::new();
        let snapshot = supervisor.snapshot(WifiState::Disconnected);
        assert_eq!(snapshot.state, "disabled");
        assert_eq!(snapshot.wifi, "disconnected");
        assert!(snapshot.last_error.is_none());
    }

    #[tokio::test]
    async fn missing_settings_are_reported_and_block_registration() {
        let backend = Arc::new(MockBackend::new());
        let mut supervisor = PoolSupervisor::with_backend(backend.clone());
        let mut config = test_config();
        config.pool_enabled = true;
        config.pool_agent_id = Some("agent-x".to_string());

        let now = Instant::now();
        let events = supervisor
            .tick(
                &config,
                WifiState::Connected,
                &AgentStats::default(),
                now,
            )
            .await;
        assert!(events.is_empty());
        assert_eq!(backend.call_count(), 0);

        let snapshot = supervisor.snapshot(WifiState::Connected);
        assert_eq!(snapshot.state, "disabled");
        assert!(snapshot.last_error.unwrap().contains("pool_url"));
    }

    #[tokio::test]
    async fn registers_when_enabled_and_wifi_connected() {
        let backend = Arc::new(MockBackend::new());
        backend.register.lock().unwrap().push_back(Ok(RegisterResponse {
            agent_id: "agent-x".to_string(),
            session_token: "sess".to_string(),
            heartbeat_interval_secs: 30,
            expires_at: 0,
            relay: None,
            policy: Default::default(),
        }));
        let mut supervisor = PoolSupervisor::with_backend(backend.clone());
        let mut config = test_config();
        config.pool_enabled = true;
        config.pool_agent_id = Some("agent-x".to_string());
        config.pool_url = Some("https://pool.example.com".to_string());
        config.pool_token = Some("dev-token".to_string());
        config.pool_name = Some("测试".to_string());

        let now = Instant::now();
        let events = supervisor
            .tick(
                &config,
                WifiState::Connected,
                &AgentStats::default(),
                now,
            )
            .await;
        assert_eq!(events.len(), 1);
        assert!(matches!(events[0], PoolEvent::Registered { .. }));
        assert_eq!(backend.call_count(), 1);

        let snapshot = supervisor.snapshot(WifiState::Connected);
        assert_eq!(snapshot.state, "active");
        assert!(snapshot.enabled);
        assert_eq!(snapshot.agent_id, "agent-x");
        assert_eq!(snapshot.heartbeat_interval_secs, 30);
    }

    #[tokio::test]
    async fn wifi_disconnect_prevents_registration() {
        let backend = Arc::new(MockBackend::new());
        let mut supervisor = PoolSupervisor::with_backend(backend.clone());
        let mut config = test_config();
        config.pool_enabled = true;
        config.pool_agent_id = Some("agent-x".to_string());
        config.pool_url = Some("https://pool.example.com".to_string());
        config.pool_token = Some("dev-token".to_string());

        let now = Instant::now();
        supervisor
            .tick(
                &config,
                WifiState::Disconnected,
                &AgentStats::default(),
                now,
            )
            .await;
        assert_eq!(backend.call_count(), 0);
        let snapshot = supervisor.snapshot(WifiState::Disconnected);
        assert_eq!(snapshot.state, "idle");
        assert!(!snapshot.enabled || snapshot.state == "idle");
    }

    #[test]
    fn event_descriptions_are_readable() {
        let event = PoolEvent::Heartbeat {
            seq: 3,
            action: PoolAction::Drain,
        };
        assert!(describe_event(&event).contains("drain"));
        let event = PoolEvent::Deregistered {
            reason: "wifi unavailable".to_string(),
        };
        assert!(describe_event(&event).contains("wifi unavailable"));
    }

    #[tokio::test]
    async fn policy_handle_reflects_latest_server_policy() {
        use br_core::pool::api::{HeartbeatResponse, PoolPolicy, PoolAction};

        let backend = Arc::new(MockBackend::new());
        backend.register.lock().unwrap().push_back(Ok(RegisterResponse {
            agent_id: "agent-x".to_string(),
            session_token: "sess".to_string(),
            heartbeat_interval_secs: 30,
            expires_at: 0,
            relay: None,
            policy: PoolPolicy {
                max_bandwidth_kbps: 10240,
                max_conns: 32,
                daily_quota_mb: 1024,
                blocked_ports: vec![25, 445],
            },
        }));
        let mut supervisor = PoolSupervisor::with_backend(backend.clone());
        let mut config = test_config();
        config.pool_enabled = true;
        config.pool_agent_id = Some("agent-x".to_string());
        config.pool_url = Some("https://pool.example.com".to_string());
        config.pool_token = Some("dev-token".to_string());

        let now = Instant::now();
        supervisor
            .tick(&config, WifiState::Connected, &AgentStats::default(), now)
            .await;
        let handle = supervisor.policy_handle();
        {
            let guard = handle.lock().unwrap();
            assert_eq!(guard.max_bandwidth_kbps, 10240);
            assert_eq!(guard.max_conns, 32);
            assert_eq!(guard.daily_quota_mb, 1024);
            assert_eq!(guard.blocked_ports, vec![25, 445]);
        }

        // 心跳带回新策略（收紧配额）→ 共享句柄实时更新。
        backend.heartbeat.lock().unwrap().push_back(Ok(HeartbeatResponse {
            action: PoolAction::Keep,
            heartbeat_interval_secs: Some(30),
            expires_at: None,
            relay: None,
            policy: Some(PoolPolicy {
                max_bandwidth_kbps: 1024,
                max_conns: 8,
                daily_quota_mb: 512,
                blocked_ports: vec![25],
            }),
        }));
        // 前进一个心跳周期，确保状态机真正发出心跳而不是空转。
        supervisor
            .tick(
                &config,
                WifiState::Connected,
                &AgentStats::default(),
                now + Duration::from_secs(60),
            )
            .await;
        let guard = handle.lock().unwrap();
        assert_eq!(guard.max_bandwidth_kbps, 1024);
        assert_eq!(guard.max_conns, 8);
        assert_eq!(guard.daily_quota_mb, 512);
        assert_eq!(guard.blocked_ports, vec![25]);
    }
}
