//! 节点池 agent 生命周期状态机。
//!
//! 设计要点：
//! - 状态机不直接读取系统时间与网络状态：由调用方在每次 `tick` 传入 `wifi`、`stats` 与 `now`，
//!   因此可以在单元测试里用 mock 后端和任意时间点精确验证所有状态迁移。
//! - 通过 [`PoolBackend`] 抽象屏蔽 HTTP 细节，[`PoolClient`] 提供真实实现，测试使用 mock 实现。
//! - 任何错误都不会静默吞掉：要么转为事件返回给调用方，要么记录在 `last_error`。

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use super::api::{
    DeregisterRequest, HeartbeatRequest, HeartbeatResponse, PoolAction, PoolApiError, PoolClient,
    PoolPolicy, RegisterRequest, RegisterResponse, RelayEndpoint, MAX_HEARTBEAT_SECS,
    MIN_HEARTBEAT_SECS,
};

/// 装箱后的异步返回值（用于对象安全的 [`PoolBackend`]）。
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 指数退避的基数（秒）。
const BASE_BACKOFF_SECS: u64 = 2;
/// 指数退避的上限（秒）。
const MAX_BACKOFF_SECS: u64 = 300;
/// 服务端要求下线后的重新注册延迟（秒），避免立刻重连形成风暴。
const REREGISTER_DELAY_SECS: u64 = 30;
/// `Retry-After` 的上限（秒）。
const MAX_RETRY_AFTER_SECS: u64 = 3600;

/// 节点池后端抽象：真实实现为 [`PoolClient`]，测试使用 mock。
pub trait PoolBackend: Send + Sync {
    fn register<'a>(
        &'a self,
        request: &'a RegisterRequest,
    ) -> BoxFuture<'a, std::result::Result<RegisterResponse, PoolApiError>>;

    fn heartbeat<'a>(
        &'a self,
        session_token: &'a str,
        request: &'a HeartbeatRequest,
    ) -> BoxFuture<'a, std::result::Result<HeartbeatResponse, PoolApiError>>;

    fn deregister<'a>(
        &'a self,
        session_token: &'a str,
        request: &'a DeregisterRequest,
    ) -> BoxFuture<'a, std::result::Result<(), PoolApiError>>;
}

impl PoolBackend for PoolClient {
    fn register<'a>(
        &'a self,
        request: &'a RegisterRequest,
    ) -> BoxFuture<'a, std::result::Result<RegisterResponse, PoolApiError>> {
        Box::pin(async move { PoolClient::register(self, request).await })
    }

    fn heartbeat<'a>(
        &'a self,
        session_token: &'a str,
        request: &'a HeartbeatRequest,
    ) -> BoxFuture<'a, std::result::Result<HeartbeatResponse, PoolApiError>> {
        Box::pin(async move { PoolClient::heartbeat(self, session_token, request).await })
    }

    fn deregister<'a>(
        &'a self,
        session_token: &'a str,
        request: &'a DeregisterRequest,
    ) -> BoxFuture<'a, std::result::Result<(), PoolApiError>> {
        Box::pin(async move { PoolClient::deregister(self, session_token, request).await })
    }
}

/// agent 静态配置（来自全局配置 `pool_*` 指令）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolAgentConfig {
    /// 总开关（默认关闭）
    pub enabled: bool,
    /// 设备稳定标识
    pub agent_id: String,
    /// 节点池中展示的名称
    pub name: String,
    /// 平台标识（`windows` / `android` / `linux` / `router`）
    pub platform: String,
    /// 客户端版本
    pub version: String,
    /// NAT 类型（`unknown` / `full_cone` / `restricted` / `port_restricted` / `symmetric`）
    pub nat_type: String,
    /// 出口带宽上限（kbps，0 = 不限）
    pub max_bandwidth_kbps: u32,
    /// 最大并发连接数（0 = 不限）
    pub max_conns: u32,
    /// 日流量上限（MB，0 = 不限）
    pub daily_quota_mb: u32,
}

impl PoolAgentConfig {
    /// 创建一份默认关闭的配置。
    pub fn new(agent_id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            enabled: false,
            agent_id: agent_id.into(),
            name: name.into(),
            platform: std::env::consts::OS.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            nat_type: "unknown".to_string(),
            max_bandwidth_kbps: 0,
            max_conns: 0,
            daily_quota_mb: 0,
        }
    }
}

/// 心跳携带的本地运行统计。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AgentStats {
    pub active_conns: u32,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub load_percent: u8,
}

/// 已注册会话（仅保存在内存中，不落盘）。
#[derive(Debug, Clone)]
pub struct ActiveSession {
    session_token: String,
    heartbeat_interval: Duration,
    next_heartbeat: Instant,
    seq: u64,
    expires_at: i64,
    relay: Option<RelayEndpoint>,
    policy: PoolPolicy,
    draining: bool,
    registered_at: Instant,
}

impl ActiveSession {
    /// 会话令牌（心跳与反向隧道鉴权使用）。
    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    pub fn heartbeat_interval(&self) -> Duration {
        self.heartbeat_interval
    }

    pub fn next_heartbeat(&self) -> Instant {
        self.next_heartbeat
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    pub fn relay(&self) -> Option<&RelayEndpoint> {
        self.relay.as_ref()
    }

    pub fn policy(&self) -> &PoolPolicy {
        &self.policy
    }

    pub fn is_draining(&self) -> bool {
        self.draining
    }

    pub fn registered_at(&self) -> Instant {
        self.registered_at
    }
}

/// agent 状态。
#[derive(Debug, Clone)]
pub enum AgentState {
    /// 总开关关闭
    Disabled,
    /// 已启用但尚未注册（`retry_at` 之前不重试）
    Idle {
        retry_at: Option<Instant>,
        reason: Option<String>,
    },
    /// 已注册，按心跳间隔保活
    Active(ActiveSession),
    /// 令牌/权限错误，需人工处理或修改配置后才能恢复
    Fatal { reason: String },
}

/// 状态机向外报告的事件（供守护进程写日志/展示）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolEvent {
    Registered {
        agent_id: String,
        heartbeat_interval_secs: u64,
        relay_url: Option<String>,
    },
    Heartbeat {
        seq: u64,
        action: PoolAction,
    },
    Deregistered {
        reason: String,
    },
    RegisterFailed {
        error: PoolApiError,
    },
    HeartbeatFailed {
        error: PoolApiError,
    },
    Fatal {
        error: PoolApiError,
    },
}

/// 节点池 agent 状态机。
pub struct PoolAgent {
    config: PoolAgentConfig,
    backend: Arc<dyn PoolBackend>,
    state: AgentState,
    /// 服务端下发的限流策略（注册/心跳时刷新；反向隧道任务通过句柄实时读取）。
    policy: Arc<Mutex<PoolPolicy>>,
    last_error: Option<String>,
    /// 最近一次错误的类别（[`PoolApiError::kind`]；成功注册后清空）。
    last_error_kind: Option<&'static str>,
    register_failures: u32,
    heartbeat_failures: u32,
    registrations: u64,
}

impl PoolAgent {
    /// 创建 agent；总开关关闭时处于 `Disabled`，否则处于 `Idle`。
    pub fn new(config: PoolAgentConfig, backend: Arc<dyn PoolBackend>) -> Self {
        let state = if config.enabled {
            AgentState::Idle {
                retry_at: None,
                reason: None,
            }
        } else {
            AgentState::Disabled
        };
        Self {
            config,
            backend,
            state,
            policy: Arc::new(Mutex::new(PoolPolicy::default())),
            last_error: None,
            last_error_kind: None,
            register_failures: 0,
            heartbeat_failures: 0,
            registrations: 0,
        }
    }

    /// 更新配置：关闭时由下一次 `tick` 完成注销；修改令牌/地址后 `Fatal` 自动解除。
    pub fn set_config(&mut self, config: PoolAgentConfig) {
        let changed_credentials = self.config.agent_id != config.agent_id;
        self.config = config;
        match &mut self.state {
            AgentState::Fatal { .. } if self.config.enabled => {
                self.state = AgentState::Idle {
                    retry_at: None,
                    reason: None,
                };
            }
            AgentState::Idle { retry_at, .. } if self.config.enabled => {
                *retry_at = None;
            }
            _ => {}
        }
        if changed_credentials {
            self.register_failures = 0;
            self.heartbeat_failures = 0;
            self.last_error = None;
            self.last_error_kind = None;
        }
    }

    pub fn config(&self) -> &PoolAgentConfig {
        &self.config
    }

    pub fn state(&self) -> &AgentState {
        &self.state
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// 最近一次错误的类别（`unauthorized` / `forbidden` / `network` 等）；
    /// 尚无错误或最近一次注册已成功时为 `None`。
    pub fn last_error_kind(&self) -> Option<&'static str> {
        self.last_error_kind
    }

    /// 累计成功注册次数（诊断用）。
    pub fn registrations(&self) -> u64 {
        self.registrations
    }

    /// 当前是否处于已注册状态（`Drain` 期间仍为 true）。
    pub fn is_active(&self) -> bool {
        matches!(self.state, AgentState::Active(_))
    }

    /// 当前会话；未注册返回 `None`。
    pub fn session(&self) -> Option<&ActiveSession> {
        match &self.state {
            AgentState::Active(session) => Some(session),
            _ => None,
        }
    }

    /// 服务端策略句柄：注册/心跳时刷新，隧道任务可实时读取最新策略。
    pub fn policy_handle(&self) -> Arc<Mutex<PoolPolicy>> {
        Arc::clone(&self.policy)
    }

    /// 把最新策略写入共享句柄（内部状态刷新用）。
    fn store_policy(&self, policy: PoolPolicy) {
        match self.policy.lock() {
            Ok(mut guard) => *guard = policy,
            Err(poisoned) => *poisoned.into_inner() = PoolPolicy::default(),
        }
    }

    /// 云端下发的反向隧道接入点。
    pub fn relay(&self) -> Option<&RelayEndpoint> {
        self.session().and_then(|session| session.relay())
    }

    /// 中继接入点、会话令牌与数据面 TLS 指纹（agent 侧建立反向隧道时使用）。
    ///
    /// 未注册或中继未下发接入点时返回 `None`。
    pub fn relay_endpoint(&self) -> Option<(String, String, String)> {
        let session = self.session()?;
        let relay = session.relay()?;
        if relay.url.is_empty() {
            return None;
        }
        Some((
            relay.url.clone(),
            session.session_token().to_string(),
            relay.tls_sha256.clone(),
        ))
    }

    /// 云端下发的限流策略。
    pub fn policy(&self) -> Option<&PoolPolicy> {
        self.session().map(|session| session.policy())
    }

    /// 是否处于 `drain`：保留会话但不再接受新连接。
    pub fn is_draining(&self) -> bool {
        self.session().map(|session| session.is_draining()).unwrap_or(false)
    }

    /// 驱动一次状态机。调用方按固定节奏（如每秒）调用，并传入当前 WiFi 状态、统计与时间。
    pub async fn tick(&mut self, wifi: bool, stats: &AgentStats, now: Instant) -> Vec<PoolEvent> {
        let mut events = Vec::new();
        let state = std::mem::replace(&mut self.state, AgentState::Disabled);

        if !self.config.enabled {
            if let AgentState::Active(session) = state {
                self.deregister(session, "disabled", &mut events).await;
            }
            self.state = AgentState::Disabled;
            return events;
        }

        if !wifi {
            if let AgentState::Active(session) = state {
                self.deregister(session, "wifi unavailable", &mut events).await;
                self.state = AgentState::Idle {
                    retry_at: None,
                    reason: Some("wifi unavailable".to_string()),
                };
            } else if matches!(state, AgentState::Disabled) {
                self.state = AgentState::Idle {
                    retry_at: None,
                    reason: Some("wifi unavailable".to_string()),
                };
            } else {
                self.state = state;
            }
            return events;
        }

        match state {
            AgentState::Disabled => {
                self.state = AgentState::Idle {
                    retry_at: None,
                    reason: None,
                };
                self.register(now, &mut events).await;
            }
            AgentState::Idle { retry_at, reason } => {
                if retry_at.is_none_or(|at| now >= at) {
                    self.register(now, &mut events).await;
                } else {
                    self.state = AgentState::Idle { retry_at, reason };
                }
            }
            AgentState::Active(session) => {
                if now < session.next_heartbeat {
                    self.state = AgentState::Active(session);
                } else {
                    self.heartbeat(session, now, stats, &mut events).await;
                }
            }
            AgentState::Fatal { reason } => {
                self.state = AgentState::Fatal { reason };
            }
        }
        events
    }

    /// 进程退出前调用：尽力注销当前会话。
    pub async fn shutdown(&mut self, now: Instant) -> Vec<PoolEvent> {
        let mut events = Vec::new();
        let state = std::mem::replace(
            &mut self.state,
            AgentState::Idle {
                retry_at: Some(now + Duration::from_secs(REREGISTER_DELAY_SECS)),
                reason: Some("shutdown".to_string()),
            },
        );
        if let AgentState::Active(session) = state {
            self.deregister(session, "shutdown", &mut events).await;
        }
        events
    }

    async fn register(&mut self, now: Instant, events: &mut Vec<PoolEvent>) {
        let request = RegisterRequest {
            agent_id: self.config.agent_id.clone(),
            name: self.config.name.clone(),
            version: self.config.version.clone(),
            platform: self.config.platform.clone(),
            wifi: true,
            max_bandwidth_kbps: self.config.max_bandwidth_kbps,
            max_conns: self.config.max_conns,
            daily_quota_mb: self.config.daily_quota_mb,
        };
        match self.backend.register(&request).await {
            Ok(response) => {
                let interval = Duration::from_secs(clamp_interval(response.heartbeat_interval_secs));
                self.register_failures = 0;
                self.heartbeat_failures = 0;
                self.last_error = None;
                self.last_error_kind = None;
                self.registrations = self.registrations.saturating_add(1);
                self.store_policy(response.policy.clone());
                events.push(PoolEvent::Registered {
                    agent_id: response.agent_id.clone(),
                    heartbeat_interval_secs: interval.as_secs(),
                    relay_url: response.relay.as_ref().map(|relay| relay.url.clone()),
                });
                self.state = AgentState::Active(ActiveSession {
                    session_token: response.session_token,
                    heartbeat_interval: interval,
                    next_heartbeat: now + interval,
                    seq: 0,
                    expires_at: response.expires_at,
                    relay: response.relay,
                    policy: response.policy,
                    draining: false,
                    registered_at: now,
                });
            }
            Err(error) => {
                let message = error.message().to_string();
                self.last_error = Some(message.clone());
                self.last_error_kind = Some(error.kind());
                if error.is_fatal() {
                    events.push(PoolEvent::Fatal { error });
                    self.state = AgentState::Fatal { reason: message };
                } else {
                    self.register_failures = self.register_failures.saturating_add(1);
                    let delay = backoff_delay(self.register_failures, error.retry_after_secs());
                    events.push(PoolEvent::RegisterFailed { error });
                    self.state = AgentState::Idle {
                        retry_at: Some(now + delay),
                        reason: Some(message),
                    };
                }
            }
        }
    }

    async fn heartbeat(
        &mut self,
        mut session: ActiveSession,
        now: Instant,
        stats: &AgentStats,
        events: &mut Vec<PoolEvent>,
    ) {
        session.seq = session.seq.saturating_add(1);
        let request = HeartbeatRequest {
            agent_id: self.config.agent_id.clone(),
            seq: session.seq,
            wifi: true,
            active_conns: stats.active_conns,
            bytes_up: stats.bytes_up,
            bytes_down: stats.bytes_down,
            load_percent: stats.load_percent.min(100),
        };
        match self.backend.heartbeat(&session.session_token, &request).await {
            Ok(response) => {
                self.heartbeat_failures = 0;
                self.last_error = None;
                self.last_error_kind = None;
                let interval = response
                    .heartbeat_interval_secs
                    .map(clamp_interval)
                    .unwrap_or_else(|| session.heartbeat_interval.as_secs());
                session.heartbeat_interval = Duration::from_secs(interval);
                session.next_heartbeat = now + session.heartbeat_interval;
                if let Some(expires_at) = response.expires_at {
                    session.expires_at = expires_at;
                }
                if let Some(relay) = response.relay {
                    session.relay = Some(relay);
                }
                if let Some(policy) = response.policy {
                    self.store_policy(policy.clone());
                    session.policy = policy;
                }
                match response.action {
                    PoolAction::Keep => {
                        session.draining = false;
                        events.push(PoolEvent::Heartbeat {
                            seq: session.seq,
                            action: PoolAction::Keep,
                        });
                        self.state = AgentState::Active(session);
                    }
                    PoolAction::Drain => {
                        session.draining = true;
                        events.push(PoolEvent::Heartbeat {
                            seq: session.seq,
                            action: PoolAction::Drain,
                        });
                        self.state = AgentState::Active(session);
                    }
                    PoolAction::Deregister => {
                        events.push(PoolEvent::Heartbeat {
                            seq: session.seq,
                            action: PoolAction::Deregister,
                        });
                        self.deregister(session, "server requested", events).await;
                        self.state = AgentState::Idle {
                            retry_at: Some(now + Duration::from_secs(REREGISTER_DELAY_SECS)),
                            reason: Some("deregistered by server".to_string()),
                        };
                    }
                }
            }
            Err(error) if error.is_session_expired() => {
                let message = error.message().to_string();
                self.last_error = Some(message.clone());
                self.last_error_kind = Some(error.kind());
                events.push(PoolEvent::HeartbeatFailed { error });
                self.state = AgentState::Idle {
                    retry_at: None,
                    reason: Some(message),
                };
                // 会话已失效：立即重新注册，不等下一个 tick。
                self.register(now, events).await;
            }
            Err(error) => {
                let message = error.message().to_string();
                self.last_error = Some(message.clone());
                self.last_error_kind = Some(error.kind());
                if error.is_fatal() {
                    events.push(PoolEvent::Fatal { error });
                    self.state = AgentState::Fatal { reason: message };
                } else {
                    self.heartbeat_failures = self.heartbeat_failures.saturating_add(1);
                    let delay = backoff_delay(self.heartbeat_failures, error.retry_after_secs());
                    session.next_heartbeat = now + delay;
                    events.push(PoolEvent::HeartbeatFailed { error });
                    self.state = AgentState::Active(session);
                }
            }
        }
    }

    async fn deregister(
        &mut self,
        session: ActiveSession,
        reason: &str,
        events: &mut Vec<PoolEvent>,
    ) {
        let request = DeregisterRequest {
            agent_id: self.config.agent_id.clone(),
            reason: reason.to_string(),
        };
        if let Err(error) = self.backend.deregister(&session.session_token, &request).await {
            self.last_error = Some(error.message().to_string());
        }
        events.push(PoolEvent::Deregistered {
            reason: reason.to_string(),
        });
    }
}

/// 把心跳间隔钳制到服务端约定范围。
fn clamp_interval(seconds: u64) -> u64 {
    seconds.clamp(MIN_HEARTBEAT_SECS, MAX_HEARTBEAT_SECS)
}

/// 计算失败后的重试等待时间。
///
/// 优先使用服务端 `Retry-After`（钳制到 `1..=3600` 秒）；否则按 `2s × 2^(失败次数-1)`
/// 指数退避，上限 300 秒。
pub fn backoff_delay(failures: u32, retry_after_secs: Option<u64>) -> Duration {
    if let Some(seconds) = retry_after_secs {
        return Duration::from_secs(seconds.clamp(1, MAX_RETRY_AFTER_SECS));
    }
    let exponent = failures.saturating_sub(1).min(16);
    let seconds = BASE_BACKOFF_SECS
        .saturating_mul(1u64 << exponent)
        .min(MAX_BACKOFF_SECS);
    Duration::from_secs(seconds)
}
