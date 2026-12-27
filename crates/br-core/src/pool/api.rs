//! 云端节点池 API 客户端：请求/响应模型、JSON 编解码与错误分类。
//!
//! 契约详见 `docs/pool-api.md`。所有端点均为 `application/json`，
//! 注册使用设备令牌（`Authorization: Bearer <pool_token>`），
//! 心跳与注销使用注册时下发的短期会话令牌（`Authorization: Bearer <session_token>`）。

use std::fmt;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::http_client::{self, HttpResponse, RequestOptions};
use crate::json::Value;

/// 当前客户端实现的节点池 API 版本。
pub const POOL_API_VERSION: u32 = 1;

/// 注册 / 心跳请求的超时时间。
const API_TIMEOUT: Duration = Duration::from_secs(10);
/// 响应体上限（节点池响应都很小）。
const MAX_BODY: usize = 64 * 1024;
/// 默认心跳间隔（秒）。
pub const DEFAULT_HEARTBEAT_SECS: u64 = 30;
/// 服务端可指定的心跳间隔范围（秒）。
pub const MIN_HEARTBEAT_SECS: u64 = 5;
pub const MAX_HEARTBEAT_SECS: u64 = 3600;

/// 反向隧道接入点（由云端在注册/心跳响应中下发）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEndpoint {
    pub url: String,
    pub token: String,
    /// 数据面 TLS 证书指纹（SHA-256 十六进制，空表示服务端未启用 TLS）。
    pub tls_sha256: String,
}

/// 云端下发的限流/访问策略。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PoolPolicy {
    /// 出口带宽上限（kbps，0 表示不限）
    pub max_bandwidth_kbps: u32,
    /// 最大并发连接数（0 表示不限）
    pub max_conns: u32,
    /// 日流量上限（MB，0 表示不限）
    pub daily_quota_mb: u32,
    /// 禁止转发的目标端口
    pub blocked_ports: Vec<u16>,
}

/// 心跳响应中的控制指令。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolAction {
    /// 继续服务
    Keep,
    /// 停止接受新连接，等待现有连接结束后注销
    Drain,
    /// 立即注销
    Deregister,
}

/// 注册请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterRequest {
    pub agent_id: String,
    pub name: String,
    pub version: String,
    pub platform: String,
    pub wifi: bool,
    pub max_bandwidth_kbps: u32,
    pub max_conns: u32,
    pub daily_quota_mb: u32,
}

/// 注册响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterResponse {
    pub agent_id: String,
    pub session_token: String,
    pub heartbeat_interval_secs: u64,
    /// 会话过期时间（Unix 秒，0 表示未指定）
    pub expires_at: i64,
    pub relay: Option<RelayEndpoint>,
    pub policy: PoolPolicy,
}

/// 心跳请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatRequest {
    pub agent_id: String,
    pub seq: u64,
    pub wifi: bool,
    pub active_conns: u32,
    /// 本次注册以来累计上行字节
    pub bytes_up: u64,
    /// 本次注册以来累计下行字节
    pub bytes_down: u64,
    /// 负载百分比（0-100）
    pub load_percent: u8,
}

/// 心跳响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatResponse {
    pub action: PoolAction,
    pub heartbeat_interval_secs: Option<u64>,
    pub expires_at: Option<i64>,
    pub relay: Option<RelayEndpoint>,
    pub policy: Option<PoolPolicy>,
}

/// 注销请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeregisterRequest {
    pub agent_id: String,
    pub reason: String,
}

/// 节点池 API 错误分类：调用方据此决定重试、重新注册还是停止。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolApiError {
    /// 令牌无效 / 过期（401）
    Unauthorized(String),
    /// 账号或设备被禁用（403）
    Forbidden(String),
    /// 会话已失效，需要重新注册（404 / 410）
    SessionExpired(String),
    /// 被限流（429）
    RateLimited { retry_after_secs: Option<u64> },
    /// 请求被拒绝（其他 4xx）
    Rejected { status: u16, message: String },
    /// 服务端临时错误（5xx）
    Transient { status: u16, message: String },
    /// 网络 / 超时错误
    Network(String),
    /// 响应格式不符合契约
    Protocol(String),
}

impl PoolApiError {
    /// 是否属于需要人工处理（令牌/权限）的致命错误。
    pub fn is_fatal(&self) -> bool {
        matches!(self, PoolApiError::Unauthorized(_) | PoolApiError::Forbidden(_))
    }

    /// 错误类别的稳定标识（`unauthorized` / `forbidden` / `session_expired` /
    /// `rate_limited` / `rejected` / `transient` / `network` / `protocol`），
    /// 供界面按类别渲染行动指引，不必解析错误文本。
    pub fn kind(&self) -> &'static str {
        match self {
            PoolApiError::Unauthorized(_) => "unauthorized",
            PoolApiError::Forbidden(_) => "forbidden",
            PoolApiError::SessionExpired(_) => "session_expired",
            PoolApiError::RateLimited { .. } => "rate_limited",
            PoolApiError::Rejected { .. } => "rejected",
            PoolApiError::Transient { .. } => "transient",
            PoolApiError::Network(_) => "network",
            PoolApiError::Protocol(_) => "protocol",
        }
    }

    /// 错误的人类可读消息正文（不含状态码/类别前缀，供界面直接展示）。
    /// 结构化细节请用 [`Display`](std::fmt::Display)（日志用）。
    pub fn message(&self) -> &str {
        match self {
            PoolApiError::Unauthorized(message)
            | PoolApiError::Forbidden(message)
            | PoolApiError::SessionExpired(message)
            | PoolApiError::Network(message)
            | PoolApiError::Protocol(message) => message,
            PoolApiError::RateLimited { .. } => "rate limited (429)",
            PoolApiError::Rejected { message, .. } | PoolApiError::Transient { message, .. } => message,
        }
    }

    /// 是否属于会话失效（应重新注册）。
    pub fn is_session_expired(&self) -> bool {
        matches!(self, PoolApiError::SessionExpired(_))
    }

    /// 服务端建议的重试等待秒数（仅 429 可能提供）。
    pub fn retry_after_secs(&self) -> Option<u64> {
        match self {
            PoolApiError::RateLimited { retry_after_secs } => *retry_after_secs,
            _ => None,
        }
    }
}

impl fmt::Display for PoolApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PoolApiError::Unauthorized(message) => write!(f, "unauthorized (401): {message}"),
            PoolApiError::Forbidden(message) => write!(f, "forbidden (403): {message}"),
            PoolApiError::SessionExpired(message) => write!(f, "session expired: {message}"),
            PoolApiError::RateLimited { retry_after_secs } => match retry_after_secs {
                Some(seconds) => write!(f, "rate limited (429): retry after {seconds}s"),
                None => write!(f, "rate limited (429)"),
            },
            PoolApiError::Rejected { status, message } => {
                write!(f, "request rejected ({status}): {message}")
            }
            PoolApiError::Transient { status, message } => {
                write!(f, "server error ({status}): {message}")
            }
            PoolApiError::Network(message) => write!(f, "network error: {message}"),
            PoolApiError::Protocol(message) => write!(f, "protocol error: {message}"),
        }
    }
}

/// 节点池 API 客户端。
#[derive(Debug, Clone)]
pub struct PoolClient {
    base_url: String,
    token: String,
    timeout: Duration,
}

impl PoolClient {
    /// 创建客户端；`base_url` 末尾的 `/` 会被去掉，`token` 为设备令牌。
    pub fn new(base_url: &str, token: &str) -> Self {
        Self {
            base_url: base_url.trim().trim_end_matches('/').to_string(),
            token: token.trim().to_string(),
            timeout: API_TIMEOUT,
        }
    }

    /// 覆盖请求超时（测试用）。
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// `POST /agents/register`
    pub async fn register(&self, request: &RegisterRequest) -> std::result::Result<RegisterResponse, PoolApiError> {
        let body = encode_register_request(request);
        let authorization = format!("Bearer {}", self.token);
        let headers = [
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("Authorization", authorization.as_str()),
        ];
        let response = self
            .post("/agents/register", &headers, body.as_bytes())
            .await?;
        ensure_success(&response, false)?;
        let text = response.body_text().map_err(|error| PoolApiError::Protocol(error.to_string()))?;
        parse_register_response(&text, &request.agent_id)
    }

    /// `POST /agents/heartbeat`（使用会话令牌）
    pub async fn heartbeat(
        &self,
        session_token: &str,
        request: &HeartbeatRequest,
    ) -> std::result::Result<HeartbeatResponse, PoolApiError> {
        let body = encode_heartbeat_request(request);
        let authorization = format!("Bearer {session_token}");
        let headers = [
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("Authorization", authorization.as_str()),
        ];
        let response = self
            .post("/agents/heartbeat", &headers, body.as_bytes())
            .await?;
        ensure_success(&response, true)?;
        let text = response.body_text().map_err(|error| PoolApiError::Protocol(error.to_string()))?;
        parse_heartbeat_response(&text)
    }

    /// `POST /agents/deregister`（使用会话令牌；失败不致命）
    pub async fn deregister(
        &self,
        session_token: &str,
        request: &DeregisterRequest,
    ) -> std::result::Result<(), PoolApiError> {
        let body = encode_deregister_request(request);
        let authorization = format!("Bearer {session_token}");
        let headers = [
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("Authorization", authorization.as_str()),
        ];
        let response = self
            .post("/agents/deregister", &headers, body.as_bytes())
            .await?;
        // 会话已失效视为注销成功
        if response.status == 404 || response.status == 410 {
            return Ok(());
        }
        ensure_success(&response, true)
    }

    async fn post(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> std::result::Result<HttpResponse, PoolApiError> {
        let url = self.endpoint(path);
        let options = RequestOptions {
            method: "POST",
            headers,
            body,
            max_body: MAX_BODY,
        };
        http_client::request(&url, options, self.timeout)
            .await
            .map_err(|error| match error {
                Error::Io(_) | Error::Timeout => PoolApiError::Network(error.to_string()),
                other => PoolApiError::Protocol(other.to_string()),
            })
    }
}

/// 从错误响应体中提取人类可读的消息。
///
/// 服务端错误统一为 `{"error":"<说明>"}` JSON：能解析时取 `error` 字段（干净文案），
/// 字段缺失或非 JSON 时退回原始文本。均截断到 200 字符；空响应体退回 `HTTP <status>`。
fn error_message_from(response: &HttpResponse, status: u16) -> String {
    let text = response.body_text().unwrap_or_default();
    let text = text.trim();
    if text.is_empty() {
        return format!("HTTP {status}");
    }
    if let Ok(value) = Value::parse(text) {
        if let Some(message) = value.get("error").and_then(Value::as_str) {
            let message = message.trim();
            if !message.is_empty() {
                return message.chars().take(200).collect();
            }
        }
    }
    text.chars().take(200).collect()
}

/// 根据状态码把响应转换为 `Ok(())` 或分类错误。
fn ensure_success(response: &HttpResponse, session_endpoint: bool) -> std::result::Result<(), PoolApiError> {
    let status = response.status;
    if (200..300).contains(&status) {
        return Ok(());
    }
    let message = error_message_from(response, status);
    match status {
        401 => Err(PoolApiError::Unauthorized(message)),
        403 => Err(PoolApiError::Forbidden(message)),
        404 | 410 if session_endpoint => Err(PoolApiError::SessionExpired(message)),
        429 => Err(PoolApiError::RateLimited {
            retry_after_secs: response
                .header("retry-after")
                .and_then(|value| value.trim().parse::<u64>().ok()),
        }),
        500..=599 => Err(PoolApiError::Transient { status, message }),
        _ => Err(PoolApiError::Rejected { status, message }),
    }
}

// ---------- 请求编码 ----------

fn encode_register_request(request: &RegisterRequest) -> String {
    format!(
        "{{\"protocol_version\":{},\"agent_id\":{},\"name\":{},\"version\":{},\"platform\":{},\"wifi\":{},\"nat_type\":\"unknown\",\"max_bandwidth_kbps\":{},\"max_conns\":{},\"daily_quota_mb\":{}}}",
        POOL_API_VERSION,
        crate::json::string(&request.agent_id),
        crate::json::string(&request.name),
        crate::json::string(&request.version),
        crate::json::string(&request.platform),
        request.wifi,
        request.max_bandwidth_kbps,
        request.max_conns,
        request.daily_quota_mb
    )
}

fn encode_heartbeat_request(request: &HeartbeatRequest) -> String {
    format!(
        "{{\"agent_id\":{},\"seq\":{},\"wifi\":{},\"active_conns\":{},\"bytes_up\":{},\"bytes_down\":{},\"load_percent\":{}}}",
        crate::json::string(&request.agent_id),
        request.seq,
        request.wifi,
        request.active_conns,
        request.bytes_up,
        request.bytes_down,
        request.load_percent
    )
}

fn encode_deregister_request(request: &DeregisterRequest) -> String {
    format!(
        "{{\"agent_id\":{},\"reason\":{}}}",
        crate::json::string(&request.agent_id),
        crate::json::string(&request.reason)
    )
}

// ---------- 响应解析 ----------

fn parse_register_response(text: &str, request_agent_id: &str) -> std::result::Result<RegisterResponse, PoolApiError> {
    let value = Value::parse(text).map_err(|error| PoolApiError::Protocol(error.to_string()))?;
    if !matches!(value, Value::Object(_)) {
        return Err(PoolApiError::Protocol("register response is not a JSON object".to_string()));
    }
    let session_token = value
        .get("session_token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| PoolApiError::Protocol("register response missing session_token".to_string()))?
        .to_string();
    let agent_id = value
        .get("agent_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .unwrap_or(request_agent_id)
        .to_string();
    let heartbeat_interval_secs = value
        .get("heartbeat_interval_secs")
        .and_then(Value::as_u64)
        .map(clamp_heartbeat)
        .unwrap_or(DEFAULT_HEARTBEAT_SECS);
    let expires_at = value.get("expires_at").and_then(Value::as_i64).unwrap_or(0);
    let relay = parse_relay(value.get("relay"))?;
    let policy = parse_policy(value.get("policy"))?.unwrap_or_default();
    Ok(RegisterResponse {
        agent_id,
        session_token,
        heartbeat_interval_secs,
        expires_at,
        relay,
        policy,
    })
}

fn parse_heartbeat_response(text: &str) -> std::result::Result<HeartbeatResponse, PoolApiError> {
    // 允许 204/空响应体：视为 keep
    if text.trim().is_empty() {
        return Ok(HeartbeatResponse {
            action: PoolAction::Keep,
            heartbeat_interval_secs: None,
            expires_at: None,
            relay: None,
            policy: None,
        });
    }
    let value = Value::parse(text).map_err(|error| PoolApiError::Protocol(error.to_string()))?;
    if !matches!(value, Value::Object(_)) {
        return Err(PoolApiError::Protocol("heartbeat response is not a JSON object".to_string()));
    }
    let action = match value.get("action").and_then(Value::as_str).unwrap_or("keep") {
        "keep" | "" => PoolAction::Keep,
        "drain" => PoolAction::Drain,
        "deregister" | "stop" => PoolAction::Deregister,
        other => {
            return Err(PoolApiError::Protocol(format!(
                "unknown heartbeat action {other:?}"
            )))
        }
    };
    let heartbeat_interval_secs = value
        .get("heartbeat_interval_secs")
        .and_then(Value::as_u64)
        .map(clamp_heartbeat);
    let expires_at = value.get("expires_at").and_then(Value::as_i64);
    let relay = parse_relay(value.get("relay"))?;
    let policy = parse_policy(value.get("policy"))?;
    Ok(HeartbeatResponse {
        action,
        heartbeat_interval_secs,
        expires_at,
        relay,
        policy,
    })
}

fn clamp_heartbeat(seconds: u64) -> u64 {
    seconds.clamp(MIN_HEARTBEAT_SECS, MAX_HEARTBEAT_SECS)
}

fn parse_relay(value: Option<&Value>) -> std::result::Result<Option<RelayEndpoint>, PoolApiError> {
    let Some(value) = value else {
        return Ok(None);
    };
    if matches!(value, Value::Null) {
        return Ok(None);
    }
    let url = value
        .get("url")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| PoolApiError::Protocol("relay object missing url".to_string()))?;
    let token = value
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let tls_sha256 = value
        .get("tls_sha256")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Ok(Some(RelayEndpoint {
        url: url.to_string(),
        token,
        tls_sha256,
    }))
}

fn parse_policy(value: Option<&Value>) -> std::result::Result<Option<PoolPolicy>, PoolApiError> {
    let Some(value) = value else {
        return Ok(None);
    };
    if matches!(value, Value::Null) {
        return Ok(None);
    }
    if !matches!(value, Value::Object(_)) {
        return Err(PoolApiError::Protocol("policy is not a JSON object".to_string()));
    }
    let mut policy = PoolPolicy::default();
    if let Some(limit) = value.get("max_bandwidth_kbps").and_then(Value::as_u64) {
        policy.max_bandwidth_kbps = u32::try_from(limit).unwrap_or(u32::MAX);
    }
    if let Some(limit) = value.get("max_conns").and_then(Value::as_u64) {
        policy.max_conns = u32::try_from(limit).unwrap_or(u32::MAX);
    }
    if let Some(limit) = value.get("daily_quota_mb").and_then(Value::as_u64) {
        policy.daily_quota_mb = u32::try_from(limit).unwrap_or(u32::MAX);
    }
    if let Some(ports) = value.get("blocked_ports").and_then(Value::as_array) {
        for port in ports {
            if let Some(number) = port.as_u64() {
                if let Ok(number) = u16::try_from(number) {
                    policy.blocked_ports.push(number);
                }
            }
        }
    }
    Ok(Some(policy))
}

/// 解析任意成功响应的主体（供测试与调试使用）。
pub fn parse_json_body(body: &str) -> Result<Value> {
    Value::parse(body)
}
