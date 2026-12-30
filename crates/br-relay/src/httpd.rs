//! 控制面：节点池 API（agent 注册 / 心跳 / 注销，以及客户端用的节点列表与票据）。
//!
//! 端点契约见 `docs/pool-api.md`；本实现额外提供 `/relay/nodes` 与 `/relay/tickets`
//! 两个面向普通客户端的端点。

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use br_core::error::{Error, Result};
use br_core::json::{self, Value};
use br_core::pool::api::PoolPolicy;

use crate::registry::Registry;
use crate::ticket::TicketIssuer;

/// 心跳间隔（秒）。
const HEARTBEAT_INTERVAL: u64 = 30;
/// 会话有效期（秒）。
const SESSION_TTL: u64 = 3600;
/// 票据有效期（秒）。
const TICKET_TTL: u64 = 300;
/// 请求体上限。
const MAX_BODY: usize = 64 * 1024;
/// 请求读取超时，防止慢连接占满协程与文件描述符。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// 控制面共享状态。
pub struct ControlState {
    /// agent 注册表
    pub registry: Arc<Registry>,
    /// 票据签发器
    pub tickets: Arc<TicketIssuer>,
    /// agent 注册令牌
    pub agent_token: String,
    /// 客户端接口令牌（为空表示不鉴权）
    pub api_token: String,
    /// 下发给 agent 的数据面地址
    pub tunnel_address: String,
    /// 数据面 TLS 证书指纹（SHA-256 十六进制，空表示未启用 TLS）。
    pub tunnel_tls_sha256: String,
}

/// 启动控制面服务。
pub async fn serve(listener: TcpListener, state: Arc<ControlState>) -> Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(error) = handle(stream, state).await {
                br_core::info!("control api connection from {peer} closed: {error}");
            }
        });
    }
}

/// 处理一条 HTTP 请求。
async fn handle(mut stream: TcpStream, state: Arc<ControlState>) -> Result<()> {
    let (head, mut leftover) = tokio::time::timeout(REQUEST_TIMEOUT, read_head(&mut stream))
        .await
        .map_err(|_| Error::protocol("request head read timed out"))??;
    let (method, path, query, headers, content_length) = parse_request(&head)?;
    // 读取请求体：POST 的 JSON 负载都在这里。
    let mut body = Vec::with_capacity(content_length);
    if content_length > 0 {
        let take = leftover.len().min(content_length);
        body.extend_from_slice(&leftover[..take]);
        leftover.drain(..take);
        if body.len() < content_length {
            let remaining = content_length - body.len();
            let start = body.len();
            body.resize(content_length, 0);
            tokio::time::timeout(REQUEST_TIMEOUT, stream.read_exact(&mut body[start..start + remaining]))
                .await
                .map_err(|_| Error::protocol("request body read timed out"))?
                .map_err(|error| Error::Io(error).context("read request body"))?;
        }
    }
    let response = route(&state, &method, &path, &query, &headers, &body).await;
    write_response(&mut stream, &response).await
}

/// 解析后的 HTTP 请求：方法、路径、查询串、请求头与请求体长度。
type ParsedRequest = (String, String, String, Vec<(String, String)>, usize);

/// HTTP 响应。
struct Response {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: String,
}

impl Response {
    fn json(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            body,
        }
    }

    fn error(status: u16, reason: &'static str, message: &str) -> Self {
        Self::json(
            status,
            reason,
            format!("{{\"error\":{}}}", json::string(message)),
        )
    }
}

/// 路由分发。
async fn route(
    state: &Arc<ControlState>,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Response {
    match (method, path) {
        ("GET", "/health") => Response::json(200, "OK", "{\"ok\":true}".to_string()),
        ("POST", "/agents/register") => register(state, headers, body),
        ("POST", "/agents/heartbeat") => heartbeat(state, headers, body),
        ("POST", "/agents/deregister") => deregister(state, headers, body),
        ("GET", "/relay/nodes") => nodes(state, headers),
        ("POST", "/relay/tickets") => issue_ticket(state, headers, body),
        ("GET", "/admin/agents") => admin_agents(state, headers),
        ("GET", "/admin/clients") => admin_clients(state, headers),
        ("POST", "/admin/policy") => admin_policy(state, headers, body),
        ("POST", "/admin/kick") => admin_kick(state, headers, body),
        _ => Response::error(404, "Not Found", "unknown endpoint"),
    }
    .tap(query)
}

/// 便于占位：查询串目前只用于日志。
trait Tap {
    fn tap(self, query: &str) -> Self;
}

impl Tap for Response {
    fn tap(self, query: &str) -> Self {
        if !query.is_empty() {
            br_core::debug!("control api query: {query}");
        }
        self
    }
}

/// agent 注册。
fn register(state: &Arc<ControlState>, headers: &[(String, String)], body: &[u8]) -> Response {
    if !authorized(headers, &state.agent_token) {
        return Response::error(401, "Unauthorized", "invalid agent token");
    }
    let value = match parse_json(body) {
        Ok(value) => value,
        Err(error) => return Response::error(400, "Bad Request", &error.to_string()),
    };
    let agent_id = match string_field(&value, "agent_id") {
        Some(text) if !text.is_empty() => text,
        _ => return Response::error(400, "Bad Request", "missing agent_id"),
    };
    let name = string_field(&value, "name").unwrap_or_else(|| agent_id.clone());
    let platform = string_field(&value, "platform").unwrap_or_else(|| "unknown".to_string());
    let wifi = bool_field(&value, "wifi").unwrap_or(false);
    if !wifi {
        return Response::error(
            403,
            "Forbidden",
            "the agent must be on wifi to register as a relay",
        );
    }
    let session_token = match new_session_token() {
        Ok(token) => token,
        Err(_) => return Response::json(500, "Internal Server Error", r#"{"error":"rng failed"}"#.to_string()),
    };
    let policy = PoolPolicy {
        max_bandwidth_kbps: number_field(&value, "max_bandwidth_kbps").unwrap_or(0),
        max_conns: number_field(&value, "max_conns").unwrap_or(0),
        daily_quota_mb: number_field(&value, "daily_quota_mb").unwrap_or(0),
        blocked_ports: Vec::new(),
    };
    let now = now_secs();
    if let Err(error) = state.registry.register(
        &agent_id,
        &session_token,
        &name,
        &platform,
        policy.clone(),
        now as i64,
    ) {
        return Response::error(500, "Internal Server Error", &error.to_string());
    }
    let body = format!(
        "{{\"agent_id\":{},\"session_token\":{},\"heartbeat_interval_secs\":{},\"expires_at\":{},\"relay\":{{\"url\":{},\"token\":\"\",\"tls_sha256\":{}}},\"policy\":{}}}",
        json::string(&agent_id),
        json::string(&session_token),
        HEARTBEAT_INTERVAL,
        now + SESSION_TTL,
        json::string(&state.tunnel_address),
        json::string(&state.tunnel_tls_sha256),
        policy_json(&policy),
    );
    Response::json(200, "OK", body)
}

/// agent 心跳。
fn heartbeat(state: &Arc<ControlState>, headers: &[(String, String)], body: &[u8]) -> Response {
    let value = match parse_json(body) {
        Ok(value) => value,
        Err(error) => return Response::error(400, "Bad Request", &error.to_string()),
    };
    let agent_id = match string_field(&value, "agent_id") {
        Some(text) if !text.is_empty() => text,
        _ => return Response::error(400, "Bad Request", "missing agent_id"),
    };
    let session_token = bearer(headers).unwrap_or_default();
    let now = now_secs();
    let entry = match state.registry.heartbeat(&agent_id, &session_token, now as i64) {
        Ok(entry) => entry,
        Err(error) => return Response::error(401, "Unauthorized", &error.to_string()),
    };
    let body = format!(
        "{{\"action\":\"keep\",\"heartbeat_interval_secs\":{},\"expires_at\":{},\"relay\":{{\"url\":{},\"token\":\"\",\"tls_sha256\":{}}},\"policy\":{}}}",
        HEARTBEAT_INTERVAL,
        now + SESSION_TTL,
        json::string(&state.tunnel_address),
        json::string(&state.tunnel_tls_sha256),
        policy_json(&entry.policy),
    );
    Response::json(200, "OK", body)
}

/// agent 注销。
fn deregister(state: &Arc<ControlState>, headers: &[(String, String)], body: &[u8]) -> Response {
    let value = match parse_json(body) {
        Ok(value) => value,
        Err(error) => return Response::error(400, "Bad Request", &error.to_string()),
    };
    let agent_id = match string_field(&value, "agent_id") {
        Some(text) if !text.is_empty() => text,
        _ => return Response::error(400, "Bad Request", "missing agent_id"),
    };
    let session_token = bearer(headers).unwrap_or_default();
    match state.registry.deregister(&agent_id, &session_token) {
        Ok(()) => Response::json(200, "OK", "{\"ok\":true}".to_string()),
        Err(error) => Response::error(401, "Unauthorized", &error.to_string()),
    }
}

/// 客户端接口（/relay/nodes、/relay/tickets）的鉴权前置检查。
///
/// `api_token` 为空时直接拒绝：空令牌意味着任何人都能签发隧道票据，
/// 必须在 relay 配置里显式配置 `api_token` 后才允许对外提供客户端接口。
fn reject_unauthenticated_client(
    state: &ControlState,
    headers: &[(String, String)],
) -> Option<Response> {
    if state.api_token.is_empty() {
        return Some(Response::error(
            401,
            "Unauthorized",
            "api_token is not configured on the relay; client endpoints are disabled",
        ));
    }
    if !authorized(headers, &state.api_token) {
        return Some(Response::error(401, "Unauthorized", "invalid api token"));
    }
    None
}

/// 节点列表（面向普通客户端）：未配置 api_token 时关闭该端点（不能裸奔）。
fn nodes(state: &Arc<ControlState>, headers: &[(String, String)]) -> Response {
    if let Some(response) = reject_unauthenticated_client(state, headers) {
        return response;
    }
    let entries = state.registry.list();
    let items: Vec<String> = entries
        .iter()
        .map(|entry| {
            format!(
                "{{\"agent_id\":{},\"name\":{},\"platform\":{},\"tunnel_connected\":{},\"active_conns\":{},\"last_seen\":{}}}",
                json::string(&entry.agent_id),
                json::string(&entry.name),
                json::string(&entry.platform),
                entry.tunnel_connected,
                entry.active_conns,
                entry.last_seen
            )
        })
        .collect();
    Response::json(
        200,
        "OK",
        format!("{{\"nodes\":[{}]}}", items.join(",")),
    )
}

/// 签发隧道票据：未配置 api_token 时关闭该端点（不能裸奔）。
fn issue_ticket(state: &Arc<ControlState>, headers: &[(String, String)], body: &[u8]) -> Response {
    if let Some(response) = reject_unauthenticated_client(state, headers) {
        return response;
    }
    let value = match parse_json(body) {
        Ok(value) => value,
        Err(error) => return Response::error(400, "Bad Request", &error.to_string()),
    };
    let target = match string_field(&value, "target") {
        Some(text) if !text.is_empty() => text,
        _ => return Response::error(400, "Bad Request", "missing target"),
    };
    let agent_id = string_field(&value, "agent_id").unwrap_or_default();
    // 客户端计量标签（可选）：console 签发时传 `u<用户ID>`，relay 按用户累计流量。
    let client = string_field(&value, "client").unwrap_or_default();
    let client = if client.chars().count() > 64 {
        return Response::error(400, "Bad Request", "client tag is too long");
    } else {
        client
    };
    let expires_at = now_secs() + TICKET_TTL;
    let ticket = state.tickets.issue(&agent_id, &target, expires_at, &client);
    Response::json(
        200,
        "OK",
        format!(
            "{{\"ticket\":{},\"expires_at\":{},\"agent_id\":{},\"relay\":{{\"url\":{},\"tls_sha256\":{}}}}}",
            json::string(&ticket),
            expires_at,
            json::string(&agent_id),
            json::string(&state.tunnel_address),
            json::string(&state.tunnel_tls_sha256),
        ),
    )
}

/// 管理端：注册表快照（面向 Web 控制台，Bearer agent_token）。
fn admin_agents(state: &Arc<ControlState>, headers: &[(String, String)]) -> Response {
    if !authorized(headers, &state.agent_token) {
        return Response::error(401, "Unauthorized", "invalid agent token");
    }
    let now = now_secs() as i64;
    let timeout = state.registry.heartbeat_timeout_secs() as i64;
    let entries = state.registry.list();
    let mut items: Vec<String> = entries
        .iter()
        .map(|entry| {
            // 在线 = 最近心跳距现在不足一个心跳超时周期。
            let online = now - entry.last_seen < timeout;
            format!(
                "{{\"agent_id\":{},\"name\":{},\"platform\":{},\"tunnel_connected\":{},\"active_conns\":{},\"last_seen\":{},\"online\":{},\"bytes_total\":{},\"policy\":{}}}",
                json::string(&entry.agent_id),
                json::string(&entry.name),
                json::string(&entry.platform),
                entry.tunnel_connected,
                entry.active_conns,
                entry.last_seen,
                online,
                state.registry.traffic_of(&entry.agent_id),
                policy_json(&entry.policy),
            )
        })
        .collect();
    // 未注册但有计费历史的 agent 单独补发条目，保证计量结算不漏掉离线节点。
    for (agent_id, bytes) in state.registry.traffic_of_unregistered() {
        items.push(format!(
            "{{\"agent_id\":{},\"name\":\"\",\"platform\":\"\",\"tunnel_connected\":false,\"active_conns\":0,\"last_seen\":0,\"online\":false,\"bytes_total\":{bytes},\"policy\":{{\"max_bandwidth_kbps\":0,\"max_conns\":0,\"daily_quota_mb\":0,\"blocked_ports\":[]}}}}",
            json::string(&agent_id),
        ));
    }
    Response::json(
        200,
        "OK",
        format!(
            "{{\"now\":{},\"heartbeat_timeout_secs\":{},\"tunnel\":{},\"tunnel_tls_sha256\":{},\"agents\":[{}]}}",
            now,
            timeout,
            json::string(&state.tunnel_address),
            json::string(&state.tunnel_tls_sha256),
            items.join(",")
        ),
    )
}

/// 管理端：强制下线指定 agent（面向 Web 控制台，Bearer agent_token）。
///
/// 控制台吊销设备令牌或停用账号后调用，立即切断该 agent 的中继会话；
/// 幂等：agent 不在线也返回 200。
fn admin_kick(state: &Arc<ControlState>, headers: &[(String, String)], body: &[u8]) -> Response {
    if !authorized(headers, &state.agent_token) {
        return Response::error(401, "Unauthorized", "invalid agent token");
    }
    let value = match parse_json(body) {
        Ok(value) => value,
        Err(error) => return Response::error(400, "Bad Request", &error.to_string()),
    };
    let agent_id = match string_field(&value, "agent_id") {
        Some(text) if !text.is_empty() => text,
        _ => return Response::error(400, "Bad Request", "missing agent_id"),
    };
    let removed = state.registry.force_deregister(&agent_id);
    if removed {
        br_core::info!("admin kicked agent {agent_id}");
    }
    Response::json(
        200,
        "OK",
        format!("{{\"ok\":true,\"agent_id\":{},\"removed\":{removed}}}", json::string(&agent_id)),
    )
}

/// 管理端：下发 agent 限流策略（Bearer agent_token）。
///
/// 心跳响应会带回最新策略，agent 在下一个心跳周期内热更新并强制执行。
fn admin_policy(state: &Arc<ControlState>, headers: &[(String, String)], body: &[u8]) -> Response {
    if !authorized(headers, &state.agent_token) {
        return Response::error(401, "Unauthorized", "invalid agent token");
    }
    let value = match parse_json(body) {
        Ok(value) => value,
        Err(error) => return Response::error(400, "Bad Request", &error.to_string()),
    };
    let agent_id = match string_field(&value, "agent_id") {
        Some(text) if !text.is_empty() => text,
        _ => return Response::error(400, "Bad Request", "missing agent_id"),
    };
    let policy = match policy_from_json(&value) {
        Ok(policy) => policy,
        Err(error) => return Response::error(400, "Bad Request", &error.to_string()),
    };
    if !state.registry.update_policy(&agent_id, policy.clone()) {
        return Response::error(404, "Not Found", "unknown agent");
    }
    Response::json(
        200,
        "OK",
        format!(
            "{{\"ok\":true,\"agent_id\":{},\"policy\":{}}}",
            json::string(&agent_id),
            policy_json(&policy),
        ),
    )
}

/// 解析请求体里的限流策略并做边界校验。
fn policy_from_json(value: &Value) -> Result<PoolPolicy> {
    const MAX_BANDWIDTH_KBPS: u32 = 10_000_000;
    const MAX_CONNS: u32 = 4096;
    const MAX_QUOTA_MB: u32 = 1_048_576;
    const MAX_BLOCKED_PORTS: usize = 64;
    let bandwidth = number_field(value, "max_bandwidth_kbps").unwrap_or(0);
    if bandwidth > MAX_BANDWIDTH_KBPS {
        return Err(Error::protocol("max_bandwidth_kbps is out of range"));
    }
    let max_conns = number_field(value, "max_conns").unwrap_or(0);
    if max_conns > MAX_CONNS {
        return Err(Error::protocol("max_conns is out of range"));
    }
    let quota = number_field(value, "daily_quota_mb").unwrap_or(0);
    if quota > MAX_QUOTA_MB {
        return Err(Error::protocol("daily_quota_mb is out of range"));
    }
    let mut blocked_ports = Vec::new();
    if let Some(ports) = value.get("blocked_ports").and_then(Value::as_array) {
        for port in ports {
            let Some(number) = port.as_u64() else {
                return Err(Error::protocol("blocked_ports must be integers"));
            };
            let Ok(port) = u16::try_from(number) else {
                return Err(Error::protocol("blocked_ports must be 1..=65535"));
            };
            if port == 0 {
                return Err(Error::protocol("blocked_ports must be 1..=65535"));
            }
            if !blocked_ports.contains(&port) {
                blocked_ports.push(port);
            }
        }
    }
    if blocked_ports.len() > MAX_BLOCKED_PORTS {
        return Err(Error::protocol("too many blocked_ports"));
    }
    Ok(PoolPolicy {
        max_bandwidth_kbps: bandwidth,
        max_conns,
        daily_quota_mb: quota,
        blocked_ports,
    })
}

/// 序列化限流策略对象（响应与快照共用）。
fn policy_json(policy: &PoolPolicy) -> String {
    let ports: Vec<String> = policy
        .blocked_ports
        .iter()
        .map(|port| port.to_string())
        .collect();
    format!(
        "{{\"max_bandwidth_kbps\":{},\"max_conns\":{},\"daily_quota_mb\":{},\"blocked_ports\":[{}]}}",
        policy.max_bandwidth_kbps,
        policy.max_conns,
        policy.daily_quota_mb,
        ports.join(","),
    )
}

/// 管理端：客户端计量快照（面向 Web 控制台，Bearer agent_token）。
fn admin_clients(state: &Arc<ControlState>, headers: &[(String, String)]) -> Response {
    if !authorized(headers, &state.agent_token) {
        return Response::error(401, "Unauthorized", "invalid agent token");
    }
    let items: Vec<String> = state
        .registry
        .client_traffic_all()
        .iter()
        .map(|(client_id, bytes)| {
            format!(
                "{{\"client_id\":{},\"bytes_total\":{bytes}}}",
                json::string(client_id)
            )
        })
        .collect();
    Response::json(200, "OK", format!("{{\"clients\":[{}]}}", items.join(",")))
}

/// 解析 JSON 请求体。
fn parse_json(body: &[u8]) -> Result<Value> {
    let text = std::str::from_utf8(body)
        .map_err(|_| Error::protocol("request body is not valid UTF-8"))?;
    Value::parse(text).map_err(|error| Error::protocol(error.to_string()))
}

/// 读取字符串字段。
fn string_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(|text| text.to_string())
}

/// 读取布尔字段。
fn bool_field(value: &Value, key: &str) -> Option<bool> {
    value.get(key).and_then(Value::as_bool)
}

/// 读取数值字段。
fn number_field(value: &Value, key: &str) -> Option<u32> {
    value.get(key).and_then(Value::as_u64).map(|number| number as u32)
}

/// 取 `Authorization: Bearer <token>`。
fn bearer(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, value)| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
                .map(|token| token.trim().to_string())
        })
}

/// 校验令牌（恒定时间比较）。
fn authorized(headers: &[(String, String)], expected: &str) -> bool {
    match bearer(headers) {
        Some(token) => constant_time_eq(token.as_bytes(), expected.as_bytes()),
        None => false,
    }
}

/// 恒定时间比较（长度不同直接返回 false）。
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let max_len = left.len().max(right.len());
    let mut diff = u8::from(left.len() != right.len());
    for i in 0..max_len {
        let a = left.get(i).copied().unwrap_or(0);
        let b = right.get(i).copied().unwrap_or(0);
        diff |= a ^ b;
    }
    diff == 0
}

/// 生成随机会话令牌。
fn new_session_token() -> Result<String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 24];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::protocol("failed to generate random session token"))?;
    Ok(bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<String>>()
        .join(""))
}

/// 当前 Unix 时间（秒）。
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default()
}

/// 读取请求头（到空行为止），并保留已读入的请求体前缀。
async fn read_head(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buffer: Vec<u8> = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|error| Error::Io(error).context("read request head"))?;
        if read == 0 {
            return Err(Error::protocol("client closed before sending a request"));
        }
        let search_from = buffer.len().saturating_sub(3);
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(pos) = buffer[search_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = search_from + pos + 4;
            let leftover = buffer.split_off(end);
            return Ok((buffer, leftover));
        }
        if buffer.len() > 32 * 1024 {
            return Err(Error::protocol("request head is too large"));
        }
    }
}

/// 解析请求：方法、路径、查询串、请求头与请求体。
fn parse_request(head: &[u8]) -> Result<ParsedRequest> {
    let text = std::str::from_utf8(head)
        .map_err(|_| Error::protocol("request head is not valid UTF-8"))?;
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| Error::protocol("empty HTTP request"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| Error::protocol("missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| Error::protocol("missing HTTP target"))?
        .to_string();
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (target, String::new()),
    };
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_string();
            let value = value.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value
                    .parse()
                    .map_err(|_| Error::protocol("invalid content-length"))?;
            }
            headers.push((name, value));
        }
    }
    if content_length > MAX_BODY {
        return Err(Error::protocol("request body is too large"));
    }
    Ok((method, path, query, headers, content_length))
}

/// 写回响应。
async fn write_response(stream: &mut TcpStream, response: &Response) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        response.reason,
        response.content_type,
        response.body.len()
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|error| Error::Io(error).context("write response head"))?;
    stream
        .write_all(response.body.as_bytes())
        .await
        .map_err(|error| Error::Io(error).context("write response body"))?;
    stream
        .flush()
        .await
        .map_err(|error| Error::Io(error).context("flush response"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_line_and_headers() {
        let head = b"POST /agents/register?x=1 HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer tok\r\nContent-Length: 2\r\n\r\n";
        let (method, path, query, headers, content_length) = parse_request(head).unwrap();
        assert_eq!(method, "POST");
        assert_eq!(path, "/agents/register");
        assert_eq!(query, "x=1");
        assert_eq!(bearer(&headers).as_deref(), Some("tok"));
        assert_eq!(content_length, 2);
    }

    #[test]
    fn authorizes_bearer_tokens() {
        let headers = vec![("Authorization".to_string(), "Bearer secret".to_string())];
        assert!(authorized(&headers, "secret"));
        assert!(!authorized(&headers, "other"));
        assert!(!authorized(&headers, "secre"));
        assert!(!authorized(&[], "secret"));
    }

    #[test]
    fn admin_policy_sets_limits_and_reports_blocked_ports() {
        let registry = Arc::new(Registry::new(None, 120, 8).unwrap());
        registry
            .register(
                "agent-1",
                "sess-1",
                "节点",
                "windows",
                PoolPolicy::default(),
                now_secs() as i64,
            )
            .unwrap();
        let state = Arc::new(ControlState {
            registry: registry.clone(),
            tickets: Arc::new(TicketIssuer::new("0123456789abcdef")),
            agent_token: "agent-secret".to_string(),
            api_token: String::new(),
            tunnel_address: "0.0.0.0:9443".to_string(),
            tunnel_tls_sha256: String::new(),
        });
        let headers = vec![("Authorization".to_string(), "Bearer agent-secret".to_string())];

        // 无令牌 401；未知 agent 404。
        assert_eq!(admin_policy(&state, &[], br"{}").status, 401);
        let ghost = br#"{"agent_id":"ghost","max_bandwidth_kbps":100}"#.to_vec();
        assert_eq!(admin_policy(&state, &headers, &ghost).status, 404);

        // 正常下发：策略即时生效并在快照中带出 blocked_ports。
        let body = br#"{"agent_id":"agent-1","max_bandwidth_kbps":10240,"max_conns":16,"daily_quota_mb":2048,"blocked_ports":[25,445]}"#.to_vec();
        let ok = admin_policy(&state, &headers, &body);
        assert_eq!(ok.status, 200);
        assert!(ok.body.contains("\"blocked_ports\":[25,445]"));
        let entry = registry.get("agent-1").unwrap();
        assert_eq!(entry.policy.max_bandwidth_kbps, 10240);
        assert_eq!(entry.policy.max_conns, 16);
        assert_eq!(entry.policy.daily_quota_mb, 2048);
        assert_eq!(entry.policy.blocked_ports, vec![25, 445]);

        // 越界值 400；重复端口去重。
        assert_eq!(
            admin_policy(&state, &headers, br#"{"agent_id":"agent-1","max_bandwidth_kbps":99999999}"#).status,
            400
        );
        assert_eq!(
            admin_policy(&state, &headers, br#"{"agent_id":"agent-1","blocked_ports":[0]}"#).status,
            400
        );
        let dup = admin_policy(&state, &headers, br#"{"agent_id":"agent-1","blocked_ports":[25,25,80]}"#);
        assert_eq!(dup.status, 200);
        assert!(dup.body.contains("\"blocked_ports\":[25,80]"));
    }

    #[test]
    fn admin_agents_reports_snapshot_and_requires_token() {
        let registry = Arc::new(Registry::new(None, 120, 8).unwrap());
        let state = Arc::new(ControlState {
            registry: registry.clone(),
            tickets: Arc::new(TicketIssuer::new("0123456789abcdef")),
            agent_token: "agent-secret".to_string(),
            api_token: String::new(),
            tunnel_address: "0.0.0.0:9443".to_string(),
            tunnel_tls_sha256: String::new(),
        });        registry
            .register(
                "phone-01",
                "sess",
                "书房手机",
                "android",
                PoolPolicy::default(),
                now_secs() as i64,
            )
            .unwrap();

        // 令牌错误直接 401。
        let denied = admin_agents(&state, &[]);
        assert_eq!(denied.status, 401);

        // 正确令牌返回快照：在线判定、策略与隧道地址齐全。
        let headers = vec![("Authorization".to_string(), "Bearer agent-secret".to_string())];
        let ok = admin_agents(&state, &headers);
        assert_eq!(ok.status, 200);
        assert!(ok.body.contains("\"agent_id\":\"phone-01\""));
        assert!(ok.body.contains("\"name\":\"书房手机\""));
        assert!(ok.body.contains("\"online\":true"));
        assert!(ok.body.contains("\"tunnel\":\"0.0.0.0:9443\""));
        assert!(ok.body.contains("\"heartbeat_timeout_secs\":120"));
    }

    #[test]
    fn api_token_guards_client_endpoints_when_configured() {
        let registry = Arc::new(Registry::new(None, 120, 8).unwrap());
        let state = Arc::new(ControlState {
            registry: registry.clone(),
            tickets: Arc::new(TicketIssuer::new("0123456789abcdef")),
            agent_token: "agent-secret".to_string(),
            api_token: "client-secret".to_string(),
            tunnel_address: "0.0.0.0:9443".to_string(),
            tunnel_tls_sha256: String::new(),
        });

        // 未带令牌 / 错误令牌 → 401。
        assert_eq!(nodes(&state, &[]).status, 401);
        let wrong = vec![("Authorization".to_string(), "Bearer wrong".to_string())];
        assert_eq!(nodes(&state, &wrong).status, 401);
        let body = br#"{"target":"example.com:80"}"#.to_vec();
        assert_eq!(issue_ticket(&state, &[], &body).status, 401);
        assert_eq!(issue_ticket(&state, &wrong, &body).status, 401);

        // 正确令牌放行。
        let ok = vec![("Authorization".to_string(), "Bearer client-secret".to_string())];
        assert_eq!(nodes(&state, &ok).status, 200);
        assert_eq!(issue_ticket(&state, &ok, &body).status, 200);
    }

    #[test]
    fn client_endpoints_are_disabled_without_api_token() {
        let registry = Arc::new(Registry::new(None, 120, 8).unwrap());
        let state = Arc::new(ControlState {
            registry,
            tickets: Arc::new(TicketIssuer::new("0123456789abcdef")),
            agent_token: "agent-secret".to_string(),
            api_token: String::new(),
            tunnel_address: "0.0.0.0:9443".to_string(),
            tunnel_tls_sha256: String::new(),
        });
        let headers = vec![("Authorization".to_string(), "Bearer anything".to_string())];
        let body = br#"{"target":"example.com:80"}"#.to_vec();
        // 未配置 api_token：即使带了任意令牌也拒绝，避免匿名签发票据。
        assert_eq!(nodes(&state, &[]).status, 401);
        assert_eq!(nodes(&state, &headers).status, 401);
        assert_eq!(issue_ticket(&state, &[], &body).status, 401);
        assert_eq!(issue_ticket(&state, &headers, &body).status, 401);
    }

    #[test]
    fn issue_ticket_embeds_client_tag_and_admin_clients_reports_usage() {
        let registry = Arc::new(Registry::new(None, 120, 8).unwrap());
        let state = Arc::new(ControlState {
            registry: registry.clone(),
            tickets: Arc::new(TicketIssuer::new("0123456789abcdef")),
            agent_token: "agent-secret".to_string(),
            api_token: "agent-secret".to_string(),
            tunnel_address: "0.0.0.0:9443".to_string(),
            tunnel_tls_sha256: String::new(),
        });
        let headers = vec![("Authorization".to_string(), "Bearer agent-secret".to_string())];

        // 签发带客户端标签的票据，并校验能按标签回读。
        let body = br#"{"target":"example.com:80","agent_id":"agent-1","client":"u42"}"#.to_vec();
        let ok = issue_ticket(&state, &headers, &body);
        assert_eq!(ok.status, 200);
        let parsed = parse_json(ok.body.as_bytes()).expect("ticket response is json");
        let ticket = parsed
            .get("ticket")
            .and_then(|value| value.as_str())
            .expect("ticket is a string")
            .to_string();
        let now = now_secs();
        let (_agent, _target, _expires, client) = state.tickets.verify(&ticket, now).unwrap();
        assert_eq!(client, "u42");

        // 无标签签发（旧客户端）→ 标签为空。
        let legacy = br#"{"target":"example.com:80"}"#.to_vec();
        let ok = issue_ticket(&state, &headers, &legacy);
        let parsed = parse_json(ok.body.as_bytes()).expect("ticket response is json");
        let ticket = parsed.get("ticket").and_then(|value| value.as_str()).unwrap();
        let (_agent, _target, _expires, client) = state.tickets.verify(ticket, now).unwrap();
        assert_eq!(client, "");

        // 计量入账后 /admin/clients 报告快照；无令牌 401。
        assert_eq!(admin_clients(&state, &[]).status, 401);
        registry.add_client_traffic("u42", 2048);
        registry.add_client_traffic("u7", 512);
        let ok = admin_clients(&state, &headers);
        assert_eq!(ok.status, 200);
        assert!(ok.body.contains("\"client_id\":\"u42\""));
        assert!(ok.body.contains("\"bytes_total\":2048"));
        assert!(ok.body.contains("\"client_id\":\"u7\""));
    }

    #[test]
    fn admin_kick_removes_agent_idempotently() {
        let registry = Arc::new(Registry::new(None, 120, 8).unwrap());
        let state = Arc::new(ControlState {
            registry: registry.clone(),
            tickets: Arc::new(TicketIssuer::new("0123456789abcdef")),
            agent_token: "agent-secret".to_string(),
            api_token: String::new(),
            tunnel_address: "0.0.0.0:9443".to_string(),
            tunnel_tls_sha256: String::new(),
        });
        registry
            .register(
                "phone-01",
                "sess",
                "书房手机",
                "android",
                PoolPolicy::default(),
                now_secs() as i64,
            )
            .unwrap();

        let body = br#"{"agent_id":"phone-01"}"#.to_vec();
        // 管理令牌错误 → 401；正确 → 200 且 agent 被移除；重复调用幂等。
        assert_eq!(admin_kick(&state, &[], &body).status, 401);
        let headers = vec![("Authorization".to_string(), "Bearer agent-secret".to_string())];
        let ok = admin_kick(&state, &headers, &body);
        assert_eq!(ok.status, 200);
        assert!(ok.body.contains("\"removed\":true"));
        assert!(registry.get("phone-01").is_none());
        let again = admin_kick(&state, &headers, &body);
        assert_eq!(again.status, 200);
        assert!(again.body.contains("\"removed\":false"));

        // 缺少 agent_id → 400。
        assert_eq!(admin_kick(&state, &headers, br"{}").status, 400);
    }
}
