//! 控制面：节点池 API（agent 注册 / 心跳 / 注销，以及客户端用的节点列表与票据）。
//!
//! 端点契约见 `docs/pool-api.md`；本实现额外提供 `/relay/nodes` 与 `/relay/tickets`
//! 两个面向普通客户端的端点。

use std::sync::Arc;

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
    let head = read_head(&mut stream).await?;
    let (method, path, query, headers, content_length) = parse_request(&head)?;
    // 读取请求体：POST 的 JSON 负载都在这里。
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        stream
            .read_exact(&mut body)
            .await
            .map_err(|error| Error::Io(error).context("read request body"))?;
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
    let session_token = new_session_token();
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
        "{{\"agent_id\":{},\"session_token\":{},\"heartbeat_interval_secs\":{},\"expires_at\":{},\"relay\":{{\"url\":{},\"token\":\"\"}},\"policy\":{{\"max_bandwidth_kbps\":{},\"max_conns\":{},\"daily_quota_mb\":{},\"blocked_ports\":[]}}}}",
        json::string(&agent_id),
        json::string(&session_token),
        HEARTBEAT_INTERVAL,
        now + SESSION_TTL,
        json::string(&state.tunnel_address),
        policy.max_bandwidth_kbps,
        policy.max_conns,
        policy.daily_quota_mb,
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
        "{{\"action\":\"keep\",\"heartbeat_interval_secs\":{},\"expires_at\":{},\"relay\":{{\"url\":{},\"token\":\"\"}},\"policy\":{{\"max_bandwidth_kbps\":{},\"max_conns\":{},\"daily_quota_mb\":{},\"blocked_ports\":[]}}}}",
        HEARTBEAT_INTERVAL,
        now + SESSION_TTL,
        json::string(&state.tunnel_address),
        entry.policy.max_bandwidth_kbps,
        entry.policy.max_conns,
        entry.policy.daily_quota_mb,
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

/// 节点列表（面向普通客户端）。
fn nodes(state: &Arc<ControlState>, headers: &[(String, String)]) -> Response {
    if !state.api_token.is_empty() && !authorized(headers, &state.api_token) {
        return Response::error(401, "Unauthorized", "invalid api token");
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

/// 签发隧道票据。
fn issue_ticket(state: &Arc<ControlState>, headers: &[(String, String)], body: &[u8]) -> Response {
    if !state.api_token.is_empty() && !authorized(headers, &state.api_token) {
        return Response::error(401, "Unauthorized", "invalid api token");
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
    let expires_at = now_secs() + TICKET_TTL;
    let ticket = state.tickets.issue(&agent_id, &target, expires_at);
    Response::json(
        200,
        "OK",
        format!(
            "{{\"ticket\":{},\"expires_at\":{},\"agent_id\":{},\"relay\":{{\"url\":{}}}}}",
            json::string(&ticket),
            expires_at,
            json::string(&agent_id),
            json::string(&state.tunnel_address)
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
    let items: Vec<String> = entries
        .iter()
        .map(|entry| {
            // 在线 = 最近心跳距现在不足一个心跳超时周期。
            let online = now - entry.last_seen < timeout;
            format!(
                "{{\"agent_id\":{},\"name\":{},\"platform\":{},\"tunnel_connected\":{},\"active_conns\":{},\"last_seen\":{},\"online\":{},\"policy\":{{\"max_bandwidth_kbps\":{},\"max_conns\":{},\"daily_quota_mb\":{},\"blocked_ports\":[]}}}}",
                json::string(&entry.agent_id),
                json::string(&entry.name),
                json::string(&entry.platform),
                entry.tunnel_connected,
                entry.active_conns,
                entry.last_seen,
                online,
                entry.policy.max_bandwidth_kbps,
                entry.policy.max_conns,
                entry.policy.daily_quota_mb,
            )
        })
        .collect();
    Response::json(
        200,
        "OK",
        format!(
            "{{\"now\":{},\"heartbeat_timeout_secs\":{},\"tunnel\":{},\"agents\":[{}]}}",
            now,
            timeout,
            json::string(&state.tunnel_address),
            items.join(",")
        ),
    )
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
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// 生成随机会话令牌。
fn new_session_token() -> String {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 24];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        return format!("sess-{}", now_secs());
    }
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<String>>()
        .join("")
}

/// 当前 Unix 时间（秒）。
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default()
}

/// 读取请求头（到空行为止）。
async fn read_head(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut head: Vec<u8> = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        let read = stream
            .read(&mut byte)
            .await
            .map_err(|error| Error::Io(error).context("read request head"))?;
        if read == 0 {
            return Err(Error::protocol("client closed before sending a request"));
        }
        head.push(byte[0]);
        if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        if head.len() > 32 * 1024 {
            return Err(Error::protocol("request head is too large"));
        }
    }
    Ok(head)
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
                content_length = value.parse().unwrap_or(0);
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
    fn admin_agents_reports_snapshot_and_requires_token() {
        let registry = Arc::new(Registry::new(None, 120, 8).unwrap());
        let state = Arc::new(ControlState {
            registry: registry.clone(),
            tickets: Arc::new(TicketIssuer::new("0123456789abcdef")),
            agent_token: "agent-secret".to_string(),
            api_token: String::new(),
            tunnel_address: "0.0.0.0:9443".to_string(),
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
}
