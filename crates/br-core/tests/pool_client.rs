//! 节点池 API 客户端集成测试：用本地 TCP 假服务端验证请求编码、响应解析与错误分类。

use std::time::Duration;

use br_core::pool::api::{
    DeregisterRequest, HeartbeatRequest, PoolAction, PoolApiError, PoolClient, RegisterRequest,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// 读取一个完整的 HTTP/1.1 请求（头 + Content-Length 指定的主体）。
async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let read = stream.read(&mut chunk).await.unwrap();
        assert!(read > 0, "client closed before sending headers");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buffer.len() < header_end + content_length {
        let read = stream.read(&mut chunk).await.unwrap();
        assert!(read > 0, "client closed before sending body");
        buffer.extend_from_slice(&chunk[..read]);
    }
    String::from_utf8_lossy(&buffer).to_string()
}

/// 启动只处理一次请求的假服务端，返回 `(base_url, 请求文本句柄)`。
async fn start_server(
    status_line: &'static str,
    extra_headers: &'static str,
    body: &'static str,
) -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;
        let response = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        request
    });
    (format!("http://{address}"), handle)
}

fn register_request() -> RegisterRequest {
    RegisterRequest {
        agent_id: "agent-1".to_string(),
        name: "客厅主机".to_string(),
        version: "0.1.0".to_string(),
        platform: "windows".to_string(),
        wifi: true,
        max_bandwidth_kbps: 1000,
        max_conns: 16,
        daily_quota_mb: 256,
    }
}

fn heartbeat_request(seq: u64) -> HeartbeatRequest {
    HeartbeatRequest {
        agent_id: "agent-1".to_string(),
        seq,
        wifi: true,
        active_conns: 2,
        bytes_up: 11,
        bytes_down: 22,
        load_percent: 5,
    }
}

#[tokio::test]
async fn register_sends_contract_request_and_parses_response() {
    let body = r#"{"agent_id":"agent-1","session_token":"sess-abc","heartbeat_interval_secs":45,"expires_at":1700000000,"relay":{"url":"wss://relay.example/pool","token":"rt-1"},"policy":{"max_bandwidth_kbps":2000,"max_conns":8,"daily_quota_mb":512,"blocked_ports":[25,110,"bad"]}}"#;
    let (base_url, handle) = start_server("200 OK", "", body).await;
    let client = PoolClient::new(&format!("{base_url}/"), "dev-token");

    let response = client.register(&register_request()).await.expect("register ok");
    assert_eq!(response.agent_id, "agent-1");
    assert_eq!(response.session_token, "sess-abc");
    assert_eq!(response.heartbeat_interval_secs, 45);
    assert_eq!(response.expires_at, 1_700_000_000);
    let relay = response.relay.expect("relay");
    assert_eq!(relay.url, "wss://relay.example/pool");
    assert_eq!(relay.token, "rt-1");
    assert_eq!(response.policy.max_bandwidth_kbps, 2000);
    assert_eq!(response.policy.max_conns, 8);
    assert_eq!(response.policy.daily_quota_mb, 512);
    assert_eq!(response.policy.blocked_ports, vec![25, 110]);

    let request = handle.await.unwrap();
    let head = request.split("\r\n\r\n").next().unwrap();
    assert!(head.starts_with("POST /agents/register HTTP/1.1"), "head: {head}");
    assert!(head.contains("Authorization: Bearer dev-token"), "head: {head}");
    assert!(head.contains("Content-Type: application/json"), "head: {head}");
    assert!(request.contains("\"protocol_version\":1"));
    assert!(request.contains("\"agent_id\":\"agent-1\""));
    assert!(request.contains("\"name\":\"客厅主机\""));
    assert!(request.contains("\"platform\":\"windows\""));
    assert!(request.contains("\"wifi\":true"));
    assert!(request.contains("\"nat_type\":\"unknown\""));
    assert!(request.contains("\"max_bandwidth_kbps\":1000"));
    assert!(request.contains("\"max_conns\":16"));
    assert!(request.contains("\"daily_quota_mb\":256"));
}

#[tokio::test]
async fn register_clamps_interval_and_rejects_missing_token() {
    let body = r#"{"session_token":"s","heartbeat_interval_secs":99999}"#;
    let (base_url, handle) = start_server("200 OK", "", body).await;
    let client = PoolClient::new(&base_url, "dev-token");
    let response = client.register(&register_request()).await.expect("register ok");
    assert_eq!(response.heartbeat_interval_secs, 3600);
    assert_eq!(response.agent_id, "agent-1", "缺省取请求里的 agent_id");
    assert!(response.relay.is_none());
    assert_eq!(response.policy, Default::default());
    handle.await.unwrap();

    let (base_url, handle) = start_server("200 OK", "", r#"{"agent_id":"agent-1"}"#).await;
    let client = PoolClient::new(&base_url, "dev-token");
    let error = client.register(&register_request()).await.unwrap_err();
    assert!(matches!(error, PoolApiError::Protocol(_)), "unexpected: {error:?}");
    handle.await.unwrap();
}

#[tokio::test]
async fn error_statuses_are_classified() {
    let cases: Vec<(&'static str, &'static str, &'static str)> = vec![
        ("401 Unauthorized", "", r#"{"error":"bad token"}"#),
        ("403 Forbidden", "", r#"{"error":"disabled"}"#),
        ("429 Too Many Requests", "Retry-After: 7\r\n", r#"{"error":"rate_limited"}"#),
        ("503 Service Unavailable", "", r#"{"error":"busy"}"#),
        ("400 Bad Request", "", r#"{"error":"unknown field"}"#),
    ];
    for (status_line, headers, body) in cases {
        let (base_url, handle) = start_server(status_line, headers, body).await;
        let client = PoolClient::new(&base_url, "dev-token");
        let error = client.register(&register_request()).await.unwrap_err();
        handle.await.unwrap();
        // kind 与状态码一一对应（供界面按类别渲染指引）。
        let expected_kind = match status_line.split(' ').next().unwrap() {
            "401" => "unauthorized",
            "403" => "forbidden",
            "429" => "rate_limited",
            "503" => "transient",
            "400" => "rejected",
            other => panic!("unexpected status {other}"),
        };
        assert_eq!(error.kind(), expected_kind, "kind for {status_line}");
        match (status_line, error) {
            ("401 Unauthorized", PoolApiError::Unauthorized(message)) => {
                assert_eq!(message, "bad token");
            }
            ("403 Forbidden", PoolApiError::Forbidden(message)) => {
                assert_eq!(message, "disabled");
            }
            ("429 Too Many Requests", error) => {
                assert_eq!(
                    error,
                    PoolApiError::RateLimited {
                        retry_after_secs: Some(7)
                    }
                );
                assert_eq!(error.kind(), "rate_limited");
            }
            ("503 Service Unavailable", PoolApiError::Transient { status: 503, .. }) => {}
            ("400 Bad Request", PoolApiError::Rejected { status: 400, .. }) => {}
            (status, other) => panic!("unexpected classification for {status}: {other:?}"),
        }
    }

    let unauthorized = PoolApiError::Unauthorized(String::new());
    assert!(unauthorized.is_fatal());
    assert!(!PoolApiError::Transient {
        status: 500,
        message: String::new()
    }
    .is_fatal());
    assert!(PoolApiError::SessionExpired(String::new()).is_session_expired());
    assert_eq!(
        PoolApiError::RateLimited {
            retry_after_secs: Some(3)
        }
        .retry_after_secs(),
        Some(3)
    );
}

#[tokio::test]
async fn heartbeat_uses_session_token_and_empty_body_means_keep() {
    let (base_url, handle) = start_server("204 No Content", "", "").await;
    let client = PoolClient::new(&base_url, "dev-token");
    let response = client
        .heartbeat("sess-abc", &heartbeat_request(4))
        .await
        .expect("heartbeat ok");
    assert_eq!(response.action, PoolAction::Keep);
    assert!(response.heartbeat_interval_secs.is_none());

    let request = handle.await.unwrap();
    let head = request.split("\r\n\r\n").next().unwrap();
    assert!(head.starts_with("POST /agents/heartbeat HTTP/1.1"), "head: {head}");
    assert!(head.contains("Authorization: Bearer sess-abc"), "head: {head}");
    assert!(request.contains("\"seq\":4"));
    assert!(request.contains("\"active_conns\":2"));
    assert!(request.contains("\"bytes_up\":11"));
    assert!(request.contains("\"bytes_down\":22"));
    assert!(request.contains("\"load_percent\":5"));
}

#[tokio::test]
async fn heartbeat_parses_control_fields_and_classifies_session_expired() {
    let body = r#"{"action":"drain","heartbeat_interval_secs":12,"expires_at":1700000100,"relay":{"url":"wss://relay2.example/pool","token":"rt-2"},"policy":{"max_conns":4,"blocked_ports":[25]}}"#;
    let (base_url, handle) = start_server("200 OK", "", body).await;
    let client = PoolClient::new(&base_url, "dev-token");
    let response = client
        .heartbeat("sess-abc", &heartbeat_request(1))
        .await
        .expect("heartbeat ok");
    assert_eq!(response.action, PoolAction::Drain);
    assert_eq!(response.heartbeat_interval_secs, Some(12));
    assert_eq!(response.expires_at, Some(1_700_000_100));
    assert_eq!(response.relay.unwrap().url, "wss://relay2.example/pool");
    assert_eq!(response.policy.unwrap().max_conns, 4);
    handle.await.unwrap();

    let (base_url, handle) = start_server("404 Not Found", "", r#"{"error":"session_expired"}"#).await;
    let client = PoolClient::new(&base_url, "dev-token");
    let error = client
        .heartbeat("sess-old", &heartbeat_request(2))
        .await
        .unwrap_err();
    assert!(error.is_session_expired(), "unexpected: {error:?}");
    handle.await.unwrap();

    let (base_url, handle) = start_server("200 OK", "", r#"{"action":"stop"}"#).await;
    let client = PoolClient::new(&base_url, "dev-token");
    let response = client
        .heartbeat("sess-abc", &heartbeat_request(3))
        .await
        .expect("heartbeat ok");
    assert_eq!(response.action, PoolAction::Deregister);
    handle.await.unwrap();
}

#[tokio::test]
async fn deregister_treats_gone_as_success_and_sends_reason() {
    let (base_url, handle) = start_server("410 Gone", "", "").await;
    let client = PoolClient::new(&base_url, "dev-token");
    let request = DeregisterRequest {
        agent_id: "agent-1".to_string(),
        reason: "wifi unavailable".to_string(),
    };
    client
        .deregister("sess-abc", &request)
        .await
        .expect("410 means already gone");
    let raw = handle.await.unwrap();
    let head = raw.split("\r\n\r\n").next().unwrap();
    assert!(head.starts_with("POST /agents/deregister HTTP/1.1"), "head: {head}");
    assert!(head.contains("Authorization: Bearer sess-abc"), "head: {head}");
    assert!(raw.contains("\"reason\":\"wifi unavailable\""));
}

#[tokio::test]
async fn network_failure_is_classified() {
    // 绑定后立即释放端口，得到确定会拒绝连接的地址。
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let client = PoolClient::new(&format!("http://{address}"), "dev-token").with_timeout(Duration::from_secs(2));
    let error = client.register(&register_request()).await.unwrap_err();
    assert!(matches!(error, PoolApiError::Network(_)), "unexpected: {error:?}");
}

#[tokio::test]
async fn forbidden_json_error_field_is_extracted() {
    let body = r#"{"error":"设备 Token 已过期，请重新申请或联系管理员延期"}"#;
    let (base_url, handle) = start_server("403 Forbidden", "", body).await;
    let client = PoolClient::new(&base_url, "dev-token");

    let error = client.register(&register_request()).await.expect_err("register rejected");
    assert_eq!(error.kind(), "forbidden");
    match &error {
        PoolApiError::Forbidden(message) => {
            assert_eq!(message, "设备 Token 已过期，请重新申请或联系管理员延期");
            assert!(!message.contains('{'), "message must not be raw JSON: {message}");
        }
        other => panic!("expected Forbidden, got {other:?}"),
    }
    // Display 保留结构化前缀（日志用），正文为干净文案（界面用）。
    assert!(error.to_string().contains("设备 Token 已过期"), "display: {error}");
    assert_eq!(error.message(), "设备 Token 已过期，请重新申请或联系管理员延期");
    handle.await.unwrap();
}

#[tokio::test]
async fn error_body_without_error_field_falls_back_to_raw_text() {
    // JSON 里没有 error 字段：退回原文。
    let (base_url, handle) = start_server("401 Unauthorized", "", r#"{"message":"nope"}"#).await;
    let client = PoolClient::new(&base_url, "bad-token");
    let error = client.register(&register_request()).await.expect_err("register rejected");
    assert_eq!(error.kind(), "unauthorized");
    match &error {
        PoolApiError::Unauthorized(message) => assert_eq!(message, r#"{"message":"nope"}"#),
        other => panic!("expected Unauthorized, got {other:?}"),
    }
    handle.await.unwrap();

    // 非 JSON 纯文本：同样退回原文。
    let (base_url, handle) = start_server("403 Forbidden", "", "账号已被停用").await;
    let client = PoolClient::new(&base_url, "dev-token");
    let error = client.register(&register_request()).await.expect_err("register rejected");
    match &error {
        PoolApiError::Forbidden(message) => assert_eq!(message, "账号已被停用"),
        other => panic!("expected Forbidden, got {other:?}"),
    }
    handle.await.unwrap();

    // 空响应体：退回 HTTP 状态码占位。
    let (base_url, handle) = start_server("401 Unauthorized", "", "").await;
    let client = PoolClient::new(&base_url, "dev-token");
    let error = client.register(&register_request()).await.expect_err("register rejected");
    match &error {
        PoolApiError::Unauthorized(message) => assert_eq!(message, "HTTP 401"),
        other => panic!("expected Unauthorized, got {other:?}"),
    }
    handle.await.unwrap();
}
