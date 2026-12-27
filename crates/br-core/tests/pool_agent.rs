//! 节点池 agent 状态机单元测试：使用 mock 后端与显式时间点覆盖全部状态迁移。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use br_core::pool::agent::{backoff_delay, BoxFuture};
use br_core::pool::api::{
    DeregisterRequest, HeartbeatRequest, HeartbeatResponse, RegisterRequest, RegisterResponse,
};
use br_core::pool::{
    AgentState, AgentStats, PoolAction, PoolAgent, PoolAgentConfig, PoolApiError, PoolBackend,
    PoolEvent, PoolPolicy, RelayEndpoint,
};
use tokio::time::Instant;

type MockResult<T> = Result<T, PoolApiError>;

#[derive(Default)]
struct Mock {
    register: Mutex<VecDeque<MockResult<RegisterResponse>>>,
    heartbeat: Mutex<VecDeque<MockResult<HeartbeatResponse>>>,
    deregister: Mutex<VecDeque<MockResult<()>>>,
    calls: Mutex<Vec<String>>,
    tokens: Mutex<Vec<String>>,
    heartbeats: Mutex<Vec<HeartbeatRequest>>,
    deregisters: Mutex<Vec<DeregisterRequest>>,
}

impl Mock {
    fn push_register(&self, result: MockResult<RegisterResponse>) {
        self.register.lock().unwrap().push_back(result);
    }

    fn push_heartbeat(&self, result: MockResult<HeartbeatResponse>) {
        self.heartbeat.lock().unwrap().push_back(result);
    }

    fn push_deregister(&self, result: MockResult<()>) {
        self.deregister.lock().unwrap().push_back(result);
    }

    fn count(&self, prefix: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call.starts_with(prefix))
            .count()
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl PoolBackend for Mock {
    fn register<'a>(
        &'a self,
        request: &'a RegisterRequest,
    ) -> BoxFuture<'a, MockResult<RegisterResponse>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("register:{}", request.agent_id));
        let result = self
            .register
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected register call");
        Box::pin(async move { result })
    }

    fn heartbeat<'a>(
        &'a self,
        session_token: &'a str,
        request: &'a HeartbeatRequest,
    ) -> BoxFuture<'a, MockResult<HeartbeatResponse>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("heartbeat:{}", request.seq));
        self.tokens.lock().unwrap().push(session_token.to_string());
        self.heartbeats.lock().unwrap().push(request.clone());
        let result = self
            .heartbeat
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected heartbeat call");
        Box::pin(async move { result })
    }

    fn deregister<'a>(
        &'a self,
        session_token: &'a str,
        request: &'a DeregisterRequest,
    ) -> BoxFuture<'a, MockResult<()>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("deregister:{}", request.reason));
        self.tokens.lock().unwrap().push(session_token.to_string());
        self.deregisters.lock().unwrap().push(request.clone());
        let result = self
            .deregister
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Ok(()));
        Box::pin(async move { result })
    }
}

fn config(enabled: bool) -> PoolAgentConfig {
    let mut config = PoolAgentConfig::new("agent-1", "测试节点");
    config.enabled = enabled;
    config.platform = "linux".to_string();
    config.version = "0.1.0".to_string();
    config
}

fn register_ok(interval_secs: u64) -> RegisterResponse {
    RegisterResponse {
        agent_id: "agent-1".to_string(),
        session_token: "sess-1".to_string(),
        heartbeat_interval_secs: interval_secs,
        expires_at: 1_700_000_000,
        relay: Some(RelayEndpoint {
            url: "wss://relay.example/pool".to_string(),
            token: "relay-token".to_string(),
            tls_sha256: "ab".repeat(32),
        }),
        policy: PoolPolicy {
            max_bandwidth_kbps: 2000,
            max_conns: 32,
            daily_quota_mb: 512,
            blocked_ports: vec![25],
        },
    }
}

fn heartbeat_ok(action: PoolAction) -> HeartbeatResponse {
    HeartbeatResponse {
        action,
        heartbeat_interval_secs: None,
        expires_at: None,
        relay: None,
        policy: None,
    }
}

#[tokio::test]
async fn registers_on_wifi_and_deregisters_when_wifi_lost() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Ok(register_ok(30)));
    let mut agent = PoolAgent::new(config(true), mock.clone());
    let now = Instant::now();
    let stats = AgentStats::default();

    // 无 WiFi：不注册，停留在 Idle。
    let events = agent.tick(false, &stats, now).await;
    assert!(events.is_empty());
    assert_eq!(mock.count("register"), 0);
    assert!(matches!(agent.state(), AgentState::Idle { .. }));

    // 连接 WiFi：注册成功。
    let events = agent.tick(true, &stats, now).await;
    assert_eq!(events.len(), 1);
    assert!(matches!(
        &events[0],
        PoolEvent::Registered { heartbeat_interval_secs: 30, relay_url: Some(url), .. }
            if url == "wss://relay.example/pool"
    ));
    assert!(agent.is_active());
    assert_eq!(
        agent.session().unwrap().heartbeat_interval(),
        Duration::from_secs(30)
    );
    assert_eq!(agent.relay().unwrap().token, "relay-token");
    assert_eq!(agent.policy().unwrap().max_conns, 32);
    assert_eq!(agent.policy().unwrap().blocked_ports, vec![25]);
    assert_eq!(agent.registrations(), 1);
    assert!(agent.last_error().is_none());

    // 失去 WiFi：立即注销，会话令牌用于注销请求。
    let events = agent.tick(false, &stats, now + Duration::from_secs(1)).await;
    assert_eq!(
        events,
        vec![PoolEvent::Deregistered {
            reason: "wifi unavailable".to_string()
        }]
    );
    assert!(!agent.is_active());
    assert_eq!(mock.count("deregister"), 1);
    assert_eq!(mock.tokens.lock().unwrap().last().unwrap(), "sess-1");
    assert_eq!(
        mock.deregisters.lock().unwrap()[0].reason,
        "wifi unavailable"
    );

    // 重新连上 WiFi：再次注册。
    mock.push_register(Ok(register_ok(20)));
    let events = agent.tick(true, &stats, now + Duration::from_secs(2)).await;
    assert!(matches!(events[0], PoolEvent::Registered { .. }));
    assert_eq!(mock.count("register"), 2);
}

#[tokio::test]
async fn heartbeat_follows_interval_and_handles_drain_then_server_deregister() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Ok(register_ok(30)));
    mock.push_heartbeat(Ok(heartbeat_ok(PoolAction::Keep)));
    mock.push_heartbeat(Ok(heartbeat_ok(PoolAction::Drain)));
    mock.push_heartbeat(Ok(heartbeat_ok(PoolAction::Deregister)));
    mock.push_register(Ok(register_ok(30)));
    let mut agent = PoolAgent::new(config(true), mock.clone());
    let t0 = Instant::now();
    let stats = AgentStats {
        active_conns: 3,
        bytes_up: 100,
        bytes_down: 200,
        load_percent: 40,
    };

    agent.tick(true, &stats, t0).await;
    assert_eq!(mock.count("heartbeat"), 0);

    // 未到心跳时间：不发送心跳。
    let events = agent.tick(true, &stats, t0 + Duration::from_secs(29)).await;
    assert!(events.is_empty());
    assert_eq!(mock.count("heartbeat"), 0);

    // 到点：心跳 seq=1，保持。
    let events = agent.tick(true, &stats, t0 + Duration::from_secs(30)).await;
    assert_eq!(
        events,
        vec![PoolEvent::Heartbeat {
            seq: 1,
            action: PoolAction::Keep
        }]
    );
    {
        let requests = mock.heartbeats.lock().unwrap();
        assert_eq!(requests[0].seq, 1);
        assert_eq!(requests[0].agent_id, "agent-1");
        assert_eq!(requests[0].active_conns, 3);
        assert_eq!(requests[0].bytes_up, 100);
        assert_eq!(requests[0].bytes_down, 200);
        assert_eq!(requests[0].load_percent, 40);
        assert!(requests[0].wifi);
    }
    assert!(!agent.is_draining());

    // 下一次心跳：drain。
    let events = agent.tick(true, &stats, t0 + Duration::from_secs(60)).await;
    assert_eq!(
        events,
        vec![PoolEvent::Heartbeat {
            seq: 2,
            action: PoolAction::Drain
        }]
    );
    assert!(agent.is_draining());
    assert!(agent.is_active());

    // 再下一次心跳：服务端要求下线。
    let events = agent.tick(true, &stats, t0 + Duration::from_secs(90)).await;
    assert_eq!(
        events,
        vec![
            PoolEvent::Heartbeat {
                seq: 3,
                action: PoolAction::Deregister
            },
            PoolEvent::Deregistered {
                reason: "server requested".to_string()
            }
        ]
    );
    assert!(!agent.is_active());
    assert_eq!(mock.count("deregister"), 1);

    // 30 秒冷却期内不重新注册。
    let retry_at = t0 + Duration::from_secs(120);
    assert!(agent.tick(true, &stats, retry_at - Duration::from_secs(1)).await.is_empty());
    assert_eq!(mock.count("register"), 1);

    let events = agent.tick(true, &stats, retry_at).await;
    assert!(matches!(events[0], PoolEvent::Registered { .. }));
    assert_eq!(mock.count("register"), 2);
}

#[tokio::test]
async fn fatal_register_error_stops_until_config_changes() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Err(PoolApiError::Unauthorized("bad token".to_string())));
    let mut agent = PoolAgent::new(config(true), mock.clone());
    let now = Instant::now();
    let stats = AgentStats::default();

    let events = agent.tick(true, &stats, now).await;
    assert_eq!(events.len(), 1);
    assert!(matches!(events[0], PoolEvent::Fatal { .. }));
    assert!(matches!(agent.state(), AgentState::Fatal { .. }));
    // last_error 为人类可读正文（不含状态码前缀），类别单独经 last_error_kind 暴露。
    assert_eq!(agent.last_error().unwrap(), "bad token");
    assert_eq!(agent.last_error_kind(), Some("unauthorized"));
    assert_eq!(mock.count("register"), 1);

    // 处于 Fatal 时不再重试。
    assert!(agent.tick(true, &stats, now + Duration::from_secs(600)).await.is_empty());
    assert_eq!(mock.count("register"), 1);

    // 修改配置后解除 Fatal，立即重试。
    agent.set_config(config(true));
    assert!(matches!(agent.state(), AgentState::Idle { .. }));
    mock.push_register(Ok(register_ok(30)));
    let events = agent.tick(true, &stats, now + Duration::from_secs(601)).await;
    assert!(matches!(events[0], PoolEvent::Registered { .. }));
    assert!(agent.is_active());
    // 成功注册后错误与类别一并清空。
    assert!(agent.last_error().is_none());
    assert!(agent.last_error_kind().is_none());
}

#[tokio::test]
async fn transient_register_failure_backs_off() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Err(PoolApiError::Transient {
        status: 503,
        message: "busy".to_string(),
    }));
    mock.push_register(Ok(register_ok(30)));
    let mut agent = PoolAgent::new(config(true), mock.clone());
    let now = Instant::now();
    let stats = AgentStats::default();

    let events = agent.tick(true, &stats, now).await;
    assert!(matches!(events[0], PoolEvent::RegisterFailed { .. }));
    assert!(matches!(agent.state(), AgentState::Idle { retry_at: Some(_), .. }));
    assert_eq!(agent.last_error().unwrap(), "busy");
    assert_eq!(agent.last_error_kind(), Some("transient"));

    // 第一次退避 2 秒。
    assert!(agent.tick(true, &stats, now + Duration::from_secs(1)).await.is_empty());
    assert_eq!(mock.count("register"), 1);
    let events = agent.tick(true, &stats, now + Duration::from_secs(2)).await;
    assert!(matches!(events[0], PoolEvent::Registered { .. }));
    assert_eq!(mock.count("register"), 2);
    assert!(agent.last_error().is_none());
}

#[tokio::test]
async fn rate_limited_register_honors_retry_after() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Err(PoolApiError::RateLimited {
        retry_after_secs: Some(10),
    }));
    mock.push_register(Ok(register_ok(30)));
    let mut agent = PoolAgent::new(config(true), mock.clone());
    let now = Instant::now();
    let stats = AgentStats::default();

    agent.tick(true, &stats, now).await;
    assert!(agent.tick(true, &stats, now + Duration::from_secs(9)).await.is_empty());
    assert_eq!(mock.count("register"), 1);

    let events = agent.tick(true, &stats, now + Duration::from_secs(10)).await;
    assert!(matches!(events[0], PoolEvent::Registered { .. }));
    assert_eq!(mock.count("register"), 2);
}

#[tokio::test]
async fn session_expired_heartbeat_reregisters_immediately() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Ok(register_ok(10)));
    mock.push_heartbeat(Err(PoolApiError::SessionExpired("gone".to_string())));
    mock.push_register(Ok(register_ok(15)));
    let mut agent = PoolAgent::new(config(true), mock.clone());
    let t0 = Instant::now();
    let stats = AgentStats::default();

    agent.tick(true, &stats, t0).await;
    let events = agent.tick(true, &stats, t0 + Duration::from_secs(10)).await;
    assert_eq!(events.len(), 2);
    assert!(matches!(events[0], PoolEvent::HeartbeatFailed { .. }));
    assert!(matches!(events[1], PoolEvent::Registered { .. }));
    assert_eq!(mock.count("register"), 2);
    assert_eq!(mock.count("heartbeat"), 1);
    assert_eq!(agent.registrations(), 2);
    let session = agent.session().expect("session after re-register");
    assert_eq!(session.seq(), 0);
    assert_eq!(session.heartbeat_interval(), Duration::from_secs(15));
    assert_eq!(
        session.next_heartbeat(),
        t0 + Duration::from_secs(25)
    );
}

#[tokio::test]
async fn heartbeat_transient_failure_keeps_session_and_retries() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Ok(register_ok(10)));
    mock.push_heartbeat(Err(PoolApiError::Network("timeout".to_string())));
    mock.push_heartbeat(Ok(heartbeat_ok(PoolAction::Keep)));
    let mut agent = PoolAgent::new(config(true), mock.clone());
    let t0 = Instant::now();
    let stats = AgentStats::default();

    agent.tick(true, &stats, t0).await;
    let events = agent.tick(true, &stats, t0 + Duration::from_secs(10)).await;
    assert!(matches!(events[0], PoolEvent::HeartbeatFailed { .. }));
    assert!(agent.is_active());
    assert_eq!(
        agent.session().unwrap().next_heartbeat(),
        t0 + Duration::from_secs(12)
    );

    // 1 秒后未到退避时间，不重试。
    assert!(agent.tick(true, &stats, t0 + Duration::from_secs(11)).await.is_empty());
    assert_eq!(mock.count("heartbeat"), 1);

    // 2 秒后重试，序号继续递增。
    let events = agent.tick(true, &stats, t0 + Duration::from_secs(12)).await;
    assert_eq!(
        events,
        vec![PoolEvent::Heartbeat {
            seq: 2,
            action: PoolAction::Keep
        }]
    );
    assert_eq!(mock.count("heartbeat"), 2);
    assert!(agent.last_error().is_none());
}

#[tokio::test]
async fn heartbeat_fatal_error_stops_agent() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Ok(register_ok(10)));
    mock.push_heartbeat(Err(PoolApiError::Forbidden("disabled".to_string())));
    let mut agent = PoolAgent::new(config(true), mock.clone());
    let t0 = Instant::now();
    let stats = AgentStats::default();

    agent.tick(true, &stats, t0).await;
    let events = agent.tick(true, &stats, t0 + Duration::from_secs(10)).await;
    assert!(matches!(events[0], PoolEvent::Fatal { .. }));
    assert!(matches!(agent.state(), AgentState::Fatal { .. }));
    assert!(agent.tick(true, &stats, t0 + Duration::from_secs(100)).await.is_empty());
    assert_eq!(mock.count("heartbeat"), 1);
}

#[tokio::test]
async fn disabled_agent_deregisters_active_session_and_stays_idle() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Ok(register_ok(10)));
    let mut agent = PoolAgent::new(config(false), mock.clone());
    let now = Instant::now();
    let stats = AgentStats::default();

    assert!(matches!(agent.state(), AgentState::Disabled));
    assert!(agent.tick(true, &stats, now).await.is_empty());
    assert_eq!(mock.count("register"), 0);

    agent.set_config(config(true));
    agent.tick(true, &stats, now).await;
    assert!(agent.is_active());

    // 运行中关闭开关：下一次 tick 注销。
    agent.set_config(config(false));
    let events = agent.tick(true, &stats, now + Duration::from_secs(1)).await;
    assert_eq!(
        events,
        vec![PoolEvent::Deregistered {
            reason: "disabled".to_string()
        }]
    );
    assert!(matches!(agent.state(), AgentState::Disabled));
    assert_eq!(mock.count("deregister"), 1);

    assert!(agent.tick(true, &stats, now + Duration::from_secs(60)).await.is_empty());
    assert_eq!(mock.count("register"), 1);
}

#[tokio::test]
async fn shutdown_deregisters_once() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Ok(register_ok(10)));
    let mut agent = PoolAgent::new(config(true), mock.clone());
    let now = Instant::now();
    let stats = AgentStats::default();

    agent.tick(true, &stats, now).await;
    let events = agent.shutdown(now + Duration::from_secs(1)).await;
    assert_eq!(
        events,
        vec![PoolEvent::Deregistered {
            reason: "shutdown".to_string()
        }]
    );
    assert_eq!(mock.count("deregister"), 1);

    // 重复调用不会重复注销。
    let events = agent.shutdown(now + Duration::from_secs(2)).await;
    assert!(events.is_empty());
    assert_eq!(mock.count("deregister"), 1);
}

#[tokio::test]
async fn heartbeat_interval_is_clamped_to_server_range() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Ok(register_ok(1)));
    let mut response = heartbeat_ok(PoolAction::Keep);
    response.heartbeat_interval_secs = Some(99_999);
    mock.push_heartbeat(Ok(response));
    let mut agent = PoolAgent::new(config(true), mock.clone());
    let now = Instant::now();
    let stats = AgentStats::default();

    agent.tick(true, &stats, now).await;
    assert_eq!(
        agent.session().unwrap().heartbeat_interval(),
        Duration::from_secs(5)
    );
    // 注册响应把 1 秒钳制为 5 秒，因此 5 秒后才心跳。
    assert!(agent.tick(true, &stats, now + Duration::from_secs(4)).await.is_empty());
    agent.tick(true, &stats, now + Duration::from_secs(5)).await;
    assert_eq!(
        agent.session().unwrap().heartbeat_interval(),
        Duration::from_secs(3600)
    );
}

#[test]
fn backoff_delay_grows_and_caps() {
    assert_eq!(backoff_delay(1, None), Duration::from_secs(2));
    assert_eq!(backoff_delay(2, None), Duration::from_secs(4));
    assert_eq!(backoff_delay(3, None), Duration::from_secs(8));
    assert_eq!(backoff_delay(20, None), Duration::from_secs(300));
    assert_eq!(backoff_delay(0, None), Duration::from_secs(2));
    assert_eq!(backoff_delay(1, Some(10)), Duration::from_secs(10));
    assert_eq!(backoff_delay(1, Some(0)), Duration::from_secs(1));
    assert_eq!(backoff_delay(1, Some(99_999)), Duration::from_secs(3600));
}

#[tokio::test]
async fn deregister_failure_is_recorded_not_fatal() {
    let mock = Arc::new(Mock::default());
    mock.push_register(Ok(register_ok(10)));
    mock.push_deregister(Err(PoolApiError::Network("offline".to_string())));
    let mut agent = PoolAgent::new(config(true), mock.clone());
    let now = Instant::now();
    let stats = AgentStats::default();

    agent.tick(true, &stats, now).await;
    let events = agent.tick(false, &stats, now + Duration::from_secs(1)).await;
    assert_eq!(
        events,
        vec![PoolEvent::Deregistered {
            reason: "wifi unavailable".to_string()
        }]
    );
    assert!(!agent.is_active());
    assert!(agent.last_error().unwrap().contains("offline"));
    // 调用记录：注册 → 注销。
    assert_eq!(mock.calls(), vec!["register:agent-1", "deregister:wifi unavailable"]);
}
