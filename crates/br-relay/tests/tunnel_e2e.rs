//! 数据面端到端测试：agent 反向隧道握手 + 票据校验 + 私网阻断。

use std::sync::Arc;
use std::time::Duration;

use br_core::pool::api::PoolPolicy;
use br_core::pool::relay_agent::RelayAgent;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use br_relay::registry::Registry;
use br_relay::ticket::TicketIssuer;
use br_relay::tunnel::TunnelServer;

/// 等待条件成立（最多 5 秒）。
async fn wait_for(mut condition: impl FnMut() -> bool) -> bool {
    for _ in 0..50 {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// 读取一行（最多 512 字节）。
async fn read_line(stream: &mut TcpStream) -> String {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
        if line.len() > 512 {
            break;
        }
    }
    String::from_utf8_lossy(&line).trim().to_string()
}

#[tokio::test]
async fn agent_tunnel_handshake_and_ticket_flow() {
    let registry = Arc::new(Registry::new(None, 120, 8).unwrap());
    let tickets = Arc::new(TicketIssuer::new("0123456789abcdef"));
    let server = Arc::new(TunnelServer::new(registry.clone(), tickets.clone(), true, None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let serve = tokio::spawn({
        let server = server.clone();
        async move { server.serve(listener).await }
    });

    // 注册一个 agent（控制面在真实部署里由 HTTP 处理，这里直接写注册表）。
    registry
        .register(
            "agent-1",
            "sess-1",
            "节点",
            "windows",
            PoolPolicy::default(),
            0,
        )
        .unwrap();

    // agent 侧主动连接中继并完成 HELLO 握手。
    let agent = RelayAgent {
        agent_id: "agent-1".to_string(),
        session_token: "sess-1".to_string(),
        address: address.to_string(),
        policy: None,
        tls_fingerprint: None,
    };
    let agent_task = tokio::spawn(async move { br_core::pool::relay_agent::serve(agent).await });

    let connected = wait_for(|| {
        registry
            .get("agent-1")
            .map(|entry| entry.tunnel_connected)
            .unwrap_or(false)
    })
    .await;
    assert!(connected, "agent 应当完成反向隧道握手");

    // 客户端凭票据进入：目标为私网地址时必须被拒绝（agent 侧私网阻断生效）。
    let ticket = tickets.issue("agent-1", "127.0.0.1:9", u64::MAX / 2, "u42");
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(format!("TICKET {ticket}\n").as_bytes())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), read_line(&mut client))
        .await
        .expect("中继应当及时回应");
    assert!(
        reply.starts_with("ERR"),
        "私网目标必须被拒绝，实际回复：{reply:?}"
    );

    // 无效票据直接被拒（连接被关闭）。
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"TICKET not-a-ticket\n")
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), read_line(&mut client))
        .await
        .expect("中继应当及时关闭连接");
    assert!(reply.is_empty(), "无效票据不应得到任何隧道数据");

    agent_task.abort();
    serve.abort();
}

#[tokio::test]
async fn tls_tunnel_handshake_and_ticket_flow() {
    use br_core::pool::relay_tls;
    use tokio::io::{AsyncRead, AsyncWrite};

    // 双向泛化的读写辅助（明文与 TLS 共用）。
    async fn read_line_generic<S>(stream: &mut S) -> String
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte).await {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
            if line.len() > 512 {
                break;
            }
        }
        String::from_utf8_lossy(&line).trim().to_string()
    }

    let registry = Arc::new(Registry::new(None, 120, 8).unwrap());
    let tickets = Arc::new(TicketIssuer::new("0123456789abcdef"));
    let relay_tls_server = br_relay::tls::load_or_create(None).unwrap();
    let server = Arc::new(TunnelServer::new(
        registry.clone(),
        tickets.clone(),
        true,
        Some(relay_tls_server.acceptor.clone()),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let serve = tokio::spawn({
        let server = server.clone();
        async move { server.serve(listener).await }
    });

    registry
        .register(
            "agent-tls",
            "sess-tls",
            "TLS节点",
            "windows",
            PoolPolicy::default(),
            0,
        )
        .unwrap();

    // agent 侧按指纹 pin 证书走 TLS 反向隧道。
    let agent = RelayAgent {
        agent_id: "agent-tls".to_string(),
        session_token: "sess-tls".to_string(),
        address: address.to_string(),
        policy: None,
        tls_fingerprint: Some(relay_tls_server.fingerprint.clone()),
    };
    let agent_task = tokio::spawn(async move { br_core::pool::relay_agent::serve(agent).await });

    let connected = wait_for(|| {
        registry
            .get("agent-tls")
            .map(|entry| entry.tunnel_connected)
            .unwrap_or(false)
    })
    .await;
    assert!(connected, "agent 应当通过 TLS 完成反向隧道握手");

    // 客户端同样按指纹 pin 走 TLS，凭票据进入（私网目标必须被拒）。
    let ticket = tickets.issue("agent-tls", "127.0.0.1:9", u64::MAX / 2, "u7");
    let mut client = relay_tls::connect(&address.to_string(), Some(&relay_tls_server.fingerprint))
        .await
        .expect("客户端 TLS 握手应当成功");
    client
        .write_all(format!("TICKET {ticket}\n").as_bytes())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), read_line_generic(&mut client))
        .await
        .expect("中继应当及时回应");
    assert!(
        reply.starts_with("ERR"),
        "TLS 通道内私网目标必须被拒绝，实际回复：{reply:?}"
    );

    // 错误指纹必须被客户端拒绝（pin 校验失败）。
    let wrong = relay_tls::connect(&address.to_string(), Some(&"cd".repeat(32))).await;
    match wrong {
        Err(error) => assert!(error.to_string().contains("tls"), "错误应与 TLS 相关：{error}"),
        Ok(_) => panic!("错误指纹不应当握手成功"),
    }

    agent_task.abort();
    serve.abort();
}
