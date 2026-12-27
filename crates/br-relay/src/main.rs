//! BoomingRouter 云端节点池中继。
//!
//! 两个面：
//! - **控制面**（HTTP，`httpd.rs`）：agent 注册 / 心跳 / 注销，客户端查询节点与申请隧道票据；
//! - **数据面**（`tunnel.rs`）：agent 主动连上来的反向隧道，客户端凭票据经由 agent 出口转发。
//!
//! 用法：`br-relay --config br-relay.conf`

pub mod config;
pub mod httpd;
pub mod registry;
pub mod ticket;
pub mod tunnel;

use std::path::PathBuf;
use std::sync::Arc;

use br_core::error::{Error, Result};
use br_core::log::{self, LogConfig};

use br_relay::config::Config;
use br_relay::registry::Registry;
use br_relay::ticket::TicketIssuer;
use br_relay::tunnel::TunnelServer;

#[tokio::main]
async fn main() {
    let code = match run().await {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("br-relay: {error}");
            1
        }
    };
    std::process::exit(code);
}

/// 解析参数并启动服务。
async fn run() -> Result<()> {
    let mut config_path = PathBuf::from("br-relay.conf");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                let value = args
                    .next()
                    .ok_or_else(|| Error::config("--config requires a path"))?;
                config_path = PathBuf::from(value);
            }
            "--help" | "-h" => {
                println!("usage: br-relay [--config <path>]");
                return Ok(());
            }
            "--version" | "-V" => {
                println!("br-relay {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            other => return Err(Error::config(format!("unknown argument {other:?}"))),
        }
    }

    let text = std::fs::read_to_string(&config_path).map_err(|error| {
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("read relay config {}: {error}", config_path.display()),
        ))
    })?;
    let config = Config::parse(&text)?;

    log::init(LogConfig {
        to_stderr: true,
        ..LogConfig::default()
    });
    br_core::info!("br-relay {} starting", env!("CARGO_PKG_VERSION"));
    br_core::info!("control api: {}, tunnel: {}", config.listen, config.tunnel);

    let registry = Arc::new(Registry::new(
        config.db_path.as_deref(),
        config.heartbeat_timeout,
        config.max_conns_per_agent,
    )?);
    let tickets = Arc::new(TicketIssuer::new(&config.ticket_key));

    // 数据面 TLS：自签证书持久化到 relay.db，指纹经控制面下发，两端 pin。
    let relay_tls = Arc::new(br_relay::tls::load_or_create(config.db_path.as_deref())?);
    br_core::info!(
        "tunnel tls enabled, certificate fingerprint: {}",
        relay_tls.fingerprint
    );

    let control = Arc::new(br_relay::httpd::ControlState {
        registry: registry.clone(),
        tickets: tickets.clone(),
        agent_token: config.agent_token.clone(),
        api_token: config.api_token.clone(),
        tunnel_address: config.tunnel.clone(),
        tunnel_tls_sha256: relay_tls.fingerprint.clone(),
    });
    let server = Arc::new(TunnelServer::new(
        registry.clone(),
        tickets,
        config.allow_private_targets,
        Some(relay_tls.acceptor.clone()),
    ));

    let control_listener = tokio::net::TcpListener::bind(&config.listen)
        .await
        .map_err(|error| {
            Error::Io(std::io::Error::new(
                error.kind(),
                format!("bind control api {}: {error}", config.listen),
            ))
        })?;
    let tunnel_listener = tokio::net::TcpListener::bind(&config.tunnel)
        .await
        .map_err(|error| {
            Error::Io(std::io::Error::new(
                error.kind(),
                format!("bind tunnel {}: {error}", config.tunnel),
            ))
        })?;
    br_core::info!("control api listening on {}", config.listen);
    br_core::info!("tunnel listening on {}", config.tunnel);

    let control_task = tokio::spawn(br_relay::httpd::serve(control_listener, control));
    let tunnel_task = tokio::spawn(async move { server.serve(tunnel_listener).await });

    // 定期清理心跳超时的 agent。
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let cleanup_registry = registry.clone();
    let cleanup = tokio::spawn(async move {
        loop {
            ticker.tick().await;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_secs() as i64)
                .unwrap_or_default();
            let removed = cleanup_registry.prune_stale(now);
            if removed > 0 {
                br_core::info!("pruned {removed} stale agent(s)");
            }
            let flushed = cleanup_registry.persist_traffic();
            if flushed > 0 {
                br_core::debug!("flushed traffic counters for {flushed} agent(s)");
            }
        }
    });

    tokio::select! {
        result = control_task => {
            result.map_err(|error| Error::Internal(format!("control api task failed: {error}")))??;
        }
        result = tunnel_task => {
            result.map_err(|error| Error::Internal(format!("tunnel task failed: {error}")))??;
        }
        result = cleanup => {
            result.map_err(|error| Error::Internal(format!("cleanup task failed: {error}")))?;
        }
        _ = tokio::signal::ctrl_c() => {
            br_core::info!("interrupt received, stopping");
        }
    }
    br_core::info!("br-relay stopped");
    Ok(())
}
