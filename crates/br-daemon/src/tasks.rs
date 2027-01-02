//! 后台任务：日志落库、流量采样、自动测速与故障切换、订阅定时更新、节点池保活。

use std::sync::Arc;
use std::time::{Duration, Instant};

use br_core::config::parse_host_port;
use br_core::db::{self, Db};
use br_core::error::{Error, Result};
use br_core::log;
use br_core::outbound;
use br_core::pool::agent::AgentStats;
use br_core::pool::PoolEvent;

use crate::pool;
use crate::state::AppState;
use crate::wifi;

/// 拉起一个常驻后台任务并监督：正常退出或 panic 时记录错误并自动重启，
/// 避免可选后台任务静默退出拖垮整个守护进程。
pub fn spawn_supervised<F, Fut>(
    name: &'static str,
    state: Arc<AppState>,
    run: F,
) -> tokio::task::JoinHandle<()>
where
    F: Fn(Arc<AppState>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            let handle = tokio::spawn(run(state.clone()));
            match handle.await {
                Ok(()) => br_core::warn!("{name} exited unexpectedly; restarting"),
                Err(error) => {
                    br_core::warn!("{name} terminated abnormally ({error}); restarting")
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    })
}

/// 每秒把待落库日志写入数据库。
pub async fn persist_logs(state: Arc<AppState>) {
    let Some(hub) = log::hub() else {
        br_core::warn!("log persistence disabled: global log hub not initialized");
        std::future::pending::<()>().await;
        return;
    };
    if state.db.is_none() {
        std::future::pending::<()>().await;
        return;
    }
    hub.set_capture(true);
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        flush_logs_once(&state, hub);
    }
}

/// 把当前缓冲中的日志刷入数据库，返回写入条数。
pub fn flush_logs_once(state: &AppState, hub: &log::Hub) -> usize {
    let Some(db) = &state.db else {
        return 0;
    };
    let mut written = 0usize;
    loop {
        let batch = hub.drain_captured(1000);
        if batch.is_empty() {
            break;
        }
        let records: Vec<(i64, &str, &str, &str)> = batch
            .iter()
            .map(|item| {
                (
                    item.time_ms,
                    item.level.as_str(),
                    item.target.as_str(),
                    item.message.as_str(),
                )
            })
            .collect();
        match db.insert_logs(&records) {
            Ok(count) => written += count,
            Err(error) => {
                // 直接写 stderr，避免日志写入失败又触发日志捕获形成循环
                eprintln!("BOOMRouter-daemon: failed to persist {} log record(s): {error}", records.len());
                break;
            }
        }
        if batch.len() < 1000 {
            break;
        }
    }
    written
}

/// 每秒采样一次流量增量写入数据库，并按保留期清理历史。
pub async fn sample_traffic(state: Arc<AppState>) {
    let Some(_) = state.db else {
        std::future::pending::<()>().await;
        return;
    };
    let mut last_up = state.traffic.snapshot().up;
    let mut last_down = state.traffic.snapshot().down;
    let mut last_prune = Instant::now();
    let mut last_log_prune = Instant::now();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let snapshot = state.traffic.snapshot();
        let delta_up = snapshot.up.saturating_sub(last_up);
        let delta_down = snapshot.down.saturating_sub(last_down);
        last_up = snapshot.up;
        last_down = snapshot.down;
        if delta_up > 0 || delta_down > 0 {
            if let Some(db) = &state.db {
                if let Err(error) = db.record_traffic(db::now_secs(), delta_up, delta_down) {
                    eprintln!("BOOMRouter-daemon: failed to record traffic sample: {error}");
                }
            }
        }
        if last_prune.elapsed() >= Duration::from_secs(3600) {
            last_prune = Instant::now();
            prune_once(&state);
        }
        // 日志保留期只有分钟级，必须更频繁地清理：
        // 按小时清理会让超出保留期的日志在设备上一直堆着。
        if last_log_prune.elapsed() >= Duration::from_secs(60) {
            last_log_prune = Instant::now();
            prune_logs_once(&state);
        }
    }
}

/// 按配置的保留期清理历史记录（样本按天、日志按分钟），返回删除条数。
pub fn prune_once(state: &AppState) -> usize {
    let Some(db) = &state.db else {
        return 0;
    };
    let runtime = state.runtime();
    let days = runtime.config.history_days;
    let minutes = runtime.config.log_retention_minutes;
    let max_mb = runtime.config.max_db_mb;
    drop(runtime);
    let samples_cutoff = db::retention_ms(days);
    let logs_cutoff = db::retention_minutes_ms(minutes);
    let mut removed = 0;
    if samples_cutoff.is_some() || logs_cutoff.is_some() {
        match db.prune(samples_cutoff, logs_cutoff) {
            Ok(stats) => {
                let total = stats.traffic + stats.latency + stats.logs;
                if total > 0 {
                    br_core::info!(
                        "pruned history older than {days} day(s) / {minutes} minute(s): \
                         traffic={} latency={} logs={}",
                        stats.traffic,
                        stats.latency,
                        stats.logs
                    );
                }
                removed += total;
            }
            Err(error) => {
                br_core::warn!("history prune failed: {error}");
            }
        }
    }
    removed += shrink_to_limit(db, max_mb);
    removed
}

/// 只清理过期日志（保留期分钟级）并按体积上限回收空间，返回删除条数。
pub fn prune_logs_once(state: &AppState) -> usize {
    let Some(db) = &state.db else {
        return 0;
    };
    let runtime = state.runtime();
    let minutes = runtime.config.log_retention_minutes;
    let max_mb = runtime.config.max_db_mb;
    drop(runtime);
    let mut removed = 0;
    if let Some(cutoff) = db::retention_minutes_ms(minutes) {
        match db.prune_logs(cutoff) {
            Ok(count) => removed += count,
            Err(error) => br_core::warn!("log prune failed: {error}"),
        }
    }
    removed += shrink_to_limit(db, max_mb);
    removed
}

/// 数据库超出体积上限时回收空间，返回删除条数。
fn shrink_to_limit(db: &Db, max_mb: u32) -> usize {
    if max_mb == 0 {
        return 0;
    }
    let limit = i64::from(max_mb) * 1024 * 1024;
    match db.shrink_to_fit(limit) {
        Ok(stats) => {
            let total = stats.traffic + stats.latency + stats.logs;
            if total > 0 {
                br_core::info!(
                    "database exceeds {max_mb} MB: reclaimed traffic={} latency={} logs={}",
                    stats.traffic,
                    stats.latency,
                    stats.logs
                );
            }
            total
        }
        Err(error) => {
            br_core::warn!("database shrink failed: {error}");
            0
        }
    }
}

/// 对所有节点做一轮测速，更新健康表与数据库。返回参与测速的节点数。
pub async fn run_probe_round(state: &Arc<AppState>) -> usize {
    let runtime = state.runtime();
    let nodes = runtime.config.nodes.clone();
    let (probe_host, probe_port) = match parse_host_port(&runtime.config.probe_target) {
        Ok(parsed) => parsed,
        Err(error) => {
            br_core::warn!(
                "probe skipped: invalid probe_target {:?}: {error}",
                runtime.config.probe_target
            );
            return 0;
        }
    };
    let target = runtime.config.probe_target.clone();
    let timeout = Duration::from_secs(runtime.config.probe_timeout.max(1));
    drop(runtime);
    if nodes.is_empty() {
        return 0;
    }
    let mut set = tokio::task::JoinSet::new();
    let semaphore = Arc::new(tokio::sync::Semaphore::new(16));
    for node in nodes {
        let name = node.name.clone();
        let host = probe_host.clone();
        let sem = semaphore.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let result = outbound::probe_latency(&node, &host, probe_port, timeout).await;
            (name, result)
        });
    }
    let mut total = 0usize;
    let mut healthy = 0usize;
    let mut best: Option<(String, f64)> = None;
    let mut failures: Vec<String> = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((name, result)) => {
                total += 1;
                state.record_probe_result(&name, &target, &result);
                match &result {
                    Ok(elapsed) => {
                        healthy += 1;
                        let ms = elapsed.as_secs_f64() * 1000.0;
                        if best.as_ref().map(|(_, value)| ms < *value).unwrap_or(true) {
                            best = Some((name, ms));
                        }
                    }
                    Err(error) => failures.push(format!("{name}: {error}")),
                }
            }
            Err(join_error) => {
                br_core::warn!("probe task failed: {join_error}");
            }
        }
    }
    match &best {
        Some((name, ms)) => {
            br_core::info!(
                "probe round: {healthy}/{total} healthy, best {name:?} {ms:.1} ms via {target}"
            );
        }
        None => {
            br_core::warn!("probe round: 0/{total} healthy via {target}");
        }
    }
    for failure in &failures {
        br_core::debug!("probe failure: {failure}");
    }
    total
}

/// 对所有节点做一轮旁路探测：指定目标，结果只进旁路表（不写主健康表、不进数据库）。
///
/// 用途如 Gemini 连通性评估（`label=gemini`，`target=gemini.google.com:443`）。
/// 返回参与探测的节点数。
pub async fn run_extra_probe_round(
    state: &Arc<AppState>,
    label: &str,
    target: &str,
) -> Result<usize> {
    let (host, port) = parse_host_port(target)
        .map_err(|error| Error::config(format!("invalid extra probe target {target:?}: {error}")))?;
    let runtime = state.runtime();
    let nodes = runtime.config.nodes.clone();
    let timeout = Duration::from_secs(runtime.config.probe_timeout.max(1));
    drop(runtime);
    if nodes.is_empty() {
        return Ok(0);
    }
    let mut set = tokio::task::JoinSet::new();
    let semaphore = Arc::new(tokio::sync::Semaphore::new(16));
    for node in nodes {
        let name = node.name.clone();
        let host = host.clone();
        let sem = semaphore.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let result = outbound::probe_latency(&node, &host, port, timeout).await;
            (name, result)
        });
    }
    let mut total = 0usize;
    let mut healthy = 0usize;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((name, result)) => {
                total += 1;
                if result.is_ok() {
                    healthy += 1;
                }
                state.record_extra_probe_result(label, &name, &result);
            }
            Err(join_error) => {
                br_core::warn!("extra probe task failed: {join_error}");
            }
        }
    }
    br_core::info!("extra probe {label:?} via {target}: {healthy}/{total} reachable");
    Ok(total)
}

/// 对所有节点做一轮地区可用性探测（真实 HTTPS 请求，判断 Gemini / Antigravity
/// 是否在出口地区可用）。结果只进地区表（不写主健康表、不进数据库）。
///
/// 返回参与探测的节点数。
pub async fn run_region_probe_round(state: &Arc<AppState>) -> Result<usize> {
    let runtime = state.runtime();
    let nodes = runtime.config.nodes.clone();
    let timeout = Duration::from_secs(runtime.config.probe_timeout.max(1) * 2);
    drop(runtime);
    if nodes.is_empty() {
        return Ok(0);
    }
    let mut set = tokio::task::JoinSet::new();
    let semaphore = Arc::new(tokio::sync::Semaphore::new(16));
    for node in nodes {
        let name = node.name.clone();
        let sem = semaphore.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let info = crate::region::probe_node(&node, timeout).await;
            (name, info)
        });
    }
    let mut total = 0usize;
    let mut gemini_ok = 0usize;
    let mut antigravity_ok = 0usize;
    let mut chatgpt_ok = 0usize;
    let mut claude_ok = 0usize;
    let mut grok_ok = 0usize;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((name, info)) => {
                total += 1;
                if info.gemini {
                    gemini_ok += 1;
                }
                if info.antigravity {
                    antigravity_ok += 1;
                }
                if info.chatgpt {
                    chatgpt_ok += 1;
                }
                if info.claude {
                    claude_ok += 1;
                }
                if info.grok {
                    grok_ok += 1;
                }
                state.record_region_result(&name, &info);
            }
            Err(join_error) => {
                br_core::warn!("region probe task failed: {join_error}");
            }
        }
    }
    br_core::info!(
        "region probe finished: gemini {gemini_ok}/{total}, antigravity {antigravity_ok}/{total}, \
chatgpt {chatgpt_ok}/{total}, claude {claude_ok}/{total}, grok {grok_ok}/{total} node(s) usable"
    );
    // 整轮结果写入数据库（只留最近一轮），并记录写入时刻（用于一小时保留期）。
    state.mark_region_results(db::now_secs() as u64);
    Ok(total)
}

/// 地区可用性评估的后台循环：结果保留一小时，过期后自动重新评估。
///
/// - 启动时若快照缺失或已过期（超过 [`crate::state::REGION_RESULTS_TTL_SECS`] 秒），
///   先跑一轮（否则 `node:auto` 没有可用性数据，只能退回全局当前节点）；
/// - 之后每小时跑一轮；每轮结果整表覆盖写入数据库，重启后一小时内直接复用。
///
/// 只在有节点时运行；节点列表变化（订阅刷新）不会清掉已有结果 ——
/// 节点名相同的记录仍然有效。
pub async fn region_probe_loop(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(60));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let runtime = state.runtime();
        let has_nodes = !runtime.config.nodes.is_empty();
        drop(runtime);
        if !has_nodes {
            continue;
        }
        let now = db::now_secs() as u64;
        let updated = state.region_updated_at();
        let fresh = updated > 0
            && now.saturating_sub(updated) < crate::state::REGION_RESULTS_TTL_SECS;
        if fresh {
            continue;
        }
        // 快照过期（或从未评估过）：跑一轮新的。上一轮失败时每分钟重试一次，
        // 不会因为一次失败就等到下一小时。
        let started = Instant::now();
        match run_region_probe_round(&state).await {
            Ok(total) => {
                br_core::info!(
                    "region probe round finished in {:.1}s ({total} node(s))",
                    started.elapsed().as_secs_f64()
                );
            }
            Err(error) => br_core::warn!("region probe round failed: {error}"),
        }
    }
}

/// 自动测速循环：按 `probe_interval` 定期对所有节点测速。
///
/// 自动选优（`strategy auto`）与实际建连故障切换依赖这里的健康数据。
pub async fn probe_loop(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_run: Option<Instant> = None;
    loop {
        ticker.tick().await;
        let runtime = state.runtime();
        let interval = runtime.config.probe_interval;
        let has_nodes = !runtime.config.nodes.is_empty();
        drop(runtime);
        if interval == 0 || !has_nodes {
            last_run = None;
            continue;
        }
        let due = match last_run {
            None => true,
            Some(previous) => previous.elapsed() >= Duration::from_secs(interval),
        };
        if !due {
            continue;
        }
        last_run = Some(Instant::now());
        run_probe_round(&state).await;
    }
}

/// 订阅定时更新循环：按 `sub_interval` 自动拉取订阅。
pub async fn subscription_loop(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_run = Instant::now();
    loop {
        ticker.tick().await;
        let runtime = state.runtime();
        let interval = runtime.config.sub_interval;
        let has_sub = runtime.config.subscription.is_some();
        drop(runtime);
        if interval == 0 || !has_sub {
            last_run = Instant::now();
            continue;
        }
        if last_run.elapsed() < Duration::from_secs(interval) {
            continue;
        }
        last_run = Instant::now();
        match state.update_subscription().await {
            Ok(info) => br_core::info!(
                "subscription updated ({} nodes, generation {}{})",
                info.nodes,
                info.generation,
                if info.from_cache { ", from cache" } else { "" }
            ),
            Err(error) => br_core::warn!("subscription auto update failed: {error}"),
        }
    }
}

/// 节点池循环：每秒驱动一次注册 / 心跳状态机，并把事件写入日志。
///
/// 只有满足下列条件才会真正注册到云端：
/// - 配置里 `pool on`（总开关，默认关闭）；
/// - 已配置 `pool_url` 与 `pool_token`；
/// - 当前设备连接在 WiFi 上（有线 / 蜂窝网络下会自动注销）。
pub async fn pool_loop(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // 反向隧道任务：与中继的连接由它维持，断线后按退避重连。
    // 键包含（地址、token、TLS 指纹）：任一项变化都重启隧道任务，避免沿用旧令牌。
    let mut relay_task: Option<((String, String, String), tokio::task::JoinHandle<()>)> = None;
    loop {
        ticker.tick().await;
        let runtime = state.runtime();
        let mut config = runtime.config.clone();
        drop(runtime);

        // 首次启用时生成并持久化 agent 标识，避免同一台设备被当成多个节点。
        // 地址或令牌缺失时配置校验会失败，此时不写盘，避免每秒刷一条错误日志。
        let ready = config.pool_url.is_some() && config.pool_token.is_some();
        if config.pool_enabled && ready && config.pool_agent_id.is_none() {
            let agent_id = pool::generate_agent_id();
            match state.update_config(|cfg| cfg.pool_agent_id = Some(agent_id.clone())) {
                Ok(()) => config.pool_agent_id = Some(agent_id),
                Err(error) => br_core::warn!("failed to persist the pool agent id: {error}"),
            }
        }

        let wifi_state = wifi::state();
        let stats = pool_stats(&state);
        let (events, endpoint, policy_handle) = {
            let mut supervisor = state.pool.lock().await;
            let events = supervisor
                .tick(&config, wifi_state, &stats, tokio::time::Instant::now())
                .await;
            let endpoint = supervisor.relay_endpoint();
            let policy_handle = supervisor.policy_handle();
            let snapshot = supervisor.snapshot(wifi_state);
            state.set_pool_snapshot(snapshot);
            (events, endpoint, policy_handle)
        };
        // 维护反向隧道：接入点变化时重启任务，未注册时停止任务。
        let endpoint = endpoint.map(|(url, token, fingerprint)| {
            (
                normalize_relay_address(&url),
                token,
                fingerprint.trim().to_string(),
            )
        });
        match (endpoint, relay_task.as_ref()) {
            (Some((address, token, tls)), Some((current, _)))
                if current.0 == address && current.1 == token && current.2 == tls => {}
            (Some((address, token, tls)), _) => {
                if let Some((_, handle)) = relay_task.take() {
                    handle.abort();
                }
                let agent_id = config.pool_agent_id.clone().unwrap_or_default();
                let task_address = address.clone();
                let task_policy = Arc::clone(&policy_handle);
                let task_key = (address, token.clone(), tls.clone());
                let task_tls = if tls.trim().is_empty() {
                    None
                } else {
                    Some(tls)
                };
                let handle = tokio::spawn(async move {
                    let mut delay = 2u64;
                    loop {
                        let agent = br_core::pool::relay_agent::RelayAgent {
                            agent_id: agent_id.clone(),
                            session_token: token.clone(),
                            address: task_address.clone(),
                            // 与心跳循环共享的策略句柄：服务端改策略，隧道实时生效。
                            policy: Some(Arc::clone(&task_policy)),
                            // 服务端下发证书指纹时走 pin 指纹的 TLS 连接。
                            tls_fingerprint: task_tls.clone(),
                        };
                        if let Err(error) = br_core::pool::relay_agent::serve(agent).await {
                            br_core::warn!("relay tunnel ended: {error}");
                        }
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                        delay = (delay * 2).min(60);
                    }
                });
                relay_task = Some((task_key, handle));
            }
            (None, _) => {
                if let Some((_, handle)) = relay_task.take() {
                    handle.abort();
                }
            }
        }
        for event in events {
            let message = pool::describe_event(&event);
            match event {
                PoolEvent::RegisterFailed { .. }
                | PoolEvent::HeartbeatFailed { .. }
                | PoolEvent::Fatal { .. } => br_core::warn!("pool: {message}"),
                _ => br_core::info!("pool: {message}"),
            }
        }
    }
}

/// 归一化中继接入地址：去掉 `tcp://` 之类的前缀。
fn normalize_relay_address(url: &str) -> String {
    let trimmed = url.trim();
    for prefix in ["tcp://", "http://", "https://"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return rest.trim_end_matches('/').to_string();
        }
    }
    trimmed.trim_end_matches('/').to_string()
}

/// 采集心跳需要的本地统计：活跃连接数、累计上下行字节与负载百分比。
fn pool_stats(state: &AppState) -> AgentStats {
    let traffic = state.traffic.snapshot();
    let active_conns = state.active_connection_count() as u32;
    // 负载以 20 条并发连接为 100% 估算，仅用于云端调度参考。
    let load_percent = u8::try_from(active_conns.saturating_mul(5)).unwrap_or(100).min(100);
    AgentStats {
        active_conns,
        bytes_up: traffic.up,
        bytes_down: traffic.down,
        load_percent,
    }
}

/// 测试辅助：用给定数据库句柄执行一次日志刷盘。
pub fn flush_logs_to_db(hub: &log::Hub, db: &Db) -> usize {
    let batch = hub.drain_captured(1000);
    if batch.is_empty() {
        return 0;
    }
    let records: Vec<(i64, &str, &str, &str)> = batch
        .iter()
        .map(|item| {
            (
                item.time_ms,
                item.level.as_str(),
                item.target.as_str(),
                item.message.as_str(),
            )
        })
        .collect();
    match db.insert_logs(&records) {
        Ok(count) => count,
        Err(error) => {
            eprintln!("BOOMRouter-daemon: failed to persist logs: {error}");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use br_core::log::LogConfig;

    #[test]
    fn log_capture_is_bounded_and_drains_in_order() {
        let hub = log::init(LogConfig {
            min_level: log::Level::Debug,
            ..LogConfig::default()
        });
        hub.set_capture(true);
        // 其他测试可能同时写入全局日志；清空后再注入
        let _ = hub.drain_captured(usize::MAX);
        br_core::info!("capture-test-1");
        br_core::warn!("capture-test-2");
        let drained = hub.drain_captured(1);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].message, "capture-test-1");
        let rest = hub.drain_captured(100);
        assert!(rest.iter().any(|item| item.message == "capture-test-2"));
        hub.set_capture(false);
        assert_eq!(hub.pending_captured(), 0);
    }
}
