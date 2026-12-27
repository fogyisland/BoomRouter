//! agent 注册表：记录注册会话、心跳、负载与限流策略。
//!
//! 注册表常驻内存，并用 SQLite 持久化会话令牌：中继重启后 agent 的会话仍然有效，
//! 不会因为一次重启就被迫重新注册（客户端把 401 视为致命错误）。

use std::collections::HashMap;
use std::sync::Mutex;

use br_core::error::{Error, Result};
use br_core::pool::api::PoolPolicy;
/// 单个 agent 的登记信息。
#[derive(Debug, Clone)]
pub struct AgentEntry {
    /// agent 标识
    pub agent_id: String,
    /// 会话令牌（心跳与注销使用）
    pub session_token: String,
    /// 展示名称
    pub name: String,
    /// 平台标识
    pub platform: String,
    /// 最近一次心跳时间（Unix 秒）
    pub last_seen: i64,
    /// 当前活跃隧道数
    pub active_conns: u32,
    /// 云端下发的限流策略
    pub policy: PoolPolicy,
    /// 数据面是否已连接
    pub tunnel_connected: bool,
}

/// agent 注册表。
pub struct Registry {
    agents: Mutex<HashMap<String, AgentEntry>>,
    /// 每 agent 累计转发字节数（双向，自首次注册以来，随 SQLite 持久化）。
    traffic: Mutex<HashMap<String, u64>>,
    /// 已持久化到数据库的字节数（用于计算待写回的增量）。
    traffic_persisted: Mutex<HashMap<String, u64>>,
    /// 每 客户端标签 累计转发字节数（双向，用户计费口径，随 SQLite 持久化）。
    client_traffic: Mutex<HashMap<String, u64>>,
    client_traffic_persisted: Mutex<HashMap<String, u64>>,
    db: Option<Mutex<rusqlite::Connection>>,
    heartbeat_timeout: u64,
    max_conns_per_agent: u32,
}

/// 泛型互斥锁辅助：中毒锁直接恢复内部数据（注册表数据可安全恢复）。
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl Registry {
    /// 创建注册表；`db_path` 为空时只保存在内存。
    pub fn new(
        db_path: Option<&std::path::Path>,
        heartbeat_timeout: u64,
        max_conns_per_agent: u32,
    ) -> Result<Self> {
        let db = match db_path {
            Some(path) => Some(Mutex::new(open_db(path)?)),
            None => None,
        };
        let registry = Self {
            agents: Mutex::new(HashMap::new()),
            traffic: Mutex::new(HashMap::new()),
            traffic_persisted: Mutex::new(HashMap::new()),
            client_traffic: Mutex::new(HashMap::new()),
            client_traffic_persisted: Mutex::new(HashMap::new()),
            db,
            heartbeat_timeout,
            max_conns_per_agent,
        };
        registry.load()?;
        Ok(registry)
    }

    /// 从数据库恢复会话。
    fn load(&self) -> Result<()> {
        let Some(db) = &self.db else { return Ok(()) };
        let db = match db.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut statement = db
            .prepare("SELECT agent_id, session_token, name, platform, last_seen, policy FROM agents")
            .map_err(|error| Error::Storage(format!("prepare agent query: {error}")))?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(|error| Error::Storage(format!("query agents: {error}")))?;
        let mut agents = lock(&self.agents);
        for row in rows {
            let (agent_id, session_token, name, platform, last_seen, policy) = row
                .map_err(|error| Error::Storage(format!("read agent row: {error}")))?;
            let policy = serde_free_policy(&policy);
            agents.insert(
                agent_id.clone(),
                AgentEntry {
                    agent_id,
                    session_token,
                    name,
                    platform,
                    last_seen,
                    active_conns: 0,
                    policy: policy.clone(),
                    tunnel_connected: false,
                },
            );
        }
        drop(agents);

        // 恢复流量计量（独立于 agents 表：注销后计费历史仍保留）。
        let mut traffic_statement = db
            .prepare("SELECT agent_id, bytes_total FROM agent_traffic")
            .map_err(|error| Error::Storage(format!("prepare traffic query: {error}")))?;
        let traffic_rows = traffic_statement
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))
            .map_err(|error| Error::Storage(format!("query agent traffic: {error}")))?;
        let mut traffic = lock(&self.traffic);
        let mut persisted = lock(&self.traffic_persisted);
        for row in traffic_rows {
            let (agent_id, bytes_total) =
                row.map_err(|error| Error::Storage(format!("read traffic row: {error}")))?;
            let total = bytes_total.max(0) as u64;
            traffic.insert(agent_id.clone(), total);
            persisted.insert(agent_id, total);
        }

        // 恢复客户端计量（用户计费口径，同样独立于注册表存活）。
        let mut client_statement = db
            .prepare("SELECT client_id, bytes_total FROM client_traffic")
            .map_err(|error| Error::Storage(format!("prepare client traffic query: {error}")))?;
        let client_rows = client_statement
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))
            .map_err(|error| Error::Storage(format!("query client traffic: {error}")))?;
        let mut client_traffic = lock(&self.client_traffic);
        let mut client_persisted = lock(&self.client_traffic_persisted);
        for row in client_rows {
            let (client_id, bytes_total) =
                row.map_err(|error| Error::Storage(format!("read client traffic row: {error}")))?;
            let total = bytes_total.max(0) as u64;
            client_traffic.insert(client_id.clone(), total);
            client_persisted.insert(client_id, total);
        }
        Ok(())
    }

    /// 累计一个 agent 的转发字节数（双向，数据面每个 DATA 帧调用）。
    pub fn add_traffic(&self, agent_id: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        *lock(&self.traffic).entry(agent_id.to_string()).or_insert(0) += bytes;
    }

    /// 读取一个 agent 的累计转发字节数。
    pub fn traffic_of(&self, agent_id: &str) -> u64 {
        lock(&self.traffic).get(agent_id).copied().unwrap_or(0)
    }

    /// 累计一个客户端标签的转发字节数（双向，数据面每个 DATA 帧调用）。
    pub fn add_client_traffic(&self, client_id: &str, bytes: u64) {
        if bytes == 0 || client_id.is_empty() {
            return;
        }
        *lock(&self.client_traffic)
            .entry(client_id.to_string())
            .or_insert(0) += bytes;
    }

    /// 读取一个客户端标签的累计转发字节数。
    pub fn client_traffic_of(&self, client_id: &str) -> u64 {
        lock(&self.client_traffic)
            .get(client_id)
            .copied()
            .unwrap_or(0)
    }

    /// 列出所有客户端标签的累计字节数（按字节量从高到低）。
    pub fn client_traffic_all(&self) -> Vec<(String, u64)> {
        let mut entries: Vec<(String, u64)> = lock(&self.client_traffic)
            .iter()
            .map(|(client, bytes)| (client.clone(), *bytes))
            .collect();
        entries.sort_by_key(|(_, bytes)| std::cmp::Reverse(*bytes));
        entries
    }

    /// 把内存中的流量增量写回数据库，返回成功写回的 agent 数。
    ///
    /// 由守护循环定期调用；写回失败仅记录日志，不中断服务，
    /// 下个周期会带上未落盘的增量重试。客户端计量一并冲刷。
    pub fn persist_traffic(&self) -> usize {
        let Some(db) = &self.db else { return 0 };
        let db = match db.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let traffic = lock(&self.traffic);
        let mut persisted = lock(&self.traffic_persisted);
        let mut flushed = 0usize;
        for (agent_id, total) in traffic.iter() {
            let previous = persisted.get(agent_id).copied().unwrap_or(0);
            let delta = total.saturating_sub(previous);
            if delta == 0 {
                continue;
            }
            let result = db.execute(
                "INSERT INTO agent_traffic (agent_id, bytes_total) VALUES (?1, ?2) \
                 ON CONFLICT(agent_id) DO UPDATE SET bytes_total = bytes_total + ?2",
                rusqlite::params![agent_id, delta as i64],
            );
            match result {
                Ok(_) => {
                    persisted.insert(agent_id.clone(), *total);
                    flushed += 1;
                }
                Err(error) => {
                    br_core::error!("persist traffic for {agent_id}: {error}");
                }
            }
        }
        drop(traffic);
        drop(persisted);

        let client_traffic = lock(&self.client_traffic);
        let mut client_persisted = lock(&self.client_traffic_persisted);
        for (client_id, total) in client_traffic.iter() {
            let previous = client_persisted.get(client_id).copied().unwrap_or(0);
            let delta = total.saturating_sub(previous);
            if delta == 0 {
                continue;
            }
            let result = db.execute(
                "INSERT INTO client_traffic (client_id, bytes_total) VALUES (?1, ?2) \
                 ON CONFLICT(client_id) DO UPDATE SET bytes_total = bytes_total + ?2",
                rusqlite::params![client_id, delta as i64],
            );
            match result {
                Ok(_) => {
                    client_persisted.insert(client_id.clone(), *total);
                }
                Err(error) => {
                    br_core::error!("persist client traffic for {client_id}: {error}");
                }
            }
        }
        flushed
    }

    /// 注册（或重新注册）一个 agent。
    pub fn register(
        &self,
        agent_id: &str,
        session_token: &str,
        name: &str,
        platform: &str,
        policy: PoolPolicy,
        now: i64,
    ) -> Result<()> {
        {
            let mut agents = lock(&self.agents);
            agents.insert(
                agent_id.to_string(),
                AgentEntry {
                    agent_id: agent_id.to_string(),
                    session_token: session_token.to_string(),
                    name: name.to_string(),
                    platform: platform.to_string(),
                    last_seen: now,
                    active_conns: 0,
                    policy: policy.clone(),
                    tunnel_connected: false,
                },
            );
        }
        self.persist(agent_id, session_token, name, platform, now, &policy)
    }

    /// 校验会话令牌并刷新心跳。
    pub fn heartbeat(&self, agent_id: &str, session_token: &str, now: i64) -> Result<AgentEntry> {
        let mut agents = lock(&self.agents);
        let entry = agents
            .get_mut(agent_id)
            .ok_or_else(|| Error::protocol(format!("unknown agent {agent_id:?}")))?;
        if entry.session_token != session_token {
            return Err(Error::protocol("session token mismatch"));
        }
        entry.last_seen = now;
        Ok(entry.clone())
    }

    /// 管理端更新 agent 策略：内存即时生效并持久化；agent 不存在返回 `false`。
    ///
    /// 心跳响应会带回新策略，agent 在下一个心跳周期内完成热更新。
    pub fn update_policy(&self, agent_id: &str, policy: PoolPolicy) -> bool {
        let snapshot = {
            let mut agents = lock(&self.agents);
            let Some(entry) = agents.get_mut(agent_id) else {
                return false;
            };
            entry.policy = policy.clone();
            (
                entry.session_token.clone(),
                entry.name.clone(),
                entry.platform.clone(),
                entry.last_seen,
            )
        };
        let (session_token, name, platform, last_seen) = snapshot;
        if let Err(error) = self.persist(agent_id, &session_token, &name, &platform, last_seen, &policy) {
            br_core::error!("persist policy for {agent_id}: {error}");
        }
        br_core::info!("policy updated for agent {agent_id}");
        true
    }

    /// 注销一个 agent。
    pub fn deregister(&self, agent_id: &str, session_token: &str) -> Result<()> {
        let mut agents = lock(&self.agents);
        if let Some(entry) = agents.get(agent_id) {
            if entry.session_token != session_token {
                return Err(Error::protocol("session token mismatch"));
            }
        }
        agents.remove(agent_id);
        if let Some(db) = &self.db {
            let db = match db.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            db.execute("DELETE FROM agents WHERE agent_id = ?1", [agent_id])
                .map_err(|error| Error::Storage(format!("delete agent: {error}")))?;
        }
        Ok(())
    }

    /// 管理端强制下线：不校验会话令牌，直接移除注册信息。
    ///
    /// 供 Web 控制台在吊销设备令牌 / 停用账号后立即切断该 agent 的中继会话；
    /// agent 侧下一次心跳会收到「unknown agent」，按会话失效处理（重新注册前
    /// 需要持有有效的设备令牌，从而完成吊销闭环）。
    pub fn force_deregister(&self, agent_id: &str) -> bool {
        let removed = lock(&self.agents).remove(agent_id).is_some();
        if removed {
            if let Some(db) = &self.db {
                let db = match db.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if let Err(error) =
                    db.execute("DELETE FROM agents WHERE agent_id = ?1", [agent_id])
                {
                    br_core::error!("force deregister {agent_id}: delete row: {error}");
                }
            }
        }
        removed
    }

    /// 读取一个 agent。
    pub fn get(&self, agent_id: &str) -> Option<AgentEntry> {
        lock(&self.agents).get(agent_id).cloned()
    }

    /// 心跳超时判定秒数（超过该时长未见心跳视为离线）。
    pub fn heartbeat_timeout_secs(&self) -> u64 {
        self.heartbeat_timeout
    }

    /// 列出全部 agent（按负载从低到高排序）。
    pub fn list(&self) -> Vec<AgentEntry> {
        let mut entries: Vec<AgentEntry> = lock(&self.agents).values().cloned().collect();
        entries.sort_by(|left, right| {
            left.active_conns
                .cmp(&right.active_conns)
                .then_with(|| right.last_seen.cmp(&left.last_seen))
        });
        entries
    }

    /// 列出所有有流量记录但当前未注册的 agent（计费历史独立于注册表存活）。
    /// 返回 `(agent_id, bytes_total)`，供管理端点补发计量条目。
    pub fn traffic_of_unregistered(&self) -> Vec<(String, u64)> {
        let agents = lock(&self.agents);
        let traffic = lock(&self.traffic);
        traffic
            .iter()
            .filter(|(agent_id, _)| !agents.contains_key(*agent_id))
            .map(|(agent_id, bytes)| (agent_id.clone(), *bytes))
            .collect()
    }

    /// 标记数据面连接状态。
    pub fn set_tunnel_state(&self, agent_id: &str, connected: bool) {
        let mut agents = lock(&self.agents);
        if let Some(entry) = agents.get_mut(agent_id) {
            entry.tunnel_connected = connected;
        }
    }

    /// 占用一个隧道配额；超限返回 `false`。
    pub fn acquire_slot(&self, agent_id: &str) -> bool {
        let mut agents = lock(&self.agents);
        let Some(entry) = agents.get_mut(agent_id) else {
            return false;
        };
        if entry.active_conns >= self.max_conns_per_agent {
            return false;
        }
        if entry.policy.max_conns > 0 && entry.active_conns >= entry.policy.max_conns {
            return false;
        }
        entry.active_conns += 1;
        true
    }

    /// 释放一个隧道配额。
    pub fn release_slot(&self, agent_id: &str) {
        let mut agents = lock(&self.agents);
        if let Some(entry) = agents.get_mut(agent_id) {
            entry.active_conns = entry.active_conns.saturating_sub(1);
        }
    }

    /// 清理心跳超时的 agent（数据面连接由隧道层维护）。
    pub fn prune_stale(&self, now: i64) -> usize {
        let timeout = self.heartbeat_timeout as i64;
        let mut agents = lock(&self.agents);
        let before = agents.len();
        agents.retain(|_, entry| now - entry.last_seen <= timeout);
        before - agents.len()
    }

    /// 写入数据库。
    fn persist(
        &self,
        agent_id: &str,
        session_token: &str,
        name: &str,
        platform: &str,
        last_seen: i64,
        policy: &PoolPolicy,
    ) -> Result<()> {
        let Some(db) = &self.db else { return Ok(()) };
        let db = match db.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        db.execute(
            "INSERT INTO agents (agent_id, session_token, name, platform, last_seen, policy) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT(agent_id) DO UPDATE SET session_token = ?2, name = ?3, platform = ?4, \
             last_seen = ?5, policy = ?6",
            rusqlite::params![
                agent_id,
                session_token,
                name,
                platform,
                last_seen,
                encode_policy(policy)
            ],
        )
        .map_err(|error| Error::Storage(format!("persist agent: {error}")))?;
        Ok(())
    }
}

/// 打开（并在需要时创建）数据库。
fn open_db(path: &std::path::Path) -> Result<rusqlite::Connection> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| {
                Error::Io(std::io::Error::new(
                    error.kind(),
                    format!("create relay db dir: {error}"),
                ))
            })?;
        }
    }
    let db = rusqlite::Connection::open(path)
        .map_err(|error| Error::Storage(format!("open relay db: {error}")))?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS agents (\
            agent_id TEXT PRIMARY KEY,\
            session_token TEXT NOT NULL,\
            name TEXT NOT NULL,\
            platform TEXT NOT NULL,\
            last_seen INTEGER NOT NULL,\
            policy TEXT NOT NULL\
        );\
        CREATE TABLE IF NOT EXISTS agent_traffic (\
            agent_id TEXT PRIMARY KEY,\
            bytes_total INTEGER NOT NULL DEFAULT 0\
        );\
        CREATE TABLE IF NOT EXISTS client_traffic (\
            client_id TEXT PRIMARY KEY,\
            bytes_total INTEGER NOT NULL DEFAULT 0\
        );",
    )
    .map_err(|error| Error::Storage(format!("init relay db: {error}")))?;
    Ok(db)
}

/// 把限流策略编码成一行文本（避免引入 serde）。
fn encode_policy(policy: &PoolPolicy) -> String {
    format!(
        "{},{},{},{}",
        policy.max_bandwidth_kbps,
        policy.max_conns,
        policy.daily_quota_mb,
        policy
            .blocked_ports
            .iter()
            .map(|port| port.to_string())
            .collect::<Vec<String>>()
            .join(",")
    )
}

/// 解析限流策略。
fn serde_free_policy(text: &str) -> PoolPolicy {
    let mut parts = text.split(',');
    let number = |value: Option<&str>| value.and_then(|item| item.parse::<u32>().ok()).unwrap_or(0);
    let max_bandwidth_kbps = number(parts.next());
    let max_conns = number(parts.next());
    let daily_quota_mb = number(parts.next());
    let blocked_ports = parts
        .filter(|item| !item.is_empty())
        .filter_map(|item| item.parse::<u16>().ok())
        .collect();
    PoolPolicy {
        max_bandwidth_kbps,
        max_conns,
        daily_quota_mb,
        blocked_ports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_heartbeats_and_deregisters() {
        let registry = Registry::new(None, 120, 4).unwrap();
        let policy = PoolPolicy::default();
        registry
            .register("agent-1", "sess-1", "节点", "windows", policy.clone(), 100)
            .unwrap();
        assert!(registry.heartbeat("agent-1", "sess-1", 110).is_ok());
        assert!(registry.heartbeat("agent-1", "wrong", 110).is_err());
        assert!(registry.heartbeat("unknown", "sess", 110).is_err());

        assert!(registry.acquire_slot("agent-1"));
        assert!(registry.acquire_slot("agent-1"));
        registry.release_slot("agent-1");
        assert_eq!(registry.get("agent-1").unwrap().active_conns, 1);

        registry.deregister("agent-1", "sess-1").unwrap();
        assert!(registry.get("agent-1").is_none());
    }

    #[test]
    fn update_policy_applies_and_persists() {
        let dir = std::env::temp_dir().join(format!("BOOMRouter-relay-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("relay.db");
        let registry = Registry::new(Some(db_path.as_path()), 120, 4).unwrap();
        registry
            .register(
                "agent-1",
                "sess-1",
                "节点",
                "windows",
                PoolPolicy::default(),
                100,
            )
            .unwrap();

        // 更新策略：内存即时生效。
        let policy = PoolPolicy {
            max_bandwidth_kbps: 10240,
            max_conns: 16,
            daily_quota_mb: 2048,
            blocked_ports: vec![25, 445],
        };
        assert!(registry.update_policy("agent-1", policy.clone()));
        let entry = registry.get("agent-1").unwrap();
        assert_eq!(entry.policy.max_bandwidth_kbps, 10240);
        assert_eq!(entry.policy.max_conns, 16);
        assert_eq!(entry.policy.daily_quota_mb, 2048);
        assert_eq!(entry.policy.blocked_ports, vec![25, 445]);
        assert!(!registry.update_policy("ghost", policy));

        // 重启恢复：策略随 SQLite 持久化。
        drop(registry);
        let registry = Registry::new(Some(db_path.as_path()), 120, 4).unwrap();
        let entry = registry.get("agent-1").unwrap();
        assert_eq!(entry.policy.max_bandwidth_kbps, 10240);
        assert_eq!(entry.policy.blocked_ports, vec![25, 445]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_slot_limit_and_prunes_stale() {
        let registry = Registry::new(None, 60, 2).unwrap();
        registry
            .register("agent-1", "sess", "n", "linux", PoolPolicy::default(), 100)
            .unwrap();
        assert!(registry.acquire_slot("agent-1"));
        assert!(registry.acquire_slot("agent-1"));
        assert!(!registry.acquire_slot("agent-1"));
        assert_eq!(registry.prune_stale(120), 0);
        assert_eq!(registry.prune_stale(500), 1);
    }

    #[test]
    fn force_deregister_ignores_session_token() {
        let registry = Registry::new(None, 120, 4).unwrap();
        registry
            .register("agent-1", "sess-1", "n", "windows", PoolPolicy::default(), 100)
            .unwrap();
        // 不带会话令牌也能下线（管理端语义），返回是否实际移除。
        assert!(registry.force_deregister("agent-1"));
        assert!(registry.get("agent-1").is_none());
        // 重复执行返回 false，幂等。
        assert!(!registry.force_deregister("agent-1"));
        assert!(!registry.force_deregister("unknown"));
    }

    #[test]
    fn traffic_accumulates_and_survives_deregistration() {
        let db_path = std::env::temp_dir().join(format!(
            "BOOMRouter-relay-traffic-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&db_path);
        {
            let registry = Registry::new(Some(&db_path), 120, 4).unwrap();
            registry
                .register("agent-1", "sess", "n", "windows", PoolPolicy::default(), 100)
                .unwrap();
            registry.add_traffic("agent-1", 1024);
            registry.add_traffic("agent-1", 512);
            registry.add_traffic("agent-2", 7); // 未注册的 agent 也允许累计（帧到达早于注册表更新）
            assert_eq!(registry.traffic_of("agent-1"), 1536);
            assert_eq!(registry.traffic_of("agent-2"), 7);
            assert_eq!(registry.persist_traffic(), 2);

            // 注销不删除计费历史（月结需要完整周期数据）。
            registry.deregister("agent-1", "sess").unwrap();
            assert_eq!(registry.traffic_of("agent-1"), 1536);
            // 增量持久化：已落盘部分不再重复写入。
            registry.add_traffic("agent-1", 256);
            assert_eq!(registry.persist_traffic(), 1);
        }
        // 重启后从数据库恢复累计值。
        let reloaded = Registry::new(Some(&db_path), 120, 4).unwrap();
        assert_eq!(reloaded.traffic_of("agent-1"), 1792);
        assert_eq!(reloaded.traffic_of("agent-2"), 7);
        assert_eq!(reloaded.persist_traffic(), 0);
        // agent-1 已注销：出现在未注册流量清单里，agent-2 未注册过也一样。
        let unregistered = reloaded.traffic_of_unregistered();
        assert!(unregistered.contains(&("agent-1".to_string(), 1792)));
        assert!(unregistered.contains(&("agent-2".to_string(), 7)));
        let _ = std::fs::remove_file(&db_path);
    }
}
