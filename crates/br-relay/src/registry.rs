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
    db: Option<Mutex<rusqlite::Connection>>,
    heartbeat_timeout: u64,
    max_conns_per_agent: u32,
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
            db,
            heartbeat_timeout,
            max_conns_per_agent,
        };
        registry.load()?;
        Ok(registry)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, AgentEntry>> {
        match self.agents.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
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
        let mut agents = self.lock();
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
        Ok(())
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
            let mut agents = self.lock();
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
        let mut agents = self.lock();
        let entry = agents
            .get_mut(agent_id)
            .ok_or_else(|| Error::protocol(format!("unknown agent {agent_id:?}")))?;
        if entry.session_token != session_token {
            return Err(Error::protocol("session token mismatch"));
        }
        entry.last_seen = now;
        Ok(entry.clone())
    }

    /// 注销一个 agent。
    pub fn deregister(&self, agent_id: &str, session_token: &str) -> Result<()> {
        let mut agents = self.lock();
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

    /// 读取一个 agent。
    pub fn get(&self, agent_id: &str) -> Option<AgentEntry> {
        self.lock().get(agent_id).cloned()
    }

    /// 心跳超时判定秒数（超过该时长未见心跳视为离线）。
    pub fn heartbeat_timeout_secs(&self) -> u64 {
        self.heartbeat_timeout
    }

    /// 列出全部 agent（按负载从低到高排序）。
    pub fn list(&self) -> Vec<AgentEntry> {
        let mut entries: Vec<AgentEntry> = self.lock().values().cloned().collect();
        entries.sort_by(|left, right| {
            left.active_conns
                .cmp(&right.active_conns)
                .then_with(|| right.last_seen.cmp(&left.last_seen))
        });
        entries
    }

    /// 标记数据面连接状态。
    pub fn set_tunnel_state(&self, agent_id: &str, connected: bool) {
        let mut agents = self.lock();
        if let Some(entry) = agents.get_mut(agent_id) {
            entry.tunnel_connected = connected;
        }
    }

    /// 占用一个隧道配额；超限返回 `false`。
    pub fn acquire_slot(&self, agent_id: &str) -> bool {
        let mut agents = self.lock();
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
        let mut agents = self.lock();
        if let Some(entry) = agents.get_mut(agent_id) {
            entry.active_conns = entry.active_conns.saturating_sub(1);
        }
    }

    /// 清理心跳超时的 agent（数据面连接由隧道层维护）。
    pub fn prune_stale(&self, now: i64) -> usize {
        let timeout = self.heartbeat_timeout as i64;
        let mut agents = self.lock();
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
    let blocked_ports = parts
        .next()
        .map(|_| String::new())
        .unwrap_or_default();
    let _ = blocked_ports;
    PoolPolicy {
        max_bandwidth_kbps: number(parts.next()),
        max_conns: number(parts.next()),
        daily_quota_mb: number(parts.next()),
        blocked_ports: Vec::new(),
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
}
