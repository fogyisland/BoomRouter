//! 本地历史数据库（SQLite，WAL 模式）。
//!
//! 只存四类小体量历史数据，并配合 `history_days` 保留期定期清理，
//! 避免"用得越久越卡"：流量按秒采样、测速记录、日志、订阅缓存。
//!
//! 所有写入都走短事务（单条自动提交或显式批量事务），连接由 `Mutex` 保护。
//! 数据库不可用时调用方可以选择降级运行（daemon 仍可工作），错误不会被静默吞掉。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};

use crate::error::{Error, Result};

/// 当前 schema 版本（写入 `PRAGMA user_version`）。
const SCHEMA_VERSION: i32 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS traffic_samples (
    ts INTEGER PRIMARY KEY,
    up INTEGER NOT NULL,
    down INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS latency_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    node TEXT NOT NULL,
    target TEXT NOT NULL,
    latency_ms REAL,
    ok INTEGER NOT NULL,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_latency_node_ts ON latency_samples(node, ts);
CREATE INDEX IF NOT EXISTS idx_latency_ts ON latency_samples(ts);
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    level TEXT NOT NULL,
    target TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts);
CREATE TABLE IF NOT EXISTS subscriptions (
    url TEXT PRIMARY KEY,
    updated_ts INTEGER NOT NULL,
    body TEXT NOT NULL
);
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficSample {
    /// Unix 秒
    pub ts: i64,
    pub up: u64,
    pub down: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LatencySample {
    pub ts: i64,
    pub node: String,
    pub target: String,
    pub latency_ms: Option<f64>,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryLog {
    pub ts: i64,
    pub level: String,
    pub target: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionCache {
    pub url: String,
    pub updated_ts: i64,
    pub body: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneStats {
    pub traffic: usize,
    pub latency: usize,
    pub logs: usize,
}

/// 历史数据库句柄。可克隆共享（内部 `Arc` 由调用方保存为 `Arc<Db>`）。
pub struct Db {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl Db {
    /// 打开（或创建）数据库文件，自动建立目录与表结构。
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| {
                    Error::storage(format!(
                        "create database dir {}: {error}",
                        parent.display()
                    ))
                })?;
            }
        }
        let conn = Connection::open(path).map_err(|error| {
            Error::storage(format!("open database {}: {error}", path.display()))
        })?;
        Self::init(&conn, path)?;
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
            path: path.to_path_buf(),
        }))
    }

    /// 内存数据库（测试与演练用）。
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|error| Error::storage(format!("open in-memory database: {error}")))?;
        Self::init(&conn, Path::new(":memory:"))?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: PathBuf::from(":memory:"),
        })
    }

    fn init(conn: &Connection, path: &Path) -> Result<()> {
        let wrap = |error: rusqlite::Error| {
            Error::storage(format!("initialize database {}: {error}", path.display()))
        };
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;\nPRAGMA synchronous = NORMAL;\nPRAGMA busy_timeout = 5000;",
        )
        .map_err(wrap)?;
        let version: i32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(wrap)?;
        if version > SCHEMA_VERSION {
            return Err(Error::storage(format!(
                "database {} has newer schema version {version} (this build supports {SCHEMA_VERSION})",
                path.display()
            )));
        }
        conn.execute_batch(SCHEMA).map_err(wrap)?;
        if version != SCHEMA_VERSION {
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(wrap)?;
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        match self.conn.lock() {
            Ok(guard) => Ok(guard),
            Err(poisoned) => {
                crate::warn!("database mutex was poisoned, recovering: {}", self.path.display());
                Ok(poisoned.into_inner())
            }
        }
    }

    /// 累加某一秒的流量增量（同一秒多次调用会相加）。
    pub fn record_traffic(&self, ts_secs: i64, up: u64, down: u64) -> Result<()> {
        if up == 0 && down == 0 {
            return Ok(());
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO traffic_samples(ts, up, down) VALUES (?1, ?2, ?3)
             ON CONFLICT(ts) DO UPDATE SET up = up + excluded.up, down = down + excluded.down",
            params![ts_secs, up as i64, down as i64],
        )
        .map(|_| ())
        .map_err(|error| Error::storage(format!("record traffic: {error}")))
    }

    /// 记录一次测速结果（`latency_ms == None` 表示失败，`error` 保存原因）。
    pub fn record_latency(
        &self,
        ts_ms: i64,
        node: &str,
        target: &str,
        latency_ms: Option<f64>,
        error: Option<&str>,
    ) -> Result<()> {
        let ok = error.is_none() && latency_ms.is_some();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO latency_samples(ts, node, target, latency_ms, ok, error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![ts_ms, node, target, latency_ms, ok as i64, error],
        )
        .map(|_| ())
        .map_err(|error| Error::storage(format!("record latency: {error}")))
    }

    /// 批量写入日志（单事务）。
    pub fn insert_logs(&self, records: &[(i64, &str, &str, &str)]) -> Result<usize> {
        if records.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|error| Error::storage(format!("begin log transaction: {error}")))?;
        {
            let mut statement = tx
                .prepare_cached(
                    "INSERT INTO logs(ts, level, target, message) VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|error| Error::storage(format!("prepare log insert: {error}")))?;
            for (ts, level, target, message) in records {
                statement
                    .execute(params![ts, level, target, message])
                    .map_err(|error| Error::storage(format!("insert log: {error}")))?;
            }
        }
        tx.commit()
            .map_err(|error| Error::storage(format!("commit log transaction: {error}")))?;
        Ok(records.len())
    }

    /// 查询流量采样，按时间升序；只返回最新的 `limit` 条。
    pub fn query_traffic(&self, since_secs: i64, until_secs: i64, limit: usize) -> Result<Vec<TrafficSample>> {
        let limit = limit.clamp(1, 100_000) as i64;
        let conn = self.lock()?;
        let mut statement = conn
            .prepare(
                "SELECT ts, up, down FROM (
                     SELECT ts, up, down FROM traffic_samples
                     WHERE ts >= ?1 AND ts <= ?2
                     ORDER BY ts DESC LIMIT ?3
                 ) ORDER BY ts ASC",
            )
            .map_err(|error| Error::storage(format!("prepare traffic query: {error}")))?;
        let rows = statement
            .query_map(params![since_secs, until_secs, limit], |row| {
                Ok(TrafficSample {
                    ts: row.get(0)?,
                    up: row.get::<_, i64>(1)? as u64,
                    down: row.get::<_, i64>(2)? as u64,
                })
            })
            .map_err(|error| Error::storage(format!("query traffic: {error}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|error| Error::storage(format!("read traffic row: {error}")))?);
        }
        Ok(out)
    }

    /// 汇总 `since_secs` 之后的流量。
    pub fn traffic_total(&self, since_secs: i64) -> Result<(u64, u64)> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT COALESCE(SUM(up), 0), COALESCE(SUM(down), 0) FROM traffic_samples WHERE ts >= ?1",
            params![since_secs],
            |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
        )
        .map_err(|error| Error::storage(format!("sum traffic: {error}")))
    }

    /// 查询测速历史（可按节点过滤），按时间升序；只返回最新的 `limit` 条。
    pub fn query_latency(
        &self,
        node: Option<&str>,
        since_ms: i64,
        limit: usize,
    ) -> Result<Vec<LatencySample>> {
        let limit = limit.clamp(1, 100_000) as i64;
        let conn = self.lock()?;
        let mut statement = conn
            .prepare(
                "SELECT ts, node, target, latency_ms, ok, error FROM (
                     SELECT id, ts, node, target, latency_ms, ok, error FROM latency_samples
                     WHERE ts >= ?1 AND (?2 IS NULL OR node = ?2)
                     ORDER BY ts DESC, id DESC LIMIT ?3
                 ) ORDER BY ts ASC, id ASC",
            )
            .map_err(|error| Error::storage(format!("prepare latency query: {error}")))?;
        let rows = statement
            .query_map(params![since_ms, node, limit], |row| {
                Ok(LatencySample {
                    ts: row.get(0)?,
                    node: row.get(1)?,
                    target: row.get(2)?,
                    latency_ms: row.get(3)?,
                    ok: row.get::<_, i64>(4)? != 0,
                    error: row.get(5)?,
                })
            })
            .map_err(|error| Error::storage(format!("query latency: {error}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|error| Error::storage(format!("read latency row: {error}")))?);
        }
        Ok(out)
    }

    /// 查询历史日志：`min_level` 为 `error|warn|info|debug|trace`（含更严重级别），
    /// 按时间升序；只返回最新的 `limit` 条。
    pub fn query_logs(
        &self,
        min_level: Option<&str>,
        since_ms: i64,
        limit: usize,
    ) -> Result<Vec<HistoryLog>> {
        let limit = limit.clamp(1, 5000) as i64;
        let levels: Option<Vec<&str>> = match min_level.map(str::trim) {
            None | Some("") => None,
            Some(text) => {
                let parsed = crate::log::Level::parse(text).ok_or_else(|| {
                    Error::config(format!(
                        "invalid log level {text:?} (expected error|warn|info|debug|trace)"
                    ))
                })?;
                let mut allowed = Vec::new();
                for level in [
                    crate::log::Level::Error,
                    crate::log::Level::Warn,
                    crate::log::Level::Info,
                    crate::log::Level::Debug,
                    crate::log::Level::Trace,
                ] {
                    if level <= parsed {
                        allowed.push(level.as_str());
                    }
                }
                Some(allowed)
            }
        };
        let conn = self.lock()?;
        let mut out = Vec::new();
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<HistoryLog> {
            Ok(HistoryLog {
                ts: row.get(0)?,
                level: row.get(1)?,
                target: row.get(2)?,
                message: row.get(3)?,
            })
        };
        match levels {
            None => {
                let mut statement = conn
                    .prepare(
                        "SELECT ts, level, target, message FROM (
                             SELECT id, ts, level, target, message FROM logs
                             WHERE ts >= ?1 ORDER BY ts DESC, id DESC LIMIT ?2
                         ) ORDER BY ts ASC, id ASC",
                    )
                    .map_err(|error| Error::storage(format!("prepare log query: {error}")))?;
                let rows = statement
                    .query_map(params![since_ms, limit], map_row)
                    .map_err(|error| Error::storage(format!("query logs: {error}")))?;
                for row in rows {
                    out.push(row.map_err(|error| Error::storage(format!("read log row: {error}")))?);
                }
            }
            Some(levels) => {
                let placeholders = levels
                    .iter()
                    .enumerate()
                    .map(|(index, _)| format!("?{}", index + 2))
                    .collect::<Vec<_>>()
                    .join(", ");
                let sql = format!(
                    "SELECT ts, level, target, message FROM (
                         SELECT id, ts, level, target, message FROM logs
                         WHERE ts >= ?1 AND level IN ({placeholders})
                         ORDER BY ts DESC, id DESC LIMIT ?{}
                     ) ORDER BY ts ASC, id ASC",
                    levels.len() + 2
                );
                let mut statement = conn
                    .prepare(&sql)
                    .map_err(|error| Error::storage(format!("prepare log query: {error}")))?;
                let mut values: Vec<Box<dyn rusqlite::ToSql>> = Vec::with_capacity(levels.len() + 2);
                values.push(Box::new(since_ms));
                for level in &levels {
                    values.push(Box::new((*level).to_string()));
                }
                values.push(Box::new(limit));
                let refs: Vec<&dyn rusqlite::ToSql> = values.iter().map(|v| v.as_ref()).collect();
                let rows = statement
                    .query_map(refs.as_slice(), map_row)
                    .map_err(|error| Error::storage(format!("query logs: {error}")))?;
                for row in rows {
                    out.push(row.map_err(|error| Error::storage(format!("read log row: {error}")))?);
                }
            }
        }
        Ok(out)
    }

    pub fn save_subscription(&self, url: &str, body: &str, updated_ts: i64) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO subscriptions(url, updated_ts, body) VALUES (?1, ?2, ?3)
             ON CONFLICT(url) DO UPDATE SET updated_ts = excluded.updated_ts, body = excluded.body",
            params![url, updated_ts, body],
        )
        .map(|_| ())
        .map_err(|error| Error::storage(format!("save subscription cache: {error}")))
    }

    pub fn load_subscription(&self, url: &str) -> Result<Option<SubscriptionCache>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT url, updated_ts, body FROM subscriptions WHERE url = ?1",
            params![url],
            |row| {
                Ok(SubscriptionCache {
                    url: row.get(0)?,
                    updated_ts: row.get(1)?,
                    body: row.get(2)?,
                })
            },
        )
        .optional()
        .map_err(|error| Error::storage(format!("load subscription cache: {error}")))
    }

    /// 删除 `older_than_ms` 之前的记录。
    pub fn prune(&self, older_than_ms: i64) -> Result<PruneStats> {
        let cutoff_secs = older_than_ms.div_euclid(1000);
        let conn = self.lock()?;
        let wrap = |error: rusqlite::Error| Error::storage(format!("prune history: {error}"));
        let traffic = conn
            .execute("DELETE FROM traffic_samples WHERE ts < ?1", params![cutoff_secs])
            .map_err(wrap)?;
        let latency = conn
            .execute("DELETE FROM latency_samples WHERE ts < ?1", params![older_than_ms])
            .map_err(wrap)?;
        let logs = conn
            .execute("DELETE FROM logs WHERE ts < ?1", params![older_than_ms])
            .map_err(wrap)?;
        Ok(PruneStats {
            traffic,
            latency,
            logs,
        })
    }

    /// 清空全部历史（保留订阅缓存与 schema）。
    pub fn clear_history(&self) -> Result<PruneStats> {
        let conn = self.lock()?;
        let wrap = |error: rusqlite::Error| Error::storage(format!("clear history: {error}"));
        let traffic = conn.execute("DELETE FROM traffic_samples", []).map_err(wrap)?;
        let latency = conn.execute("DELETE FROM latency_samples", []).map_err(wrap)?;
        let logs = conn.execute("DELETE FROM logs", []).map_err(wrap)?;
        Ok(PruneStats {
            traffic,
            latency,
            logs,
        })
    }
}

/// 当前 Unix 毫秒时间戳。
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// 当前 Unix 秒时间戳。
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// 把配置里的保留天数换算为毫秒；`0` 表示不清理。
pub fn retention_ms(days: u32) -> Option<i64> {
    if days == 0 {
        None
    } else {
        Some(now_ms() - Duration::from_secs(u64::from(days) * 86_400).as_millis() as i64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Db {
        Db::open_in_memory().unwrap()
    }

    #[test]
    fn traffic_accumulates_per_second_and_queries_in_order() {
        let db = db();
        db.record_traffic(100, 10, 20).unwrap();
        db.record_traffic(100, 5, 0).unwrap();
        db.record_traffic(102, 1, 2).unwrap();
        db.record_traffic(101, 0, 0).unwrap();
        let rows = db.query_traffic(0, 1000, 10).unwrap();
        assert_eq!(
            rows,
            vec![
                TrafficSample { ts: 100, up: 15, down: 20 },
                TrafficSample { ts: 102, up: 1, down: 2 },
            ]
        );
        assert_eq!(db.traffic_total(101).unwrap(), (1, 2));
        assert_eq!(db.query_traffic(0, 1000, 1).unwrap().len(), 1);
        assert_eq!(db.query_traffic(0, 1000, 1).unwrap()[0].ts, 102);
    }

    #[test]
    fn latency_records_filter_by_node_and_window() {
        let db = db();
        db.record_latency(1000, "a", "t:80", Some(12.5), None).unwrap();
        db.record_latency(2000, "b", "t:80", None, Some("timeout")).unwrap();
        db.record_latency(3000, "a", "t:80", Some(20.0), None).unwrap();
        let a = db.query_latency(Some("a"), 0, 10).unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].latency_ms, Some(12.5));
        assert!(a[0].ok);
        assert!(!a[1].error.is_some());
        let b = db.query_latency(None, 1500, 10).unwrap();
        assert_eq!(b.len(), 2);
        assert!(!b[0].ok);
        assert_eq!(b[0].error.as_deref(), Some("timeout"));
        assert_eq!(db.query_latency(Some("a"), 0, 1).unwrap()[0].ts, 3000);
    }

    #[test]
    fn logs_are_batched_and_filtered_by_level_and_time() {
        let db = db();
        let records = vec![
            (1000i64, "INFO", "t", "hello"),
            (2000, "ERROR", "t", "boom"),
            (3000, "WARN", "t", "careful"),
        ];
        assert_eq!(db.insert_logs(&records).unwrap(), 3);
        assert!(db.insert_logs(&[]).unwrap() == 0);
        let all = db.query_logs(None, 0, 10).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].message, "hello");
        let warn = db.query_logs(Some("warn"), 0, 10).unwrap();
        assert_eq!(warn.len(), 2);
        assert_eq!(warn[0].level, "ERROR");
        let error = db.query_logs(Some("error"), 0, 10).unwrap();
        assert_eq!(error.len(), 1);
        let recent = db.query_logs(None, 2500, 10).unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].message, "careful");
        assert!(matches!(
            db.query_logs(Some("verbose"), 0, 10),
            Err(Error::Config(_))
        ));
    }

    #[test]
    fn subscription_cache_round_trips() {
        let db = db();
        assert!(db.load_subscription("https://a").unwrap().is_none());
        db.save_subscription("https://a", "vless://x", 42).unwrap();
        db.save_subscription("https://a", "vless://y", 43).unwrap();
        let cache = db.load_subscription("https://a").unwrap().unwrap();
        assert_eq!(cache.body, "vless://y");
        assert_eq!(cache.updated_ts, 43);
    }

    #[test]
    fn prune_and_clear_remove_old_rows_only() {
        let db = db();
        db.record_traffic(100, 1, 1).unwrap();
        db.record_traffic(200, 1, 1).unwrap();
        db.record_latency(100_000, "a", "t", Some(1.0), None).unwrap();
        db.record_latency(200_000, "a", "t", Some(1.0), None).unwrap();
        db.insert_logs(&[(100_000, "INFO", "t", "old"), (200_000, "INFO", "t", "new")])
            .unwrap();
        db.save_subscription("u", "body", 1).unwrap();
        let stats = db.prune(150_000).unwrap();
        assert_eq!(stats.traffic, 1);
        assert_eq!(stats.latency, 1);
        assert_eq!(stats.logs, 1);
        assert_eq!(db.query_traffic(0, 1000, 10).unwrap().len(), 1);
        assert_eq!(db.query_logs(None, 0, 10).unwrap()[0].message, "new");
        assert!(db.load_subscription("u").unwrap().is_some());

        let cleared = db.clear_history().unwrap();
        assert_eq!(cleared.latency, 1);
        assert_eq!(cleared.logs, 1);
        assert_eq!(db.query_traffic(0, 1000, 10).unwrap().len(), 0);
        assert!(db.load_subscription("u").unwrap().is_some());
        assert!(retention_ms(0).is_none());
        assert!(retention_ms(7).unwrap() < now_ms());
    }
}
