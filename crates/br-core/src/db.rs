//! 本地历史数据库（SQLite，WAL 模式）。
//!
//! 只存四类小体量历史数据，并配合 `history_days` 保留期定期清理，
//! 避免"用得越久越卡"：流量按秒采样、测速记录、日志、订阅缓存。
//!
//! 两张采样表**只保留最近一轮**：写入新采样时同事务删除旧采样，
//! 测速表每个节点最多一行（最近一次测速结果），流量表只有最新一秒一条。
//! 因此采样表的体积是常数级的（不随运行时长增长），路由器闪存不会被采样数据撑满。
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
CREATE TABLE IF NOT EXISTS region_snapshot (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    ts INTEGER NOT NULL,
    payload TEXT NOT NULL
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

    /// 记录流量采样。**只保留最近一轮**：写入新采样时同事务内删除其它所有采样，
    /// 因此表内始终只有最新一秒的一条记录，不再累积历史。
    ///
    /// 同一秒内多次调用会累加到同一行（`ON CONFLICT` 更新）。
    pub fn record_traffic(&self, ts_secs: i64, up: u64, down: u64) -> Result<()> {
        if up == 0 && down == 0 {
            return Ok(());
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|error| Error::storage(format!("begin traffic transaction: {error}")))?;
        tx.execute(
            "INSERT INTO traffic_samples(ts, up, down) VALUES (?1, ?2, ?3)
             ON CONFLICT(ts) DO UPDATE SET up = up + excluded.up, down = down + excluded.down",
            params![ts_secs, up as i64, down as i64],
        )
        .map_err(|error| Error::storage(format!("record traffic: {error}")))?;
        // 只保留当前这一秒的采样：更旧的采样直接删除，不留历史。
        tx.execute("DELETE FROM traffic_samples WHERE ts <> ?1", params![ts_secs])
            .map_err(|error| Error::storage(format!("prune traffic samples: {error}")))?;
        tx.commit()
            .map_err(|error| Error::storage(format!("commit traffic transaction: {error}")))?;
        Ok(())
    }

    /// 记录一次测速结果（`latency_ms == None` 表示失败，`error` 保存原因）。
    ///
    /// **只保留最近一轮**：同一节点的旧测速记录会被删除，因此表内最多每个节点一行，
    /// 即最近一轮测速的结果。
    pub fn record_latency(
        &self,
        ts_ms: i64,
        node: &str,
        target: &str,
        latency_ms: Option<f64>,
        error: Option<&str>,
    ) -> Result<()> {
        let ok = error.is_none() && latency_ms.is_some();
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|error| Error::storage(format!("begin latency transaction: {error}")))?;
        // 只保留该节点最近一次测速结果。
        tx.execute("DELETE FROM latency_samples WHERE node = ?1", params![node])
            .map_err(|error| Error::storage(format!("prune latency samples: {error}")))?;
        tx.execute(
            "INSERT INTO latency_samples(ts, node, target, latency_ms, ok, error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![ts_ms, node, target, latency_ms, ok as i64, error],
        )
        .map_err(|error| Error::storage(format!("record latency: {error}")))?;
        tx.commit()
            .map_err(|error| Error::storage(format!("commit latency transaction: {error}")))?;
        Ok(())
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
    ///
    /// 采样表只保留最近一轮，因此最多只有一条记录（最新一秒）。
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

    /// 汇总 `since_secs` 之后仍在库内的流量采样。
    ///
    /// 采样表只保留最近一轮，因此这里最多只有一条记录；
    /// 累计流量以守护进程内存计数器为准（`/status` 的 `up` / `down`）。
    pub fn traffic_total(&self, since_secs: i64) -> Result<(u64, u64)> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT COALESCE(SUM(up), 0), COALESCE(SUM(down), 0) FROM traffic_samples WHERE ts >= ?1",
            params![since_secs],
            |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
        )
        .map_err(|error| Error::storage(format!("sum traffic: {error}")))
    }

    /// 查询测速记录（可按节点过滤），按时间升序；只返回最新的 `limit` 条。
    ///
    /// 采样表只保留最近一轮，因此每个节点最多一条（最近一次测速结果）。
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

    /// 保存一轮地区可用性评估结果（**整轮一条记录**，覆盖写入）。
    ///
    /// 只保留最新一轮：整张表最多一行（`id = 1`），不会按节点累积。
    /// `payload` 是全部节点的 JSON 文本（`{"node": {...}, ...}`）。
    pub fn save_region_snapshot(&self, ts: i64, payload: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO region_snapshot(id, ts, payload) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET ts = excluded.ts, payload = excluded.payload",
            params![ts, payload],
        )
        .map(|_| ())
        .map_err(|error| Error::storage(format!("save region snapshot: {error}")))
    }

    /// 读取最新一轮地区评估结果：`Some((ts, payload))`；没有记录时 `None`。
    pub fn load_region_snapshot(&self) -> Result<Option<(i64, String)>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT ts, payload FROM region_snapshot WHERE id = 1",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|error| Error::storage(format!("load region snapshot: {error}")))
    }

    /// 删除过期的地区评估结果（早于 `older_than`，Unix 秒），返回删除条数。
    pub fn prune_region_snapshot(&self, older_than: i64) -> Result<usize> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM region_snapshot WHERE ts < ?1",
            params![older_than],
        )
        .map_err(|error| Error::storage(format!("prune region snapshot: {error}")))
    }

    /// 删除过期记录。
    ///
    /// 两个截止时间各自独立：`samples_cutoff_ms` 管流量 / 测速样本（毫秒），
    /// `logs_cutoff_ms` 管日志（毫秒）；`None` 表示该表不做时间清理。
    ///
    /// 采样表只保留最近一轮，正常情况下这里删不到东西；它留给**升级前的历史数据**
    /// （旧版本累积的采样行）做一次性清理。
    pub fn prune(
        &self,
        samples_cutoff_ms: Option<i64>,
        logs_cutoff_ms: Option<i64>,
    ) -> Result<PruneStats> {
        let conn = self.lock()?;
        let wrap = |error: rusqlite::Error| Error::storage(format!("prune history: {error}"));
        let mut stats = PruneStats::default();
        if let Some(cutoff) = samples_cutoff_ms {
            let cutoff_secs = cutoff.div_euclid(1000);
            stats.traffic = conn
                .execute("DELETE FROM traffic_samples WHERE ts < ?1", params![cutoff_secs])
                .map_err(wrap)?;
            stats.latency = conn
                .execute("DELETE FROM latency_samples WHERE ts < ?1", params![cutoff])
                .map_err(wrap)?;
        }
        if let Some(cutoff) = logs_cutoff_ms {
            stats.logs = conn
                .execute("DELETE FROM logs WHERE ts < ?1", params![cutoff])
                .map_err(wrap)?;
        }
        Ok(stats)
    }

    /// 只清理过期日志（保留期以分钟计），返回删除条数。
    ///
    /// 先读后写：没有过期日志时不开写事务，避免每分钟给闪存加一次无意义的写。
    pub fn prune_logs(&self, older_than_ms: i64) -> Result<usize> {
        let conn = self.lock()?;
        let wrap = |error: rusqlite::Error| Error::storage(format!("prune logs: {error}"));
        let expired: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM logs WHERE ts < ?1",
                params![older_than_ms],
                |row| row.get(0),
            )
            .map_err(wrap)?;
        if expired == 0 {
            return Ok(0);
        }
        conn.execute("DELETE FROM logs WHERE ts < ?1", params![older_than_ms])
            .map_err(wrap)
    }

    /// 数据库文件当前占用（字节）。
    ///
    /// SQLite 的文件大小只增不减（删行只是把页放进 freelist 复用），
    /// 所以这里读到的是**历史峰值**：文件到了这个尺寸就说明触过顶。
    pub fn file_bytes(&self) -> Result<i64> {
        let conn = self.lock()?;
        let wrap = |error: rusqlite::Error| Error::storage(format!("read database size: {error}"));
        let page_count: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .map_err(wrap)?;
        let page_size: i64 = conn
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .map_err(wrap)?;
        Ok(page_count * page_size)
    }

    /// 数据库超出体积上限时回收空间，返回删除条数。
    ///
    /// 做法：估算三张历史表的内容占用，超限时从**占用最大的那张表**开始删最旧
    /// 的记录，直到活跃数据回到目标水位（上限的 60%）。日志表的记录最旧、最不值钱，
    /// 通常会先被时间保留期清掉，所以这里主要回收的是日志。
    /// 采样表只保留最近一轮、占用是常数级的，正常情况下不会成为回收对象。
    ///
    /// 注意：删行不会让文件变小（空闲页进 freelist 复用），这里控制的是
    /// **文件不再继续增长**；已经写大的文件要腾出空间得删掉数据库文件重建。
    pub fn shrink_to_fit(&self, max_bytes: i64) -> Result<PruneStats> {
        if max_bytes <= 0 {
            return Ok(PruneStats::default());
        }
        let conn = self.lock()?;
        let wrap = |error: rusqlite::Error| Error::storage(format!("shrink database: {error}"));
        let page_count: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .map_err(wrap)?;
        let page_size: i64 = conn
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .map_err(wrap)?;
        if page_count * page_size < max_bytes {
            return Ok(PruneStats::default());
        }
        let target = max_bytes * 3 / 5;
        let mut stats = PruneStats::default();
        // 最多回收 16 轮：每轮删一批，避免一次事务删太多行把路由器卡住。
        for _ in 0..16 {
            let logs = estimate_bytes(&conn, LOG_BYTES_SQL)?;
            let traffic = estimate_bytes(&conn, TRAFFIC_BYTES_SQL)?;
            let latency = estimate_bytes(&conn, LATENCY_BYTES_SQL)?;
            let total = logs + traffic + latency;
            if total <= target {
                break;
            }
            // 从占用最大的表开始删最旧的记录。
            let (table, bytes, rows) = if logs >= traffic && logs >= latency {
                ("logs", logs, count_rows(&conn, LOG_COUNT_SQL)?)
            } else if traffic >= latency {
                (
                    "traffic_samples",
                    traffic,
                    count_rows(&conn, TRAFFIC_COUNT_SQL)?,
                )
            } else {
                (
                    "latency_samples",
                    latency,
                    count_rows(&conn, LATENCY_COUNT_SQL)?,
                )
            };
            if bytes <= 0 || rows <= 0 {
                break;
            }
            let avg = (bytes / rows).max(1);
            let excess = total - target;
            let delete_rows = (((excess + avg - 1) / avg).max(1) as usize).min(rows as usize);
            let removed = delete_oldest(&conn, table, delete_rows)?;
            match table {
                "logs" => stats.logs += removed,
                "traffic_samples" => stats.traffic += removed,
                _ => stats.latency += removed,
            }
        }
        Ok(stats)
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

/// 日志表内容占用估算（字节）：正文 + 级别 + 目标 + 每行固定开销。
const LOG_BYTES_SQL: &str =
    "SELECT COALESCE(SUM(LENGTH(message) + LENGTH(level) + LENGTH(target) + 48), 0) FROM logs";
const LOG_COUNT_SQL: &str = "SELECT COUNT(*) FROM logs";

/// 流量表内容占用估算（字节）：主键 + 两个整型增量 + 每行固定开销。
const TRAFFIC_BYTES_SQL: &str = "SELECT COUNT(*) * 32 FROM traffic_samples";
const TRAFFIC_COUNT_SQL: &str = "SELECT COUNT(*) FROM traffic_samples";

/// 测速表内容占用估算（字节）：节点名 + 目标 + 错误 + 每行固定开销。
const LATENCY_BYTES_SQL: &str = "SELECT COALESCE(SUM(LENGTH(node) + LENGTH(target) \
     + LENGTH(COALESCE(error, '')) + 64), 0) FROM latency_samples";
const LATENCY_COUNT_SQL: &str = "SELECT COUNT(*) FROM latency_samples";

/// 估算一张表的内容占用（字节）。
fn estimate_bytes(conn: &Connection, sql: &str) -> Result<i64> {
    conn.query_row(sql, [], |row| row.get(0))
        .map_err(|error| Error::storage(format!("estimate table size: {error}")))
}

/// 统计一张表的行数。
fn count_rows(conn: &Connection, sql: &str) -> Result<i64> {
    conn.query_row(sql, [], |row| row.get(0))
        .map_err(|error| Error::storage(format!("count table rows: {error}")))
}

/// 删除一张表里最旧的 `count` 行，返回删除条数。
fn delete_oldest(conn: &Connection, table: &str, count: usize) -> Result<usize> {
    let wrap = |error: rusqlite::Error| Error::storage(format!("delete oldest rows: {error}"));
    let removed = match table {
        "logs" => conn.execute(
            "DELETE FROM logs WHERE id IN (SELECT id FROM logs ORDER BY ts ASC, id ASC LIMIT ?1)",
            params![count as i64],
        ),
        "traffic_samples" => conn.execute(
            "DELETE FROM traffic_samples WHERE ts IN (SELECT ts FROM traffic_samples \
             ORDER BY ts ASC LIMIT ?1)",
            params![count as i64],
        ),
        "latency_samples" => conn.execute(
            "DELETE FROM latency_samples WHERE id IN (SELECT id FROM latency_samples \
             ORDER BY ts ASC, id ASC LIMIT ?1)",
            params![count as i64],
        ),
        other => {
            return Err(Error::storage(format!("unknown history table {other}")));
        }
    };
    removed.map_err(wrap)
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

/// 把配置里的日志保留分钟数换算为截止时间（Unix 毫秒）；`0` 表示不清理。
pub fn retention_minutes_ms(minutes: u32) -> Option<i64> {
    if minutes == 0 {
        None
    } else {
        Some(now_ms() - Duration::from_secs(u64::from(minutes) * 60).as_millis() as i64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Db {
        Db::open_in_memory().unwrap()
    }

    /// 直接写入原始流量采样行（绕过「只保留最近一轮」的写入策略），
    /// 用于构造旧版本累积的历史数据场景。
    fn insert_raw_traffic(db: &Db, ts_secs: i64, up: i64, down: i64) {
        let conn = db.lock().unwrap();
        conn.execute(
            "INSERT INTO traffic_samples(ts, up, down) VALUES (?1, ?2, ?3)",
            params![ts_secs, up, down],
        )
        .unwrap();
    }

    /// 直接写入原始测速采样行（绕过「只保留最近一轮」的写入策略）。
    fn insert_raw_latency(db: &Db, ts_ms: i64, node: &str, latency_ms: f64) {
        let conn = db.lock().unwrap();
        conn.execute(
            "INSERT INTO latency_samples(ts, node, target, latency_ms, ok, error)
             VALUES (?1, ?2, 'target:80', ?3, 1, NULL)",
            params![ts_ms, node, latency_ms],
        )
        .unwrap();
    }

    #[test]
    fn region_snapshot_keeps_only_the_latest_round() {
        let db = db();
        db.save_region_snapshot(1000, "{\"a\":{\"x\":1}}").unwrap();
        assert_eq!(
            db.load_region_snapshot().unwrap(),
            Some((1000, "{\"a\":{\"x\":1}}".to_string()))
        );
        // 新一轮整条覆盖：只保留最新一轮（一行记录）。
        db.save_region_snapshot(2000, "{\"b\":{\"x\":2}}").unwrap();
        assert_eq!(
            db.load_region_snapshot().unwrap(),
            Some((2000, "{\"b\":{\"x\":2}}".to_string()))
        );
        // 按时间清理：早于截止时间的记录被删除。
        assert_eq!(db.prune_region_snapshot(1500).unwrap(), 0);
        assert_eq!(db.prune_region_snapshot(2500).unwrap(), 1);
        assert!(db.load_region_snapshot().unwrap().is_none());
    }

    #[test]
    fn traffic_keeps_only_the_latest_sample() {
        let db = db();
        db.record_traffic(100, 10, 20).unwrap();
        // 同一秒内的多次增量会累加到同一行。
        db.record_traffic(100, 5, 0).unwrap();
        assert_eq!(
            db.query_traffic(0, 1000, 10).unwrap(),
            vec![TrafficSample { ts: 100, up: 15, down: 20 }]
        );
        // 新一轮采样会删掉上一轮的记录，只留最新一秒。
        db.record_traffic(102, 1, 2).unwrap();
        assert_eq!(
            db.query_traffic(0, 1000, 10).unwrap(),
            vec![TrafficSample { ts: 102, up: 1, down: 2 }]
        );
        assert_eq!(db.traffic_total(101).unwrap(), (1, 2));
        assert_eq!(db.query_traffic(0, 1000, 1).unwrap()[0].ts, 102);
        // 零增量不写库，已保留的采样不受影响。
        db.record_traffic(103, 0, 0).unwrap();
        assert_eq!(db.query_traffic(0, 1000, 10).unwrap().len(), 1);
    }

    #[test]
    fn latency_keeps_only_the_latest_result_per_node() {
        let db = db();
        db.record_latency(1000, "a", "t:80", Some(12.5), None).unwrap();
        db.record_latency(2000, "b", "t:80", None, Some("timeout")).unwrap();
        db.record_latency(3000, "a", "t:80", Some(20.0), None).unwrap();
        // 节点 a 的旧结果被替换，只剩最近一轮。
        let a = db.query_latency(Some("a"), 0, 10).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].ts, 3000);
        assert_eq!(a[0].latency_ms, Some(20.0));
        assert!(a[0].ok);
        assert!(a[0].error.is_none());
        // 每个节点各一条：节点 b 的结果仍在库里。
        let b = db.query_latency(None, 1500, 10).unwrap();
        assert_eq!(b.len(), 2);
        assert!(!b[0].ok);
        assert_eq!(b[0].error.as_deref(), Some("timeout"));
        assert_eq!(db.query_latency(Some("a"), 0, 1).unwrap()[0].ts, 3000);
    }

    #[test]
    fn latency_write_path_clears_legacy_rows_of_the_same_node() {
        let db = db();
        // 升级前累积的旧采样行。
        insert_raw_latency(&db, 100_000, "a", 9.0);
        insert_raw_latency(&db, 200_000, "a", 8.0);
        insert_raw_latency(&db, 300_000, "b", 7.0);
        db.record_latency(400_000, "a", "t:80", Some(1.0), None).unwrap();
        let a = db.query_latency(Some("a"), 0, 10).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].ts, 400_000);
        // 其它节点的旧数据不受影响。
        assert_eq!(db.query_latency(Some("b"), 0, 10).unwrap().len(), 1);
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
        // 旧版本累积的历史采样行（新版写入路径只保留最近一轮）。
        insert_raw_traffic(&db, 100, 1, 1);
        insert_raw_traffic(&db, 200, 1, 1);
        insert_raw_latency(&db, 100_000, "a", 1.0);
        insert_raw_latency(&db, 200_000, "a", 1.0);
        db.insert_logs(&[(100_000, "INFO", "t", "old"), (200_000, "INFO", "t", "new")])
            .unwrap();
        db.save_subscription("u", "body", 1).unwrap();
        let stats = db.prune(Some(150_000), Some(150_000)).unwrap();
        assert_eq!(stats.traffic, 1);
        assert_eq!(stats.latency, 1);
        assert_eq!(stats.logs, 1);
        assert_eq!(db.query_traffic(0, 1000, 10).unwrap().len(), 1);
        assert_eq!(db.query_logs(None, 0, 10).unwrap()[0].message, "new");
        assert!(db.load_subscription("u").unwrap().is_some());

        // 截止时间为 None 的表不做时间清理。
        let kept = db.prune(None, None).unwrap();
        assert_eq!(kept.traffic, 0);
        assert_eq!(kept.latency, 0);
        assert_eq!(kept.logs, 0);
        assert_eq!(db.query_logs(None, 0, 10).unwrap().len(), 1);

        let cleared = db.clear_history().unwrap();
        assert_eq!(cleared.traffic, 1);
        assert_eq!(cleared.latency, 1);
        assert_eq!(cleared.logs, 1);
        assert_eq!(db.query_traffic(0, 1000, 10).unwrap().len(), 0);
        assert!(db.load_subscription("u").unwrap().is_some());
        assert!(retention_ms(0).is_none());
        assert!(retention_ms(7).unwrap() < now_ms());
        assert!(retention_minutes_ms(0).is_none());
        assert!(retention_minutes_ms(10).unwrap() < now_ms());
    }

    #[test]
    fn prune_logs_removes_only_expired_records() {
        let db = db();
        db.insert_logs(&[
            (100_000, "INFO", "t", "old"),
            (200_000, "INFO", "t", "new"),
        ])
        .unwrap();
        assert_eq!(db.prune_logs(150_000).unwrap(), 1);
        let rows = db.query_logs(None, 0, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].message, "new");
        // 没有过期日志时不再删除。
        assert_eq!(db.prune_logs(150_000).unwrap(), 0);
        assert_eq!(db.query_logs(None, 0, 10).unwrap().len(), 1);
    }

    #[test]
    fn shrink_to_fit_reclaims_space_when_over_the_limit() {
        let db = db();
        for index in 0..200 {
            insert_raw_latency(&db, 100_000 + index * 100, "node-name", 1.0);
        }
        db.insert_logs(&[(100_000, "INFO", "t", "log line")]).unwrap();
        // 上限足够大时不回收。
        let idle = db.shrink_to_fit(64 * 1024 * 1024).unwrap();
        assert_eq!(idle.latency, 0);
        assert_eq!(db.query_latency(None, 0, 1000).unwrap().len(), 200);

        // 上限很小：回收最旧的记录，活跃数据回到目标水位。
        let shrunk = db.shrink_to_fit(1024).unwrap();
        assert!(shrunk.latency > 0, "超出上限时应回收最旧记录");
        let remaining = db.query_latency(None, 0, 1000).unwrap().len();
        assert!(remaining < 200, "回收后应少于原来的行数：{remaining}");
    }

    #[test]
    fn shrink_to_fit_is_a_noop_without_a_limit() {
        let db = db();
        db.record_traffic(100, 1, 1).unwrap();
        let stats = db.shrink_to_fit(0).unwrap();
        assert_eq!(stats.traffic, 0);
        assert_eq!(stats.latency, 0);
        assert_eq!(stats.logs, 0);
        assert_eq!(db.query_traffic(0, 1000, 10).unwrap().len(), 1);
    }
}
