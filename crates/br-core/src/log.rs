//! 环形缓冲日志。
//!
//! 条数与字节数双上限，外加**时间窗**（默认只留最近一分钟），满了丢最旧记录；
//! 不落盘、不无限增长。
//! 这是"用得越久越卡"最常见的来源之一，所以这里把上限做死在结构里。
//!
//! 内存与落库是**两套过滤**：
//! - 环形缓冲（内存）按 `BR_LOG_LEVEL` 收，DEBUG 也能进，只留最近一分钟；
//! - 数据库（闪存）只收 INFO 及以上，明细日志永远不落盘 —— 路由器上每秒
//!   上千条逐连接日志落库会把几十 MB 的闪存写满，挤掉系统日志、触发看门狗重启。

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl Level {
    pub const fn as_str(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }

    pub fn parse(text: &str) -> Option<Level> {
        match text.trim().to_ascii_lowercase().as_str() {
            "error" => Some(Level::Error),
            "warn" | "warning" => Some(Level::Warn),
            "info" => Some(Level::Info),
            "debug" => Some(Level::Debug),
            "trace" => Some(Level::Trace),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Record {
    /// 单调递增序号，用于增量拉取
    pub seq: u64,
    /// Unix 毫秒时间戳
    pub time_ms: u64,
    pub level: Level,
    pub target: &'static str,
    pub message: String,
}

struct Inner {
    records: VecDeque<Record>,
    bytes: usize,
    next_seq: u64,
}

pub struct RingLog {
    capacity: usize,
    max_bytes: usize,
    retention_ms: AtomicU64,
    min_level: AtomicUsize,
    inner: Mutex<Inner>,
}

impl RingLog {
    pub fn new(capacity: usize, max_bytes: usize, min_level: Level, retention_ms: u64) -> Self {
        let capacity = capacity.max(1);
        let max_bytes = max_bytes.max(1024);
        Self {
            capacity,
            max_bytes,
            retention_ms: AtomicU64::new(retention_ms),
            min_level: AtomicUsize::new(min_level as usize),
            inner: Mutex::new(Inner {
                records: VecDeque::with_capacity(capacity.min(4096)),
                bytes: 0,
                next_seq: 1,
            }),
        }
    }

    pub fn set_min_level(&self, level: Level) {
        self.min_level.store(level as usize, Ordering::Relaxed);
    }

    pub fn min_level(&self) -> Level {
        match self.min_level.load(Ordering::Relaxed) {
            0 => Level::Error,
            1 => Level::Warn,
            2 => Level::Info,
            3 => Level::Debug,
            _ => Level::Trace,
        }
    }

    /// 保留时长（毫秒）：比这更早的记录会被丢弃。
    pub fn retention_ms(&self) -> u64 {
        self.retention_ms.load(Ordering::Relaxed)
    }

    /// 调整保留时长（毫秒）。
    pub fn set_retention_ms(&self, millis: u64) {
        self.retention_ms.store(millis, Ordering::Relaxed);
    }

    pub fn push(&self, level: Level, target: &'static str, message: String) {
        if level > self.min_level() {
            return;
        }
        let now_ms = unix_millis();
        let cutoff = now_ms.saturating_sub(self.retention_ms());
        let mut guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        // 先按时间窗淘汰过期记录：环形缓冲只保留最近一段时间。
        loop {
            let expired = match guard.records.front() {
                Some(old) => old.time_ms < cutoff,
                None => false,
            };
            if !expired {
                break;
            }
            if let Some(old) = guard.records.pop_front() {
                guard.bytes = guard.bytes.saturating_sub(old.message.len());
            }
        }
        let seq = guard.next_seq;
        guard.next_seq += 1;
        guard.bytes += message.len();
        guard.records.push_back(Record {
            seq,
            time_ms: now_ms,
            level,
            target,
            message,
        });
        while guard.records.len() > self.capacity || guard.bytes > self.max_bytes {
            match guard.records.pop_front() {
                Some(old) => guard.bytes = guard.bytes.saturating_sub(old.message.len()),
                None => break,
            }
        }
    }

    /// 返回序号大于 `since_seq` 的记录，最多 `limit` 条，按序号升序。
    /// 记录过多时保留最新的 `limit` 条；超出保留期的记录不再返回。
    pub fn snapshot(&self, since_seq: u64, limit: usize) -> Vec<Record> {
        let guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if limit == 0 {
            return Vec::new();
        }
        let cutoff = unix_millis().saturating_sub(self.retention_ms());
        // 序号单调递增：从尾部往前取满 limit 条即可，避免把整个环都克隆一遍。
        let mut out: Vec<Record> = Vec::with_capacity(limit.min(guard.records.len()));
        for record in guard.records.iter().rev() {
            if record.seq <= since_seq || out.len() >= limit {
                break;
            }
            if record.time_ms < cutoff {
                // 超出保留期：跳过（时钟回拨时更早的记录仍可能有效）。
                continue;
            }
            out.push(record.clone());
        }
        out.reverse();
        out
    }

    pub fn len(&self) -> usize {
        match self.inner.lock() {
            Ok(guard) => guard.records.len(),
            Err(poisoned) => poisoned.into_inner().records.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        let mut guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.records.clear();
        guard.bytes = 0;
    }
}

pub struct LogConfig {
    pub capacity: usize,
    pub max_bytes: usize,
    /// 环形缓冲的保留时长（毫秒）：超过这个时间的记录会被丢弃。
    pub retention_ms: u64,
    pub min_level: Level,
    pub to_stderr: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            capacity: 2000,
            max_bytes: 2 * 1024 * 1024,
            retention_ms: DEFAULT_RING_RETENTION_MS,
            min_level: Level::Info,
            to_stderr: false,
        }
    }
}

pub struct Hub {
    ring: RingLog,
    to_stderr: AtomicBool,
    capture: AtomicBool,
    pending: Mutex<VecDeque<CapturedLog>>,
}

/// 待落库的日志记录（由后台任务批量写入数据库）。
#[derive(Debug, Clone)]
pub struct CapturedLog {
    pub time_ms: i64,
    pub level: Level,
    pub target: String,
    pub message: String,
}

/// 待落库缓冲上限：数据库长时间不可用时丢弃最旧记录，避免内存无限增长。
const MAX_PENDING_LOGS: usize = 20_000;

/// 环形缓冲默认保留时长（毫秒）：实时日志面板只留最近一分钟。
pub const DEFAULT_RING_RETENTION_MS: u64 = 60_000;

/// 落库的最高日志级别：DEBUG / TRACE 只进内存环形缓冲，**永不写数据库**。
///
/// 逐连接、逐 DNS 查询这类明细日志量极大（路由器上每秒上千条），
/// 落库会把几十 MB 的闪存写满，挤掉系统日志、进而触发看门狗重启。
pub const DB_CAPTURE_MAX_LEVEL: Level = Level::Info;

static HUB: OnceLock<Arc<Hub>> = OnceLock::new();

/// 初始化全局日志。重复调用返回已存在的实例，不会重建。
pub fn init(config: LogConfig) -> Arc<Hub> {
    HUB.get_or_init(|| {
        Arc::new(Hub {
            ring: RingLog::new(
                config.capacity,
                config.max_bytes,
                config.min_level,
                config.retention_ms,
            ),
            to_stderr: AtomicBool::new(config.to_stderr),
            capture: AtomicBool::new(false),
            pending: Mutex::new(VecDeque::new()),
        })
    })
    .clone()
}

/// 获取全局日志；未初始化时返回 `None`。
pub fn hub() -> Option<&'static Arc<Hub>> {
    HUB.get()
}

impl Hub {
    pub fn ring(&self) -> &RingLog {
        &self.ring
    }

    pub fn set_stderr(&self, enabled: bool) {
        self.to_stderr.store(enabled, Ordering::Relaxed);
    }

    /// 开启/关闭日志落库捕获。
    pub fn set_capture(&self, enabled: bool) {
        self.capture.store(enabled, Ordering::Relaxed);
        if !enabled {
            let mut pending = match self.pending.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            pending.clear();
        }
    }

    /// 取出最多 `max` 条待落库记录（按时间先后）。
    pub fn drain_captured(&self, max: usize) -> Vec<CapturedLog> {
        let mut pending = match self.pending.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let take = pending.len().min(max);
        pending.drain(..take).collect()
    }

    /// 当前待落库条数。
    pub fn pending_captured(&self) -> usize {
        let pending = match self.pending.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        pending.len()
    }

    fn capture_record(&self, level: Level, target: &'static str, message: &str) {
        if level > DB_CAPTURE_MAX_LEVEL {
            // 明细日志不落库：只留在内存环形缓冲里。
            return;
        }
        if !self.capture.load(Ordering::Relaxed) {
            return;
        }
        let mut pending = match self.pending.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if pending.len() >= MAX_PENDING_LOGS {
            pending.pop_front();
        }
        pending.push_back(CapturedLog {
            time_ms: unix_millis() as i64,
            level,
            target: target.to_string(),
            message: message.to_string(),
        });
    }
}

/// 写入一条日志；全局日志未初始化时静默丢弃。
///
/// 内存与落库各用一套过滤：
/// - 环形缓冲按 `min_level` 收（`BR_LOG_LEVEL=debug` 时 DEBUG 也进内存，只留最近一分钟）；
/// - 数据库只收 INFO 及以上，明细日志永远不落盘。
pub fn emit(level: Level, target: &'static str, args: fmt::Arguments<'_>) {
    let Some(hub) = HUB.get() else {
        return;
    };
    let keep_in_ring = level <= hub.ring.min_level();
    let keep_in_db = level <= DB_CAPTURE_MAX_LEVEL;
    if !keep_in_ring && !keep_in_db {
        // 两边都不收：连格式化都省掉。
        return;
    }
    let message = fmt::format(args);
    if keep_in_ring && hub.to_stderr.load(Ordering::Relaxed) {
        eprintln!(
            "{} {:<5} {} {}",
            format_time_local(unix_millis()),
            level.as_str(),
            target,
            message
        );
    }
    if keep_in_db {
        hub.capture_record(level, target, &message);
    }
    if keep_in_ring {
        hub.ring.push(level, target, message);
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 把 Unix 毫秒格式化为 `YYYY-MM-DD HH:MM:SS.mmm`（UTC）。
pub fn format_time(time_ms: u64) -> String {
    format_time_signed(time_ms as i64)
}

/// 把 Unix 毫秒（有符号）格式化为 `YYYY-MM-DD HH:MM:SS.mmm`（UTC）。
///
/// 负数（1970 之前）也能正确显示：时区偏移可能把时间戳推到纪元之前。
fn format_time_signed(time_ms: i64) -> String {
    let secs = time_ms.div_euclid(1000);
    let millis = time_ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        year,
        month,
        day,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        millis
    )
}

/// 本地时区偏移（秒，相对 UTC，东为正）。
///
/// 由宿主（守护进程）启动时探测一次写入；未设置时按 UTC 处理。
static LOCAL_OFFSET_SECS: AtomicI64 = AtomicI64::new(0);

/// 偏移是否已被显式设置过（宿主给出权威值时不再被自动探测覆盖）。
static LOCAL_OFFSET_SET: AtomicBool = AtomicBool::new(false);

/// 设置本地时区偏移（秒，东为正）。
pub fn set_local_offset(secs: i64) {
    LOCAL_OFFSET_SECS.store(secs, Ordering::Relaxed);
    LOCAL_OFFSET_SET.store(true, Ordering::Relaxed);
}

/// 仅在**没有显式设置过**时写入本地时区偏移（秒，东为正）。
///
/// 宿主（Android）已经给出权威偏移时，自动探测的结果不应覆盖它。
pub fn set_local_offset_if_unset(secs: i64) {
    if !LOCAL_OFFSET_SET.load(Ordering::Relaxed) {
        LOCAL_OFFSET_SECS.store(secs, Ordering::Relaxed);
    }
}

/// 当前生效的本地时区偏移（秒，东为正）。
pub fn local_offset_secs() -> i64 {
    LOCAL_OFFSET_SECS.load(Ordering::Relaxed)
}

/// 把 Unix 毫秒格式化为本地时区的 `YYYY-MM-DD HH:MM:SS.mmm`。
///
/// 日志在界面上一律按**本地时区**显示（桌面端 / 手机端 / 平板端一致）。
pub fn format_time_local(time_ms: u64) -> String {
    let offset_ms = local_offset_secs() * 1000;
    format_time_signed(time_ms as i64 + offset_ms)
}

/// Howard Hinnant 的 days -> 年月日 算法（格里高利历）。
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[macro_export]
macro_rules! log_at {
    ($level:expr, $($arg:tt)*) => {
        $crate::log::emit($level, module_path!(), format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => { $crate::log_at!($crate::log::Level::Error, $($arg)*) };
}

#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => { $crate::log_at!($crate::log::Level::Warn, $($arg)*) };
}

#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => { $crate::log_at!($crate::log::Level::Info, $($arg)*) };
}

#[macro_export]
macro_rules! debug {
    ($($arg:tt)*) => { $crate::log_at!($crate::log::Level::Debug, $($arg)*) };
}

#[macro_export]
macro_rules! trace {
    ($($arg:tt)*) => { $crate::log_at!($crate::log::Level::Trace, $($arg)*) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn ring_evicts_by_count() {
        let log = RingLog::new(3, 1024 * 1024, Level::Trace, 60_000);
        for index in 0..5 {
            log.push(Level::Info, "test", format!("message {index}"));
        }
        let records = log.snapshot(0, 100);
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].message, "message 2");
        assert_eq!(records[2].message, "message 4");
        assert!(records[0].seq < records[1].seq && records[1].seq < records[2].seq);
    }

    #[test]
    fn ring_evicts_by_bytes() {
        let log = RingLog::new(1000, 2048, Level::Trace, 60_000);
        for index in 0..100 {
            log.push(Level::Info, "test", "x".repeat(200) + &index.to_string());
        }
        assert!(log.len() < 1000);
        let total: usize = log.snapshot(0, 1000).iter().map(|r| r.message.len()).sum();
        assert!(total <= 2048);
    }

    #[test]
    fn level_filter_applies() {
        let log = RingLog::new(10, 1024 * 1024, Level::Warn, 60_000);
        log.push(Level::Info, "test", "dropped".to_string());
        log.push(Level::Error, "test", "kept".to_string());
        let records = log.snapshot(0, 10);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].message, "kept");
    }

    #[test]
    fn ring_evicts_by_time_window() {
        let log = RingLog::new(100, 1024 * 1024, Level::Trace, 60_000);
        log.push(Level::Info, "test", "old".to_string());
        std::thread::sleep(Duration::from_millis(5));
        // 保留时长收到 0：写入下一条时，上一条已经过期。
        log.set_retention_ms(0);
        log.push(Level::Info, "test", "new".to_string());
        let records = log.snapshot(0, 10);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].message, "new");
    }

    #[test]
    fn snapshot_drops_expired_records() {
        let log = RingLog::new(100, 1024 * 1024, Level::Trace, 60_000);
        log.push(Level::Info, "test", "old".to_string());
        std::thread::sleep(Duration::from_millis(5));
        log.set_retention_ms(0);
        assert!(log.snapshot(0, 10).is_empty());
    }

    #[test]
    fn debug_records_never_reach_the_database() {
        // 落库只收 INFO 及以上：逐连接明细日志永远不写闪存。
        let hub = Hub {
            ring: RingLog::new(10, 1024 * 1024, Level::Debug, 60_000),
            to_stderr: AtomicBool::new(false),
            capture: AtomicBool::new(true),
            pending: Mutex::new(VecDeque::new()),
        };
        hub.capture_record(Level::Debug, "test", "detail");
        hub.capture_record(Level::Trace, "test", "trace");
        hub.capture_record(Level::Info, "test", "important");
        let captured = hub.drain_captured(10);
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].message, "important");
    }

    #[test]
    fn emit_keeps_debug_out_of_the_database() {
        let hub = init(LogConfig {
            min_level: Level::Debug,
            ..LogConfig::default()
        });
        hub.set_capture(true);
        emit(Level::Debug, "test", format_args!("detail"));
        emit(Level::Info, "test", format_args!("important"));
        let captured = hub.drain_captured(100);
        assert!(
            captured.iter().all(|record| record.level <= Level::Info),
            "落库队列里不应出现 DEBUG 记录"
        );
        assert!(captured.iter().any(|record| record.message == "important"));
    }

    #[test]
    fn snapshot_respects_since_and_limit() {
        let log = RingLog::new(100, 1024 * 1024, Level::Trace, 60_000);
        for index in 0..10 {
            log.push(Level::Info, "test", format!("m{index}"));
        }
        let first = log.snapshot(0, 4);
        assert_eq!(first.len(), 4);
        assert_eq!(first[3].message, "m9");
        let since = log.snapshot(first[3].seq, 100);
        assert!(since.is_empty());
        let middle = log.snapshot(3, 100);
        assert_eq!(middle[0].message, "m3");
    }

    #[test]
    fn time_format_is_stable() {
        assert_eq!(format_time(0), "1970-01-01 00:00:00.000");
        assert_eq!(format_time(1_700_000_000_123), "2023-11-14 22:13:20.123");
    }

    #[test]
    fn local_time_applies_the_configured_offset() {
        // 偏移是进程级全局，测试期间独占（用完恢复，避免影响并行用例）。
        let previous = local_offset_secs();
        set_local_offset(8 * 3600);
        assert_eq!(format_time_local(0), "1970-01-01 08:00:00.000");
        set_local_offset(-5 * 3600);
        assert_eq!(format_time_local(0), "1969-12-31 19:00:00.000");
        set_local_offset(previous);
        assert_eq!(format_time_local(0), format_time(0));
    }
}
