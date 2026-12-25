//! 流量统计。
//!
//! - 累计量：原子计数器，无锁、O(1)
//! - 速率：固定 60 个按秒取模的桶，不保存历史序列，内存恒定
//! - 不做"每连接一个常驻结构"之外的任何保留

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// 单个连接的实时字节计数（供连接列表与面板展示，无锁）。
#[derive(Debug, Default)]
pub struct ConnMetrics {
    up: AtomicU64,
    down: AtomicU64,
}

impl ConnMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_up(&self, bytes: u64) {
        self.up.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_down(&self, bytes: u64) {
        self.down.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
        )
    }
}

#[derive(Debug, Default)]
pub struct Counters {
    up: AtomicU64,
    down: AtomicU64,
    conns_total: AtomicU64,
    conns_active: AtomicI64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CountersSnapshot {
    pub up: u64,
    pub down: u64,
    pub conns_total: u64,
    pub conns_active: i64,
}

impl Counters {
    pub fn add_up(&self, bytes: u64) {
        self.up.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_down(&self, bytes: u64) {
        self.down.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn conn_opened(&self) {
        self.conns_total.fetch_add(1, Ordering::Relaxed);
        self.conns_active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn conn_closed(&self) {
        self.conns_active.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> CountersSnapshot {
        CountersSnapshot {
            up: self.up.load(Ordering::Relaxed),
            down: self.down.load(Ordering::Relaxed),
            conns_total: self.conns_total.load(Ordering::Relaxed),
            conns_active: self.conns_active.load(Ordering::Relaxed),
        }
    }
}

const WINDOW_SECS: usize = 60;

/// 单个槽位把「秒」与「该秒字节数」打包进一个 u64，用 CAS 更新。
///
/// 旧实现用两个独立的 Atomic 做重置，两个线程在秒边界同时更新时
/// 后重置的一方会把另一方刚累加的字节清零。打包后整段更新是原子的。
const BYTES_BITS: u32 = 33;
const BYTES_MASK: u64 = (1u64 << BYTES_BITS) - 1;
/// 秒数只保留 31 位（约 68 年回绕一次），只用于窗口内的相等/大小比较。
const SEC_MASK: u64 = 0x7fff_ffff;

struct Slot {
    packed: AtomicU64,
}

impl Slot {
    const fn new() -> Self {
        Self {
            packed: AtomicU64::new(0),
        }
    }

    fn sec(&self) -> u64 {
        self.packed.load(Ordering::Relaxed) >> BYTES_BITS
    }

    fn bytes(&self) -> u64 {
        self.packed.load(Ordering::Relaxed) & BYTES_MASK
    }
}

/// 按秒取模的环形速率表。
pub struct SpeedMeter {
    slots: [Slot; WINDOW_SECS],
}

impl Default for SpeedMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeedMeter {
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| Slot::new()),
        }
    }

    pub fn add(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let now = unix_secs() & SEC_MASK;
        let slot = &self.slots[(now % WINDOW_SECS as u64) as usize];
        let mut current = slot.packed.load(Ordering::Relaxed);
        loop {
            let sec = current >> BYTES_BITS;
            let next = if sec == now {
                let total = (current & BYTES_MASK).saturating_add(bytes).min(BYTES_MASK);
                (current & !BYTES_MASK) | total
            } else {
                (now << BYTES_BITS) | bytes.min(BYTES_MASK)
            };
            match slot.packed.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    /// 最近 `window_secs` 秒的平均速率（字节/秒）。窗口上限 60 秒。
    pub fn rate(&self, window_secs: u64) -> u64 {
        let window = window_secs.clamp(1, WINDOW_SECS as u64);
        let now = unix_secs() & SEC_MASK;
        let floor = now.saturating_sub(window - 1);
        let mut total = 0u64;
        for slot in &self.slots {
            let sec = slot.sec();
            if sec >= floor && sec <= now {
                total += slot.bytes();
            }
        }
        total / window
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrafficSnapshot {
    pub up: u64,
    pub down: u64,
    pub up_rate: u64,
    pub down_rate: u64,
    pub conns_total: u64,
    pub conns_active: i64,
}

pub struct Traffic {
    counters: Counters,
    up_speed: SpeedMeter,
    down_speed: SpeedMeter,
}

impl Default for Traffic {
    fn default() -> Self {
        Self::new()
    }
}

impl Traffic {
    pub fn new() -> Self {
        Self {
            counters: Counters::default(),
            up_speed: SpeedMeter::new(),
            down_speed: SpeedMeter::new(),
        }
    }

    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    pub fn record_up(&self, bytes: u64) {
        self.counters.add_up(bytes);
        self.up_speed.add(bytes);
    }

    pub fn record_down(&self, bytes: u64) {
        self.counters.add_down(bytes);
        self.down_speed.add(bytes);
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        let counters = self.counters.snapshot();
        TrafficSnapshot {
            up: counters.up,
            down: counters.down,
            up_rate: self.up_speed.rate(5),
            down_rate: self.down_speed.rate(5),
            conns_total: counters.conns_total,
            conns_active: counters.conns_active,
        }
    }
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate() {
        let counters = Counters::default();
        counters.add_up(10);
        counters.add_up(5);
        counters.add_down(7);
        counters.conn_opened();
        counters.conn_opened();
        counters.conn_closed();
        let snapshot = counters.snapshot();
        assert_eq!(snapshot.up, 15);
        assert_eq!(snapshot.down, 7);
        assert_eq!(snapshot.conns_total, 2);
        assert_eq!(snapshot.conns_active, 1);
    }

    #[test]
    fn speed_meter_reports_current_second() {
        let meter = SpeedMeter::new();
        meter.add(3000);
        assert_eq!(meter.rate(1), 3000);
        assert_eq!(meter.rate(5), 600);
    }

    #[test]
    fn speed_meter_ignores_zero_and_old_buckets() {
        let meter = SpeedMeter::new();
        meter.add(0);
        assert_eq!(meter.rate(5), 0);
        meter.add(1000);
        assert_eq!(meter.rate(60), 1000 / 60);
    }

    #[test]
    fn conn_metrics_track_both_directions() {
        let metrics = ConnMetrics::new();
        assert_eq!(metrics.snapshot(), (0, 0));
        metrics.add_up(12);
        metrics.add_down(34);
        metrics.add_up(1);
        assert_eq!(metrics.snapshot(), (13, 34));
    }

    #[test]
    fn speed_meter_saturates_huge_bursts() {
        let meter = SpeedMeter::new();
        meter.add(u64::MAX);
        assert_eq!(meter.rate(1), BYTES_MASK);
        meter.add(1024);
        assert_eq!(meter.rate(1), BYTES_MASK);
    }

    #[test]
    fn traffic_snapshot_is_consistent() {
        let traffic = Traffic::new();
        traffic.record_up(128);
        traffic.record_down(64);
        let snapshot = traffic.snapshot();
        assert_eq!(snapshot.up, 128);
        assert_eq!(snapshot.down, 64);
        assert!(snapshot.up_rate > 0);
        assert_eq!(snapshot.conns_active, 0);
    }
}
