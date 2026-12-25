//! 双向字节转发：带半关闭、空闲超时与流量统计。
//!
//! 两个方向各自独立读取：一侧读到 EOF 后只关闭对端的写方向（半关闭），
//! 另一方向继续传输直到对端也关闭。空闲判定基于"双向最近一次活动"，
//! 避免单方向长时间下载被误判为空闲。
//!
//! 性能要点：
//! - 空闲计时用单个 `Sleep` 复用，不再每次 read 都创建/销毁一个 timer。
//! - 活动时间用 `Instant`（单调时钟）而不是 `SystemTime`。
//! - 每读到一块数据就实时累加统计，长连接也能在面板上看到即时速率。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::stats::{ConnMetrics, Traffic};

const BUFFER_SIZE: usize = 16 * 1024;

/// 单次转发的统计结果。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayStats {
    /// 客户端 → 上游（上行）
    pub up: u64,
    /// 上游 → 客户端（下行）
    pub down: u64,
}

#[derive(Debug, Clone, Copy)]
enum Direction {
    Up,
    Down,
}

impl Direction {
    fn label(self) -> &'static str {
        match self {
            Direction::Up => "client->upstream",
            Direction::Down => "upstream->client",
        }
    }
}

/// 把 `client` 与 `upstream` 双向对接，直到双方都关闭或空闲超时。
pub async fn relay<C, U>(
    client: C,
    upstream: U,
    traffic: Option<&Traffic>,
    metrics: Option<&ConnMetrics>,
    idle_timeout: Duration,
) -> RelayStats
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let base = Instant::now();
    // 存的是相对 `base` 的毫秒数，0 表示尚未有数据。
    let activity = Arc::new(AtomicU64::new(0));

    let up_future = pump(
        client_read,
        upstream_write,
        activity.clone(),
        base,
        idle_timeout,
        traffic,
        metrics,
        Direction::Up,
    );
    let down_future = pump(
        upstream_read,
        client_write,
        activity,
        base,
        idle_timeout,
        traffic,
        metrics,
        Direction::Down,
    );
    let (up, down) = tokio::join!(up_future, down_future);
    RelayStats { up, down }
}

#[allow(clippy::too_many_arguments)]
async fn pump<R, W>(
    mut reader: R,
    mut writer: W,
    activity: Arc<AtomicU64>,
    base: Instant,
    idle_timeout: Duration,
    traffic: Option<&Traffic>,
    metrics: Option<&ConnMetrics>,
    direction: Direction,
) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; BUFFER_SIZE];
    let mut total = 0u64;
    let idle_ms = idle_timeout.as_millis().max(1) as u64;
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);
    loop {
        let read = tokio::select! {
            biased;
            result = reader.read(&mut buffer) => match result {
                Ok(0) => {
                    // 对端正常关闭本方向：半关闭写端
                    if let Err(error) = writer.shutdown().await {
                        if !is_benign_io(&error) {
                            crate::debug!("relay {}: shutdown failed: {error}", direction.label());
                        }
                    }
                    return total;
                }
                Ok(read) => read,
                Err(error) => {
                    if !is_benign_io(&error) {
                        crate::debug!("relay {}: read failed: {error}", direction.label());
                    }
                    let _ = writer.shutdown().await;
                    return total;
                }
            },
            _ = &mut sleep => {
                // 只有双向都超过空闲阈值才真正结束
                let last = activity.load(Ordering::Relaxed);
                let now = base.elapsed().as_millis() as u64;
                let idle = now.saturating_sub(last);
                if idle >= idle_ms {
                    crate::debug!("relay {}: idle timeout, closing", direction.label());
                    let _ = writer.shutdown().await;
                    return total;
                }
                let remaining = idle_ms.saturating_sub(idle).max(1);
                sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + Duration::from_millis(remaining));
                continue;
            }
        };
        activity.store(base.elapsed().as_millis() as u64, Ordering::Relaxed);
        let bytes = read as u64;
        if let Some(traffic) = traffic {
            match direction {
                Direction::Up => traffic.record_up(bytes),
                Direction::Down => traffic.record_down(bytes),
            }
        }
        if let Some(metrics) = metrics {
            match direction {
                Direction::Up => metrics.add_up(bytes),
                Direction::Down => metrics.add_down(bytes),
            }
        }
        if let Err(error) = writer.write_all(&buffer[..read]).await {
            if !is_benign_io(&error) {
                crate::debug!("relay {}: write failed: {error}", direction.label());
            }
            return total;
        }
        total += bytes;
    }
}

fn is_benign_io(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn relay_moves_bytes_both_ways_and_counts_them() {
        let (client_side, mut client_peer) = duplex(4096);
        let (mut upstream_peer, upstream_side) = duplex(4096);
        let traffic = Traffic::new();
        let metrics = ConnMetrics::new();
        let relay_task = tokio::spawn({
            let traffic = std::sync::Arc::new(traffic);
            let traffic_clone = traffic.clone();
            async move {
                let stats = relay(
                    client_side,
                    upstream_side,
                    Some(&traffic_clone),
                    Some(&metrics),
                    Duration::from_secs(5),
                )
                .await;
                (stats, traffic.snapshot(), metrics.snapshot())
            }
        });

        client_peer.write_all(b"request").await.unwrap();
        let mut buf = [0u8; 7];
        upstream_peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"request");
        upstream_peer.write_all(b"response!").await.unwrap();
        let mut back = [0u8; 9];
        client_peer.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"response!");

        // 关闭两端写方向，relay 应结束
        drop(client_peer);
        drop(upstream_peer);
        let (stats, snapshot, live) = relay_task.await.unwrap();
        assert_eq!(stats.up, 7);
        assert_eq!(stats.down, 9);
        assert_eq!(snapshot.up, 7);
        assert_eq!(snapshot.down, 9);
        assert_eq!(live, (7, 9));
    }

    #[tokio::test]
    async fn relay_half_close_keeps_other_direction_open() {
        let (client_side, mut client_peer) = duplex(4096);
        let (mut upstream_peer, upstream_side) = duplex(4096);
        let relay_task = tokio::spawn(async move {
            relay(client_side, upstream_side, None, None, Duration::from_secs(5)).await
        });

        client_peer.write_all(b"ping").await.unwrap();
        client_peer.shutdown().await.unwrap();
        let mut buf = [0u8; 4];
        upstream_peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        // 上游读到 EOF（半关闭）
        let mut tail = Vec::new();
        upstream_peer.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());
        // 上游仍可回写数据
        upstream_peer.write_all(b"pong").await.unwrap();
        let mut back = [0u8; 4];
        client_peer.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"pong");
        drop(upstream_peer);
        let stats = relay_task.await.unwrap();
        assert_eq!(stats.up, 4);
        assert_eq!(stats.down, 4);
    }

    #[tokio::test]
    async fn relay_closes_idle_connections() {
        let (client_side, _client_peer) = duplex(4096);
        let (_upstream_peer, upstream_side) = duplex(4096);
        let stats = relay(
            client_side,
            upstream_side,
            None,
            None,
            Duration::from_millis(80),
        )
        .await;
        assert_eq!(stats, RelayStats::default());
    }

    #[tokio::test]
    async fn relay_keeps_active_stream_alive_past_idle_timeout() {
        let (client_side, mut client_peer) = duplex(4096);
        let (mut upstream_peer, upstream_side) = duplex(4096);
        let relay_task = tokio::spawn(async move {
            relay(client_side, upstream_side, None, None, Duration::from_millis(120)).await
        });
        // 以小于空闲阈值的间隔持续发送，总时长超过阈值仍应保持连接
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            client_peer.write_all(b"x").await.unwrap();
            let mut byte = [0u8; 1];
            upstream_peer.read_exact(&mut byte).await.unwrap();
        }
        drop(client_peer);
        drop(upstream_peer);
        let stats = relay_task.await.unwrap();
        assert_eq!(stats.up, 5);
    }
}
