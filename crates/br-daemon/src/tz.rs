//! 本地时区探测。
//!
//! 守护进程启动时探测一次系统时区偏移，写进 `br_core::log`，
//! 于是**日志在所有界面上都按本地时区显示**：
//!
//! - 桌面端（Windows 桌面客户端）：守护进程与界面同机 → 偏移就是用户时区；
//! - 手机端（Android 应用进程内）：同上 → 设备时区；
//! - 平板端（Web 面板）：面板按**浏览器时区**换算纪元毫秒，远端也能看到本地时间。

/// 探测系统本地时区偏移（秒，相对 UTC，东为正）。
///
/// 探测失败时返回 0（按 UTC 显示）。
pub fn detect_local_offset_secs() -> i64 {
    #[cfg(unix)]
    {
        unix_offset_secs()
    }
    #[cfg(windows)]
    {
        windows_offset_secs()
    }
    #[cfg(not(any(unix, windows)))]
    {
        0
    }
}

/// Unix（Linux / Android / macOS）：用 `localtime_r` + `mktime`/`timegm` 的差值算偏移。
///
/// 不依赖 `tm_gmtoff`（musl 没有这个字段），glibc / musl 行为一致。
#[cfg(unix)]
fn unix_offset_secs() -> i64 {
    // SAFETY：指针与结构体都由 libc 约定；失败时返回 0（退化成 UTC）。
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        if now == -1 {
            return 0;
        }
        let mut local: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut local).is_null() {
            return 0;
        }
        let mut utc = local;
        let local_secs = libc::mktime(&mut local);
        let utc_secs = libc::timegm(&mut utc);
        if local_secs == -1 || utc_secs == -1 {
            return 0;
        }
        // `time_t` 在 32 位平台是 i32（Android armeabi-v7a），统一转成 i64 再相减。
        (local_secs as i64) - (utc_secs as i64)
    }
}

/// Windows：时区信息的 `Bias` 是「UTC = 本地 + Bias」（分钟）。
#[cfg(windows)]
fn windows_offset_secs() -> i64 {
    use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut info = TIME_ZONE_INFORMATION::default();
    // SAFETY：`info` 是合法的可写结构体。
    unsafe {
        let _ = GetTimeZoneInformation(&mut info);
    }
    -(info.Bias as i64) * 60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detected_offset_is_a_sane_number() {
        let offset = detect_local_offset_secs();
        // 地球上没有超过 UTC±14 小时的时区。
        assert!(offset.abs() <= 14 * 3600, "unexpected offset {offset}");
    }
}
