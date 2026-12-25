//! WiFi 连接状态检测。
//!
//! 节点池（跳板）只在设备连接 WiFi 时才允许注册，因此需要一个跨平台的
//! 「当前是否连着 WiFi」判定：
//!
//! - Windows：调用 Native WiFi（WLAN API）枚举无线接口并读取接口状态；
//! - Linux / 路由器：扫描 `/sys/class/net/*/wireless` 判断是否存在无线接口，
//!   再结合 `operstate` 与 `/proc/net/wireless` 判断是否已关联；
//! - Android：系统接口受权限限制，读取不到 `/sys`，改由 Kotlin 侧通过
//!   `ConnectivityManager` 判定后通过 [`set_override`] 注入；
//! - 其他平台：返回 [`WifiState::Unknown`]，视为「不满足 WiFi 条件」。
//!
//! 判定失败一律返回保守值：无法确认时不注册跳板，避免把蜂窝网络出口
//! 误暴露给其他用户。

use std::sync::atomic::{AtomicU8, Ordering};

/// WiFi 连接状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiState {
    /// 已连接 WiFi
    Connected,
    /// 未连接 WiFi
    Disconnected,
    /// 无法判定
    Unknown,
}

impl WifiState {
    /// 稳定的字符串表示（用于 API 与界面展示）。
    pub fn as_str(self) -> &'static str {
        match self {
            WifiState::Connected => "connected",
            WifiState::Disconnected => "disconnected",
            WifiState::Unknown => "unknown",
        }
    }

    /// 是否满足「连接 WiFi」条件；无法判定时返回 `false`（保守策略）。
    pub fn is_connected(self) -> bool {
        matches!(self, WifiState::Connected)
    }
}

/// 外部覆盖值：0 = 未设置，1 = 已连接，2 = 未连接。
static OVERRIDE: AtomicU8 = AtomicU8::new(0);

/// 注入外部判定的 WiFi 状态；传入 `None` 表示交回平台探测。
///
/// Android 侧由 `ConnectivityManager` 提供权威结果；`None` 表示系统暂时
/// 给不出结论（例如未授予网络状态权限），此时仍按「不注册跳板」处理。
pub fn set_override(value: Option<bool>) {
    let code = match value {
        Some(true) => 1,
        Some(false) => 2,
        None => 0,
    };
    OVERRIDE.store(code, Ordering::Relaxed);
}

/// 当前覆盖值（`None` 表示未设置）。
pub fn override_value() -> Option<bool> {
    match OVERRIDE.load(Ordering::Relaxed) {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    }
}

/// 读取当前 WiFi 状态：优先使用覆盖值，否则按平台探测。
pub fn state() -> WifiState {
    match override_value() {
        Some(true) => WifiState::Connected,
        Some(false) => WifiState::Disconnected,
        None => platform::detect(),
    }
}

// ---------- Windows：Native WiFi (WLAN API) ----------

#[cfg(windows)]
mod platform {
    use super::WifiState;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WiFi::{
        wlan_interface_state_connected, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
        WlanOpenHandle,
    };

    /// WLAN 客户端版本（2 = Windows Vista 及以后）。
    const WLAN_CLIENT_VERSION: u32 = 2;

    /// 通过 WLAN API 判断是否有无线接口处于「已连接」状态。
    pub(super) fn detect() -> WifiState {
        unsafe { detect_impl() }
    }

    unsafe fn detect_impl() -> WifiState {
        let mut handle = HANDLE::default();
        let mut negotiated = 0u32;
        let open_result = WlanOpenHandle(WLAN_CLIENT_VERSION, None, &mut negotiated, &mut handle);
        if open_result != 0 {
            return WifiState::Unknown;
        }
        let mut list: *mut windows::Win32::NetworkManagement::WiFi::WLAN_INTERFACE_INFO_LIST =
            std::ptr::null_mut();
        let enum_result = WlanEnumInterfaces(handle, None, &mut list);
        // 句柄必须用 WlanCloseHandle 关闭，不能用 WlanFreeMemory 释放，
        // 否则会破坏进程堆。
        let _ = WlanCloseHandle(handle, None);
        if enum_result != 0 || list.is_null() {
            return WifiState::Unknown;
        }
        let mut result = WifiState::Disconnected;
        unsafe {
            let count = (*list).dwNumberOfItems as usize;
            let base = (*list).InterfaceInfo.as_ptr();
            for index in 0..count {
                let info = &*base.add(index);
                if info.isState == wlan_interface_state_connected {
                    result = WifiState::Connected;
                    break;
                }
            }
            WlanFreeMemory(list.cast());
        }
        result
    }
}

// ---------- Linux / 路由器：/sys 与 /proc ----------

#[cfg(unix)]
mod platform {
    use super::WifiState;
    use std::path::Path;

    /// 通过 `/sys/class/net` 判断是否存在已关联的无线接口。
    pub(super) fn detect() -> WifiState {
        let net_dir = Path::new("/sys/class/net");
        let Ok(entries) = std::fs::read_dir(net_dir) else {
            return WifiState::Unknown;
        };
        let mut saw_wireless = false;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "lo" {
                continue;
            }
            let interface_dir = net_dir.join(&name);
            if !interface_dir.join("wireless").is_dir() {
                continue;
            }
            saw_wireless = true;
            if is_linked(&interface_dir, &name) {
                return WifiState::Connected;
            }
        }
        if saw_wireless {
            WifiState::Disconnected
        } else {
            // 看不到无线接口：视为未连接 WiFi（有线网络环境）。
            WifiState::Disconnected
        }
    }

    /// 接口是否已关联到无线网络。
    fn is_linked(interface_dir: &Path, name: &str) -> bool {
        if let Some(state) = read_trimmed(&interface_dir.join("operstate")) {
            if state == "up" {
                return true;
            }
        }
        wireless_connected_time(name).is_some_and(|seconds| seconds > 0)
    }

    /// 从 `/proc/net/wireless` 读取指定接口的累计连接时间。
    fn wireless_connected_time(name: &str) -> Option<u64> {
        let content = std::fs::read_to_string("/proc/net/wireless").ok()?;
        for line in content.lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix(name) else {
                continue;
            };
            let rest = rest.trim_start_matches(':').trim();
            // 形如 "0000   00.00   00:00:00   0000"：最后一个字段是连接秒数。
            let field = rest.split_whitespace().last()?;
            return field.parse::<u64>().ok();
        }
        None
    }

    /// 读取文件并去掉首尾空白。
    fn read_trimmed(path: &Path) -> Option<String> {
        let text = std::fs::read_to_string(path).ok()?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }
}

// ---------- 其他平台 ----------

#[cfg(not(any(windows, unix)))]
mod platform {
    use super::WifiState;

    /// 未知平台无法判定，按「不满足 WiFi 条件」处理。
    pub(super) fn detect() -> WifiState {
        WifiState::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_takes_precedence_over_detection() {
        let original = override_value();
        set_override(Some(true));
        assert_eq!(override_value(), Some(true));
        assert_eq!(state(), WifiState::Connected);
        assert!(state().is_connected());

        set_override(Some(false));
        assert_eq!(override_value(), Some(false));
        assert_eq!(state(), WifiState::Disconnected);
        assert!(!state().is_connected());

        set_override(None);
        assert_eq!(override_value(), None);
        // 还原测试前的状态，避免影响其他用例。
        set_override(original);
    }

    #[test]
    fn state_strings_are_stable() {
        assert_eq!(WifiState::Connected.as_str(), "connected");
        assert_eq!(WifiState::Disconnected.as_str(), "disconnected");
        assert_eq!(WifiState::Unknown.as_str(), "unknown");
        assert!(!WifiState::Unknown.is_connected());
    }

    #[cfg(unix)]
    #[test]
    fn unix_detection_never_panics_on_missing_sysfs() {
        // /sys/class/net 在常规 Linux 上存在；即使不存在也应安全返回。
        let _ = platform::detect();
    }
}
