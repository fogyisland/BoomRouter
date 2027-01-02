//! BOOMRouter Android JNI 库。
//!
//! Kotlin 侧的 `VpnService` 建立 TUN 接口后，把文件描述符与配置文件路径
//! 传给 [`Java_com_boomingrouter_app_BoomingCore_nativeStart`]，本库在进程内
//! 启动完整的守护进程（SOCKS5/HTTP 入站、控制接口、TUN 透明代理）。
//! 退出通过 `oneshot` 通道通知守护进程优雅停止。
#![allow(non_snake_case)]

use std::ffi::{c_char, c_void, CStr, CString};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use br_daemon::tun::device::{TunCancel, TunDevice};

/// JNI 原生接口表：`JNIEnv*` 指向「函数表指针」。
///
/// C 里的布局是 `const JNINativeInterface_ **env`，
/// `*env` 是函数表（函数指针数组），`(*env)[index]` 是具体函数指针。
type JniEnv = *const *const *const c_void;

/// `JNINativeInterface_` 中的函数下标（JNI 规范固定值）。
const JNI_NEW_STRING_UTF: usize = 167;
const JNI_GET_STRING_UTF_CHARS: usize = 169;
const JNI_RELEASE_STRING_UTF_CHARS: usize = 170;
/// `NewByteArray`：创建 `byte[]`。
const JNI_NEW_BYTE_ARRAY: usize = 176;
/// `SetByteArrayRegion`：把内存里的字节写进 `byte[]`。
const JNI_SET_BYTE_ARRAY_REGION: usize = 208;

/// 一次运行中的守护进程。
struct Running {
    runtime: tokio::runtime::Runtime,
    /// 运行时句柄：用于在守护进程运行期挂载 TUN（Android：VpnService 后建立隧道）。
    handle: tokio::runtime::Handle,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    active: Arc<AtomicBool>,
    error: Arc<Mutex<Option<String>>>,
}

/// 进程内全局状态。
struct MobileState {
    running: Option<Running>,
    last_error: String,
}

fn lock_state() -> MutexGuard<'static, MobileState> {
    static STATE: std::sync::OnceLock<Mutex<MobileState>> = std::sync::OnceLock::new();
    STATE
        .get_or_init(|| {
            Mutex::new(MobileState {
                running: None,
                last_error: String::new(),
            })
        })
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 停止当前运行的守护进程（若存在），并回收后台线程。
fn stop_locked(state: &mut MobileState) {
    let Some(running) = state.running.take() else {
        return;
    };
    // 先摘掉 TUN：否则 dup 出来的描述符还开着，VPN 接口不会消失。
    detach_tun();
    let Running {
        runtime,
        handle: _,
        shutdown,
        active,
        error,
    } = running;
    if let Some(sender) = shutdown {
        let _ = sender.send(());
    }
    runtime.shutdown_timeout(Duration::from_secs(3));
    active.store(false, Ordering::SeqCst);
    let message = error
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(message) = message {
        state.last_error = message;
    }
}

/// 打开宿主传入的 TUN 文件描述符。
#[cfg(unix)]
fn open_device(fd: i32, cancel: TunCancel) -> Result<Box<dyn TunDevice>, String> {
    if fd < 0 {
        return Err(format!("invalid tun file descriptor: {fd}"));
    }
    br_daemon::tun::device::from_raw_fd(fd, "android vpn", cancel)
        .map_err(|error| error.to_string())
}

/// 非 Unix 目标没有 TUN 文件描述符。
#[cfg(not(unix))]
fn open_device(_fd: i32, _cancel: TunCancel) -> Result<Box<dyn TunDevice>, String> {
    Err("the Android JNI bridge is only supported on Unix targets".to_string())
}

/// 启动守护进程；已有实例时先停止旧实例。
///
/// **不带 TUN**：控制接口与配置立即可用（界面不必等 VPN 授权），
/// 隧道由 [`attach_tun`] 在运行期挂载。
fn start(config_path: String) -> Result<(), String> {
    let mut state = lock_state();
    stop_locked(&mut state);
    state.last_error.clear();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("br-android")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let message = format!("failed to create the tokio runtime: {error}");
            state.last_error = message.clone();
            return Err(message);
        }
    };

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let active = Arc::new(AtomicBool::new(true));
    let error_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let task_active = active.clone();
    let task_error = error_slot.clone();
    runtime.spawn(async move {
        let path = PathBuf::from(config_path);
        if let Err(error) = br_daemon::run_embedded_without_tun(path, shutdown_rx).await {
            let message = error.to_string();
            eprintln!("br-android: daemon stopped with error: {message}");
            if let Ok(mut guard) = task_error.lock() {
                *guard = Some(message);
            }
        }
        task_active.store(false, Ordering::SeqCst);
    });

    state.running = Some(Running {
        handle: runtime.handle().clone(),
        runtime,
        shutdown: Some(shutdown_tx),
        active,
        error: error_slot,
    });
    Ok(())
}

/// 幂等启动：内核已经在跑就直接返回，不重复启动。
///
/// 重复启动会把旧实例停掉再拉起一个，日志里就会出现两遍启动记录，
/// 运行中的隧道也会被打断。界面上的「重启内核」仍走 nativeStart（那是刻意的重启）。
fn ensure_started(config_path: String) -> Result<(), String> {
    {
        let state = lock_state();
        if let Some(running) = state.running.as_ref() {
            if running.active.load(Ordering::SeqCst) {
                return Ok(());
            }
        }
    }
    start(config_path)
}

/// 当前挂载的 TUN 取消令牌（断开时用）。
///
/// Rust 侧会 `dup` 一份 fd（`from_raw_fd`），所以**只关 Java 侧的 ParcelFileDescriptor
/// 不会摘掉 VPN 接口**——必须让读线程退出，它持有的 dup 描述符才会关闭。
/// TUN 的 fd 是字符设备，`shutdown()` 无效（ENOTSOCK），只能用取消标志。
static TUN_CANCEL: Mutex<Option<TunCancel>> = Mutex::new(None);

/// 断开 TUN：让设备读线程退出，它随即关闭 dup 出来的描述符，内核摘掉 VPN 接口。
///
/// 守护进程的控制接口、配置与日志等其余功能不受影响。
fn detach_tun() {
    let token = {
        let mut guard = match TUN_CANCEL.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.take()
    };
    if let Some(token) = token {
        token.cancel();
    }
}

/// 给运行中的守护进程挂载 TUN 设备（Android：VpnService 建立接口后调用）。
///
/// 挂载后设备线程持续收发 IP 包；宿主断开时调用 [`detach_tun`]（或关闭 fd）后 TUN 服务自动退出。
fn attach_tun(tun_fd: i32) -> Result<(), String> {
    // 先断开旧的（重复挂载时避免两个读线程抢同一个接口）。
    detach_tun();
    let cancel = TunCancel::new();
    let device = open_device(tun_fd, cancel.clone())?;
    {
        let mut guard = match TUN_CANCEL.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some(cancel);
    }
    let handle = {
        let state = lock_state();
        match state.running.as_ref() {
            Some(running) => running.handle.clone(),
            None => {
                let message = "the daemon is not running".to_string();
                drop(state);
                return Err(message);
            }
        }
    };
    // TUN 服务需要在守护进程的运行时里启动（内部用 tokio::spawn）。
    handle.spawn(async move {
        if let Err(error) = br_daemon::attach_embedded_tun(device) {
            br_core::warn!("failed to attach the tun device: {error}");
        }
    });
    Ok(())
}

/// 停止守护进程；没有运行时返回 `false`。
fn stop() -> bool {
    let mut state = lock_state();
    let was_running = state.running.is_some();
    stop_locked(&mut state);
    was_running
}

/// 读取 Java 字符串；失败返回 `None`。
unsafe fn jni_get_string(env: JniEnv, value: *mut c_void) -> Option<String> {
    if env.is_null() || value.is_null() {
        return None;
    }
    let table = *env;
    if table.is_null() {
        return None;
    }
    let get_chars: extern "system" fn(JniEnv, *mut c_void, *mut u8) -> *const c_char =
        std::mem::transmute(*table.add(JNI_GET_STRING_UTF_CHARS));
    let release_chars: extern "system" fn(JniEnv, *mut c_void, *const c_char) =
        std::mem::transmute(*table.add(JNI_RELEASE_STRING_UTF_CHARS));
    let pointer = get_chars(env, value, std::ptr::null_mut());
    if pointer.is_null() {
        return None;
    }
    let text = CStr::from_ptr(pointer).to_string_lossy().into_owned();
    release_chars(env, value, pointer);
    Some(text)
}

/// 创建 Java 字符串；失败返回空指针。
unsafe fn jni_new_string(env: JniEnv, text: &str) -> *mut c_void {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let table = *env;
    if table.is_null() {
        return std::ptr::null_mut();
    }
    // 字符串里若含 NUL 字节，JNI 的 Modified UTF-8 接口无法表达，替换成空格。
    let sanitized: String = text
        .chars()
        .map(|character| if character == '\0' { ' ' } else { character })
        .collect();
    let Ok(c_text) = CString::new(sanitized) else {
        return std::ptr::null_mut();
    };
    let new_string: extern "system" fn(JniEnv, *const c_char) -> *mut c_void =
        std::mem::transmute(*table.add(JNI_NEW_STRING_UTF));
    new_string(env, c_text.as_ptr())
}

/// `nativeStart(configPath)`：返回 0 表示启动成功，负数表示失败。
///
/// 内核**不带 TUN** 启动：控制接口、节点与配置立即可用；
/// 隧道由 [`Java_com_boomingrouter_app_BoomingCore_nativeAttachTun`] 稍后挂载。
///
/// # Safety
///
/// `env` 必须是当前 JVM 线程有效的 `JNIEnv*`，`config_path` 必须是有效的
/// `java.lang.String` 局部引用。
#[no_mangle]
pub unsafe extern "system" fn Java_com_boomingrouter_app_BoomingCore_nativeStart(
    env: JniEnv,
    _class: *mut c_void,
    config_path: *mut c_void,
) -> i32 {
    let Some(path) = (unsafe { jni_get_string(env, config_path) }) else {
        let mut state = lock_state();
        state.last_error = "config path is not a valid Java string".to_string();
        return -2;
    };
    match start(path) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// `nativeEnsureStarted(configPath)`：确保内核在跑；已经在跑则什么都不做。
///
/// # Safety
///
/// `env` 必须是当前 JVM 线程有效的 `JNIEnv*`；`config_path` 必须是有效的
/// `java.lang.String` 局部引用。
#[no_mangle]
pub unsafe extern "system" fn Java_com_boomingrouter_app_BoomingCore_nativeEnsureStarted(
    env: JniEnv,
    _class: *mut c_void,
    config_path: *mut c_void,
) -> i32 {
    let Some(path) = (unsafe { jni_get_string(env, config_path) }) else {
        let mut state = lock_state();
        state.last_error = "config path is not a valid Java string".to_string();
        return -2;
    };
    match ensure_started(path) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// `nativeAttachTun(tunFd)`：把 TUN 设备挂到运行中的守护进程上，返回 0 表示成功。
///
/// # Safety
///
/// `env` 必须是当前 JVM 线程有效的 `JNIEnv*`；`tun_fd` 必须是调用方保持打开的
/// 可读 TUN 描述符（宿主关闭 fd 即表示断开隧道）。
#[no_mangle]
pub unsafe extern "system" fn Java_com_boomingrouter_app_BoomingCore_nativeAttachTun(
    _env: JniEnv,
    _class: *mut c_void,
    tun_fd: i32,
) -> i32 {
    match attach_tun(tun_fd) {
        Ok(()) => 0,
        Err(message) => {
            let mut state = lock_state();
            state.last_error = message.clone();
            eprintln!("br-android: failed to attach the tun device: {message}");
            -1
        }
    }
}

/// `nativeDetachTun()`：断开 TUN 隧道（摘掉 VPN 接口），内核其余功能继续运行。
///
/// 必须由宿主在关闭 `ParcelFileDescriptor` **之前**调用：Rust 侧持有的是 `dup` 出来的
/// 描述符，只关 Java 侧不会让内核摘掉 VPN 接口（VPN 图标会一直挂着）。
///
/// # Safety
///
/// `env` 必须是当前 JVM 线程有效的 `JNIEnv*`（本函数不会解引用它）。
#[no_mangle]
pub unsafe extern "system" fn Java_com_boomingrouter_app_BoomingCore_nativeDetachTun(
    _env: JniEnv,
    _class: *mut c_void,
) {
    detach_tun();
}

/// `nativeSetLocalOffset(offsetSeconds)`：设置本地时区偏移（秒，东为正）。
///
/// Android 的 C 库时区不一定跟系统设置一致（`TZ` 环境变量通常没设），
/// 由 Kotlin 用 `TimeZone.getDefault()` 算出权威偏移后传进来。
///
/// # Safety
///
/// `env` 必须是当前 JVM 线程有效的 `JNIEnv*`（本函数不会解引用它）。
#[no_mangle]
pub unsafe extern "system" fn Java_com_boomingrouter_app_BoomingCore_nativeSetLocalOffset(
    _env: JniEnv,
    _class: *mut c_void,
    offset_seconds: i64,
) {
    br_core::log::set_local_offset(offset_seconds);
}

/// `nativeStop()`：停止守护进程，返回是否确实有实例在运行。
///
/// # Safety
///
/// `env` 必须是当前 JVM 线程有效的 `JNIEnv*`（本函数不会解引用它）。
#[no_mangle]
pub unsafe extern "system" fn Java_com_boomingrouter_app_BoomingCore_nativeStop(
    _env: JniEnv,
    _class: *mut c_void,
) -> u8 {
    if stop() {
        1
    } else {
        0
    }
}

/// `nativeIsRunning()`：守护进程当前是否处于运行状态。
///
/// # Safety
///
/// `env` 必须是当前 JVM 线程有效的 `JNIEnv*`（本函数不会解引用它）。
#[no_mangle]
pub unsafe extern "system" fn Java_com_boomingrouter_app_BoomingCore_nativeIsRunning(
    _env: JniEnv,
    _class: *mut c_void,
) -> u8 {
    let state = lock_state();
    match &state.running {
        Some(running) if running.active.load(Ordering::SeqCst) => 1,
        _ => 0,
    }
}

/// `nativeLastError()`：最近一次失败原因（没有则返回空串）。
///
/// # Safety
///
/// `env` 必须是当前 JVM 线程有效的 `JNIEnv*`；返回值是 JVM 局部引用，
/// 只能在创建它的 JNI 调用帧内使用。
#[no_mangle]
pub unsafe extern "system" fn Java_com_boomingrouter_app_BoomingCore_nativeLastError(
    env: JniEnv,
    _class: *mut c_void,
) -> *mut c_void {
    let message = lock_state().last_error.clone();
    unsafe { jni_new_string(env, &message) }
}

/// `nativeDonateQr()`：返回微信赞赏收款码的 PNG 字节（`byte[]`）。
///
/// 收款码只以**密文**形式内嵌在动态库里，这里在进程内解密后交给 Kotlin 渲染：
/// * 不依赖守护进程的控制端口，也就不受端口 / 令牌配置影响；
/// * 安装包里没有任何明文图片，运行时也不落盘；
/// * 解密失败（资源被篡改）时返回 `null`，界面显示占位提示而不是错误图片。
///
/// # Safety
///
/// `env` 必须是当前 JVM 线程有效的 `JNIEnv*`（本函数会解引用它）。
#[no_mangle]
pub unsafe extern "system" fn Java_com_boomingrouter_app_BoomingCore_nativeDonateQr(
    env: JniEnv,
    _class: *mut c_void,
) -> *mut c_void {
    let Ok(png) = br_core::donate::qr_png() else {
        eprintln!("br-android: failed to decrypt the donate qr image");
        return std::ptr::null_mut();
    };
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let table = *env;
    if table.is_null() {
        return std::ptr::null_mut();
    }
    let new_byte_array: extern "system" fn(JniEnv, i32) -> *mut c_void =
        std::mem::transmute(*table.add(JNI_NEW_BYTE_ARRAY));
    let set_region: extern "system" fn(JniEnv, *mut c_void, i32, i32, *const u8) =
        std::mem::transmute(*table.add(JNI_SET_BYTE_ARRAY_REGION));
    let array = new_byte_array(env, png.len() as i32);
    if array.is_null() {
        return std::ptr::null_mut();
    }
    set_region(env, array, 0, png.len() as i32, png.as_ptr());
    array
}

/// `nativeSetWifiConnected(connected)`：把系统判定的 WiFi 状态注入内核。
///
/// Android 上 `/sys/class/net` 受限，内核无法自行判断是否连着 WiFi；
/// 由 Kotlin 侧通过 `ConnectivityManager` 判定后调用本函数。
///
/// # Safety
///
/// `env` 必须是当前 JVM 线程有效的 `JNIEnv*`（本函数不会解引用它）。
#[no_mangle]
pub unsafe extern "system" fn Java_com_boomingrouter_app_BoomingCore_nativeSetWifiConnected(
    _env: JniEnv,
    _class: *mut c_void,
    connected: u8,
) {
    br_daemon::wifi::set_override(Some(connected != 0));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_rejects_invalid_descriptor() {
        let state = lock_state();
        assert!(state.running.is_none());
        drop(state);
        // 非 Unix 目标一律返回错误；Unix 目标上负 fd 也是错误。
        assert!(open_device(-1, TunCancel::new()).is_err());
    }
    #[test]
    fn jni_helpers_tolerate_null_pointers() {
        assert!(unsafe { jni_get_string(std::ptr::null(), std::ptr::null_mut()) }.is_none());
        assert!(unsafe { jni_new_string(std::ptr::null(), "x") }.is_null());
    }
}
