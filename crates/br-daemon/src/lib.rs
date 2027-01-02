//! BOOMRouter 守护进程库。
//!
//! 启动顺序：初始化日志 → 加载配置 → 并行启动入站监听、控制接口、配置热重载监视、
//! 后台任务（日志落库、流量采样与历史清理、自动测速、订阅定时更新）。
//! 收到 `POST /shutdown` 或 Ctrl+C 时优雅退出。

pub mod api;
pub mod bypassfile;
pub mod geo;
mod geo_codec;
pub mod inbound;
pub mod json;
pub mod launcher;
pub mod pac;
pub mod pool;
pub mod region;
pub mod settings;
pub mod state;
pub mod tasks;
pub mod tun;
pub mod tz;
pub mod udp;
pub mod wifi;
pub mod win;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::OnceLock;

use br_core::error::{Error, Result};
use br_core::log::{self, Level, LogConfig};

use state::AppState;

/// 进程内运行（Android 等嵌入场景）时的 TUN 来源。
pub enum EmbeddedTun {
    /// 不启用 TUN：内核先跑起来，控制接口与配置随时可用，
    /// 隧道由宿主稍后通过 [`attach_embedded_tun`] 挂载（Android 手机端）。
    Disabled,
    /// 宿主提供的 TUN 设备（Android `VpnService` 建立的接口）。
    Device(Box<dyn tun::device::TunDevice>),
    /// 由本机打开 `/dev/net/tun`（Linux 路由器版）。
    Host,
}

/// 进程内运行的守护进程状态：供宿主在运行期挂载 TUN。
static EMBEDDED_STATE: OnceLock<Arc<AppState>> = OnceLock::new();

/// 取进程内守护进程的状态（未在进程内运行则返回 `None`）。
pub fn embedded_state() -> Option<Arc<AppState>> {
    EMBEDDED_STATE.get().cloned()
}

/// 给正在运行的进程内守护进程挂载 TUN 设备（Android：VpnService 建立接口后调用）。
///
/// 设备关闭（fd 关闭）后 TUN 服务会自动退出，守护进程与其余功能继续运行。
pub fn attach_embedded_tun(device: Box<dyn tun::device::TunDevice>) -> Result<()> {
    let state = embedded_state()
        .ok_or_else(|| Error::internal("the embedded daemon is not running"))?;
    tun::spawn(state, device, None)
}

/// 将监听地址转成本机客户端可连接的代理地址。
///
/// 开启局域网共享时 `listen` 为 `0.0.0.0:<port>`（或 `[::]:<port>`），
/// 通配地址不能直接写进 PAC 脚本、Windows 系统代理或环境变量，需映射为回环地址。
pub fn local_proxy_addr(listen: &str) -> String {
    let trimmed = listen.trim();
    if let Ok((host, port)) = br_core::config::parse_host_port(trimmed) {
        if host == "0.0.0.0" {
            return format!("127.0.0.1:{port}");
        }
        if host == "::" || host == "0:0:0:0:0:0:0:0" {
            return format!("[::1]:{port}");
        }
    }
    trimmed.to_string()
}

/// 初始化全局日志：写入环形缓冲并同时输出到 stderr。
///
/// 可用环境变量 `BR_LOG_LEVEL`（error/warn/info/debug/trace）调整级别，默认 info。
pub fn init_logging() -> Arc<log::Hub> {
    let mut config = LogConfig {
        to_stderr: true,
        ..LogConfig::default()
    };
    if let Ok(level) = std::env::var("BR_LOG_LEVEL") {
        match Level::parse(&level) {
            Some(parsed) => config.min_level = parsed,
            None => eprintln!("BOOMRouter-daemon: ignoring invalid BR_LOG_LEVEL={level:?}"),
        }
    }
    // 探测本地时区：日志在桌面端 / 手机端 / 平板端都按本地时间显示。
    // 宿主已显式给出偏移时（Android 传系统时区）不覆盖。
    log::set_local_offset_if_unset(crate::tz::detect_local_offset_secs());
    log::init(config)
}

/// 运行守护进程，直到收到退出请求或某个核心任务意外退出。
pub async fn run(config_path: PathBuf) -> Result<()> {
    run_inner(config_path, EmbeddedTun::Host, None).await
}

/// 进程内运行（Android 等嵌入场景）：由宿主提供 TUN 设备与退出信号。
///
/// 此时不再按配置打开 `/dev/net/tun`，网络配置由宿主（VpnService）负责。
pub async fn run_embedded(
    config_path: PathBuf,
    device: Box<dyn tun::device::TunDevice>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    run_inner(config_path, EmbeddedTun::Device(device), Some(shutdown)).await
}

/// 进程内运行但**不带 TUN**：控制接口、节点、配置立即可用，
/// 隧道由宿主稍后挂载（Android 手机端：界面不必等 VPN 授权）。
pub async fn run_embedded_without_tun(
    config_path: PathBuf,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    run_inner(config_path, EmbeddedTun::Disabled, Some(shutdown)).await
}

async fn run_inner(
    config_path: PathBuf,
    embedded_tun: EmbeddedTun,
    mut embedded_shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<()> {
    let hub = init_logging();
    let state = AppState::new(config_path)?;
    let runtime = state.runtime();
    br_core::info!("BOOMRouter daemon {} starting", env!("CARGO_PKG_VERSION"));
    br_core::info!("config: {}", state.config_path.display());
    if !state.config_path.exists() {
        br_core::warn!(
            "config file does not exist yet, running with defaults: {}",
            state.config_path.display()
        );
    }
    br_core::info!(
        "inbound: {}, control api: {}, selected: {}, nodes: {}, strategy: {}",
        runtime.config.listen,
        runtime.config.api,
        runtime.config.selected.as_deref().unwrap_or("(none)"),
        runtime.config.nodes.len(),
        runtime.config.strategy.as_str()
    );
    if runtime.config.api_token.is_some() {
        br_core::info!("control api token authentication enabled");
    }
    drop(runtime);

    // 开机自启条目若还指向守护进程自身（同目录有桌面端时），改写成桌面端：
    // 守护进程是控制台程序，开机直接跑它会弹一个黑窗口命令行。
    #[cfg(windows)]
    migrate_autostart_to_desktop(&state);

    let inbound_task = tokio::spawn(inbound::serve(state.clone()));
    let api_task = tokio::spawn(api::serve(state.clone()));
    let watch_task = tokio::spawn(state::watch_config(state.clone()));
    let _log_task = tasks::spawn_supervised("log persistence", state.clone(), tasks::persist_logs);
    let _traffic_task =
        tasks::spawn_supervised("traffic sampler", state.clone(), tasks::sample_traffic);
    let _probe_task = tasks::spawn_supervised("probe loop", state.clone(), tasks::probe_loop);
    let _region_task =
        tasks::spawn_supervised("region probe loop", state.clone(), tasks::region_probe_loop);
    let _sub_task = tasks::spawn_supervised(
        "subscription loop",
        state.clone(),
        tasks::subscription_loop,
    );
    let mut pool_task = tokio::spawn(tasks::pool_loop(state.clone()));
    let _tray_task = start_tray(state.clone());
    // 进程内宿主可以稍后再挂载 TUN（Android：界面先可用，隧道后挂）。
    let _ = EMBEDDED_STATE.set(state.clone());
    let _tun_task = match embedded_tun {
        EmbeddedTun::Device(device) => {
            br_core::info!("tun adapter ready: {}", device.description());
            if let Err(error) = tun::spawn(state.clone(), device, None) {
                br_core::warn!("failed to start the tun service: {error}");
            }
            None
        }
        EmbeddedTun::Host => start_tun(state.clone()).await,
        EmbeddedTun::Disabled => {
            br_core::info!("tun disabled in embedded mode (the host may attach it later)");
            None
        }
    };

    let result = tokio::select! {
        _ = state.wait_for_shutdown() => {
            br_core::info!("shutdown requested via api, stopping");
            Ok(())
        }
        _ = tokio::signal::ctrl_c() => {
            br_core::info!("interrupt received, stopping");
            Ok(())
        }
        _ = wait_embedded_shutdown(embedded_shutdown.as_mut()) => {
            br_core::info!("shutdown requested by host, stopping");
            Ok(())
        }
        result = inbound_task => finish("inbound", result),
        result = api_task => finish("control api", result),
        result = watch_task => finish_named("config watcher", result),
        result = &mut pool_task => finish_named("pool loop", result),
    };

    // 先停掉节点池循环，再注销会话，避免退出过程中又发起注册。
    pool_task.abort();
    {
        let mut supervisor = state.pool.lock().await;
        let events = supervisor.shutdown(tokio::time::Instant::now()).await;
        for event in events {
            br_core::info!("pool: {}", pool::describe_event(&event));
        }
    }

    // 退出前尽量把缓冲日志刷盘，失败只打印到 stderr
    let flushed = tasks::flush_logs_once(&state, &hub);
    if flushed > 0 {
        br_core::info!("flushed {flushed} log record(s) before exit");
    }
    // 退出前清理系统代理：只清理「指向本实例」的代理设置。
    // PAC 脚本地址随进程失效后，WinINET 会回落到 WPAD（Internet 选项里「自动代理」被勾上），
    // 而不是把「代理」那一行取消勾选——这里显式清干净。
    {
        let runtime = state.runtime();
        let listen = crate::local_proxy_addr(&runtime.config.listen);
        let api = crate::local_proxy_addr(&runtime.config.api);
        drop(runtime);
        win::cleanup_system_proxy_on_exit(&listen, &api);
    }

    br_core::info!("daemon stopped");
    result
}

/// 启动系统托盘图标（配置里 `tray on` 时生效，仅 Windows 提供）。
///
/// 托盘跑在独立线程（Win32 消息循环必须绑定创建窗口的线程），
/// 菜单动作通过通道回到异步主循环处理。
#[cfg(windows)]
fn start_tray(state: Arc<AppState>) -> Option<tokio::task::JoinHandle<()>> {
    let runtime = state.runtime();
    if !runtime.config.tray {
        return None;
    }
    let api = runtime.config.api.clone();
    let listen = runtime.config.listen.clone();
    drop(runtime);

    let tray_state = Arc::new(win::tray::TrayState::default());
    if let Ok(current) = win::system_proxy_state() {
        tray_state.set_system_proxy(current.enabled);
    }
    if let Ok(current) = win::autostart_state() {
        tray_state.set_autostart(current.enabled);
    }

    let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<win::tray::TrayAction>();
    let options = win::tray::TrayOptions {
        // 悬浮提示带上**当前代理地址与端口**（面板地址放第二行）。
        tip: format!("BOOMRouter · 代理 {listen}\r\n面板 http://{api}/ui"),
        panel_url: format!("http://{api}/ui"),
    };
    let thread_state = tray_state.clone();
    std::thread::Builder::new()
        .name("br-tray".to_string())
        .spawn(move || {
            if let Err(error) = win::tray::run(sender, options, thread_state) {
                eprintln!("BOOMRouter-daemon: system tray unavailable: {error}");
            }
        })
        .ok()?;

    Some(tokio::spawn(async move {
        while let Some(action) = receiver.recv().await {
            match action {
                win::tray::TrayAction::OpenPanel => {
                    if let Err(error) = win::open_url(&format!("http://{api}/ui")) {
                        br_core::warn!("failed to open the web panel: {error}");
                    }
                }
                win::tray::TrayAction::ToggleSystemProxy => {
                    let enable = !tray_state.system_proxy();
                    let result = if enable {
                        let config = &state.runtime().config;
                        let server = local_proxy_addr(&config.listen);
                        let api_addr = local_proxy_addr(&config.api);
                        let bypass = config.bypass.join(";");
                        win::enable_system_proxy(&server, &bypass, &api_addr)
                    } else {
                        win::disable_system_proxy()
                    };
                    match result {
                        Ok(updated) => {
                            tray_state.set_system_proxy(updated.enabled);
                            br_core::info!(
                                "system proxy {} via tray menu",
                                if updated.enabled {
                                    "enabled"
                                } else {
                                    "disabled"
                                }
                            );
                        }
                        Err(error) => br_core::warn!("system proxy toggle failed: {error}"),
                    }
                }
                win::tray::TrayAction::ToggleAutostart => {
                    let enable = !tray_state.autostart();
                    let result = if enable {
                        match autostart_command(&state) {
                            Ok(command) => win::enable_autostart(&command),
                            Err(error) => Err(error),
                        }
                    } else {
                        win::disable_autostart()
                    };
                    match result {
                        Ok(updated) => {
                            tray_state.set_autostart(updated.enabled);
                            br_core::info!(
                                "autostart {} via tray menu",
                                if updated.enabled {
                                    "enabled"
                                } else {
                                    "disabled"
                                }
                            );
                        }
                        Err(error) => br_core::warn!("autostart toggle failed: {error}"),
                    }
                }
                win::tray::TrayAction::Shutdown => {
                    br_core::info!("shutdown requested from the tray menu");
                    state.request_shutdown();
                    return;
                }
            }
        }
    }))
}

/// 非 Windows 平台（路由器 / 移动端）没有系统托盘。
#[cfg(not(windows))]
fn start_tray(_state: Arc<AppState>) -> Option<tokio::task::JoinHandle<()>> {
    None
}

/// 启动 TUN 透明代理（配置里 `tun on` 时生效）。
///
/// Windows 需要管理员权限与 `wintun.dll`；Linux 需要 root 或 CAP_NET_ADMIN
/// 以及 `/dev/net/tun`。
async fn start_tun(state: Arc<AppState>) -> Option<tokio::task::JoinHandle<()>> {
    let runtime = state.runtime();
    if !runtime.config.tun {
        return None;
    }
    let adapter = runtime.config.tun_adapter.clone();
    let ipv6 = runtime.config.ipv6;
    // 规则强制 IPv6 但 TUN 只有 IPv4：该域名的 IPv6 流量会走物理网卡出去，
    // 整个绕开隧道 —— 启动时就说清楚，别等排障时才发现。
    if !ipv6 {
        let forced = runtime
            .config
            .rules
            .iter()
            .filter(|rule| rule.address_form == br_core::router::AddressForm::IPv6)
            .map(|rule| rule.to_string())
            .collect::<Vec<_>>();
        if !forced.is_empty() {
            br_core::warn!(
                "tun is ipv4-only but {} rule(s) force ipv6 ({}): ipv6 traffic will bypass the tunnel",
                forced.len(),
                forced.join(", ")
            );
        }
        br_core::info!(
            "tun is ipv4-only: proxied domains are answered with A records only, \
             so client ipv6 traffic cannot bypass the tunnel"
        );
    }
    drop(runtime);

    let device = match tun::device::open_tun(&adapter) {
        Ok(device) => device,
        Err(error) => {
            br_core::warn!("tun disabled: {error}");
            return None;
        }
    };
    br_core::info!("tun adapter ready: {}", device.description());

    // 配置适配器：地址、默认路由，以及绕过路由（代理服务器主机路由 + tun_bypass 自定义网段）。
    let bypass = tun::bypass_targets(&state).await;
    let network_config = tun::network::NetworkConfig {
        ipv6,
        ..tun::network::NetworkConfig::default()
    };
    let guard = match tun::network::apply(&adapter, &network_config, &bypass) {
        Ok(guard) => Some(Arc::new(tokio::sync::Mutex::new(guard))),
        Err(error) => {
            br_core::warn!("failed to configure the tun interface: {error}");
            br_core::warn!(
                "tun routing rules were not installed; transparent proxying is inactive until this is fixed"
            );
            None
        }
    };

    match tun::spawn(state.clone(), device, guard) {
        Ok(()) => None,
        Err(error) => {
            br_core::warn!("failed to start the tun service: {error}");
            None
        }
    }
}

/// 把开机自启条目从「守护进程自身」改写成「桌面端」（GUI 子系统）。
///
/// 旧版本登记的是守护进程路径，登录后会弹出一个黑窗口命令行；
/// 发现同目录有桌面端时自动改写，用户不用手动取消再勾选。
#[cfg(windows)]
fn migrate_autostart_to_desktop(state: &AppState) {
    let Ok(current) = win::autostart_state() else {
        return;
    };
    let Some(command) = current.command else {
        return;
    };
    // 已经指向桌面端就不用动。
    if command.contains("BOOMRouter-desktop") {
        return;
    }
    // 是我们自己登记的条目才改写（别动用户的其它自启项）。
    // 只看**文件名**：注册表里的路径分隔符可能与 current_exe() 不一致。
    let exe_name = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.file_name().map(|name| name.to_string_lossy().to_string()));
    match exe_name {
        Some(name) if command.contains(&name) => {}
        _ => return,
    }
    match win::autostart_command_line(&state.config_path) {
        Ok(new_command) => match win::enable_autostart(&new_command) {
            Ok(_) => br_core::info!(
                "autostart entry now points at the desktop client (no console window)"
            ),
            Err(error) => br_core::warn!("failed to migrate autostart entry: {error}"),
        },
        Err(error) => br_core::warn!("failed to build autostart command: {error}"),
    }
}

/// 托盘切换开机自启时使用的命令行（优先桌面端 GUI，不弹黑窗口）。
#[cfg(windows)]
fn autostart_command(state: &AppState) -> Result<String> {
    crate::win::autostart_command_line(&state.config_path)
}

fn finish(
    name: &str,
    result: std::result::Result<Result<()>, tokio::task::JoinError>,
) -> Result<()> {
    match result {
        Ok(Ok(())) => Err(Error::internal(format!("{name} task exited unexpectedly"))),
        Ok(Err(error)) => Err(error.context(name)),
        Err(join_error) => Err(Error::internal(format!(
            "{name} task panicked: {join_error}"
        ))),
    }
}

/// 等待宿主退出信号；没有嵌入宿主时永不返回。
async fn wait_embedded_shutdown(receiver: Option<&mut tokio::sync::oneshot::Receiver<()>>) {
    match receiver {
        Some(receiver) => {
            // 宿主丢弃发送端也视为退出请求。
            let _ = receiver.await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// 后台常驻任务正常情况下永远不返回；返回即视为异常。
fn finish_named(
    name: &str,
    result: std::result::Result<(), tokio::task::JoinError>,
) -> Result<()> {
    match result {
        Ok(()) => Err(Error::internal(format!("{name} task exited unexpectedly"))),
        Err(join_error) => Err(join_error)
            .map_err(|join_error| Error::internal(format!("{name} task panicked: {join_error}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::local_proxy_addr;

    #[test]
    fn local_proxy_addr_maps_wildcard_to_loopback() {
        assert_eq!(local_proxy_addr("0.0.0.0:10808"), "127.0.0.1:10808");
        assert_eq!(local_proxy_addr(" 0.0.0.0:10808 "), "127.0.0.1:10808");
        assert_eq!(local_proxy_addr("[::]:10808"), "[::1]:10808");
        assert_eq!(local_proxy_addr("127.0.0.1:10808"), "127.0.0.1:10808");
        assert_eq!(local_proxy_addr("192.168.1.5:10808"), "192.168.1.5:10808");
    }
}
