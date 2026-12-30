//! Windows 平台集成：系统代理、开机自启、桌面快捷方式、进程识别。
//!
//! 非 Windows 平台提供空实现，接口保持一致，便于跨平台编译。

#[cfg(windows)]
mod autostart;
#[cfg(windows)]
mod lan;
#[cfg(windows)]
mod process;
#[cfg(windows)]
mod shortcut;
#[cfg(windows)]
mod sysproxy;
#[cfg(windows)]
pub mod tray;

#[cfg_attr(windows, allow(unused_imports))]
use br_core::error::{Error, Result};

/// 系统代理状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemProxyState {
    /// 是否已开启系统代理（全局模式开启，或 PAC 模式有 AutoConfigURL）。
    pub enabled: bool,
    /// 当前配置的代理地址（`host:port`）。
    pub server: Option<String>,
    /// 不走代理的地址列表。
    pub bypass: Option<String>,
    /// 代理模式：`off` / `global` / `pac`。
    pub mode: String,
    /// PAC 模式下的自动配置脚本 URL。
    pub pac_url: Option<String>,
}

/// 开启 PAC 模式系统代理（`pac_url` 指向控制接口的 `/pac` 端点）。
///
/// `listen` / `api` 是本实例的代理与控制地址：保存用户原有设置时，
/// 若当前系统代理已经指向本实例（旧版本遗留），不能把它当作用户原设置备份。
pub fn enable_pac_system_proxy(
    pac_url: &str,
    listen: &str,
    api: &str,
) -> Result<SystemProxyState> {
    #[cfg(windows)]
    {
        sysproxy::enable_pac(pac_url, listen, api)
    }
    #[cfg(not(windows))]
    {
        let _ = (pac_url, listen, api);
        Err(Error::unsupported(
            "system proxy is only available on Windows",
        ))
    }
}

/// 本机局域网 IPv4 地址列表（给「局域网共享」界面显示）。
pub fn local_ipv4_addresses() -> Vec<std::net::Ipv4Addr> {
    #[cfg(windows)]
    {
        lan::local_ipv4_addresses()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// 防火墙里是否已有局域网入站放行规则。
pub fn lan_rule_exists(port: u16) -> bool {
    #[cfg(windows)]
    {
        lan::lan_rule_exists(port)
    }
    #[cfg(not(windows))]
    {
        let _ = port;
        false
    }
}

/// 放行局域网入站端口（需要管理员权限）。
pub fn allow_lan_port(port: u16) -> Result<()> {
    #[cfg(windows)]
    {
        lan::allow_lan_port(port)
    }
    #[cfg(not(windows))]
    {
        let _ = port;
        Err(Error::unsupported(
            "firewall rule is only available on Windows",
        ))
    }
}

/// 撤销局域网入站放行规则（需要管理员权限）。
pub fn remove_lan_rule() -> Result<()> {
    #[cfg(windows)]
    {
        lan::remove_lan_rule()
    }
    #[cfg(not(windows))]
    {
        Err(Error::unsupported(
            "firewall rule is only available on Windows",
        ))
    }
}

/// 开机自启 / 桌面快捷方式的目标：`(可执行文件, 参数)`。
///
/// 优先用**桌面端**（GUI 子系统，登录后只出现托盘图标，不弹黑窗口）；
/// 同目录没有桌面端时（纯服务端部署）才退回守护进程自身。
///
/// 桌面端带 `--hidden`：窗口不显示，只留托盘图标。
#[cfg(windows)]
pub fn autostart_target(
    config_path: &std::path::Path,
) -> Result<(std::path::PathBuf, String)> {
    if let Some(desktop) = autostart::desktop_executable() {
        return Ok((
            desktop,
            format!("--config \"{}\" --hidden", config_path.display()),
        ));
    }
    let exe = std::env::current_exe()
        .map_err(|error| Error::Io(error).context("locate daemon executable"))?;
    Ok((
        exe,
        format!("--config \"{}\"", config_path.display()),
    ))
}

/// 开机自启使用的完整命令行（登记进注册表 Run 键）。
pub fn autostart_command_line(config_path: &std::path::Path) -> Result<String> {
    #[cfg(windows)]
    {
        let (exe, arguments) = autostart_target(config_path)?;
        Ok(format!("\"{}\" {}", exe.display(), arguments))
    }
    #[cfg(not(windows))]
    {
        let _ = config_path;
        Err(Error::unsupported("autostart is only available on Windows"))
    }
}

/// 开机自启状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartState {
    /// 是否已注册开机自启。
    pub enabled: bool,
    /// 注册的命令行。
    pub command: Option<String>,
}

/// 判断 PAC 地址是否指向本实例控制接口的 `/pac` 端点（主机、端口、路径精确匹配）。
pub fn pac_url_points_to_instance(pac_url: &str, api: &str) -> bool {
    #[cfg(windows)]
    {
        sysproxy::pac_url_matches(pac_url, api)
    }
    #[cfg(not(windows))]
    {
        let _ = (pac_url, api);
        false
    }
}

/// 查询系统代理状态。
pub fn system_proxy_state() -> Result<SystemProxyState> {
    #[cfg(windows)]
    {
        sysproxy::state()
    }
    #[cfg(not(windows))]
    {
        Err(Error::unsupported(
            "system proxy is only available on Windows",
        ))
    }
}

/// 开启系统代理（全局模式；`host:port` 为本地监听地址）。
///
/// `bypass_extra` 是用户配置的代理例外（`;` 分隔），追加进 `ProxyOverride`。
/// `api` 是本实例控制地址，用于识别“系统里已有的代理其实是本实例上次留下的”。
pub fn enable_system_proxy(
    server: &str,
    bypass_extra: &str,
    api: &str,
) -> Result<SystemProxyState> {
    #[cfg(windows)]
    {
        sysproxy::enable(server, bypass_extra, api)
    }
    #[cfg(not(windows))]
    {
        let _ = (server, bypass_extra, api);
        Err(Error::unsupported(
            "system proxy is only available on Windows",
        ))
    }
}

/// 读取系统里已有的代理例外，并翻译成应用内部的例外条目。
///
/// PAC / GEO 模式下 WinINET 会忽略 `ProxyOverride`，只有 PAC 脚本说了算；
/// 把系统例外注入脚本后，用户在「Internet 选项 → 例外」里手加的目标才能真正生效。
pub fn system_bypass_entries() -> Vec<String> {
    #[cfg(windows)]
    {
        sysproxy::system_bypass_entries()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// 关闭系统代理。
pub fn disable_system_proxy() -> Result<SystemProxyState> {
    #[cfg(windows)]
    {
        sysproxy::disable()
    }
    #[cfg(not(windows))]
    {
        Err(Error::unsupported(
            "system proxy is only available on Windows",
        ))
    }
}

/// 退出时清理系统代理（仅清理指向本实例的设置；非 Windows 为空操作）。
pub fn cleanup_system_proxy_on_exit(listen: &str, api: &str) {
    #[cfg(windows)]
    {
        sysproxy::cleanup_on_exit(listen, api);
    }
    #[cfg(not(windows))]
    {
        let _ = (listen, api);
    }
}

/// 查询开机自启状态。
pub fn autostart_state() -> Result<AutostartState> {
    #[cfg(windows)]
    {
        autostart::state()
    }
    #[cfg(not(windows))]
    {
        Err(Error::unsupported("autostart is only available on Windows"))
    }
}

/// 注册开机自启（`command` 为完整命令行）。
pub fn enable_autostart(command: &str) -> Result<AutostartState> {
    #[cfg(windows)]
    {
        autostart::enable(command)
    }
    #[cfg(not(windows))]
    {
        let _ = command;
        Err(Error::unsupported("autostart is only available on Windows"))
    }
}

/// 取消开机自启。
pub fn disable_autostart() -> Result<AutostartState> {
    #[cfg(windows)]
    {
        autostart::disable()
    }
    #[cfg(not(windows))]
    {
        Err(Error::unsupported("autostart is only available on Windows"))
    }
}

/// 用系统默认浏览器打开 URL。
pub fn open_url(url: &str) -> Result<()> {
    #[cfg(windows)]
    {
        use windows::core::HSTRING;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let target = HSTRING::from(url);
        let operation = HSTRING::from("open");
        let result = unsafe {
            ShellExecuteW(None, &operation, &target, None, None, SW_SHOWNORMAL)
        };
        if result.0 as isize <= 32 {
            return Err(Error::internal(format!(
                "failed to open {url:?} with the default browser"
            )));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = url;
        Err(Error::unsupported(
            "opening a browser is only available on Windows",
        ))
    }
}

/// 创建桌面快捷方式。
pub fn create_desktop_shortcut(
    link_path: &std::path::Path,
    target: &std::path::Path,
    arguments: &str,
    description: &str,
) -> Result<()> {
    #[cfg(windows)]
    {
        shortcut::create(link_path, target, arguments, description)
    }
    #[cfg(not(windows))]
    {
        let _ = (link_path, target, arguments, description);
        Err(Error::unsupported(
            "desktop shortcut is only available on Windows",
        ))
    }
}

/// 通过本地套接字反查占用它的进程名（用于按应用分流）。
///
/// 返回小写的进程文件名（不含路径），例如 `chrome.exe`。
pub fn process_name_for_socket(
    local_ip: std::net::Ipv4Addr,
    local_port: u16,
    remote_ip: std::net::Ipv4Addr,
    remote_port: u16,
) -> Result<Option<String>> {
    #[cfg(windows)]
    {
        process::name_for_connection(local_ip, local_port, remote_ip, remote_port)
    }
    #[cfg(not(windows))]
    {
        let _ = (local_ip, local_port, remote_ip, remote_port);
        Ok(None)
    }
}

/// 通过 TUN 捕获的 UDP 本地端点（客户端本地 IP:Port）反查进程名。
///
/// UDP 表没有远端地址，只能按本地端点匹配；TUN 场景下该端点即应用 socket 的本地端点。
pub fn process_name_for_outbound_udp(
    local_ip: std::net::Ipv4Addr,
    local_port: u16,
) -> Result<Option<String>> {
    #[cfg(windows)]
    {
        process::name_for_outbound_udp(local_ip, local_port)
    }
    #[cfg(not(windows))]
    {
        let _ = (local_ip, local_port);
        Ok(None)
    }
}

/// 通过 TUN 捕获的出站四元组（客户端本地 IP:Port → 远端 IP:Port）反查进程名。
pub fn process_name_for_outbound_flow(
    src_ip: std::net::Ipv4Addr,
    src_port: u16,
    dst_ip: std::net::Ipv4Addr,
    dst_port: u16,
) -> Result<Option<String>> {
    #[cfg(windows)]
    {
        process::name_for_outbound_flow(src_ip, src_port, dst_ip, dst_port)
    }
    #[cfg(not(windows))]
    {
        let _ = (src_ip, src_port, dst_ip, dst_port);
        Ok(None)
    }
}
