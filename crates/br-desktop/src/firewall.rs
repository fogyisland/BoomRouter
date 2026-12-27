//! 以管理员权限执行 Windows 防火墙命令（ShellExecute 的 "runas" 动词 → UAC 弹窗）。
//!
//! daemon 通常不是管理员权限运行，写防火墙规则会失败；桌面端用这里提权执行一次。
//! 非 Windows 平台为空实现。

/// 防火墙规则名（与 daemon 侧保持一致）。
pub const LAN_RULE_NAME: &str = "BOOMRouter LAN Proxy";

/// 提权放行局域网入站端口（弹 UAC，用户点「是」后生效）。
///
/// 返回 `Ok(())` 只表示**已发起**提权命令（ShellExecute 是异步的）；
/// 实际是否生效由 daemon 侧回读规则状态确认。
#[cfg(windows)]
pub fn allow_lan_port_elevated(port: u16) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWDEFAULT;

    // 一次提权执行两条命令（先删后加，避免端口变化时残留旧规则）。
    // netsh 的 name 参数用单引号包住，省掉一层转义。
    let parameters = format!(
        "/c netsh advfirewall firewall delete rule name='{LAN_RULE_NAME}' & \
         netsh advfirewall firewall add rule name='{LAN_RULE_NAME}' dir=in action=allow \
         protocol=TCP localport={port}"
    );
    let parameters: Vec<u16> = parameters.encode_utf16().chain(std::iter::once(0)).collect();
    let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let file: Vec<u16> = "cmd.exe".encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let result = ShellExecuteW(
            Some(HWND(std::ptr::null_mut())),
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(parameters.as_ptr()),
            None,
            SW_SHOWDEFAULT,
        );
        // ShellExecute 返回 > 32 表示成功发起。
        if result.0 as isize <= 32 {
            return Err(format!(
                "提权执行被拒绝或失败（ShellExecute 返回 {:#x}）",
                result.0 as isize
            ));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn allow_lan_port_elevated(_port: u16) -> Result<(), String> {
    Err("firewall rule is only available on Windows".to_string())
}
