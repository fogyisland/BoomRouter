//! Windows 开机自启（`HKCU\...\CurrentVersion\Run`）。

use br_core::error::{Error, Result};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, WIN32_ERROR};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
};

use super::AutostartState;

const SUB_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const VALUE_NAME: &str = "BOOMRouter";
/// 桌面端可执行文件名（GUI 子系统，启动不弹黑窗口）。
const DESKTOP_EXE: &str = "BOOMRouter-desktop.exe";

/// 守护进程同目录下的桌面端可执行文件。
///
/// 开机自启与桌面快捷方式都优先用它：守护进程是控制台程序（`windows_subsystem = "console"`），
/// 开机直接跑它会弹出一个黑窗口命令行，用户看到的「开机自启」就不像客户端。
pub fn desktop_executable() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join(DESKTOP_EXE);
    candidate.is_file().then_some(candidate)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check(status: WIN32_ERROR, what: &str) -> Result<()> {
    if status == WIN32_ERROR(0) {
        return Ok(());
    }
    let error = windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(status.0));
    Err(Error::internal(format!("{what} failed: {error}")))
}

fn open_key(access: windows::Win32::System::Registry::REG_SAM_FLAGS) -> Result<HKEY> {
    let mut handle = HKEY::default();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wide(SUB_KEY).as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            access,
            None,
            &mut handle,
            None,
        )
    };
    check(status, &format!("open registry key {SUB_KEY}"))?;
    Ok(handle)
}

fn read_command(handle: HKEY) -> Option<String> {
    let mut size: u32 = 0;
    let mut kind = REG_SZ;
    let status = unsafe {
        RegQueryValueExW(
            handle,
            PCWSTR(wide(VALUE_NAME).as_ptr()),
            None,
            Some(&mut kind),
            None,
            Some(&mut size),
        )
    };
    if status != WIN32_ERROR(0) || size == 0 {
        return None;
    }
    let mut buffer = vec![0u16; (size as usize).div_ceil(2)];
    let mut size = (buffer.len() * 2) as u32;
    let status = unsafe {
        RegQueryValueExW(
            handle,
            PCWSTR(wide(VALUE_NAME).as_ptr()),
            None,
            Some(&mut kind),
            Some(buffer.as_mut_ptr() as *mut u8),
            Some(&mut size),
        )
    };
    if status != WIN32_ERROR(0) {
        return None;
    }
    let text = String::from_utf16_lossy(&buffer);
    let trimmed = text.trim_end_matches('\0').to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// 查询开机自启状态。
pub fn state() -> Result<AutostartState> {
    let handle = open_key(KEY_QUERY_VALUE)?;
    let command = read_command(handle);
    unsafe {
        let _ = RegCloseKey(handle);
    }
    Ok(AutostartState {
        enabled: command.is_some(),
        command,
    })
}

/// 注册开机自启。
pub fn enable(command: &str) -> Result<AutostartState> {
    if command.trim().is_empty() {
        return Err(Error::config("autostart command must not be empty"));
    }
    let handle = open_key(KEY_SET_VALUE | KEY_QUERY_VALUE)?;
    let encoded = wide(command);
    let bytes: Vec<u8> = encoded.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let status = unsafe {
        RegSetValueExW(
            handle,
            PCWSTR(wide(VALUE_NAME).as_ptr()),
            None,
            REG_SZ,
            Some(&bytes),
        )
    };
    let result = check(status, "write autostart entry");
    unsafe {
        let _ = RegCloseKey(handle);
    }
    result?;
    state()
}

/// 取消开机自启。
pub fn disable() -> Result<AutostartState> {
    let handle = open_key(KEY_SET_VALUE | KEY_QUERY_VALUE)?;
    let status = unsafe { RegDeleteValueW(handle, PCWSTR(wide(VALUE_NAME).as_ptr())) };
    let result = if status == WIN32_ERROR(0) || status.0 == ERROR_FILE_NOT_FOUND.0 {
        Ok(())
    } else {
        check(status, "delete autostart entry")
    };
    unsafe {
        let _ = RegCloseKey(handle);
    }
    result?;
    state()
}
