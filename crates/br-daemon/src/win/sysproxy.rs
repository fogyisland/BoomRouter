//! Windows 系统代理（Internet 选项注册表）。

use br_core::error::{Error, Result};
use windows::core::PCWSTR;
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};

use super::SystemProxyState;

const SUB_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
const VALUE_ENABLE: &str = "ProxyEnable";
const VALUE_SERVER: &str = "ProxyServer";
const VALUE_OVERRIDE: &str = "ProxyOverride";
const VALUE_AUTO_CONFIG: &str = "AutoConfigURL";
const DEFAULT_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*;<local>";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 把 Win32 错误码转成可读的错误。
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

fn read_string(handle: HKEY, name: &str) -> Option<String> {
    let mut size: u32 = 0;
    let mut kind = REG_SZ;
    let status = unsafe {
        RegQueryValueExW(
            handle,
            PCWSTR(wide(name).as_ptr()),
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
            PCWSTR(wide(name).as_ptr()),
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

fn read_dword(handle: HKEY, name: &str) -> Option<u32> {
    let mut value: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    let mut kind = REG_DWORD;
    let status = unsafe {
        RegQueryValueExW(
            handle,
            PCWSTR(wide(name).as_ptr()),
            None,
            Some(&mut kind),
            Some(&mut value as *mut u32 as *mut u8),
            Some(&mut size),
        )
    };
    if status != WIN32_ERROR(0) || kind != REG_DWORD {
        None
    } else {
        Some(value)
    }
}

fn write_dword(handle: HKEY, name: &str, value: u32) -> Result<()> {
    let bytes = value.to_le_bytes();
    let status = unsafe {
        RegSetValueExW(
            handle,
            PCWSTR(wide(name).as_ptr()),
            None,
            REG_DWORD,
            Some(&bytes),
        )
    };
    check(status, &format!("write registry value {name}"))
}

fn write_string(handle: HKEY, name: &str, value: &str) -> Result<()> {
    let encoded = wide(value);
    let bytes: Vec<u8> = encoded
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let status =
        unsafe { RegSetValueExW(handle, PCWSTR(wide(name).as_ptr()), None, REG_SZ, Some(&bytes)) };
    check(status, &format!("write registry value {name}"))
}

fn delete_value(handle: HKEY, name: &str) -> Result<()> {
    let status = unsafe { RegDeleteValueW(handle, PCWSTR(wide(name).as_ptr())) };
    if status == WIN32_ERROR(0) {
        return Ok(());
    }
    if status.0 == windows::Win32::Foundation::ERROR_FILE_NOT_FOUND.0 {
        return Ok(());
    }
    check(status, &format!("delete registry value {name}"))
}

/// 通知系统 Internet 选项已变更（让 WinINET 立即生效）。
fn broadcast_change() {
    unsafe {
        let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
        let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
    }
}

/// 查询系统代理状态。
pub fn state() -> Result<SystemProxyState> {
    let handle = open_key(KEY_QUERY_VALUE)?;
    let enabled = read_dword(handle, VALUE_ENABLE).unwrap_or(0) != 0;
    let server = read_string(handle, VALUE_SERVER);
    let bypass = read_string(handle, VALUE_OVERRIDE);
    let pac_url = read_string(handle, VALUE_AUTO_CONFIG);
    unsafe {
        let _ = RegCloseKey(handle);
    }
    // 模式判定：ProxyEnable=1 且有 ProxyServer → 全局；否则 AutoConfigURL 含
    // mode=geo → GEO；其余 AutoConfigURL → PAC；都不满足 → off。
    let mode = if enabled && server.is_some() {
        "global"
    } else if pac_url
        .as_deref()
        .is_some_and(|url| url.contains("mode=geo"))
    {
        "geo"
    } else if pac_url.is_some() {
        "pac"
    } else {
        "off"
    };
    // PAC / GEO 模式只写 AutoConfigURL（ProxyEnable 保持 0），但代理实际已生效。
    let enabled = enabled || mode != "off";
    Ok(SystemProxyState {
        enabled,
        server,
        bypass,
        mode: mode.to_string(),
        pac_url,
    })
}

/// 开启系统代理（全局模式）。
///
/// `bypass_extra` 是用户配置的代理例外列表（`;` 分隔，来自 br.conf 的
/// `bypass` 指令），追加到内置旁路列表之后写入 `ProxyOverride`。
pub fn enable(server: &str, bypass_extra: &str) -> Result<SystemProxyState> {
    if server.trim().is_empty() {
        return Err(Error::config("system proxy server address must not be empty"));
    }
    let override_value = combine_bypass(bypass_extra);
    let handle = open_key(KEY_SET_VALUE | KEY_QUERY_VALUE)?;
    let result = (|| -> Result<()> {
        write_dword(handle, VALUE_ENABLE, 1)?;
        write_string(handle, VALUE_SERVER, server)?;
        write_string(handle, VALUE_OVERRIDE, &override_value)?;
        // 切到全局模式时清掉 PAC 配置，避免两种模式互相干扰。
        delete_value(handle, VALUE_AUTO_CONFIG)?;
        Ok(())
    })();
    unsafe {
        let _ = RegCloseKey(handle);
    }
    result?;
    broadcast_change();
    state()
}

/// 合并内置旁路列表与用户例外：去空、去重、`;` 分隔。
fn combine_bypass(bypass_extra: &str) -> String {
    let mut entries: Vec<&str> = DEFAULT_BYPASS.split(';').collect();
    for entry in bypass_extra.split(';') {
        let entry = entry.trim();
        if !entry.is_empty() && !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    entries.join(";")
}

/// 开启 PAC 模式系统代理（`pac_url` 指向控制接口的 `/pac` 端点）。
pub fn enable_pac(pac_url: &str) -> Result<SystemProxyState> {
    if pac_url.trim().is_empty() {
        return Err(Error::config("PAC url must not be empty"));
    }
    let handle = open_key(KEY_SET_VALUE | KEY_QUERY_VALUE)?;
    let result = (|| -> Result<()> {
        // PAC 模式下 ProxyEnable 必须为 0，浏览器只看 AutoConfigURL。
        write_dword(handle, VALUE_ENABLE, 0)?;
        write_string(handle, VALUE_AUTO_CONFIG, pac_url)?;
        delete_value(handle, VALUE_SERVER)?;
        delete_value(handle, VALUE_OVERRIDE)?;
        Ok(())
    })();
    unsafe {
        let _ = RegCloseKey(handle);
    }
    result?;
    broadcast_change();
    state()
}

/// 关闭系统代理。
pub fn disable() -> Result<SystemProxyState> {
    let handle = open_key(KEY_SET_VALUE | KEY_QUERY_VALUE)?;
    let result = (|| -> Result<()> {
        write_dword(handle, VALUE_ENABLE, 0)?;
        delete_value(handle, VALUE_SERVER)?;
        delete_value(handle, VALUE_OVERRIDE)?;
        delete_value(handle, VALUE_AUTO_CONFIG)?;
        Ok(())
    })();
    unsafe {
        let _ = RegCloseKey(handle);
    }
    result?;
    broadcast_change();
    state()
}
