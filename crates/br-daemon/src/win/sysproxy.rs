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
/// 「自动检测设置」（WPAD）开关，1 = 勾选。
///
/// 代理由本程序接管时必须显式置 0：PAC 脚本地址一旦失效，WinINET 会回落到 WPAD，
/// Internet 选项里就变成「自动代理」被勾上，而不是「代理」那一行被取消勾选。
const VALUE_AUTO_DETECT: &str = "AutoDetect";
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

/// 读取系统里已有的代理例外列表（`ProxyOverride`）原始值。
fn read_proxy_override() -> Option<String> {
    let handle = open_key(KEY_QUERY_VALUE).ok()?;
    let value = read_string(handle, VALUE_OVERRIDE);
    unsafe {
        let _ = RegCloseKey(handle);
    }
    value
}

/// 把 Windows 例外列表里的一条模式翻译成应用内部的例外条目。
///
/// - `<local>` → 跳过（本地地址本来就直连，PAC 里有专门的直连块）；
/// - `*.example.com` / `example.com` → 域名后缀；
/// - `192.168.*` → `ip:192.168.0.0/16`（`192.168.1.*` → /24）；
/// - `10.0.0.1` → `ip:10.0.0.1/32`；
/// - `10.0.0.0/8` → `ip:10.0.0.0/8`。
fn translate_override_entry(entry: &str) -> Option<String> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    if entry.eq_ignore_ascii_case("<local>") {
        return None;
    }
    // 已经是 CIDR。
    if entry.contains('/') {
        return br_core::config::normalize_bypass(&format!("ip:{entry}")).ok();
    }
    // IP 通配（`192.168.*`）：按省略的末段推前缀长度。
    if let Some(prefix) = entry.strip_suffix(".*") {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.is_empty() || !parts.iter().all(|part| part.parse::<u8>().is_ok()) {
            return None;
        }
        let bits = (parts.len() * 8).min(32);
        // 补齐到 4 段：`192.168.*` → `192.168.0.0/16`。
        let mut octets: Vec<String> = parts.iter().map(|part| part.to_string()).collect();
        while octets.len() < 4 {
            octets.push("0".to_string());
        }
        let network = format!("{}/{bits}", octets.join("."));
        return br_core::config::normalize_bypass(&format!("ip:{network}")).ok();
    }
    // 裸 IP：按主机处理。
    if entry.parse::<std::net::IpAddr>().is_ok() {
        return br_core::config::normalize_bypass(&format!("ip:{entry}/32")).ok();
    }
    // 域名（可能带前导 `*.`）。
    let domain = entry.trim_start_matches("*.").trim_start_matches('.');
    br_core::config::normalize_bypass(domain).ok()
}

/// 读取系统里已有的代理例外，并翻译成应用内部的例外条目。
///
/// PAC / GEO 模式下 WinINET 会忽略 `ProxyOverride`，只有 PAC 脚本说了算；
/// 把系统例外注入脚本后，用户在「Internet 选项 → 例外」里手加的目标才能真正生效。
pub fn system_bypass_entries() -> Vec<String> {
    let Some(raw) = read_proxy_override() else {
        return Vec::new();
    };
    let mut entries: Vec<String> = Vec::new();
    for entry in raw.split(';') {
        if let Some(translated) = translate_override_entry(entry) {
            if !entries.contains(&translated) {
                entries.push(translated);
            }
        }
    }
    entries
}

/// 开启系统代理（全局模式）。
///
/// `bypass_extra` 是用户配置的代理例外列表（`;` 分隔，来自 BOOMRouter.conf 的
/// `bypass` 指令），追加到内置旁路列表之后写入 `ProxyOverride`。
pub fn enable(server: &str, bypass_extra: &str) -> Result<SystemProxyState> {
    if server.trim().is_empty() {
        return Err(Error::config("system proxy server address must not be empty"));
    }
    let handle = open_key(KEY_SET_VALUE | KEY_QUERY_VALUE)?;
    // 保留系统里已有的例外（用户在 Internet 选项里手加的目标），别覆盖掉。
    let existing = read_string(handle, VALUE_OVERRIDE);
    let override_value = combine_bypass(bypass_extra, existing.as_deref());
    let result = (|| -> Result<()> {
        write_dword(handle, VALUE_ENABLE, 1)?;
        // 接管代理时关掉「自动检测设置」，保证手动代理确定生效。
        write_dword(handle, VALUE_AUTO_DETECT, 0)?;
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

/// 把应用内部的例外条目翻译成 WinINET 认识的 `ProxyOverride` 写法。
///
/// WinINET 的例外列表只认「域名 / 裸 IP / 通配 IP / <local>」，**不认** `ip:<CIDR>`；
/// 原样写进去会静默失效（该目标照样走代理，用户以为配了例外其实没生效）。
/// 这里把 CIDR 降级成通配写法：
///
/// - `ip:203.0.113.7/32` → `203.0.113.7`
/// - `ip:198.51.100.0/24` → `198.51.100.*`
/// - `ip:10.0.0.0/16` → `10.0.*`
/// - `ip:10.0.0.0/8` → `10.*`
///
/// 非字节对齐的前缀（如 /20）WinINET 无法表达，返回 `None` 跳过并记录告警。
/// 非 `ip:` 前缀的条目（域名）原样保留。
fn translate_bypass_entry(entry: &str) -> Option<String> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    let Some(cidr) = entry.strip_prefix("ip:") else {
        return Some(entry.to_string());
    };
    let (address, prefix_text) = cidr.split_once('/')?;
    let octets: Vec<u8> = address
        .split('.')
        .map(|part| part.parse::<u8>().ok())
        .collect::<Option<Vec<u8>>>()?;
    if octets.len() != 4 {
        return None;
    }
    let prefix: u8 = prefix_text.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    match prefix {
        32 => Some(address.to_string()),
        24 => Some(format!("{}.{}.{}.*", octets[0], octets[1], octets[2])),
        16 => Some(format!("{}.{}.*", octets[0], octets[1])),
        8 => Some(format!("{}.*", octets[0])),
        _ => {
            br_core::warn!(
                "bypass entry {entry:?} has a non byte-aligned prefix; the windows proxy exception list cannot express it (use the rule/pac mode or a /8 /16 /24 /32 range)"
            );
            None
        }
    }
}

/// 合并旁路列表：内置默认值 + 配置里的 `bypass` + 系统里已有的例外。
///
/// 三者取并集（去空、去重、忽略大小写、`;` 分隔）。系统里已有的部分必须保留：
/// 用户在「Internet 选项 → 例外」里手加的目标会在我们启用代理时被冲掉，导致例外失效。
fn combine_bypass(bypass_extra: &str, existing: Option<&str>) -> String {
    let mut entries: Vec<String> = Vec::new();
    for entry in DEFAULT_BYPASS.split(';') {
        push_unique(&mut entries, entry);
    }
    for entry in bypass_extra.split(';') {
        // 应用内部的 ip:<CIDR> 要降级成 WinINET 写法，否则例外静默失效。
        match translate_bypass_entry(entry) {
            Some(translated) => push_unique(&mut entries, &translated),
            None => continue,
        }
    }
    if let Some(existing) = existing {
        for entry in existing.split(';') {
            push_unique(&mut entries, entry);
        }
    }
    entries.join(";")
}

/// 追加一条旁路条目（去空、去重、忽略大小写）。
fn push_unique(entries: &mut Vec<String>, entry: &str) {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return;
    }
    if entries
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(trimmed))
    {
        return;
    }
    entries.push(trimmed.to_string());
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
        // 关掉「自动检测设置」：WPAD 与显式 PAC 同时存在时行为不可预期。
        write_dword(handle, VALUE_AUTO_DETECT, 0)?;
        write_string(handle, VALUE_AUTO_CONFIG, pac_url)?;
        delete_value(handle, VALUE_SERVER)?;
        // PAC 模式下同样保留系统里已有的例外列表（不参与 PAC 判定，但不应被我们删掉）。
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
        // 取消「为 LAN 使用代理」勾选（Internet 选项里的「代理」那一行）。
        write_dword(handle, VALUE_ENABLE, 0)?;
        // 显式取消「自动检测设置 / 自动代理」，不要让它被顶上来。
        write_dword(handle, VALUE_AUTO_DETECT, 0)?;
        delete_value(handle, VALUE_SERVER)?;
        // 不删 ProxyOverride：用户在系统里配的例外列表要留着，下次启用仍然生效。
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

/// 退出时清理系统代理：仅当当前代理指向本实例时才清理。
///
/// 背景：PAC 脚本地址（`AutoConfigURL`）指向本机控制端口，进程退出后地址失效，
/// WinINET 会回落到 WPAD——Internet 选项里就变成「自动检测设置 / 自动代理」被勾上，
/// 浏览器反而走自动代理。退出时必须把「代理」那一行取消勾选。
///
/// 只清理指向本实例的设置（`server == listen`，或 `pac_url` 指向本实例的 `/pac`），
/// 避免误伤用户自己配置的系统代理。
pub fn cleanup_on_exit(listen: &str, api: &str) {
    let Ok(state) = state() else {
        return;
    };
    let listen = listen.trim();
    let api = api.trim();
    let ours = state
        .server
        .as_deref()
        .is_some_and(|server| server.eq_ignore_ascii_case(listen))
        || state
            .pac_url
            .as_deref()
            .is_some_and(|url| url.contains(api) && url.contains("/pac"));
    if !ours {
        return;
    }
    match disable() {
        Ok(_) => br_core::info!("system proxy disabled on exit (was pointing to this instance)"),
        Err(error) => br_core::warn!("failed to clean up system proxy on exit: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combine_bypass_keeps_system_exceptions() {
        // 用户在「Internet 选项 → 例外」里手加的目标必须保留：启用代理时
        // 不能整体覆盖 ProxyOverride，否则例外静默失效。
        let combined = combine_bypass("example.com", Some("intranet.example.com"));
        assert!(combined.contains("intranet.example.com"));
        assert!(combined.contains("example.com"));
        // 内置旁路项也不能丢。
        assert!(combined.contains("localhost"));
        assert!(combined.contains("<local>"));
    }

    #[test]
    fn combine_bypass_dedupes_case_insensitively() {
        let combined = combine_bypass("Example.COM", Some("example.com"));
        let count = combined
            .split(';')
            .filter(|entry| entry.eq_ignore_ascii_case("example.com"))
            .count();
        assert_eq!(count, 1);
    }

    #[test]
    fn combine_bypass_skips_empty_entries() {
        let combined = combine_bypass(";;   ;;", None);
        assert!(!combined.split(';').any(|entry| entry.trim().is_empty()));
    }

    #[test]
    fn bypass_entries_translate_to_winet_patterns() {
        // WinINET 不认 ip:<CIDR>，必须降级成通配写法。
        assert_eq!(
            translate_bypass_entry("ip:203.0.113.7/32"),
            Some("203.0.113.7".to_string())
        );
        assert_eq!(
            translate_bypass_entry("ip:198.51.100.0/24"),
            Some("198.51.100.*".to_string())
        );
        assert_eq!(
            translate_bypass_entry("ip:10.0.0.0/16"),
            Some("10.0.*".to_string())
        );
        assert_eq!(
            translate_bypass_entry("ip:10.0.0.0/8"),
            Some("10.*".to_string())
        );
        // 非字节对齐前缀无法表达 → 跳过。
        assert_eq!(translate_bypass_entry("ip:10.0.0.0/20"), None);
        assert_eq!(translate_bypass_entry("ip:bad"), None);
        // 域名原样保留。
        assert_eq!(
            translate_bypass_entry("example.com"),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn combine_bypass_rewrites_ip_cidr_for_winet() {
        // 全局模式下 IP 例外必须以 WinINET 认识的形式落进 ProxyOverride。
        let combined = combine_bypass("ip:203.0.113.7/32;ip:198.51.100.0/24", None);
        assert!(combined.contains("203.0.113.7"));
        assert!(combined.contains("198.51.100.*"));
        assert!(!combined.contains("ip:"));
    }

    #[test]
    fn system_override_entries_translate_to_bypass_rules() {
        // 域名后缀。
        assert_eq!(
            translate_override_entry("*.Example.COM"),
            Some("example.com".to_string())
        );
        assert_eq!(
            translate_override_entry("example.com"),
            Some("example.com".to_string())
        );
        // IP 通配按省略的末段推前缀长度。
        assert_eq!(
            translate_override_entry("192.168.*"),
            Some("ip:192.168.0.0/16".to_string())
        );
        assert_eq!(
            translate_override_entry("192.168.1.*"),
            Some("ip:192.168.1.0/24".to_string())
        );
        // 裸 IP 按主机处理。
        assert_eq!(
            translate_override_entry("10.0.0.1"),
            Some("ip:10.0.0.1/32".to_string())
        );
        // CIDR 原样保留。
        assert_eq!(
            translate_override_entry("172.16.0.0/12"),
            Some("ip:172.16.0.0/12".to_string())
        );
        // 本机地址标记与非法条目一律跳过。
        assert_eq!(translate_override_entry("<local>"), None);
        assert_eq!(translate_override_entry("  "), None);
        assert_eq!(translate_override_entry("not a host"), None);
    }
}
