//! 局域网共享支持：网卡地址枚举 + Windows 防火墙入站规则。
//!
//! 两件事：
//!
//! 1. **本机局域网 IP 列表**（给界面显示「别的设备该填哪个地址」）；
//! 2. **防火墙入站规则**：监听地址改成 `0.0.0.0:10808` 后，Windows 默认会拦掉
//!    来自局域网的连接，必须放行对应端口。
//!    写规则需要管理员权限；读规则（查询是否已存在）不需要。

use std::net::Ipv4Addr;

use br_core::error::{Error, Result};

/// 防火墙规则名（便于识别与清理）。
pub const LAN_RULE_NAME: &str = "BOOMRouter LAN Proxy";

/// 本机局域网 IPv4 地址列表（排除回环与未启用的网卡）。
///
/// 优先用 `GetAdaptersAddresses` 列出全部网卡地址；失败时退回「默认路由地址」探测。
pub fn local_ipv4_addresses() -> Vec<Ipv4Addr> {
    let mut addresses = adapter_ipv4_addresses();
    addresses.retain(|address| !address.is_loopback() && !address.is_unspecified());
    addresses.sort();
    addresses.dedup();
    if addresses.is_empty() {
        if let Some(address) = primary_ipv4() {
            addresses.push(address);
        }
    }
    addresses
}

/// 默认路由用的本机地址（UDP connect 技巧：不发包，只看内核选的源地址）。
fn primary_ipv4() -> Option<Ipv4Addr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(address) => Some(address),
        std::net::IpAddr::V6(_) => None,
    }
}

/// 用 `GetAdaptersAddresses` 列出所有启用网卡的 IPv4 地址。
fn adapter_ipv4_addresses() -> Vec<Ipv4Addr> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    const ERROR_BUFFER_OVERFLOW: u32 = 234;
    let mut size: u32 = 16 * 1024;
    let mut buffer: Vec<u8> = Vec::new();
    // 第一次调用只为拿所需长度；长度不够就按新长度重试。
    for _ in 0..3 {
        buffer = vec![0u8; size as usize];
        let result = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        if result == 0 {
            break;
        }
        if result == ERROR_BUFFER_OVERFLOW && size as usize > buffer.len() {
            continue;
        }
        buffer.clear();
        break;
    }
    if buffer.is_empty() {
        return Vec::new();
    }
    let mut addresses = Vec::new();
    let mut current = buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
    while !current.is_null() {
        let adapter = unsafe { &*current };
        // 只取已启用的网卡（OperStatus == IfOperStatusUp == 1）。
        if adapter.OperStatus.0 == 1 {
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                let entry = unsafe { &*unicast };
                if let Some(address) = ipv4_from_sockaddr(entry.Address.lpSockaddr) {
                    addresses.push(address);
                }
                unicast = entry.Next;
            }
        }
        current = adapter.Next;
    }
    addresses
}

/// 从 `SOCKADDR` 里读出 IPv4 地址（非 IPv4 返回 `None`）。
///
/// `sockaddr_in` 布局：family(u16) + port(u16) + addr(4 字节，网络序)。
fn ipv4_from_sockaddr(sockaddr: *mut windows::Win32::Networking::WinSock::SOCKADDR) -> Option<Ipv4Addr> {
    if sockaddr.is_null() {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(sockaddr as *const u8, 8) };
    // AF_INET = 2（小端 u16：低字节在前）。
    if bytes[0] != 2 || bytes[1] != 0 {
        return None;
    }
    Some(Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]))
}

/// 防火墙里是否已有对应的入站放行规则（查询不需要管理员权限）。
pub fn lan_rule_exists(port: u16) -> bool {
    let Ok(output) = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "show",
            "rule",
            &format!("name={LAN_RULE_NAME}"),
        ])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    // 规则存在且端口匹配才算数。
    text.contains(LAN_RULE_NAME) && text.contains(&port.to_string())
}

/// 放行局域网入站端口（**需要管理员权限**）。
///
/// 失败时返回错误信息，界面据此提示用户「以管理员身份运行」。
pub fn allow_lan_port(port: u16) -> Result<()> {
    let _ = remove_lan_rule();
    run_netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &format!("name={LAN_RULE_NAME}"),
        "dir=in",
        "action=allow",
        "protocol=TCP",
        &format!("localport={port}"),
    ])
}

/// 撤销局域网入站放行规则（**需要管理员权限**）。
pub fn remove_lan_rule() -> Result<()> {
    run_netsh(&[
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        &format!("name={LAN_RULE_NAME}"),
    ])
}

/// 执行 netsh 子命令；失败时把 stderr 带回来（权限不足的提示最常见）。
fn run_netsh(args: &[&str]) -> Result<()> {
    let output = std::process::Command::new("netsh")
        .args(args)
        .output()
        .map_err(|error| {
            Error::Io(std::io::Error::other(format!(
                "netsh advfirewall failed: {error}"
            )))
        })?;
    if output.status.success() {
        return Ok(());
    }
    let message = String::from_utf8_lossy(&output.stderr);
    let message = message.trim();
    Err(Error::internal(if message.is_empty() {
        "netsh advfirewall failed (administrator privileges are required)".to_string()
    } else {
        format!("netsh advfirewall failed: {message}")
    }))
}
