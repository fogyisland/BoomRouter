//! 通过 TCP 连接表反查本地进程（用于按应用分流）。

use std::net::Ipv4Addr;

use br_core::error::{Error, Result};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// 找到与给定入站连接匹配的客户端进程名（入站看到的是服务端行，内部会反转四元组匹配客户端）。
pub fn name_for_connection(
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> Result<Option<String>> {
    let pid = match find_pid(remote_ip, remote_port, local_ip, local_port)? {
        Some(pid) => pid,
        None => return Ok(None),
    };
    Ok(process_name(pid))
}

/// 找到与给定出站五元组（如 TUN 捕获的客户端 SYN）匹配的本机进程名（不反转四元组）。
pub fn name_for_outbound_flow(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> Result<Option<String>> {
    let pid = match find_pid(src_ip, src_port, dst_ip, dst_port)? {
        Some(pid) => pid,
        None => return Ok(None),
    };
    Ok(process_name(pid))
}

/// TCP 连接表里的端口以网络字节序存放在 DWORD 的低 16 位。
fn encode_port(port: u16) -> u32 {
    u32::from(u16::from_be_bytes([port.to_be_bytes()[1], port.to_be_bytes()[0]]))
}

fn find_pid(
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> Result<Option<u32>> {
    let mut size: u32 = 0;
    // 首次调用固定返回 ERROR_INSUFFICIENT_BUFFER，用它来查询需要的缓冲区大小。
    unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            windows::Win32::Networking::WinSock::AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if size == 0 {
        return Ok(None);
    }
    let mut buffer = vec![0u8; size as usize];
    let status = unsafe {
        GetExtendedTcpTable(
            Some(buffer.as_mut_ptr() as *mut std::ffi::c_void),
            &mut size,
            false,
            windows::Win32::Networking::WinSock::AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != 0 {
        return Err(Error::internal(format!(
            "GetExtendedTcpTable failed with status {status}"
        )));
    }

    // Windows 的 TCP 连接表里地址按主机字节序存放（小端），端口按网络字节序。
    let local_addr = u32::from_le_bytes(local_ip.octets());
    let remote_addr = u32::from_le_bytes(remote_ip.octets());
    let table = unsafe { &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let base = table.table.as_ptr();
    for index in 0..count {
        let row = unsafe { *base.add(index) };
        if (row.dwLocalPort & 0xffff) != encode_port(local_port) {
            continue;
        }
        if (row.dwRemotePort & 0xffff) != encode_port(remote_port) {
            continue;
        }
        if row.dwLocalAddr != local_addr || row.dwRemoteAddr != remote_addr {
            continue;
        }
        return Ok(Some(row.dwOwningPid));
    }
    Ok(None)
}

/// 找到与给定本地 UDP 端点匹配的本机进程名（UDP 表不含远端地址，只能按本地 IP+端口匹配）。
///
/// TUN 捕获的 UDP 报文源 IP:端口即应用 socket 的本地端点，因此可用它反查属主进程，
/// 让 `process:` 规则在 TUN + UDP 下同样生效（TCP 侧见 `name_for_outbound_flow`）。
pub fn name_for_outbound_udp(local_ip: Ipv4Addr, local_port: u16) -> Result<Option<String>> {
    let mut size: u32 = 0;
    unsafe {
        GetExtendedUdpTable(
            None,
            &mut size,
            false,
            windows::Win32::Networking::WinSock::AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if size == 0 {
        return Ok(None);
    }
    let mut buffer = vec![0u8; size as usize];
    let status = unsafe {
        GetExtendedUdpTable(
            Some(buffer.as_mut_ptr() as *mut std::ffi::c_void),
            &mut size,
            false,
            windows::Win32::Networking::WinSock::AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if status != 0 {
        return Err(Error::internal(format!(
            "GetExtendedUdpTable failed with status {status}"
        )));
    }
    let local_addr = u32::from_le_bytes(local_ip.octets());
    let table = unsafe { &*(buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let base = table.table.as_ptr();
    for index in 0..count {
        let row = unsafe { *base.add(index) };
        if (row.dwLocalPort & 0xffff) != encode_port(local_port) {
            continue;
        }
        if row.dwLocalAddr != local_addr {
            continue;
        }
        return Ok(process_name(row.dwOwningPid));
    }
    Ok(None)
}

fn process_name(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buffer = [0u16; 260];
        let mut size = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buffer.as_mut_ptr()),
            &mut size,
        );
        let _ = CloseHandle(handle);
        if ok.is_err() {
            return None;
        }
        let path = String::from_utf16_lossy(&buffer[..size as usize]);
        let name = path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name.is_empty() {
            None
        } else {
            Some(name)
        }
    }
}
