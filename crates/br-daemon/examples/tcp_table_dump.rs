//! 诊断工具：转储本机 TCP 连接表（owner PID 版）。
//!
//! 用法：`cargo run -p br-daemon --example tcp_table_dump`

use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::AF_INET;

fn main() {
    let mut size: u32 = 0;
    unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    println!("required size: {size}");
    if size == 0 {
        return;
    }
    let mut buffer = vec![0u8; size as usize];
    let status = unsafe {
        GetExtendedTcpTable(
            Some(buffer.as_mut_ptr() as *mut std::ffi::c_void),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    println!("status: {status}, size now: {size}");
    let table = unsafe { &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    println!("entries: {}", table.dwNumEntries);
    let base = table.table.as_ptr();
    let filter: Option<u32> = std::env::args()
        .nth(1)
        .and_then(|value| value.parse::<u32>().ok());
    for index in 0..table.dwNumEntries as usize {
        let row = unsafe { *base.add(index) };
        let local_port_raw = row.dwLocalPort & 0xffff;
        if let Some(wanted) = filter {
            let swapped = ((local_port_raw & 0xff) << 8) | ((local_port_raw >> 8) & 0xff);
            if local_port_raw != wanted && swapped != wanted {
                continue;
            }
            println!(
                "raw: local_addr=0x{:08x} local_port=0x{:04x} (swapped {}) remote_addr=0x{:08x} remote_port=0x{:04x} (swapped {}) pid={}",
                row.dwLocalAddr,
                local_port_raw,
                swapped,
                row.dwRemoteAddr,
                row.dwRemotePort & 0xffff,
                ((row.dwRemotePort & 0xff) << 8) | ((row.dwRemotePort >> 8) & 0xff),
                row.dwOwningPid
            );
            continue;
        }
        println!(
            "state={} local=0x{:08x}:{} remote=0x{:08x}:{} pid={}",
            row.dwState,
            row.dwLocalAddr,
            local_port_raw,
            row.dwRemoteAddr,
            row.dwRemotePort & 0xffff,
            row.dwOwningPid
        );
    }
}
