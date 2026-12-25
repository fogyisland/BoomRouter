//! 诊断工具：查询某个 TCP 四元组对应的本地进程名。
//!
//! 用法：`cargo run -p br-daemon --example proc_lookup -- <local_ip> <local_port> <remote_ip> <remote_port>`

use std::net::Ipv4Addr;

use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::AF_INET;

fn encode_port(port: u16) -> u32 {
    u32::from(u16::from_be_bytes([port.to_be_bytes()[1], port.to_be_bytes()[0]]))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 4 {
        eprintln!("usage: proc_lookup <local_ip> <local_port> <remote_ip> <remote_port>");
        std::process::exit(2);
    }
    let local_ip: Ipv4Addr = match args[0].parse() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("invalid local ip: {error}");
            std::process::exit(2);
        }
    };
    let local_port: u16 = match args[1].parse() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("invalid local port: {error}");
            std::process::exit(2);
        }
    };
    let remote_ip: Ipv4Addr = match args[2].parse() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("invalid remote ip: {error}");
            std::process::exit(2);
        }
    };
    let remote_port: u16 = match args[3].parse() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("invalid remote port: {error}");
            std::process::exit(2);
        }
    };

    let want_local_port = encode_port(local_port);
    let want_remote_port = encode_port(remote_port);
    let want_local_addr = u32::from_le_bytes(local_ip.octets());
    let want_remote_addr = u32::from_le_bytes(remote_ip.octets());
    println!(
        "want: local=0x{want_local_addr:08x}:{want_local_port:04x} remote=0x{want_remote_addr:08x}:{want_remote_port:04x}"
    );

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
    if size == 0 {
        println!("table unavailable");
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
    println!("status={status} entries_bytes={size}");
    let table = unsafe { &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let base = table.table.as_ptr();
    for index in 0..table.dwNumEntries as usize {
        let row = unsafe { *base.add(index) };
        if (row.dwLocalPort & 0xffff) != want_local_port {
            continue;
        }
        println!(
            "candidate: local=0x{:08x}:{:04x} remote=0x{:08x}:{:04x} pid={} addr_match={} port_match={}",
            row.dwLocalAddr,
            row.dwLocalPort & 0xffff,
            row.dwRemoteAddr,
            row.dwRemotePort & 0xffff,
            row.dwOwningPid,
            row.dwLocalAddr == want_local_addr && row.dwRemoteAddr == want_remote_addr,
            (row.dwRemotePort & 0xffff) == want_remote_port
        );
    }

    match br_daemon::win::process_name_for_socket(local_ip, local_port, remote_ip, remote_port) {
        Ok(Some(name)) => println!("result: {name}"),
        Ok(None) => println!("result: (not found)"),
        Err(error) => {
            eprintln!("lookup failed: {error}");
            std::process::exit(1);
        }
    }
}
