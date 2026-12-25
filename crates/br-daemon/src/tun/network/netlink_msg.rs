//! rtnetlink 协议常量、消息体构造与解析。
//!
//! 与 `netlink.rs` 的套接字收发分离，方便单独核对字段布局：
//!
//! - `nlmsghdr` 16 字节：len / type / flags / seq / pid；
//! - `ifinfomsg` 16 字节：family / pad / type / index / flags / change；
//! - `ifaddrmsg` 8 字节：family / prefixlen / flags / scope / index；
//! - `rtmsg` 12 字节：family / dst_len / src_len / tos / table / protocol / scope / type / flags；
//! - `fib_rule_hdr` 12 字节：family / dst_len / src_len / tos / table / res1 / res2 / action / flags。
use std::net::Ipv4Addr;

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_HDR_LEN: usize = 16;

pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_DUMP: u16 = 0x300;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_TABLE: u16 = 15;

/// rtmsg 头部长度（family..type 8 字节 + flags 4 字节）。
pub const RTMSG_LEN: usize = 12;
/// 属性头长度（rta_len + rta_type）。
const RTA_HDR_LEN: usize = 4;
/// 属性类型掩码（去掉 NLA_F_NESTED / NLA_F_NET_BYTEORDER 标志位）。
const RTA_TYPE_MASK: u16 = 0x3fff;

const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const FR_ACT_TO_TBL: u8 = 1;

/// 从内核导出的一条 IPv4 路由。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    /// 路由所在表号（RTA_TABLE 优先，缺省取 rtmsg.table）。
    pub table: u32,
    /// 目的前缀长度（默认路由为 0）。
    pub prefix: u8,
    /// 目的地址（默认路由为 None）。
    pub destination: Option<Ipv4Addr>,
    /// 下一跳网关（直连路由为 None）。
    pub gateway: Option<Ipv4Addr>,
    /// 出接口索引。
    pub out_index: u32,
    /// 路由优先级（metric）。
    pub priority: u32,
    /// 路由类型（1 = unicast）。
    pub route_type: u8,
}

/// 追加一个 4 字节对齐的 rtnetlink 属性。
fn push_attr(buffer: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let length = (4 + data.len()) as u16;
    buffer.extend_from_slice(&length.to_ne_bytes());
    buffer.extend_from_slice(&kind.to_ne_bytes());
    buffer.extend_from_slice(data);
    while buffer.len() % 4 != 0 {
        buffer.push(0);
    }
}

/// 构造 ifaddrmsg + IFA_LOCAL / IFA_ADDRESS。
pub fn address_body(index: u32, address: Ipv4Addr, prefix: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    body.extend_from_slice(&[libc::AF_INET as u8, prefix, 0, 0]);
    body.extend_from_slice(&index.to_ne_bytes());
    let octets = address.octets();
    push_attr(&mut body, IFA_LOCAL, &octets);
    push_attr(&mut body, IFA_ADDRESS, &octets);
    body
}

/// 构造 rtmsg + 可选目的地址 / 出接口 / 网关 / 路由表。
pub fn route_body(
    index: u32,
    table: u32,
    destination: Option<Ipv4Addr>,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
) -> Vec<u8> {
    let destination_length = if destination.is_some() { prefix } else { 0 };
    let scope = if gateway.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    let mut body = Vec::with_capacity(48);
    body.extend_from_slice(&[
        libc::AF_INET as u8,
        destination_length,
        0,
        0,
        0,
        RTPROT_BOOT,
        scope,
        RTN_UNICAST,
    ]);
    body.extend_from_slice(&0u32.to_ne_bytes());
    if let Some(destination) = destination {
        push_attr(&mut body, RTA_DST, &destination.octets());
    }
    push_attr(&mut body, RTA_OIF, &index.to_ne_bytes());
    if let Some(gateway) = gateway {
        push_attr(&mut body, RTA_GATEWAY, &gateway.octets());
    }
    push_attr(&mut body, RTA_TABLE, &table.to_ne_bytes());
    body
}

/// 构造 fib_rule_hdr + 优先级 / 路由表 / 可选入接口名。
pub fn rule_body(preference: u32, table: u32, iif: Option<&str>) -> Vec<u8> {
    let mut body = Vec::with_capacity(40);
    body.extend_from_slice(&[
        libc::AF_INET as u8,
        0,
        0,
        0,
        0,
        0,
        0,
        FR_ACT_TO_TBL,
    ]);
    body.extend_from_slice(&0u32.to_ne_bytes());
    push_attr(&mut body, FRA_PRIORITY, &preference.to_ne_bytes());
    push_attr(&mut body, FRA_TABLE, &table.to_ne_bytes());
    if let Some(name) = iif {
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        push_attr(&mut body, FRA_IIFNAME, &bytes);
    }
    body
}

/// 解析一条 RTM_NEWROUTE 消息的负载部分（不含 nlmsghdr）。
pub fn parse_route(payload: &[u8]) -> Option<RouteEntry> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let family = payload[0];
    if family != libc::AF_INET as u8 {
        return None;
    }
    let prefix = payload[1];
    let mut table = u32::from(payload[4]);
    let route_type = payload[7];
    let mut destination = None;
    let mut gateway = None;
    let mut out_index = 0u32;
    let mut priority = 0u32;

    let mut offset = RTMSG_LEN;
    while offset + RTA_HDR_LEN <= payload.len() {
        let length = read_u16(&payload[offset..offset + 2]) as usize;
        let kind = read_u16(&payload[offset + 2..offset + 4]) & RTA_TYPE_MASK;
        if length < RTA_HDR_LEN || offset + length > payload.len() {
            break;
        }
        let data = &payload[offset + RTA_HDR_LEN..offset + length];
        match kind {
            RTA_DST if data.len() == 4 => {
                destination = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
            }
            RTA_GATEWAY if data.len() == 4 => {
                gateway = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
            }
            RTA_OIF if data.len() == 4 => out_index = read_u32(data),
            RTA_PRIORITY if data.len() == 4 => priority = read_u32(data),
            RTA_TABLE if data.len() == 4 => table = read_u32(data),
            _ => {}
        }
        offset += (length + 3) & !3;
    }
    Some(RouteEntry {
        table,
        prefix,
        destination,
        gateway,
        out_index,
        priority,
        route_type,
    })
}

/// 读取本机字节序 u16。
pub fn read_u16(bytes: &[u8]) -> u16 {
    let mut raw = [0u8; 2];
    raw.copy_from_slice(bytes);
    u16::from_ne_bytes(raw)
}

/// 读取本机字节序 u32。
pub fn read_u32(bytes: &[u8]) -> u32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(bytes);
    u32::from_ne_bytes(raw)
}

/// 读取本机字节序 i32。
pub fn read_i32(bytes: &[u8]) -> i32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(bytes);
    i32::from_ne_bytes(raw)
}
