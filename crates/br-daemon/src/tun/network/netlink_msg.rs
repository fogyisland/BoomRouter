//! rtnetlink 协议常量、消息体构造与解析。
//!
//! 与 `netlink.rs` 的套接字收发分离，方便单独核对字段布局：
//!
//! - `nlmsghdr` 16 字节：len / type / flags / seq / pid；
//! - `ifinfomsg` 16 字节：family / pad / type / index / flags / change；
//! - `ifaddrmsg` 8 字节：family / prefixlen / flags / scope / index；
//! - `rtmsg` 12 字节：family / dst_len / src_len / tos / table / protocol / scope / type / flags；
//! - `fib_rule_hdr` 12 字节：family / dst_len / src_len / tos / table / res1 / res2 / action / flags。
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
const FRA_DST: u16 = 1;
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

/// 从内核导出的一条路由（IPv4 / IPv6）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    /// 路由所在表号（RTA_TABLE 优先，缺省取 rtmsg.table）。
    pub table: u32,
    /// 目的前缀长度（默认路由为 0）。
    pub prefix: u8,
    /// 目的地址（默认路由为 None）。
    pub destination: Option<IpAddr>,
    /// 下一跳网关（直连路由为 None）。
    pub gateway: Option<IpAddr>,
    /// 出接口索引。
    pub out_index: u32,
    /// 路由优先级（metric）。
    pub priority: u32,
    /// 路由类型（1 = unicast）。
    pub route_type: u8,
}

impl RouteEntry {
    /// 是否为 IPv6 路由（按目的地址判断；默认路由按网关或以 false 兜底）。
    pub fn is_ipv6(&self) -> bool {
        self.destination
            .map(|address| address.is_ipv6())
            .unwrap_or_else(|| self.gateway.map(|address| address.is_ipv6()).unwrap_or(false))
    }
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

/// 构造 ifaddrmsg + IFA_LOCAL / IFA_ADDRESS（IPv4 / IPv6 通用）。
pub fn address_body(index: u32, address: IpAddr, prefix: u8) -> Vec<u8> {
    let (family, octets): (u8, Vec<u8>) = match address {
        IpAddr::V4(address) => (libc::AF_INET as u8, address.octets().to_vec()),
        IpAddr::V6(address) => (libc::AF_INET6 as u8, address.octets().to_vec()),
    };
    let mut body = Vec::with_capacity(40);
    body.extend_from_slice(&[family, prefix, 0, 0]);
    body.extend_from_slice(&index.to_ne_bytes());
    push_attr(&mut body, IFA_LOCAL, &octets);
    push_attr(&mut body, IFA_ADDRESS, &octets);
    body
}

/// 构造 rtmsg + 可选目的地址 / 出接口 / 网关 / 路由表。
///
/// `family` 显式指定地址族（默认路由目的与网关都为空时无法推断）。
#[allow(clippy::too_many_arguments)]
pub fn route_body(
    index: u32,
    table: u32,
    family: u8,
    destination: Option<IpAddr>,
    prefix: u8,
    gateway: Option<IpAddr>,
) -> Vec<u8> {
    let destination_length = if destination.is_some() { prefix } else { 0 };
    let scope = if gateway.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    let mut body = Vec::with_capacity(56);
    body.extend_from_slice(&[
        family,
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
        push_attr(&mut body, RTA_DST, &address_bytes(destination));
    }
    push_attr(&mut body, RTA_OIF, &index.to_ne_bytes());
    if let Some(gateway) = gateway {
        push_attr(&mut body, RTA_GATEWAY, &address_bytes(gateway));
    }
    push_attr(&mut body, RTA_TABLE, &table.to_ne_bytes());
    body
}

/// 地址的网络字节序表示。
fn address_bytes(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

/// 构造 fib_rule_hdr + 优先级 / 路由表 / 可选入接口名。
///
/// `family` 指定规则匹配的地址族（AF_INET / AF_INET6）。
pub fn rule_body(preference: u32, table: u32, iif: Option<&str>, family: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(40);
    body.extend_from_slice(&[
        family,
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

/// 构造按目的前缀匹配的 `fib_rule_hdr`（`ip rule to <cidr> lookup <table>`）。
///
/// 在 TUN 策略规则之前把发往局域网 / 保留网段的流量交还主路由表，
/// 避免全屋智能设备、跨 VLAN 互访、mDNS / SSDP 组播被吸入 TUN。
pub fn rule_body_to(
    preference: u32,
    table: u32,
    destination: IpAddr,
    prefix: u8,
    family: u8,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(44);
    body.extend_from_slice(&[family, prefix, 0, 0, 0, 0, 0, FR_ACT_TO_TBL]);
    body.extend_from_slice(&0u32.to_ne_bytes());
    push_attr(&mut body, FRA_PRIORITY, &preference.to_ne_bytes());
    push_attr(&mut body, FRA_TABLE, &table.to_ne_bytes());
    push_attr(&mut body, FRA_DST, &address_bytes(destination));
    body
}

/// 解析一条 RTM_NEWROUTE 消息的负载部分（不含 nlmsghdr）。
pub fn parse_route(payload: &[u8]) -> Option<RouteEntry> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let family = payload[0];
    let is_ipv6 = match family {
        value if value == libc::AF_INET as u8 => false,
        value if value == libc::AF_INET6 as u8 => true,
        _ => return None,
    };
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
            RTA_DST if data.len() == 4 && !is_ipv6 => {
                destination = Some(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3])));
            }
            RTA_DST if data.len() == 16 && is_ipv6 => {
                let octets: [u8; 16] = data.try_into().ok()?;
                destination = Some(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            RTA_GATEWAY if data.len() == 4 && !is_ipv6 => {
                gateway = Some(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3])));
            }
            RTA_GATEWAY if data.len() == 16 && is_ipv6 => {
                let octets: [u8; 16] = data.try_into().ok()?;
                gateway = Some(IpAddr::V6(Ipv6Addr::from(octets)));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_attrs(body: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut attrs = Vec::new();
        let mut offset = RTMSG_LEN;
        while offset + RTA_HDR_LEN <= body.len() {
            let length = read_u16(&body[offset..offset + 2]) as usize;
            if length < RTA_HDR_LEN || offset + length > body.len() {
                break;
            }
            let kind = read_u16(&body[offset + 2..offset + 4]) & RTA_TYPE_MASK;
            attrs.push((kind, body[offset + RTA_HDR_LEN..offset + length].to_vec()));
            offset += (length + 3) & !3;
        }
        attrs
    }

    #[test]
    fn rule_body_to_encodes_ipv4_destination_prefix() {
        let body = rule_body_to(
            2020,
            254,
            IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)),
            16,
            libc::AF_INET as u8,
        );
        assert_eq!(body[0], libc::AF_INET as u8);
        assert_eq!(body[1], 16);
        assert_eq!(body[2], 0);
        assert_eq!(body[7], FR_ACT_TO_TBL);
        let attrs = parse_attrs(&body);
        assert_eq!(attrs.len(), 3);
        assert_eq!(attrs[0].0, FRA_PRIORITY);
        assert_eq!(read_u32(&attrs[0].1), 2020);
        assert_eq!(attrs[1].0, FRA_TABLE);
        assert_eq!(read_u32(&attrs[1].1), 254);
        assert_eq!(attrs[2].0, FRA_DST);
        assert_eq!(attrs[2].0, 1);
        assert_eq!(attrs[2].1, vec![192, 168, 0, 0]);
    }

    #[test]
    fn rule_body_to_encodes_ipv6_destination_prefix() {
        let body = rule_body_to(
            2020,
            254,
            IpAddr::V6(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0)),
            8,
            libc::AF_INET6 as u8,
        );
        assert_eq!(body[0], libc::AF_INET6 as u8);
        assert_eq!(body[1], 8);
        let attrs = parse_attrs(&body);
        assert_eq!(attrs.len(), 3);
        assert_eq!(attrs[2].0, FRA_DST);
        assert_eq!(attrs[2].1.len(), 16);
        assert_eq!(attrs[2].1[0], 0xff);
        assert_eq!(attrs[2].1[1], 0x00);
    }
}
