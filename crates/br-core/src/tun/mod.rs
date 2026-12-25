//! TUN 透明代理的协议层：IP 包解析、TCP 状态机与 UDP 流。
//!
//! 这一层不依赖具体的 TUN 设备实现，方便用单元测试覆盖；
//! 设备与代理接入在 `br-daemon` 侧完成。

pub mod packet;
pub mod tcp;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};

use crate::error::Result;

use packet::{IpPacket, UdpDatagram};

/// UDP 流的标识：客户端四元组。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpFlowKey {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

/// UDP 流表：把客户端的 UDP 会话映射到上游会话。
#[derive(Debug, Default)]
pub struct UdpFlowTable {
    flows: HashMap<UdpFlowKey, UdpFlow>,
}

impl UdpFlowTable {
    /// 新建空的流表。
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
        }
    }

    /// 查找或创建一个 UDP 流。
    pub fn entry(&mut self, key: UdpFlowKey) -> &mut UdpFlow {
        self.flows.entry(key).or_insert_with(|| UdpFlow {
            key,
            last_seen: std::time::Instant::now(),
        })
    }

    /// 移除一个流。
    pub fn remove(&mut self, key: &UdpFlowKey) -> Option<UdpFlow> {
        self.flows.remove(key)
    }

    /// 当前流数量。
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// 清理空闲超过 `idle` 的流。
    pub fn prune(&mut self, idle: std::time::Duration) -> Vec<UdpFlowKey> {
        let now = std::time::Instant::now();
        let mut removed = Vec::new();
        self.flows.retain(|key, flow| {
            if now.duration_since(flow.last_seen) > idle {
                removed.push(*key);
                false
            } else {
                true
            }
        });
        removed
    }
}

/// 一个 UDP 流。
#[derive(Debug)]
pub struct UdpFlow {
    pub key: UdpFlowKey,
    pub last_seen: std::time::Instant,
}

/// 从 IP 包里提取 UDP 客户端四元组与载荷。
pub fn parse_udp_flow(packet: &IpPacket) -> Result<(UdpFlowKey, Vec<u8>)> {
    let datagram = UdpDatagram::parse(&packet.payload)?;
    let source_ip = Ipv4Addr::from(<[u8; 4]>::try_from(&packet.source[..4]).map_err(|_| {
        crate::error::Error::protocol("tun: invalid IPv4 source address")
    })?);
    let destination_ip = Ipv4Addr::from(
        <[u8; 4]>::try_from(&packet.destination[..4])
            .map_err(|_| crate::error::Error::protocol("tun: invalid IPv4 destination address"))?,
    );
    Ok((
        UdpFlowKey {
            source: SocketAddr::from((source_ip, datagram.source_port)),
            destination: SocketAddr::from((destination_ip, datagram.destination_port)),
        },
        datagram.payload,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::packet::build_ipv4_udp;

    #[test]
    fn parses_udp_flow_from_ipv4_packet() {
        let datagram = packet::UdpDatagram::build(5353, 53, b"query");
        let raw = build_ipv4_udp([192, 168, 1, 10], [8, 8, 8, 8], &datagram);
        let parsed = IpPacket::parse(&raw).unwrap();
        let (key, payload) = parse_udp_flow(&parsed).unwrap();
        assert_eq!(key.source.port(), 5353);
        assert_eq!(key.destination.port(), 53);
        assert_eq!(key.source.ip().to_string(), "192.168.1.10");
        assert_eq!(payload, b"query");
    }

    #[test]
    fn prunes_idle_flows() {
        let mut table = UdpFlowTable::new();
        let key = UdpFlowKey {
            source: "127.0.0.1:1000".parse().unwrap(),
            destination: "127.0.0.1:53".parse().unwrap(),
        };
        table.entry(key);
        assert_eq!(table.len(), 1);
        let removed = table.prune(std::time::Duration::from_millis(0));
        assert_eq!(removed, vec![key]);
        assert!(table.is_empty());
    }
}
