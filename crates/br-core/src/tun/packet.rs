//! TUN 透明代理使用的 IP 包解析与构造。
//!
//! 只实现 TUN 设备需要的部分：IPv4 / IPv6 头、TCP / UDP 头与校验和。

use crate::error::{Error, Result};

/// IPv4 协议号：TCP。
pub const PROTO_TCP: u8 = 6;
/// IPv4 协议号：UDP。
pub const PROTO_UDP: u8 = 17;

/// IPv6 头部固定长度。
pub const IPV6_HEADER_LEN: usize = 40;
/// TCP 头部长度（不含选项）。
pub const TCP_HEADER_LEN: usize = 20;
/// UDP 头部长度。
pub const UDP_HEADER_LEN: usize = 8;

/// IP 层协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpProtocol {
    V4,
    V6,
}

impl IpProtocol {
    /// 由版本号（首字节高 4 位）判断。
    pub fn from_version(version: u8) -> Option<Self> {
        match version {
            4 => Some(IpProtocol::V4),
            6 => Some(IpProtocol::V6),
            _ => None,
        }
    }
}

/// 解析后的 IP 包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpPacket {
    pub protocol: IpProtocol,
    /// 传输层协议号（IPv4 用，IPv6 用下一个头字段）。
    pub next_header: u8,
    pub source: [u8; 16],
    pub destination: [u8; 16],
    /// 传输层载荷。
    pub payload: Vec<u8>,
}

impl IpPacket {
    /// 解析一个完整的 IP 包。
    pub fn parse(packet: &[u8]) -> Result<Self> {
        let first = *packet
            .first()
            .ok_or_else(|| Error::protocol("tun: empty packet"))?;
        let version = first >> 4;
        match IpProtocol::from_version(version) {
            Some(IpProtocol::V4) => Self::parse_v4(packet),
            Some(IpProtocol::V6) => Self::parse_v6(packet),
            None => Err(Error::protocol(format!(
                "tun: unsupported ip version {version}"
            ))),
        }
    }

    fn parse_v4(packet: &[u8]) -> Result<Self> {
        if packet.len() < 20 {
            return Err(Error::protocol("tun: truncated IPv4 header"));
        }
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        if header_len < 20 || packet.len() < header_len {
            return Err(Error::protocol("tun: invalid IPv4 header length"));
        }
        let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        if total_len < header_len || total_len > packet.len() {
            return Err(Error::protocol("tun: invalid IPv4 total length"));
        }
        let protocol = packet[9];
        let mut source = [0u8; 16];
        let mut destination = [0u8; 16];
        source[..4].copy_from_slice(&packet[12..16]);
        destination[..4].copy_from_slice(&packet[16..20]);
        Ok(Self {
            protocol: IpProtocol::V4,
            next_header: protocol,
            source,
            destination,
            payload: packet[header_len..total_len].to_vec(),
        })
    }

    fn parse_v6(packet: &[u8]) -> Result<Self> {
        if packet.len() < IPV6_HEADER_LEN {
            return Err(Error::protocol("tun: truncated IPv6 header"));
        }
        let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
        let end = IPV6_HEADER_LEN + payload_len;
        if end > packet.len() {
            return Err(Error::protocol("tun: invalid IPv6 payload length"));
        }
        let mut source = [0u8; 16];
        let mut destination = [0u8; 16];
        source.copy_from_slice(&packet[8..24]);
        destination.copy_from_slice(&packet[24..40]);
        Ok(Self {
            protocol: IpProtocol::V6,
            next_header: packet[6],
            source,
            destination,
            payload: packet[IPV6_HEADER_LEN..end].to_vec(),
        })
    }

    /// 传输层协议（TCP / UDP）。
    pub fn transport(&self) -> Option<u8> {
        match self.next_header {
            PROTO_TCP => Some(PROTO_TCP),
            PROTO_UDP => Some(PROTO_UDP),
            _ => None,
        }
    }
}

/// TCP 标志位。
pub mod tcp_flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
}

/// 解析后的 TCP 段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSegment {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgement: u32,
    pub flags: u8,
    pub window: u16,
    /// TCP 头部长度（含选项）。
    pub header_len: usize,
    /// 载荷。
    pub payload: Vec<u8>,
}

impl TcpSegment {
    /// 解析 TCP 段。
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < TCP_HEADER_LEN {
            return Err(Error::protocol("tun: truncated TCP header"));
        }
        let header_len = usize::from(data[12] >> 4) * 4;
        if header_len < TCP_HEADER_LEN || data.len() < header_len {
            return Err(Error::protocol("tun: invalid TCP header length"));
        }
        Ok(Self {
            source_port: u16::from_be_bytes([data[0], data[1]]),
            destination_port: u16::from_be_bytes([data[2], data[3]]),
            sequence: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
            acknowledgement: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
            flags: data[13],
            window: u16::from_be_bytes([data[14], data[15]]),
            header_len,
            payload: data[header_len..].to_vec(),
        })
    }

    /// 序列号空间大小。
    pub fn sequence_add(sequence: u32, offset: u32) -> u32 {
        sequence.wrapping_add(offset)
    }

    /// 判断 `sequence` 是否在期望序号之前（已接收过的数据）。
    pub fn is_before(sequence: u32, expected: u32) -> bool {
        sequence.wrapping_sub(expected) > 0x7fff_ffff
    }

    /// 构造一个 TCP 段（不含 IP 头）。
    pub fn build(
        source_port: u16,
        destination_port: u16,
        sequence: u32,
        acknowledgement: u32,
        flags: u8,
        window: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = vec![0u8; TCP_HEADER_LEN + payload.len()];
        out[0..2].copy_from_slice(&source_port.to_be_bytes());
        out[2..4].copy_from_slice(&destination_port.to_be_bytes());
        out[4..8].copy_from_slice(&sequence.to_be_bytes());
        out[8..12].copy_from_slice(&acknowledgement.to_be_bytes());
        out[12] = ((TCP_HEADER_LEN / 4) as u8) << 4;
        out[13] = flags;
        out[14..16].copy_from_slice(&window.to_be_bytes());
        out[TCP_HEADER_LEN..].copy_from_slice(payload);
        out
    }
}

/// 解析后的 UDP 报文。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    pub source_port: u16,
    pub destination_port: u16,
    pub payload: Vec<u8>,
}

impl UdpDatagram {
    /// 解析 UDP 报文。
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < UDP_HEADER_LEN {
            return Err(Error::protocol("tun: truncated UDP header"));
        }
        let length = usize::from(u16::from_be_bytes([data[4], data[5]]));
        if length < UDP_HEADER_LEN || length > data.len() {
            return Err(Error::protocol("tun: invalid UDP length"));
        }
        Ok(Self {
            source_port: u16::from_be_bytes([data[0], data[1]]),
            destination_port: u16::from_be_bytes([data[2], data[3]]),
            payload: data[UDP_HEADER_LEN..length].to_vec(),
        })
    }

    /// 构造 UDP 报文。
    pub fn build(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
        let length = UDP_HEADER_LEN + payload.len();
        let mut out = Vec::with_capacity(length);
        out.extend_from_slice(&source_port.to_be_bytes());
        out.extend_from_slice(&destination_port.to_be_bytes());
        out.extend_from_slice(&(length as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }
}

/// 计算互联网校验和（ one's complement）。
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut index = 0usize;
    while index + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[index], data[index + 1]]));
        index += 2;
    }
    if index < data.len() {
        sum += u32::from(data[index]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 计算 TCP 校验和（IPv4 伪首部）。
pub fn tcp_checksum_v4(
    source: [u8; 4],
    destination: [u8; 4],
    segment: &[u8],
) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&source);
    pseudo.extend_from_slice(&destination);
    pseudo.push(0);
    pseudo.push(PROTO_TCP);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

/// 计算 TCP 校验和（IPv6 伪首部）。
pub fn tcp_checksum_v6(
    source: [u8; 16],
    destination: [u8; 16],
    segment: &[u8],
) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + segment.len());
    pseudo.extend_from_slice(&source);
    pseudo.extend_from_slice(&destination);
    pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    pseudo.push(0);
    pseudo.push(PROTO_TCP);
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

/// 计算 UDP 校验和（IPv4 伪首部）。
pub fn udp_checksum_v4(
    source: [u8; 4],
    destination: [u8; 4],
    datagram: &[u8],
) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + datagram.len());
    pseudo.extend_from_slice(&source);
    pseudo.extend_from_slice(&destination);
    pseudo.push(0);
    pseudo.push(PROTO_UDP);
    pseudo.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(datagram);
    checksum(&pseudo)
}

/// 计算 UDP 校验和（IPv6 伪首部）。
pub fn udp_checksum_v6(
    source: [u8; 16],
    destination: [u8; 16],
    datagram: &[u8],
) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + datagram.len());
    pseudo.extend_from_slice(&source);
    pseudo.extend_from_slice(&destination);
    pseudo.extend_from_slice(&(datagram.len() as u32).to_be_bytes());
    pseudo.push(0);
    pseudo.push(PROTO_UDP);
    pseudo.extend_from_slice(datagram);
    checksum(&pseudo)
}

/// 构造 IPv4 包（含 IPv4 头校验和与 TCP 校验和）。
pub fn build_ipv4_tcp(source: [u8; 4], destination: [u8; 4], segment: &[u8]) -> Vec<u8> {
    let total_len = 20 + segment.len();
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = PROTO_TCP;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet[20..].copy_from_slice(segment);
    let value = tcp_checksum_v4(source, destination, &packet[20..]);
    packet[20 + 16..20 + 18].copy_from_slice(&value.to_be_bytes());
    let header = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&header.to_be_bytes());
    packet
}

/// 构造 IPv4 包（含 IPv4 头校验和与 UDP 校验和）。
pub fn build_ipv4_udp(source: [u8; 4], destination: [u8; 4], datagram: &[u8]) -> Vec<u8> {
    let total_len = 20 + datagram.len();
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = PROTO_UDP;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet[20..].copy_from_slice(datagram);
    let value = udp_checksum_v4(source, destination, &packet[20..]);
    packet[20 + 6..20 + 8].copy_from_slice(&value.to_be_bytes());
    let header = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&header.to_be_bytes());
    packet
}

/// 构造 IPv6 包（TCP 传输层）。
pub fn build_ipv6_tcp(source: [u8; 16], destination: [u8; 16], segment: &[u8]) -> Vec<u8> {
    let payload_len = segment.len();
    let mut packet = vec![0u8; IPV6_HEADER_LEN + payload_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    packet[6] = PROTO_TCP;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source);
    packet[24..40].copy_from_slice(&destination);
    packet[IPV6_HEADER_LEN..].copy_from_slice(segment);
    let value = tcp_checksum_v6(source, destination, &packet[IPV6_HEADER_LEN..]);
    let mut segment = packet[IPV6_HEADER_LEN..].to_vec();
    segment[16..18].copy_from_slice(&value.to_be_bytes());
    packet[IPV6_HEADER_LEN..].copy_from_slice(&segment);
    packet
}

/// 构造 IPv6 包（UDP 传输层）。
pub fn build_ipv6_udp(source: [u8; 16], destination: [u8; 16], datagram: &[u8]) -> Vec<u8> {
    let payload_len = datagram.len();
    let mut packet = vec![0u8; IPV6_HEADER_LEN + payload_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    packet[6] = PROTO_UDP;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source);
    packet[24..40].copy_from_slice(&destination);
    packet[IPV6_HEADER_LEN..].copy_from_slice(datagram);
    let value = udp_checksum_v6(source, destination, &packet[IPV6_HEADER_LEN..]);
    let mut datagram = packet[IPV6_HEADER_LEN..].to_vec();
    datagram[6..8].copy_from_slice(&value.to_be_bytes());
    packet[IPV6_HEADER_LEN..].copy_from_slice(&datagram);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ipv4_tcp() -> Vec<u8> {
        let segment = TcpSegment::build(
            12345,
            443,
            1000,
            2000,
            tcp_flags::SYN | tcp_flags::ACK,
            65535,
            &[],
        );
        build_ipv4_tcp([10, 0, 0, 2], [93, 184, 216, 34], &segment)
    }

    #[test]
    fn parses_ipv4_tcp_packet() {
        let packet = sample_ipv4_tcp();
        let parsed = IpPacket::parse(&packet).unwrap();
        assert_eq!(parsed.protocol, IpProtocol::V4);
        assert_eq!(parsed.next_header, PROTO_TCP);
        assert_eq!(&parsed.source[..4], &[10, 0, 0, 2]);
        assert_eq!(&parsed.destination[..4], &[93, 184, 216, 34]);
        let segment = TcpSegment::parse(&parsed.payload).unwrap();
        assert_eq!(segment.source_port, 12345);
        assert_eq!(segment.destination_port, 443);
        assert_eq!(segment.sequence, 1000);
        assert_eq!(segment.acknowledgement, 2000);
        assert_eq!(segment.flags & tcp_flags::SYN, tcp_flags::SYN);
        assert!(segment.payload.is_empty());
    }

    #[test]
    fn ipv4_header_checksum_is_valid() {
        let packet = sample_ipv4_tcp();
        assert_eq!(checksum(&packet[..20]), 0);
    }

    #[test]
    fn tcp_checksum_is_valid() {
        let packet = sample_ipv4_tcp();
        let segment = &packet[20..];
        assert_eq!(
            tcp_checksum_v4([10, 0, 0, 2], [93, 184, 216, 34], segment),
            0
        );
    }

    #[test]
    fn parses_ipv6_udp_packet() {
        let datagram = UdpDatagram::build(53, 5353, b"hello");
        let packet = build_ipv6_udp([0xfe; 16], [0x20; 16], &datagram);
        let parsed = IpPacket::parse(&packet).unwrap();
        assert_eq!(parsed.protocol, IpProtocol::V6);
        assert_eq!(parsed.next_header, PROTO_UDP);
        let parsed_udp = UdpDatagram::parse(&parsed.payload).unwrap();
        assert_eq!(parsed_udp.source_port, 53);
        assert_eq!(parsed_udp.destination_port, 5353);
        assert_eq!(parsed_udp.payload, b"hello");
    }

    #[test]
    fn rejects_malformed_packets() {
        assert!(IpPacket::parse(&[]).is_err());
        assert!(IpPacket::parse(&[0x45, 0x00]).is_err());
        assert!(TcpSegment::parse(&[0u8; 10]).is_err());
        assert!(UdpDatagram::parse(&[0u8; 4]).is_err());
    }

    #[test]
    fn sequence_helpers_wrap_around() {
        assert!(TcpSegment::is_before(10, 20));
        assert!(!TcpSegment::is_before(20, 20));
        assert!(TcpSegment::sequence_add(u32::MAX, 2) == 1);
    }
}
