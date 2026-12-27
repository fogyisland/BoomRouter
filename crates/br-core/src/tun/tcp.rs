//! TUN 的 TCP 状态机：把本地 TCP 连接映射到代理上游。
//!
//! 只实现代理场景需要的部分：三次握手、按序交付数据、ACK/FIN/RST 处理。
//! 不做重传（由客户端重传触发重复 ACK 兜底）、不做拥塞控制与窗口伸缩。

use std::collections::VecDeque;

use crate::error::Result;

use super::packet::{tcp_flags, TcpSegment};

/// TCP 流状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    /// 已收到 SYN，等待对方 ACK。
    SynReceived,
    /// 连接建立。
    Established,
    /// 对方发来 FIN，等待上游结束后回 FIN。
    FinReceived,
    /// 已发出 FIN，等待对方 FIN。
    FinSent,
    /// 双向关闭。
    Closed,
}

/// 一次 TCP 处理的结果。
#[derive(Debug, Default)]
pub struct TcpOutcome {
    /// 需要回给客户端的 IP 层数据包。
    pub replies: Vec<Vec<u8>>,
    /// 需要送到上游的字节。
    pub to_upstream: Vec<u8>,
    /// 上游已结束（对端收到 FIN）。
    pub upstream_closed: bool,
    /// 连接被复位。
    pub reset: bool,
}

/// TCP 流状态机。
#[derive(Debug)]
pub struct TcpFlow {
    pub source_port: u16,
    pub destination_port: u16,
    /// 客户端（TUN 内）地址：v4 存前 4 字节（后 12 字节为 0），v6 存全 16 字节。
    pub source_ip: [u8; 16],
    /// 目标地址：同上。
    pub destination_ip: [u8; 16],
    /// 地址族：`true` 为 IPv6。
    pub ipv6: bool,
    pub state: TcpState,
    /// 我们使用的初始序号。
    pub initial_sequence: u32,
    /// 下一个要发送的序号。
    pub next_sequence: u32,
    /// 期望收到的下一个序号。
    pub receive_next: u32,
    /// 尚未交付给上游的数据（乱序到达时暂存）。
    pending: VecDeque<(u32, Vec<u8>)>,
    /// 已交付给上游的字节数（调试用）。
    pub delivered: u64,
}

impl TcpFlow {
    /// 创建一个新流（收到 SYN 时调用）。
    pub fn new(
        source_ip: [u8; 4],
        source_port: u16,
        destination_ip: [u8; 4],
        destination_port: u16,
        initial_sequence: u32,
    ) -> Self {
        let mut source = [0u8; 16];
        source[..4].copy_from_slice(&source_ip);
        let mut destination = [0u8; 16];
        destination[..4].copy_from_slice(&destination_ip);
        Self {
            source_port,
            destination_port,
            source_ip: source,
            destination_ip: destination,
            ipv6: false,
            state: TcpState::SynReceived,
            initial_sequence,
            next_sequence: initial_sequence,
            receive_next: 0,
            pending: VecDeque::new(),
            delivered: 0,
        }
    }

    /// 创建一个 IPv6 流。
    pub fn new_v6(
        source_ip: [u8; 16],
        source_port: u16,
        destination_ip: [u8; 16],
        destination_port: u16,
        initial_sequence: u32,
    ) -> Self {
        Self {
            source_port,
            destination_port,
            source_ip,
            destination_ip,
            ipv6: true,
            state: TcpState::SynReceived,
            initial_sequence,
            next_sequence: initial_sequence,
            receive_next: 0,
            pending: VecDeque::new(),
            delivered: 0,
        }
    }

    /// 处理一个来自客户端的 TCP 段。
    pub fn handle(&mut self, segment: &TcpSegment) -> Result<TcpOutcome> {
        let mut outcome = TcpOutcome::default();
        if segment.flags & tcp_flags::RST != 0 {
            self.state = TcpState::Closed;
            outcome.reset = true;
            return Ok(outcome);
        }
        if segment.flags & tcp_flags::SYN != 0 && segment.flags & tcp_flags::ACK == 0 {
            // 重复的 SYN：重发 SYN-ACK。
            self.receive_next = segment.sequence.wrapping_add(1);
            let reply = self.build_reply(tcp_flags::SYN | tcp_flags::ACK, &[]);
            outcome.replies.push(reply);
            return Ok(outcome);
        }
        if self.state == TcpState::SynReceived && segment.flags & tcp_flags::ACK != 0 {
            self.state = TcpState::Established;
            self.receive_next = match self.receive_next {
                0 => segment.sequence,
                current => current,
            };
        }
        // 数据（含乱序）：按序号插入队列，再按序交付。
        if !segment.payload.is_empty() {
            let position = self
                .pending
                .iter()
                .position(|(sequence, _)| !TcpSegment::is_before(*sequence, segment.sequence))
                .unwrap_or(self.pending.len());
            self.pending
                .insert(position, (segment.sequence, segment.payload.clone()));
            self.deliver_in_order(&mut outcome);
        }
        // FIN：确认对方结束。
        if segment.flags & tcp_flags::FIN != 0 {
            let end = segment.sequence.wrapping_add(segment.payload.len() as u32);
            if TcpSegment::is_before(self.receive_next, end) {
                self.receive_next = end.wrapping_add(1);
            }
            self.state = TcpState::FinReceived;
            outcome.upstream_closed = true;
        }
        // 需要 ACK（握手完成、收到数据或 FIN）。
        if self.state != TcpState::Closed
            && (segment.flags & tcp_flags::ACK != 0
                || !segment.payload.is_empty()
                || segment.flags & tcp_flags::FIN != 0)
        {
            let reply = self.build_reply(tcp_flags::ACK, &[]);
            outcome.replies.push(reply);
        }
        Ok(outcome)
    }

    /// 把按序到达的数据交给上游。
    fn deliver_in_order(&mut self, outcome: &mut TcpOutcome) {
        while let Some((sequence, data)) = self.pending.front().cloned() {
            if sequence == self.receive_next {
                self.pending.pop_front();
                self.receive_next = self.receive_next.wrapping_add(data.len() as u32);
                outcome.to_upstream.extend_from_slice(&data);
            } else if TcpSegment::is_before(sequence, self.receive_next) {
                // 已经交付过的数据：丢弃并重新确认。
                self.pending.pop_front();
            } else {
                // 乱序：等待前面的数据。
                break;
            }
        }
    }

    /// 把上游的数据封装成 TCP 段返回给客户端。
    pub fn push_upstream(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let mut replies = Vec::new();
        if self.state == TcpState::Closed || self.state == TcpState::FinSent {
            return replies;
        }
        if data.is_empty() {
            return replies;
        }
        let segment = TcpSegment::build(
            self.destination_port,
            self.source_port,
            self.next_sequence,
            self.receive_next,
            tcp_flags::ACK | tcp_flags::PSH,
            65535,
            data,
        );
        self.next_sequence = self.next_sequence.wrapping_add(data.len() as u32);
        replies.push(self.wrap(segment));
        replies
    }

    /// 上游结束：发送 FIN。
    pub fn close_upstream(&mut self) -> Vec<Vec<u8>> {
        if self.state == TcpState::Closed || self.state == TcpState::FinSent {
            return Vec::new();
        }
        let segment = TcpSegment::build(
            self.destination_port,
            self.source_port,
            self.next_sequence,
            self.receive_next,
            tcp_flags::FIN | tcp_flags::ACK,
            65535,
            &[],
        );
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.state = TcpState::FinSent;
        vec![self.wrap(segment)]
    }

    /// 客户端 FIN 之后不再发送数据。
    pub fn is_done(&self) -> bool {
        self.state == TcpState::Closed
    }

    /// 构造回复段（源端口是客户端的目的端口）。
    fn build_reply(&self, flags: u8, payload: &[u8]) -> Vec<u8> {
        let segment = TcpSegment::build(
            self.destination_port,
            self.source_port,
            self.next_sequence,
            self.receive_next,
            flags,
            65535,
            payload,
        );
        self.wrap(segment)
    }

    /// 给 TCP 段套上 IP 头（按流自身的地址族选择 v4 / v6）。
    fn wrap(&self, segment: Vec<u8>) -> Vec<u8> {
        if self.ipv6 {
            super::packet::build_ipv6_tcp(
                self.destination_ip,
                self.source_ip,
                &segment,
            )
        } else {
            super::packet::build_ipv4_tcp(
                self.destination_ip[..4]
                    .try_into()
                    .unwrap_or([0, 0, 0, 0]),
                self.source_ip[..4].try_into().unwrap_or([0, 0, 0, 0]),
                &segment,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::packet::IpPacket;

    fn segment(
        source_port: u16,
        destination_port: u16,
        sequence: u32,
        acknowledgement: u32,
        flags: u8,
        payload: &[u8],
    ) -> TcpSegment {
        TcpSegment::parse(&TcpSegment::build(
            source_port,
            destination_port,
            sequence,
            acknowledgement,
            flags,
            65535,
            payload,
        ))
            .unwrap()
    }

    fn client_syn() -> TcpSegment {
        segment(5000, 80, 100, 0, tcp_flags::SYN, &[])
    }

    #[test]
    fn handshake_completes_and_data_flows() {
        let mut flow = TcpFlow::new([10, 0, 0, 2], 5000, [93, 184, 216, 34], 80, 9000);
        // 1) SYN
        let outcome = flow.handle(&client_syn()).unwrap();
        assert_eq!(outcome.replies.len(), 1);
        assert_eq!(flow.state, TcpState::SynReceived);
        // 2) ACK
        let ack = segment(5000, 80, 101, 9001, tcp_flags::ACK, &[]);
        let outcome = flow.handle(&ack).unwrap();
        assert!(outcome.to_upstream.is_empty());
        assert_eq!(flow.state, TcpState::Established);
        // 3) 数据
        let data = segment(5000, 80, 101, 9001, tcp_flags::ACK | tcp_flags::PSH, b"hello");
        let outcome = flow.handle(&data).unwrap();
        assert_eq!(outcome.to_upstream, b"hello");
        assert_eq!(outcome.replies.len(), 1);
        // 4) 上游回数据
        let replies = flow.push_upstream(b"world");
        assert_eq!(replies.len(), 1);
        let parsed = IpPacket::parse(&replies[0]).unwrap();
        let segment = TcpSegment::parse(&parsed.payload).unwrap();
        assert_eq!(segment.payload, b"world");
        assert_eq!(segment.source_port, 80);
        assert_eq!(segment.destination_port, 5000);
    }

    #[test]
    fn out_of_order_data_waits_for_gap() {
        let mut flow = TcpFlow::new([10, 0, 0, 2], 5000, [93, 184, 216, 34], 80, 9000);
        let ack = segment(5000, 80, 101, 9001, tcp_flags::ACK, &[]);
        flow.handle(&ack).unwrap();
        // 先收到后面的数据
        let later = segment(5000, 80, 106, 9001, tcp_flags::ACK | tcp_flags::PSH, b"world");
        let outcome = flow.handle(&later).unwrap();
        assert!(outcome.to_upstream.is_empty());
        let first = segment(5000, 80, 101, 9001, tcp_flags::ACK | tcp_flags::PSH, b"hello");
        let outcome = flow.handle(&first).unwrap();
        assert_eq!(outcome.to_upstream, b"helloworld");
    }

    #[test]
    fn fin_marks_upstream_closed_and_our_fin_is_sent() {
        let mut flow = TcpFlow::new([10, 0, 0, 2], 5000, [93, 184, 216, 34], 80, 9000);
        let ack = segment(5000, 80, 101, 9001, tcp_flags::ACK, &[]);
        flow.handle(&ack).unwrap();
        let fin = segment(5000, 80, 101, 9001, tcp_flags::ACK | tcp_flags::FIN, &[]);
        let outcome = flow.handle(&fin).unwrap();
        assert!(outcome.upstream_closed);
        assert_eq!(flow.state, TcpState::FinReceived);
        // 上游结束后向客户端回 FIN，完成双向关闭
        let replies = flow.close_upstream();
        assert_eq!(replies.len(), 1);
        assert_eq!(flow.state, TcpState::FinSent);
    }

    #[test]
    fn reset_closes_the_flow() {
        let mut flow = TcpFlow::new([10, 0, 0, 2], 5000, [93, 184, 216, 34], 80, 9000);
        let rst = segment(5000, 80, 101, 9001, tcp_flags::RST, &[]);
        let outcome = flow.handle(&rst).unwrap();
        assert!(outcome.reset);
        assert_eq!(flow.state, TcpState::Closed);
        assert!(flow.is_done());
    }

    #[test]
    fn duplicate_syn_replays_syn_ack() {
        let mut flow = TcpFlow::new([10, 0, 0, 2], 5000, [93, 184, 216, 34], 80, 9000);
        let first = flow.handle(&client_syn()).unwrap();
        let second = flow.handle(&client_syn()).unwrap();
        assert_eq!(first.replies.len(), 1);
        assert_eq!(second.replies.len(), 1);
    }

    #[test]
    fn ipv6_flow_wraps_replies_with_ipv6_headers() {
        let mut flow = TcpFlow::new_v6(
            [0xfd_u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            5000,
            [0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11],
            80,
            9000,
        );
        let outcome = flow.handle(&client_syn()).unwrap();
        assert_eq!(outcome.replies.len(), 1);
        let packet = IpPacket::parse(&outcome.replies[0]).unwrap();
        assert_eq!(packet.protocol, super::super::packet::IpProtocol::V6);
        assert_eq!(
            std::net::IpAddr::from(packet.source).to_string(),
            "2606:4700::1111"
        );
        // 上游数据同样走 IPv6 头。
        let replies = flow.push_upstream(b"v6-data");
        assert_eq!(replies.len(), 1);
        let packet = IpPacket::parse(&replies[0]).unwrap();
        assert_eq!(packet.protocol, super::super::packet::IpProtocol::V6);
        let segment = TcpSegment::parse(&packet.payload).unwrap();
        assert_eq!(segment.payload, b"v6-data");
    }
}
