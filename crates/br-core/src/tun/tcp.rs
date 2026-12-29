//! TUN 的 TCP 状态机：把本地 TCP 连接映射到代理上游。
//!
//! 只实现代理场景需要的部分：三次握手、按序交付数据、ACK/FIN/RST 处理。
//! 不做重传（由客户端重传触发重复 ACK 兜底）、不做拥塞控制与窗口伸缩。

use std::collections::VecDeque;

use crate::error::Result;

use super::packet::{tcp_flags, TcpSegment};

/// 单个 TCP 段的最大载荷：IP(20) + TCP(20) + 载荷 ≤ 1500（TUN 的 MTU）。
const MAX_PAYLOAD: usize = 1400;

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
    /// 客户端通告的接收窗口（字节；没协商窗口缩放，最大 65535）。
    client_window: u16,
    /// 已发给客户端、尚未被确认的字节数。
    unacked: u32,
    /// 客户端已确认到的序号。
    acked_upto: u32,
    /// 等待发送的上游数据（客户端窗口不足时暂存）。
    out_queue: Vec<u8>,
    /// 上游已结束，等窗口腾出来再把 FIN 发给客户端。
    fin_pending: bool,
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
            client_window: 65_535,
            unacked: 0,
            // 客户端确认到的第一个序号是 ISS+1（SYN 占用一个序号）。
            acked_upto: initial_sequence.wrapping_add(1),
            out_queue: Vec::new(),
            fin_pending: false,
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
            client_window: 65_535,
            unacked: 0,
            acked_upto: initial_sequence.wrapping_add(1),
            out_queue: Vec::new(),
            fin_pending: false,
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
            let reply = self.build_syn_ack();
            // SYN 占用一个序号：后续数据从 ISS+1 开始，否则客户端会裁掉首字节。
            self.next_sequence = self.initial_sequence.wrapping_add(1);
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
        // 记录客户端的接收窗口，并回收已经被确认的字节。
        if segment.flags & tcp_flags::ACK != 0 {
            if segment.window > 0 {
                self.client_window = segment.window;
            }
            let acknowledged = segment.acknowledgement.wrapping_sub(self.acked_upto);
            if acknowledged != 0 && acknowledged <= self.unacked {
                self.unacked -= acknowledged;
            }
            self.acked_upto = segment.acknowledgement;
            // 窗口腾出来了：把之前暂存的数据发出去。
            outcome.replies.extend(self.flush_output());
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
    ///
    /// 数据先入队，再按客户端通告的窗口分段发出：窗口不足时暂存，
    /// 等客户端 ACK 腾出空间后再发（超窗发送会让客户端直接丢弃那段数据）。
    pub fn push_upstream(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        if self.state == TcpState::Closed || self.state == TcpState::FinSent {
            return Vec::new();
        }
        if data.is_empty() {
            return Vec::new();
        }
        self.out_queue.extend_from_slice(data);
        self.flush_output()
    }

    /// 按客户端窗口把暂存的数据分段发出。
    fn flush_output(&mut self) -> Vec<Vec<u8>> {
        let mut replies = Vec::new();
        if self.state == TcpState::Closed {
            return replies;
        }
        while !self.out_queue.is_empty() {
            let window_left = u32::from(self.client_window).saturating_sub(self.unacked);
            if window_left == 0 {
                // 客户端窗口满了：等它的 ACK 再说。
                break;
            }
            let take = window_left
                .min(MAX_PAYLOAD as u32)
                .min(self.out_queue.len() as u32) as usize;
            let chunk: Vec<u8> = self.out_queue.drain(..take).collect();
            let segment = TcpSegment::build(
                self.destination_port,
                self.source_port,
                self.next_sequence,
                self.receive_next,
                tcp_flags::ACK | tcp_flags::PSH,
                65535,
                &chunk,
            );
            self.next_sequence = self.next_sequence.wrapping_add(chunk.len() as u32);
            self.unacked += chunk.len() as u32;
            replies.push(self.wrap(segment));
        }
        // 队列发空了才轮得到 FIN（顺序不能反）。
        if self.fin_pending && self.out_queue.is_empty() {
            self.fin_pending = false;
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
            replies.push(self.wrap(segment));
        }
        replies
    }

    /// 上游结束：发送 FIN（数据还没发完时先排队，等数据发完再发 FIN）。
    pub fn close_upstream(&mut self) -> Vec<Vec<u8>> {
        if self.state == TcpState::Closed || self.state == TcpState::FinSent {
            return Vec::new();
        }
        self.fin_pending = true;
        self.flush_output()
    }

    /// 客户端 FIN 之后不再发送数据。
    pub fn is_done(&self) -> bool {
        self.state == TcpState::Closed
    }

    /// 构造复位（RST）回复：让客户端**立刻**放弃这条连接。
    ///
    /// 用于「DoT 连不上就立刻回退普通 DNS」这类场景 —— 只丢弃 SYN 的话，
    /// 客户端要等 30 秒超时才放弃。
    ///
    /// RFC 793 的序号语义：
    /// - 对端已发 ACK → seq 取对方的确认号、ack = 0、只带 RST；
    /// - 对端只发了 SYN → seq = 0、ack = 对方的序号 + 1、带 RST|ACK。
    ///
    /// 序号错了客户端会直接忽略这个 RST（等于没发）。
    pub fn reset_reply(&self, segment: &TcpSegment) -> Vec<u8> {
        let (sequence, acknowledgement, flags) = if segment.flags & tcp_flags::ACK != 0 {
            (segment.acknowledgement, 0, tcp_flags::RST)
        } else {
            (
                0,
                segment.sequence.wrapping_add(1),
                tcp_flags::RST | tcp_flags::ACK,
            )
        };
        let reply = TcpSegment::build(
            self.destination_port,
            self.source_port,
            sequence,
            acknowledgement,
            flags,
            0,
            &[],
        );
        self.wrap(reply)
    }

    /// 构造 SYN-ACK：序号固定为 ISS（SYN 占用一个序号，数据从 ISS+1 开始）。
    fn build_syn_ack(&self) -> Vec<u8> {
        let segment = TcpSegment::build(
            self.destination_port,
            self.source_port,
            self.initial_sequence,
            self.receive_next,
            tcp_flags::SYN | tcp_flags::ACK,
            65535,
            &[],
        );
        self.wrap(segment)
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

    /// 带接收窗口的客户端段。
    fn segment_with_window(
        sequence: u32,
        acknowledgement: u32,
        flags: u8,
        window: u16,
    ) -> TcpSegment {
        TcpSegment::parse(&TcpSegment::build(
            5000,
            80,
            sequence,
            acknowledgement,
            flags,
            window,
            &[],
        ))
        .unwrap()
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
    fn syn_consumes_one_sequence_number() {
        let mut flow = TcpFlow::new([10, 0, 0, 2], 5000, [93, 184, 216, 34], 80, 9000);
        // SYN → SYN-ACK：序号是 ISS，确认号是客户端 ISN+1。
        let outcome = flow.handle(&client_syn()).unwrap();
        let parsed = IpPacket::parse(&outcome.replies[0]).unwrap();
        let syn_ack = TcpSegment::parse(&parsed.payload).unwrap();
        assert_eq!(syn_ack.sequence, 9000, "SYN-ACK 的序号必须是 ISS");
        assert_eq!(syn_ack.acknowledgement, 101, "SYN-ACK 的确认号是客户端 ISN+1");
        assert_ne!(syn_ack.flags & tcp_flags::SYN, 0);
        // 握手完成后，第一个数据段的序号必须是 ISS+1 —— SYN 占了一个序号。
        let ack = segment(5000, 80, 101, 9001, tcp_flags::ACK, &[]);
        flow.handle(&ack).unwrap();
        let replies = flow.push_upstream(b"HTTP/1.1 200 OK");
        assert_eq!(replies.len(), 1);
        let parsed = IpPacket::parse(&replies[0]).unwrap();
        let data = TcpSegment::parse(&parsed.payload).unwrap();
        assert_eq!(data.sequence, 9001, "数据起始序号必须是 ISS+1，否则客户端会裁掉首字节");
        assert_eq!(data.payload, b"HTTP/1.1 200 OK");
    }

    #[test]
    fn upstream_data_waits_for_the_client_window() {
        let mut flow = TcpFlow::new([10, 0, 0, 2], 5000, [93, 184, 216, 34], 80, 9000);
        flow.handle(&client_syn()).unwrap();
        // 客户端只给了 4 字节的窗口。
        let ack = segment_with_window(101, 9001, tcp_flags::ACK, 4);
        flow.handle(&ack).unwrap();
        let replies = flow.push_upstream(b"hello");
        assert_eq!(replies.len(), 1, "窗口内只能发一段");
        let parsed = IpPacket::parse(&replies[0]).unwrap();
        let data = TcpSegment::parse(&parsed.payload).unwrap();
        assert_eq!(data.payload, b"hell", "不能超过客户端通告的窗口");
        // 客户端确认了 4 字节并把窗口撑开，剩下的数据才发出去。
        let ack = segment_with_window(101, 9005, tcp_flags::ACK, 65535);
        let outcome = flow.handle(&ack).unwrap();
        let data = outcome
            .replies
            .iter()
            .filter_map(|reply| {
                let parsed = IpPacket::parse(reply).ok()?;
                let segment = TcpSegment::parse(&parsed.payload).ok()?;
                (!segment.payload.is_empty()).then_some(segment)
            })
            .next()
            .expect("窗口打开后应把剩余数据发出去");
        assert_eq!(data.payload, b"o");
        assert_eq!(data.sequence, 9005, "续传的序号接在已确认的位置");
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
