//! Linux 路由/地址/策略规则的 rtnetlink 最小实现。
//!
//! 路由器（尤其是小米 BE6500 这类原厂固件）不保证提供完整的 `ip` 命令，
//! 因此这里直接通过 `NETLINK_ROUTE` 套接字完成：
//!
//! - 接口拉起（RTM_NEWLINK）
//! - IPv4 地址增删（RTM_NEWADDR / RTM_DELADDR）
//! - 路由增删（RTM_NEWROUTE / RTM_DELROUTE，支持自定义路由表）
//! - 策略规则增删（RTM_NEWRULE / RTM_DELRULE）
//!
//! 所有操作都同步等待内核 ACK，错误直接返回，不做静默吞错。
//! 消息体构造与解析见 `netlink_msg.rs`。
use std::ffi::{CStr, CString};
use std::io;
use std::net::IpAddr;
use std::os::raw::c_int;

use br_core::error::{Error, Result};

use super::netlink_msg::{
    address_body, parse_route, read_i32, read_u16, read_u32, route_body, rule_body,
    rule_body_to, RouteEntry,
    NLMSG_DONE, NLMSG_ERROR, NLMSG_HDR_LEN, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL,
    NLM_F_REPLACE, NLM_F_REQUEST, RTM_DELADDR, RTM_DELROUTE, RTM_DELRULE, RTM_GETROUTE,
    RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE, RTM_NEWRULE, RTMSG_LEN,
};

/// 读取 netlink 回复的超时时间（秒），避免内核异常时永久阻塞。
const RECV_TIMEOUT_SECS: i64 = 5;

/// 一个已绑定的 NETLINK_ROUTE 套接字。
pub struct Netlink {
    fd: c_int,
    seq: u32,
}

impl Netlink {
    /// 打开并绑定 netlink 套接字。
    pub fn open() -> Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(Error::Io(io::Error::last_os_error()).context("open netlink route socket"));
        }
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let bind_result = unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bind_result < 0 {
            let error = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(Error::Io(error).context("bind netlink route socket"));
        }
        // 设置接收超时，内核无响应时返回错误而不是永久阻塞
        let timeout = libc::timeval {
            tv_sec: RECV_TIMEOUT_SECS as _,
            tv_usec: 0,
        };
        let timeout_result = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if timeout_result < 0 {
            let error = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(Error::Io(error).context("set netlink receive timeout"));
        }
        Ok(Self { fd, seq: 0 })
    }

    /// 拉起指定接口（仅置 IFF_UP，不改动其它标志）。
    pub fn link_up(&mut self, index: u32) -> Result<()> {
        let mut body = Vec::with_capacity(16);
        body.extend_from_slice(&[libc::AF_UNSPEC as u8, 0]);
        body.extend_from_slice(&0u16.to_ne_bytes());
        body.extend_from_slice(&(index as i32).to_ne_bytes());
        body.extend_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
        body.extend_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
        self.request(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, &body, "link up")
    }

    /// 为接口添加（或替换）地址（IPv4 / IPv6 通用）。
    pub fn add_address(&mut self, index: u32, address: IpAddr, prefix: u8) -> Result<()> {
        let body = address_body(index, address, prefix);
        self.request(
            RTM_NEWADDR,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            &body,
            "add address",
        )
    }

    /// 删除接口上的地址（IPv4 / IPv6 通用）。
    pub fn delete_address(&mut self, index: u32, address: IpAddr, prefix: u8) -> Result<()> {
        let body = address_body(index, address, prefix);
        self.request(
            RTM_DELADDR,
            NLM_F_REQUEST | NLM_F_ACK,
            &body,
            "delete address",
        )
    }

    /// 替换路由（默认路由或主机路由，IPv4 / IPv6 通用）。
    #[allow(clippy::too_many_arguments)]
    pub fn replace_route(
        &mut self,
        index: u32,
        table: u32,
        family: u8,
        destination: Option<IpAddr>,
        prefix: u8,
        gateway: Option<IpAddr>,
    ) -> Result<()> {
        let body = route_body(index, table, family, destination, prefix, gateway);
        self.request(
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            &body,
            "replace route",
        )
    }

    /// 删除路由（IPv4 / IPv6 通用）。
    #[allow(clippy::too_many_arguments)]
    pub fn delete_route(
        &mut self,
        index: u32,
        table: u32,
        family: u8,
        destination: Option<IpAddr>,
        prefix: u8,
        gateway: Option<IpAddr>,
    ) -> Result<()> {
        let body = route_body(index, table, family, destination, prefix, gateway);
        self.request(
            RTM_DELROUTE,
            NLM_F_REQUEST | NLM_F_ACK,
            &body,
            "delete route",
        )
    }

    /// 添加策略规则（可按优先级、路由表、入接口与地址族匹配）。
    pub fn add_rule(
        &mut self,
        preference: u32,
        table: u32,
        iif: Option<&str>,
        family: u8,
    ) -> Result<()> {
        let body = rule_body(preference, table, iif, family);
        self.request(
            RTM_NEWRULE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            &body,
            "add rule",
        )
    }

    /// 删除策略规则（可按优先级、路由表、入接口与地址族匹配）。
    pub fn delete_rule(
        &mut self,
        preference: u32,
        table: u32,
        iif: Option<&str>,
        family: u8,
    ) -> Result<()> {
        let body = rule_body(preference, table, iif, family);
        self.request(
            RTM_DELRULE,
            NLM_F_REQUEST | NLM_F_ACK,
            &body,
            "delete rule",
        )
    }

    /// 添加按目的前缀匹配的策略规则（`ip rule to <cidr> lookup <table>`）。
    pub fn add_rule_to(
        &mut self,
        preference: u32,
        table: u32,
        destination: IpAddr,
        prefix: u8,
        family: u8,
    ) -> Result<()> {
        let body = rule_body_to(preference, table, destination, prefix, family);
        self.request(
            RTM_NEWRULE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            &body,
            "add rule to",
        )
    }

    /// 删除按目的前缀匹配的策略规则。
    pub fn delete_rule_to(
        &mut self,
        preference: u32,
        table: u32,
        destination: IpAddr,
        prefix: u8,
        family: u8,
    ) -> Result<()> {
        let body = rule_body_to(preference, table, destination, prefix, family);
        self.request(
            RTM_DELRULE,
            NLM_F_REQUEST | NLM_F_ACK,
            &body,
            "delete rule to",
        )
    }

    /// 按名称查询接口索引。
    pub fn interface_index(name: &str) -> Result<u32> {
        let c_name = CString::new(name)
            .map_err(|_| Error::internal(format!("interface name contains NUL: {name:?}")))?;
        let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if index == 0 {
            let error = io::Error::last_os_error();
            return Err(Error::Io(error).context(&format!("interface not found: {name}")));
        }
        Ok(index)
    }

    /// 按索引查询接口名称。
    pub fn interface_name(index: u32) -> Option<String> {
        let mut buffer = [libc::c_char::default(); libc::IFNAMSIZ as usize];
        let result = unsafe { libc::if_indextoname(index as libc::c_uint, buffer.as_mut_ptr()) };
        if result.is_null() {
            return None;
        }
        let text = unsafe { CStr::from_ptr(buffer.as_ptr()) }.to_str().ok()?;
        Some(text.to_string())
    }

    /// 导出当前所有路由（IPv4 + IPv6，用于查找上游默认出口）。
    pub fn dump_routes(&mut self) -> Result<Vec<RouteEntry>> {
        self.seq = self.seq.wrapping_add(1);
        let sequence = self.seq;
        let mut body = Vec::with_capacity(RTMSG_LEN);
        body.extend_from_slice(&[libc::AF_UNSPEC as u8, 0, 0, 0, 0, 0, 0, 0]);
        body.extend_from_slice(&0u32.to_ne_bytes());
        self.send(
            RTM_GETROUTE,
            NLM_F_REQUEST | NLM_F_DUMP,
            sequence,
            &body,
            "dump routes",
        )?;

        let mut routes = Vec::new();
        let mut buffer = [0u8; 8192];
        loop {
            let total_received = self.receive(&mut buffer, "dump routes")?;
            let mut offset = 0usize;
            while offset + NLMSG_HDR_LEN <= total_received {
                let header = &buffer[offset..offset + NLMSG_HDR_LEN];
                let message_len = read_u32(&header[0..4]) as usize;
                let message_type = read_u16(&header[4..6]);
                if message_len < NLMSG_HDR_LEN || offset + message_len > total_received {
                    return Err(Error::internal(
                        "netlink dump routes: malformed message length",
                    ));
                }
                let payload = &buffer[offset + NLMSG_HDR_LEN..offset + message_len];
                match message_type {
                    NLMSG_DONE => return Ok(routes),
                    NLMSG_ERROR => {
                        if payload.len() < 4 {
                            return Err(Error::internal(
                                "netlink dump routes: truncated error message",
                            ));
                        }
                        let code = read_i32(&payload[0..4]);
                        if code == 0 {
                            return Ok(routes);
                        }
                        let errno = -code;
                        let reason = io::Error::from_raw_os_error(errno);
                        return Err(Error::internal(format!(
                            "netlink dump routes failed: {reason} (errno {errno})"
                        )));
                    }
                    RTM_NEWROUTE => {
                        if let Some(entry) = parse_route(payload) {
                            routes.push(entry);
                        }
                    }
                    _ => {}
                }
                offset += (message_len + 3) & !3;
            }
        }
    }

    /// 发送一条 netlink 请求并等待 ACK。
    fn request(&mut self, kind: u16, flags: u16, body: &[u8], operation: &str) -> Result<()> {
        self.seq = self.seq.wrapping_add(1);
        let sequence = self.seq;
        self.send(kind, flags, sequence, body, operation)?;

        let mut buffer = [0u8; 4096];
        loop {
            let total_received = self.receive(&mut buffer, operation)?;
            let mut offset = 0usize;
            while offset + NLMSG_HDR_LEN <= total_received {
                let header = &buffer[offset..offset + NLMSG_HDR_LEN];
                let message_len = read_u32(&header[0..4]) as usize;
                let message_type = read_u16(&header[4..6]);
                if message_len < NLMSG_HDR_LEN || offset + message_len > total_received {
                    return Err(Error::internal(format!(
                        "netlink {operation}: malformed message length"
                    )));
                }
                if message_type == NLMSG_ERROR {
                    if message_len < NLMSG_HDR_LEN + 4 {
                        return Err(Error::internal(format!(
                            "netlink {operation}: truncated error message"
                        )));
                    }
                    let start = offset + NLMSG_HDR_LEN;
                    let code = read_i32(&buffer[start..start + 4]);
                    if code == 0 {
                        return Ok(());
                    }
                    let errno = -code;
                    let reason = io::Error::from_raw_os_error(errno);
                    return Err(Error::internal(format!(
                        "netlink {operation} failed: {reason} (errno {errno})"
                    )));
                }
                if message_type == NLMSG_DONE {
                    return Ok(());
                }
                offset += (message_len + 3) & !3;
            }
        }
    }

    /// 组装 nlmsghdr 并发送到内核。
    fn send(
        &mut self,
        kind: u16,
        flags: u16,
        sequence: u32,
        body: &[u8],
        operation: &str,
    ) -> Result<()> {
        let total = NLMSG_HDR_LEN + body.len();
        let mut message = Vec::with_capacity(total);
        message.extend_from_slice(&(total as u32).to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&flags.to_ne_bytes());
        message.extend_from_slice(&sequence.to_ne_bytes());
        message.extend_from_slice(&0u32.to_ne_bytes());
        message.extend_from_slice(body);
        let sent = unsafe { libc::send(self.fd, message.as_ptr().cast(), message.len(), 0) };
        if sent < 0 {
            return Err(Error::Io(io::Error::last_os_error())
                .context(&format!("netlink send ({operation})")));
        }
        if sent as usize != message.len() {
            return Err(Error::internal(format!(
                "netlink send ({operation}): short write {sent}/{}",
                message.len()
            )));
        }
        Ok(())
    }

    /// 读取一条 netlink 回复；被信号打断时自动重试。
    fn receive(&mut self, buffer: &mut [u8], operation: &str) -> Result<usize> {
        loop {
            let received =
                unsafe { libc::recv(self.fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
            if received < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(Error::Io(error).context(&format!("netlink recv ({operation})")));
            }
            return Ok(received as usize);
        }
    }
}

impl Drop for Netlink {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
        }
    }
}
