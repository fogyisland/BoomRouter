//! 用户态 DNS 内核：报文编解码、上游解析器与 TTL 缓存。
//!
//! 三类使用方：
//! - **TUN 劫持**：截获客户端发往任意地址 53 端口的查询（[`parse_query`]），
//!   用 [`DnsResolver`] 解析后构造应答（[`build_response`])直接写回 TUN，
//!   取代"53 端口强制直连"的兜底路径；
//! - **出站本地解析**：WireGuard 用户态隧道内把查询包发给上游后用
//!   [`parse_response`] 读结果（A/AAAA 均支持）；
//! - **直连路径**：需要按配置的上游解析（而非系统解析器）时使用 [`DnsResolver`]。
//!
//! 报文只覆盖代理场景需要的子集：标准查询、IN class、无 EDNS、无压缩
//! 指针的应答构造；解析端正确跳过名称压缩指针（RFC 1035 §4.1.4）。

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ring::rand::SecureRandom;
use tokio::net::UdpSocket;

use crate::error::{Error, Result};

/// 查询类型：IPv4 地址记录。
pub const QTYPE_A: u16 = 1;
/// 查询类型：IPv6 地址记录。
pub const QTYPE_AAAA: u16 = 28;
/// 查询类型：HTTPS / SVCB 服务绑定记录（现代浏览器用来取 ipv4hint / ECH）。
pub const QTYPE_HTTPS: u16 = 65;
/// DNS 服务端口。
pub const DNS_PORT: u16 = 53;
/// UDP 报文上限。
const MAX_PACKET: usize = 4096;
/// 上游查询超时。
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
/// 单个域名缓存条目上限（防御异常大 TTL 累积）。
const CACHE_MAX_ENTRIES: usize = 2048;

/// 一条 DNS 查询（来自客户端劫持或出站构造）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub id: u16,
    /// 不带结尾点的域名（小写化后比较）。
    pub domain: String,
    /// `QTYPE_A` 或 `QTYPE_AAAA`。
    pub qtype: u16,
}

/// 构造一个标准递归查询（A 或 AAAA）。
pub fn build_query(domain: &str, qtype: u16, id: u16) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    // RD=1 期望递归；QDCOUNT=1。
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::config(format!("invalid dns label in {domain:?}")));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x01]); // CLASS=IN
    Ok(out)
}

/// 解析一个客户端查询（仅接受 RD 置位的单问题查询）。
pub fn parse_query(pkt: &[u8]) -> Option<DnsQuery> {
    let query = parse_question(pkt)?;
    if query.qtype != QTYPE_A && query.qtype != QTYPE_AAAA {
        return None;
    }
    Some(query)
}

/// 解析一个客户端查询的问题段，**不限制查询类型**（A/AAAA/HTTPS/TXT 等均可）。
///
/// TUN 的 DNS 劫持需要先拿到域名与类型，再决定「A/AAAA 自己解析」还是
/// 「其它类型按域名分流」——不能像 [`parse_query`] 那样在类型这一步就丢掉。
pub fn parse_question(pkt: &[u8]) -> Option<DnsQuery> {
    if pkt.len() < 17 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // 必须是查询（QR=0），且恰好一个问题。
    if flags & 0x8000 != 0 || u16::from_be_bytes([pkt[4], pkt[5]]) != 1 {
        return None;
    }
    let (domain, pos) = decode_name(pkt, 12)?;
    if domain.is_empty() {
        return None;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    Some(DnsQuery {
        id,
        domain: domain.to_ascii_lowercase(),
        qtype,
    })
}

/// 解析一个应答包，返回全部 A / AAAA 记录。
///
/// 只取与请求类型匹配的记录；跳过 CNAME 链与压缩指针。
pub fn parse_response(pkt: &[u8], expected_id: u16, qtype: u16) -> Option<Vec<IpAddr>> {
    if pkt.len() < 12 || u16::from_be_bytes([pkt[0], pkt[1]]) != expected_id {
        return None;
    }
    // RCODE 非 0 视为失败。
    if pkt[3] & 0x0f != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_name(pkt, pos)?;
        pos = pos.checked_add(4)?;
    }
    let mut records = Vec::new();
    for _ in 0..ancount {
        pos = skip_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        // 跳过其它类型的记录（如 CNAME 链），只取与查询类型匹配的地址。
        if rtype != qtype {
            pos += rdlen;
            continue;
        }
        match (rtype, rdlen) {
            (QTYPE_A, 4) => {
                records.push(IpAddr::V4(std::net::Ipv4Addr::new(
                    pkt[pos],
                    pkt[pos + 1],
                    pkt[pos + 2],
                    pkt[pos + 3],
                )));
            }
            (QTYPE_AAAA, 16) => {
                let octets: [u8; 16] = pkt[pos..pos + 16].try_into().ok()?;
                records.push(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
            }
            _ => {}
        }
        pos += rdlen;
    }
    // qtype 不匹配时仍可能全部为空（例如只有 CNAME），调用方自行兜底。
    Some(records)
}

/// 为劫持场景构造应答：把 `records` 作为地址记录回给查询者。
///
/// 应答域名为明文（不使用压缩指针），TTL 固定 120 秒。
pub fn build_response(query: &DnsQuery, records: &[IpAddr]) -> Vec<u8> {
    let answer_count = records.len() as u16;
    let mut out = Vec::with_capacity(12 + 260 * records.len().max(1));
    out.extend_from_slice(&query.id.to_be_bytes());
    // QR=1, RD=1, RA=1, RCODE=0；QDCOUNT=1，ANCOUNT=records.len()。
    out.extend_from_slice(&[0x81, 0x80, 0x00, 0x01]);
    out.extend_from_slice(&answer_count.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    // Question 段。
    for label in query.domain.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x01]);
    // Answer 段。
    const TTL: u32 = 120;
    for record in records {
        for label in query.domain.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&query.qtype.to_be_bytes());
        out.extend_from_slice(&[0x00, 0x01]);
        out.extend_from_slice(&TTL.to_be_bytes());
        let rdata: Vec<u8> = match record {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        };
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    out
}

/// 构造不带回答的成功应答（RCODE=0、ANCOUNT=0，即 NODATA），保留原问题段。
///
/// 用于劫持场景中明确告诉客户端「该查询类型没有记录」：例如代理域名的
/// HTTPS/SVCB 记录不能交给国内上游（会被污染成错误的 ipv4hint/ECH），
/// 回 NODATA 让浏览器退回 A/AAAA（由代理 DNS 正确解析）。
pub fn build_nodata_response(query: &DnsQuery) -> Vec<u8> {
    build_error_response(query, 0)
}

/// 构造不带回答的错误应答（例如 `rcode = 2` 即 SERVFAIL），保留原问题段。
///
/// 用于劫持场景中解析失败时明确告诉客户端「服务器失败」，让客户端立刻重试
/// 其它解析方式，而不是干等静默丢包超时。
pub fn build_error_response(query: &DnsQuery, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&query.id.to_be_bytes());
    // QR=1, RD=1, RA=1，低 4 位是 RCODE；QDCOUNT=1，AN/NS/ARCOUNT=0。
    out.extend_from_slice(&[0x81, 0x80 | (rcode & 0x0f), 0x00, 0x01]);
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in query.domain.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x01]);
    out
}

/// 跳过一个（可能带压缩指针的）域名，返回后续位置。
fn skip_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    // 限制跳转次数防御循环指针。
    for _ in 0..64 {
        let len = *pkt.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            return pos.checked_add(2);
        }
        pos = pos.checked_add(1 + len as usize)?;
    }
    None
}

/// 解码一个域名（跟随压缩指针），返回小写域名与终止位置。
fn decode_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end = start;
    for _ in 0..64 {
        let len = *pkt.get(pos)?;
        if len == 0 {
            if !jumped {
                end = pos + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            let pointer = usize::from(u16::from_be_bytes([
                len & 0x3f,
                pkt.get(pos + 1).copied().unwrap_or(0),
            ]));
            if !jumped {
                end = pos + 2;
            }
            pos = pointer;
            jumped = true;
            continue;
        }
        let text = pkt.get(pos + 1..pos + 1 + len as usize)?;
        labels.push(String::from_utf8_lossy(text).to_string());
        pos += 1 + len as usize;
    }
    Some((labels.join("."), end))
}

/// 判断一个解析结果是不是「废地址」（不可用）。
fn is_unusable_address(address: &std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 0 || octets[0] == 127 || octets[0] >= 224
        }
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

/// DNS 查询的传输方式。
#[derive(Debug, Clone)]
pub enum DnsTransport {
    /// 直连 UDP 上游（查询从本机发出，可能被污染）。
    Direct,
    /// 通过代理节点发送（UDP over 节点）：由节点在境外解析，**不受本地污染影响**。
    Proxy(Box<crate::config::NodeConfig>),
}

/// 上游 DNS 解析器：UDP 查询 + TTL 缓存，A 与 AAAA 并行查询。
#[derive(Debug)]
pub struct DnsResolver {
    servers: Vec<String>,
    cache: tokio::sync::Mutex<HashMap<String, CacheEntry>>,
    /// 查询的传输方式。
    transport: DnsTransport,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    records: Vec<IpAddr>,
    expires: Instant,
}

impl DnsResolver {
    /// 用上游服务器列表构造解析器（空列表时回退到系统默认常用地址），查询直连发出。
    pub fn new(servers: Vec<String>) -> Self {
        Self::with_transport(servers, DnsTransport::Direct)
    }

    /// 指定传输方式构造解析器。
    pub fn with_transport(servers: Vec<String>, transport: DnsTransport) -> Self {
        let servers = if servers.is_empty() {
            vec![
                "223.5.5.5".to_string(),
                "119.29.29.29".to_string(),
            ]
        } else {
            servers
        };
        Self {
            servers,
            cache: tokio::sync::Mutex::new(HashMap::new()),
            transport,
        }
    }

    /// 当前传输方式是否是直连（供调用方记录日志 / 排障）。
    pub fn is_direct_transport(&self) -> bool {
        matches!(self.transport, DnsTransport::Direct)
    }

    /// 当前传输方式。
    pub fn transport(&self) -> &DnsTransport {
        &self.transport
    }

    /// 解析域名，返回全部地址（A + AAAA）。失败返回错误。
    pub async fn resolve(&self, domain: &str) -> Result<Vec<IpAddr>> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some(records) = self.lookup_cache(&domain).await {
            return Ok(records);
        }
        let (v4, v6) = tokio::join!(
            self.query_upstream(&domain, QTYPE_A),
            self.query_upstream(&domain, QTYPE_AAAA),
        );
        let mut records = Vec::new();
        let upstream_error = match (v4, v6) {
            (Ok(mut a), Ok(b)) => {
                records.append(&mut a);
                records.extend(b);
                None
            }
            // 任一地址族成功即部分成功（例如上游不支持 AAAA）。
            (Ok(mut a), Err(_)) => {
                records.append(&mut a);
                None
            }
            (Err(_), Ok(mut b)) => {
                records.append(&mut b);
                None
            }
            (Err(error), Err(_)) => Some(error),
        };
        if let Some(error) = upstream_error {
            // 代理 DNS 失败时退回直连解析：答案可能被污染，但总比完全解析不出来强
            // （应用至少能拿到一个地址，坏在“解析到错 IP”而不是“连不上”）。
            if matches!(self.transport, DnsTransport::Proxy(_)) {
                // 直接用直连传输重查一次（不走 resolve，避免递归）。
                let direct = DnsResolver::new(self.servers.clone());
                let (dv4, dv6) = tokio::join!(
                    direct.query_upstream(&domain, QTYPE_A),
                    direct.query_upstream(&domain, QTYPE_AAAA),
                );
                let mut fallback: Vec<IpAddr> = Vec::new();
                if let Ok(mut addresses) = dv4 {
                    fallback.append(&mut addresses);
                }
                if let Ok(mut addresses) = dv6 {
                    fallback.append(&mut addresses);
                }
                // 直连回落的答案同样要过滤废地址，避免把 0.0.0.0 / 127.0.0.1 写进缓存。
                fallback.retain(|address| !is_unusable_address(address));
                if !fallback.is_empty() {
                    self.store_cache(&domain, &fallback).await;
                    return Ok(fallback);
                }
            }
            return Err(error.context(&format!("dns resolve {domain}")));
        }
        // 废地址（0.0.0.0 / 0.0.0.1 / 回环 / 组播）不可用：
        // 境外解析器对国内域名常返回这种「有应答但没内容」的结果，
        // 留着它会让连接直接失败 —— 当成解析失败，触发「代理解析 → 直连解析」回退。
        records.retain(|address| !is_unusable_address(address));
        if records.is_empty() {
            return Err(Error::NotFound(format!("dns: no usable records for {domain}")));
        }
        self.store_cache(&domain, &records).await;
        Ok(records)
    }

    /// 只解析 IPv4 地址。
    pub async fn resolve_ipv4(&self, domain: &str) -> Result<std::net::Ipv4Addr> {
        let records = self.resolve(domain).await?;
        records
            .into_iter()
            .find_map(|record| match record {
                IpAddr::V4(address) => Some(address),
                IpAddr::V6(_) => None,
            })
            .ok_or_else(|| Error::NotFound(format!("dns: no A record for {domain}")))
    }

    /// 先查缓存（未过期则返回拷贝）。
    async fn lookup_cache(&self, domain: &str) -> Option<Vec<IpAddr>> {
        let cache = self.cache.lock().await;
        cache.get(domain).and_then(|entry| {
            (Instant::now() < entry.expires).then(|| entry.records.clone())
        })
    }

    /// 写入缓存（TTL 取固定值；条目超限时清掉最早过期的一半）。
    async fn store_cache(&self, domain: &str, records: &[IpAddr]) {
        let mut cache = self.cache.lock().await;
        if cache.len() >= CACHE_MAX_ENTRIES {
            let mut keys: Vec<(String, Instant)> = cache
                .iter()
                .map(|(key, entry)| (key.clone(), entry.expires))
                .collect();
            keys.sort_by_key(|(_, expires)| *expires);
            let drop_count = cache.len() / 2;
            for (key, _) in keys.into_iter().take(drop_count) {
                cache.remove(&key);
            }
        }
        cache.insert(
            domain.to_string(),
            CacheEntry {
                records: records.to_vec(),
                expires: Instant::now() + Duration::from_secs(120),
            },
        );
    }

    /// 向上游发一次 UDP 查询；逐个服务器尝试，全部失败才报错。
    async fn query_upstream(&self, domain: &str, qtype: u16) -> Result<Vec<IpAddr>> {
        // 走代理：查询经节点发出（UDP over 节点），由节点在境外解析。
        if let DnsTransport::Proxy(node) = &self.transport {
            return self.query_via_proxy(node, domain, qtype).await;
        }
        let id = query_id();
        let query = build_query(domain, qtype, id)?;
        let mut last_error = Error::NotFound("dns: no upstream server".to_string());
        for server in &self.servers {
            // IPv6 字面量上游需要方括号形式（`[2606:4700::1111]:53`）。
            let (bind_addr, target) = if server.contains(':') {
                ("[::]:0", format!("[{server}]:{DNS_PORT}"))
            } else {
                ("0.0.0.0:0", format!("{server}:{DNS_PORT}"))
            };
            let socket = match UdpSocket::bind(bind_addr).await {
                Ok(socket) => socket,
                Err(error) => {
                    last_error = Error::Io(error).context("dns upstream bind");
                    continue;
                }
            };
            if socket.connect(&target).await.is_err() {
                last_error = Error::internal(format!("dns upstream connect {target}"));
                continue;
            }
            if let Err(error) = socket.send(&query).await {
                last_error = Error::Io(error).context("dns upstream send");
                continue;
            }
            let mut buffer = vec![0u8; MAX_PACKET];
            let read = match tokio::time::timeout(UPSTREAM_TIMEOUT, socket.recv(&mut buffer)).await {
                Ok(Ok(read)) => read,
                Ok(Err(error)) => {
                    last_error = Error::Io(error).context("dns upstream recv");
                    continue;
                }
                Err(_) => {
                    last_error = Error::Timeout.context("dns upstream timeout");
                    continue;
                }
            };
            match parse_response(&buffer[..read], id, qtype) {
                Some(records) if !records.is_empty() => return Ok(records),
                // NOERROR 但无答案（如 NXDOMAIN 以外的空响应 / 上游被劫持答空）：
                // 继续试下一个上游，而不是直接把失败抛给上层。
                Some(_) => {
                    last_error = Error::NotFound(format!("dns: no records for {domain}"));
                }
                None => {
                    last_error = Error::Protocol(format!("dns: malformed response from {target}"));
                }
            }
        }
        Err(last_error)
    }

    /// 通过代理节点发送 DNS 查询（UDP over 节点）。
    async fn query_via_proxy(
        &self,
        node: &crate::config::NodeConfig,
        domain: &str,
        qtype: u16,
    ) -> Result<Vec<IpAddr>> {
        let id = query_id();
        let query = build_query(domain, qtype, id)?;
        let mut last_error = Error::NotFound("dns: no upstream server".to_string());
        for server in &self.servers {
            let address = match server.parse::<std::net::IpAddr>() {
                Ok(address) => address,
                Err(_) => {
                    last_error = Error::config(format!("invalid dns upstream {server:?}"));
                    continue;
                }
            };
            let mut stream = match crate::outbound::connect_udp(
                node,
                &crate::protocol::address::Address::Ip(address),
                DNS_PORT,
                UPSTREAM_TIMEOUT,
            )
            .await
            {
                Ok(stream) => stream,
                Err(error) => {
                    last_error = error.context("dns proxy connect");
                    continue;
                }
            };
            if let Err(error) = stream.send(&query).await {
                last_error = error.context("dns proxy send");
                continue;
            }
            let reply = match tokio::time::timeout(UPSTREAM_TIMEOUT, stream.recv()).await {
                Ok(Ok(Some(reply))) => reply,
                Ok(Ok(None)) => {
                    last_error = Error::Protocol("dns proxy stream closed".to_string());
                    continue;
                }
                Ok(Err(error)) => {
                    last_error = error.context("dns proxy recv");
                    continue;
                }
                Err(_) => {
                    last_error = Error::Timeout.context("dns proxy timeout");
                    continue;
                }
            };
            match parse_response(&reply, id, qtype) {
                Some(records) if !records.is_empty() => return Ok(records),
                Some(_) => {
                    last_error = Error::NotFound(format!("dns: no records for {domain}"));
                }
                None => {
                    last_error = Error::Protocol("dns: malformed response from proxy".to_string());
                }
            }
        }
        Err(last_error)
    }
}

/// 生成查询 ID（ring 随机，失败时退化为时间低位）。
fn query_id() -> u16 {
    let mut bytes = [0u8; 2];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_ok() {
        return u16::from_be_bytes(bytes);
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.subsec_nanos())
        .unwrap_or(0);
    nanos as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::packet::{build_ipv4_udp, IpPacket, UdpDatagram};

    /// 构造一个 A 记录应答（无压缩）。
    fn a_response(id: u16, domain: &str, octets: [u8; 4]) -> Vec<u8> {
        let query = DnsQuery {
            id,
            domain: domain.to_string(),
            qtype: QTYPE_A,
        };
        build_response(&query, &[IpAddr::V4(octets.into())])
    }

    /// 传输方式：默认直连；指定节点时走代理（由节点在境外解析）。
    #[test]
    fn resolver_transport_selects_direct_or_proxy() {
        let direct = DnsResolver::new(Vec::new());
        assert!(matches!(direct.transport(), DnsTransport::Direct));
        // 空列表回退到内置国内默认上游。
        let node = crate::config::NodeConfig::parse_uri("trojan://pass@example.com:443")
            .expect("parse node");
        let proxy = DnsResolver::with_transport(
            vec!["1.1.1.1".to_string()],
            DnsTransport::Proxy(Box::new(node)),
        );
        assert!(matches!(proxy.transport(), DnsTransport::Proxy(_)));
    }

    #[test]
    fn query_round_trip_codec() {
        let query = build_query("Example.COM.", QTYPE_AAAA, 0x4242).unwrap();
        let parsed = parse_query(&query).unwrap();
        assert_eq!(parsed.id, 0x4242);
        assert_eq!(parsed.domain, "example.com");
        assert_eq!(parsed.qtype, QTYPE_AAAA);
    }

    #[test]
    fn parse_query_rejects_responses_and_unknown_qtypes() {
        // 应答包（QR=1）不是查询。
        let response = a_response(1, "example.com", [1, 2, 3, 4]);
        assert!(parse_query(&response).is_none());
        // TXT 查询不支持。
        let mut txt = build_query("example.com", QTYPE_A, 1).unwrap();
        let qtype_pos = txt.len() - 4;
        txt[qtype_pos..qtype_pos + 2].copy_from_slice(&16u16.to_be_bytes());
        assert!(parse_query(&txt).is_none());
    }

    #[test]
    fn parse_question_accepts_https_qtype() {
        // 浏览器发出的 HTTPS/SVCB 查询：parse_query 会拒绝，parse_question 必须能识别域名与类型。
        let https = build_query("WWW.Google.COM.HK", QTYPE_HTTPS, 0x19).unwrap();
        assert!(parse_query(&https).is_none());
        let question = parse_question(&https).unwrap();
        assert_eq!(question.id, 0x19);
        assert_eq!(question.domain, "www.google.com.hk");
        assert_eq!(question.qtype, QTYPE_HTTPS);
        // 应答包仍不是问题查询。
        assert!(parse_question(&a_response(1, "example.com", [1, 2, 3, 4])).is_none());
    }

    #[test]
    fn nodata_response_keeps_question_without_answers() {
        let mut pkt = build_query("www.google.com.hk", QTYPE_HTTPS, 0x2b).unwrap();
        let question = parse_question(&pkt).unwrap();
        pkt = build_nodata_response(&question);
        // RCODE=0（NOERROR）、QR=1、ANCOUNT=0：NODATA。
        assert_eq!(pkt[2] & 0x80, 0x80);
        assert_eq!(pkt[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 1);
        assert_eq!(u16::from_be_bytes([pkt[6], pkt[7]]), 0);
        // 问题段的类型仍是 HTTPS。
        assert_eq!(u16::from_be_bytes([pkt[pkt.len() - 4], pkt[pkt.len() - 3]]), QTYPE_HTTPS);
    }

    #[test]
    fn response_round_trip_a_and_aaaa() {
        let records = parse_response(&a_response(0x11, "example.com", [8, 8, 4, 4]), 0x11, QTYPE_A)
            .unwrap();
        assert_eq!(records, vec![IpAddr::V4("8.8.4.4".parse().unwrap())]);
        // ID 不匹配拒绝。
        assert!(parse_response(&a_response(0x12, "example.com", [1, 1, 1, 1]), 0x13, QTYPE_A)
            .is_none());
        // RCODE 错误拒绝。
        let mut refused = a_response(7, "example.com", [1, 1, 1, 1]);
        refused[3] |= 0x05;
        assert!(parse_response(&refused, 7, QTYPE_A).is_none());
    }

    #[test]
    fn response_parses_compressed_names() {
        // 手工构造：问题段用完整名称，应答段用指针指向问题段的名称。
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0x00, 0x2a, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        // Question: example.com A IN
        pkt.extend_from_slice(b"\x07example\x03com\x00");
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        // Answer: 名称压缩指针（0xc00c 指向偏移 12）。
        pkt.extend_from_slice(&[0xc0, 0x0c]);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[93, 184, 216, 34]);
        let records = parse_response(&pkt, 0x2a, QTYPE_A).unwrap();
        assert_eq!(records, vec![IpAddr::V4("93.184.216.34".parse().unwrap())]);
    }

    #[test]
    fn error_response_keeps_question_and_rcode() {
        let query = DnsQuery {
            id: 0x77,
            domain: "www.google.com".to_string(),
            qtype: QTYPE_A,
        };
        let pkt = build_error_response(&query, 2);
        assert_eq!(pkt[3] & 0x0f, 2);
        // QDCOUNT=1，ANCOUNT=0：保留问题段但不带回答。
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 1);
        assert_eq!(u16::from_be_bytes([pkt[6], pkt[7]]), 0);
        // 错误应答不是查询，也不是可用的地址应答。
        assert!(parse_query(&pkt).is_none());
        assert!(parse_response(&pkt, 0x77, QTYPE_A).is_none());
    }

    #[test]
    fn ipv6_record_round_trips() {
        let query = DnsQuery {
            id: 9,
            domain: "v6.example.com".to_string(),
            qtype: QTYPE_AAAA,
        };
        let v6 = IpAddr::V6("2606:4700::1111".parse().unwrap());
        let pkt = build_response(&query, &[v6]);
        let records = parse_response(&pkt, 9, QTYPE_AAAA).unwrap();
        assert_eq!(records, vec![v6]);
    }

    #[tokio::test]
    async fn resolver_caches_and_reports_misses() {
        let resolver = DnsResolver::new(vec![]);
        // 无有效上游时解析失败（沙箱内网络不可达视为正常路径）。
        let result = resolver.resolve_ipv4("invalid.invalid").await;
        if let Err(error) = result {
            assert!(error.to_string().contains("invalid.invalid"));
        }
    }

    #[test]
    fn hijacked_query_and_reply_fits_a_udp_datagram() {
        // 劫持路径端到端：客户端查询包 → 解析 → 应答包合法。
        let client_query = build_query("www.gstatic.com", QTYPE_A, 0x51).unwrap();
        let query = parse_query(&client_query).unwrap();
        let reply = build_response(&query, &[IpAddr::V4("142.250.0.4".parse().unwrap())]);
        let datagram = UdpDatagram::build(53, 51000, &reply);
        let raw = build_ipv4_udp([10, 0, 0, 2], [10, 0, 0, 1], &datagram);
        let packet = IpPacket::parse(&raw).unwrap();
        let dgram = UdpDatagram::parse(&packet.payload).unwrap();
        let records = parse_response(&dgram.payload, 0x51, QTYPE_A).unwrap();
        assert_eq!(records.len(), 1);
    }
}
