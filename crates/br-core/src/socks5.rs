//! 本地入站握手：SOCKS5（无认证、CONNECT）与 HTTP 代理（CONNECT 及普通 HTTP 转发）。
//!
//! 两者共用同一个端口（混合入站）：调用方先 `peek` 首字节，
//! `0x05` 走 SOCKS5，其余按 HTTP 代理处理。

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Error, Result};
use crate::protocol::address::Address;

pub const SOCKS5_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_NO_ACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

/// SOCKS5 地址类型编码（与 VLESS 的 ATYP 不同：SOCKS5 的域名是 0x03、IPv6 是 0x04）。
const ADDR_IPV4: u8 = 0x01;
const ADDR_DOMAIN: u8 = 0x03;
const ADDR_IPV6: u8 = 0x04;

/// 回复码（SOCKS5 REP）。
pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;

/// 解析出的连接目标。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub address: Address,
    pub port: u16,
}

impl Target {
    pub fn new(address: Address, port: u16) -> Self {
        Self { address, port }
    }

    /// 用于日志展示的 `host:port`。
    pub fn display(&self) -> String {
        format!("{}:{}", self.address, self.port)
    }
}

async fn read_with_timeout<T, F>(timeout: Duration, what: &str, future: F) -> Result<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    match tokio::time::timeout(timeout, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(Error::Io(error).context(what)),
        Err(_) => Err(Error::Timeout.context(what)),
    }
}

/// SOCKS5 请求命令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Command {
    /// `CONNECT`：连接目标。
    Connect(Target),
    /// `UDP ASSOCIATE`：建立 UDP 中继（请求里的期望客户端地址/端口按 RFC 可忽略）。
    UdpAssociate,
}

/// 完成 SOCKS5 方法协商与请求解析。
///
/// 成功时已回复方法选择（`05 00`）。`CONNECT` 由调用方连接上游后通过
/// [`send_reply`] / [`send_reply_addr`] 告知结果；`UDP ASSOCIATE` 由调用方绑定
/// UDP 中继端口后用 [`send_reply_addr`] 返回绑定地址。
pub async fn accept_socks5_command<S>(
    stream: &mut S,
    timeout: Duration,
) -> Result<Socks5Command>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = [0u8; 2];
    read_with_timeout(timeout, "socks5 greeting", stream.read_exact(&mut head)).await?;
    if head[0] != SOCKS5_VERSION {
        return Err(Error::protocol(format!(
            "socks5: unsupported version {:#04x}",
            head[0]
        )));
    }
    let method_count = head[1] as usize;
    if method_count == 0 {
        return Err(Error::protocol("socks5: client offered no methods"));
    }
    let mut methods = vec![0u8; method_count];
    read_with_timeout(
        timeout,
        "socks5 methods",
        stream.read_exact(&mut methods),
    )
    .await?;
    if !methods.contains(&METHOD_NO_AUTH) {
        let _ = stream.write_all(&[SOCKS5_VERSION, METHOD_NO_ACCEPTABLE]).await;
        let _ = stream.flush().await;
        return Err(Error::auth("socks5: client does not offer no-auth method"));
    }
    stream
        .write_all(&[SOCKS5_VERSION, METHOD_NO_AUTH])
        .await
        .map_err(|e| Error::Io(e).context("socks5 method reply"))?;
    stream
        .flush()
        .await
        .map_err(|e| Error::Io(e).context("socks5 method reply flush"))?;

    let mut request = [0u8; 4];
    read_with_timeout(timeout, "socks5 request", stream.read_exact(&mut request)).await?;
    if request[0] != SOCKS5_VERSION {
        return Err(Error::protocol(format!(
            "socks5: unsupported request version {:#04x}",
            request[0]
        )));
    }
    let command = request[1];
    if command != CMD_CONNECT && command != CMD_UDP_ASSOCIATE {
        let _ = send_reply(stream, REP_COMMAND_NOT_SUPPORTED).await;
        return Err(Error::unsupported(format!(
            "socks5: command {command:#04x} is not supported (only CONNECT / UDP ASSOCIATE)"
        )));
    }
    let address = match request[3] {
        ADDR_IPV4 => {
            let mut octets = [0u8; 4];
            read_with_timeout(
                timeout,
                "socks5 ipv4 address",
                stream.read_exact(&mut octets),
            )
            .await?;
            Address::Ip(std::net::Ipv4Addr::from(octets).into())
        }
        ADDR_IPV6 => {
            let mut octets = [0u8; 16];
            read_with_timeout(
                timeout,
                "socks5 ipv6 address",
                stream.read_exact(&mut octets),
            )
            .await?;
            Address::Ip(std::net::Ipv6Addr::from(octets).into())
        }
        ADDR_DOMAIN => {
            let mut length = [0u8; 1];
            read_with_timeout(
                timeout,
                "socks5 domain length",
                stream.read_exact(&mut length),
            )
            .await?;
            if length[0] == 0 {
                return Err(Error::protocol("socks5: empty domain"));
            }
            let mut domain = vec![0u8; length[0] as usize];
            read_with_timeout(
                timeout,
                "socks5 domain",
                stream.read_exact(&mut domain),
            )
            .await?;
            let domain = String::from_utf8(domain)
                .map_err(|_| Error::protocol("socks5: domain is not valid UTF-8"))?;
            Address::parse(&domain)?
        }
        other => {
            let _ = send_reply(stream, REP_GENERAL_FAILURE).await;
            return Err(Error::protocol(format!(
                "socks5: unsupported address type {other:#04x}"
            )));
        }
    };
    let mut port_bytes = [0u8; 2];
    read_with_timeout(
        timeout,
        "socks5 port",
        stream.read_exact(&mut port_bytes),
    )
    .await?;
    let port = u16::from_be_bytes(port_bytes);
    if command == CMD_UDP_ASSOCIATE {
        return Ok(Socks5Command::UdpAssociate);
    }
    if port == 0 {
        let _ = send_reply(stream, REP_GENERAL_FAILURE).await;
        return Err(Error::protocol("socks5: target port is 0"));
    }
    Ok(Socks5Command::Connect(Target::new(address, port)))
}

/// 完成 SOCKS5 方法协商与 CONNECT 请求解析。
///
/// 与 [`accept_socks5_command`] 相同，但不接受 UDP ASSOCIATE（返回 `Unsupported`）。
pub async fn accept_socks5<S>(stream: &mut S, timeout: Duration) -> Result<Target>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match accept_socks5_command(stream, timeout).await? {
        Socks5Command::Connect(target) => Ok(target),
        Socks5Command::UdpAssociate => {
            let _ = send_reply(stream, REP_COMMAND_NOT_SUPPORTED).await;
            Err(Error::unsupported(
                "socks5: UDP ASSOCIATE is not available on this entry point",
            ))
        }
    }
}

/// 发送 SOCKS5 连接结果，`BND.ADDR` 填 `0.0.0.0:0`。
pub async fn send_reply<S>(stream: &mut S, code: u8) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    send_reply_addr(stream, code, None).await
}

/// 发送 SOCKS5 连接结果，`BND.ADDR:BND.PORT` 填指定地址（UDP ASSOCIATE 用）。
pub async fn send_reply_addr<S>(
    stream: &mut S,
    code: u8,
    bound: Option<std::net::SocketAddr>,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut reply = vec![SOCKS5_VERSION, code, 0x00];
    match bound {
        Some(std::net::SocketAddr::V4(addr)) => {
            reply.push(ADDR_IPV4);
            reply.extend_from_slice(&addr.ip().octets());
            reply.extend_from_slice(&addr.port().to_be_bytes());
        }
        Some(std::net::SocketAddr::V6(addr)) => {
            reply.push(ADDR_IPV6);
            reply.extend_from_slice(&addr.ip().octets());
            reply.extend_from_slice(&addr.port().to_be_bytes());
        }
        None => {
            reply.push(ADDR_IPV4);
            reply.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
    }
    stream
        .write_all(&reply)
        .await
        .map_err(|e| Error::Io(e).context("socks5 reply"))?;
    stream
        .flush()
        .await
        .map_err(|e| Error::Io(e).context("socks5 reply flush"))
}

/// 解析 SOCKS5 UDP 请求报文，返回 `(目标, 载荷)`。
///
/// 分片（`FRAG != 0`）不受支持，直接报错。
pub fn parse_udp_request(datagram: &[u8]) -> Result<(Target, &[u8])> {
    if datagram.len() < 4 {
        return Err(Error::protocol("socks5 udp: datagram too short"));
    }
    if datagram[0] != 0 || datagram[1] != 0 {
        return Err(Error::protocol("socks5 udp: invalid reserved bytes"));
    }
    if datagram[2] != 0 {
        return Err(Error::unsupported(format!(
            "socks5 udp: fragmentation is not supported (frag={})",
            datagram[2]
        )));
    }
    let mut pos = 3usize;
    let address = decode_udp_address(datagram, &mut pos)?;
    if datagram.len() < pos + 2 {
        return Err(Error::protocol("socks5 udp: missing port"));
    }
    let port = u16::from_be_bytes([datagram[pos], datagram[pos + 1]]);
    pos += 2;
    if port == 0 {
        return Err(Error::protocol("socks5 udp: target port is 0"));
    }
    Ok((Target::new(address, port), &datagram[pos..]))
}

fn decode_udp_address(datagram: &[u8], pos: &mut usize) -> Result<Address> {
    let atyp = *datagram
        .get(*pos)
        .ok_or_else(|| Error::protocol("socks5 udp: missing address type"))?;
    *pos += 1;
    match atyp {
        ADDR_IPV4 => {
            let bytes = datagram
                .get(*pos..*pos + 4)
                .ok_or_else(|| Error::protocol("socks5 udp: truncated IPv4 address"))?;
            let octets = [bytes[0], bytes[1], bytes[2], bytes[3]];
            *pos += 4;
            Ok(Address::Ip(std::net::Ipv4Addr::from(octets).into()))
        }
        ADDR_IPV6 => {
            let bytes = datagram
                .get(*pos..*pos + 16)
                .ok_or_else(|| Error::protocol("socks5 udp: truncated IPv6 address"))?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            *pos += 16;
            Ok(Address::Ip(std::net::Ipv6Addr::from(octets).into()))
        }
        ADDR_DOMAIN => {
            let length = *datagram
                .get(*pos)
                .ok_or_else(|| Error::protocol("socks5 udp: missing domain length"))?
                as usize;
            *pos += 1;
            if length == 0 {
                return Err(Error::protocol("socks5 udp: empty domain"));
            }
            let bytes = datagram
                .get(*pos..*pos + length)
                .ok_or_else(|| Error::protocol("socks5 udp: truncated domain"))?;
            let domain = std::str::from_utf8(bytes)
                .map_err(|_| Error::protocol("socks5 udp: domain is not valid UTF-8"))?;
            *pos += length;
            Address::parse(domain)
        }
        other => Err(Error::protocol(format!(
            "socks5 udp: unsupported address type {other:#04x}"
        ))),
    }
}

/// 构造 SOCKS5 UDP 响应报文（源地址 + 载荷）。
pub fn encode_udp_response(source: &Address, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 1 + 16 + 2 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match source {
        Address::Ip(std::net::IpAddr::V4(ip)) => {
            out.push(ADDR_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ip(std::net::IpAddr::V6(ip)) => {
            out.push(ADDR_IPV6);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(domain) => {
            let bytes = domain.as_bytes();
            let len = bytes.len().min(u8::MAX as usize);
            out.push(ADDR_DOMAIN);
            out.push(len as u8);
            out.extend_from_slice(&bytes[..len]);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

const MAX_HTTP_HEAD: usize = 8 * 1024;
const DEFAULT_HTTP_PORT: u16 = 80;

/// HTTP 代理请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpProxyRequest {
    /// `CONNECT host:port`：调用方连接成功后回复 `200 Connection Established`，随后裸转发。
    Connect(Target),
    /// 普通 HTTP 请求（absolute-form，或带 `Host` 头的 origin-form）：
    /// 调用方连接 `target` 后先写出 `head`（已重写为 origin-form 并移除代理专用头），
    /// 再把客户端剩余字节（如请求体）与上游双向转发。`head` 已带 `Connection: close`。
    Forward { target: Target, head: Vec<u8> },
}

/// 读取并解析一条 HTTP 代理请求头（读到 `\r\n\r\n` 为止，不吞掉后续请求体）。
pub async fn accept_http_proxy<S>(stream: &mut S, timeout: Duration) -> Result<HttpProxyRequest>
where
    S: AsyncRead + Unpin,
{
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        if head.len() >= MAX_HTTP_HEAD {
            return Err(Error::protocol("http proxy: request header too large"));
        }
        read_with_timeout(
            timeout,
            "http proxy request head",
            stream.read_exact(&mut byte),
        )
        .await?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = std::str::from_utf8(&head[..head.len() - 4])
        .map_err(|_| Error::protocol("http proxy: request head is not valid UTF-8"))?;
    parse_http_request(text)
}

fn parse_http_request(text: &str) -> Result<HttpProxyRequest> {
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .filter(|line| !line.is_empty())
        .ok_or_else(|| Error::protocol("http proxy: empty request"))?;
    let (method, request_target, version) = parse_request_line(request_line)?;
    let headers: Vec<&str> = lines.filter(|line| !line.is_empty()).collect();
    if method.eq_ignore_ascii_case("CONNECT") {
        return Ok(HttpProxyRequest::Connect(parse_authority(request_target)?));
    }
    let (target, origin_form, host_to_inject) = resolve_forward_target(request_target, &headers)?;
    let head = build_forward_head(
        method,
        version,
        &origin_form,
        &headers,
        host_to_inject.as_deref(),
    )?;
    Ok(HttpProxyRequest::Forward { target, head })
}

fn parse_request_line(line: &str) -> Result<(&str, &str, &str)> {
    let mut parts = line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| Error::protocol("http proxy: missing method"))?;
    let target = parts
        .next()
        .ok_or_else(|| Error::protocol("http proxy: missing request target"))?;
    let version = parts
        .next()
        .ok_or_else(|| Error::protocol("http proxy: missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(Error::protocol("http proxy: malformed request line"));
    }
    if !version.starts_with("HTTP/1.") {
        return Err(Error::protocol(format!(
            "http proxy: unsupported version {version:?}"
        )));
    }
    Ok((method, target, version))
}

fn find_header<'a>(headers: &[&'a str], name: &str) -> Option<&'a str> {
    headers.iter().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case(name) {
            Some(value.trim())
        } else {
            None
        }
    })
}

/// 解析普通 HTTP 请求的目标，返回 `(目标, origin-form 路径, 需要补写的 Host)`。
fn resolve_forward_target(
    request_target: &str,
    headers: &[&str],
) -> Result<(Target, String, Option<String>)> {
    if let Some((scheme, rest)) = request_target.split_once("://") {
        if scheme.eq_ignore_ascii_case("https") {
            return Err(Error::unsupported(
                "http proxy: https absolute-form is not supported (use CONNECT)",
            ));
        }
        if !scheme.eq_ignore_ascii_case("http") {
            return Err(Error::unsupported(format!(
                "http proxy: unsupported request target scheme {scheme:?}"
            )));
        }
        let end = rest
            .find(['/', '?', '#'])
            .unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.is_empty() {
            return Err(Error::protocol(format!(
                "http proxy: invalid request target {request_target:?}: empty authority"
            )));
        }
        let (address, port) = parse_origin_authority(authority, DEFAULT_HTTP_PORT)?;
        let tail = match tail.split_once('#') {
            Some((before, _)) => before,
            None => tail,
        };
        let origin_form = if tail.is_empty() {
            "/".to_string()
        } else if tail.starts_with('/') {
            tail.to_string()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            return Err(Error::protocol(format!(
                "http proxy: invalid request target {request_target:?}"
            )));
        };
        let host_to_inject = if find_header(headers, "host").is_some() {
            None
        } else {
            Some(authority.to_string())
        };
        return Ok((Target::new(address, port), origin_form, host_to_inject));
    }
    if request_target.starts_with('/') {
        let host = find_header(headers, "host").ok_or_else(|| {
            Error::protocol("http proxy: origin-form request is missing Host header")
        })?;
        let (address, port) = parse_origin_authority(host, DEFAULT_HTTP_PORT)?;
        return Ok((
            Target::new(address, port),
            request_target.to_string(),
            None,
        ));
    }
    Err(Error::unsupported(format!(
        "http proxy: unsupported request target {request_target:?}"
    )))
}

/// 构造发往源站的请求头：origin-form 请求行 + 过滤后的请求头 + `Connection: close`。
fn build_forward_head(
    method: &str,
    version: &str,
    origin_form: &str,
    headers: &[&str],
    host_to_inject: Option<&str>,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256 + origin_form.len());
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(origin_form.as_bytes());
    out.push(b' ');
    out.extend_from_slice(version.as_bytes());
    out.extend_from_slice(b"\r\n");
    for line in headers {
        let (name, _) = line.split_once(':').ok_or_else(|| {
            Error::protocol(format!("http proxy: malformed header line {line:?}"))
        })?;
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::protocol("http proxy: header name is empty"));
        }
        let lower = name.to_ascii_lowercase();
        // 逐跳（Connection/Keep-Alive/Upgrade/TE/Trailers）与代理专用头不转发给源站
        if matches!(
            lower.as_str(),
            "connection"
                | "keep-alive"
                | "upgrade"
                | "te"
                | "trailers"
                | "proxy-connection"
                | "proxy-authorization"
                | "proxy-authenticate"
        ) {
            continue;
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if let Some(host) = host_to_inject {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(host.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(out)
}

/// 解析 `host[:port]` / `[ipv6][:port]`；缺省端口用 `default_port`。
fn parse_origin_authority(text: &str, default_port: u16) -> Result<(Address, u16)> {
    let text = text.trim();
    if text.is_empty() {
        return Err(Error::protocol("http proxy: empty authority"));
    }
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| Error::protocol(format!("invalid authority {text:?}: missing ']'")))?;
        let port = match tail {
            "" => default_port,
            _ => {
                let port_text = tail.strip_prefix(':').ok_or_else(|| {
                    Error::protocol(format!("invalid authority {text:?}: bad port"))
                })?;
                parse_port(port_text, text)?
            }
        };
        (host.to_string(), port)
    } else {
        match text.rsplit_once(':') {
            Some((host, port_text)) => {
                if host.contains(':') {
                    return Err(Error::protocol(format!(
                        "invalid authority {text:?}: IPv6 address must be wrapped in []"
                    )));
                }
                (host.to_string(), parse_port(port_text, text)?)
            }
            None => (text.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return Err(Error::protocol(format!(
            "invalid authority {text:?}: empty host"
        )));
    }
    let address = Address::parse(&host)?;
    Ok((address, port))
}

fn parse_port(port_text: &str, whole: &str) -> Result<u16> {
    let port: u16 = port_text
        .parse()
        .map_err(|_| Error::protocol(format!("invalid authority {whole:?}: bad port")))?;
    if port == 0 {
        return Err(Error::protocol(format!(
            "invalid authority {whole:?}: port 0"
        )));
    }
    Ok(port)
}

/// 解析 `host:port` / `[ipv6]:port`。
pub fn parse_authority(text: &str) -> Result<Target> {
    let (host, port_text) = if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| Error::protocol(format!("invalid authority {text:?}: missing ']'")))?;
        let port_text = tail
            .strip_prefix(':')
            .ok_or_else(|| Error::protocol(format!("invalid authority {text:?}: missing port")))?;
        (host, port_text)
    } else {
        let (host, port_text) = text
            .rsplit_once(':')
            .ok_or_else(|| Error::protocol(format!("invalid authority {text:?}: missing port")))?;
        if host.contains(':') {
            return Err(Error::protocol(format!(
                "invalid authority {text:?}: IPv6 address must be wrapped in []"
            )));
        }
        (host, port_text)
    };
    let port: u16 = port_text
        .parse()
        .map_err(|_| Error::protocol(format!("invalid authority {text:?}: bad port")))?;
    if port == 0 {
        return Err(Error::protocol(format!("invalid authority {text:?}: port 0")));
    }
    let address = Address::parse(host)?;
    Ok(Target::new(address, port))
}

/// 写出 HTTP CONNECT 成功响应。
pub async fn send_http_connect_ok<S>(stream: &mut S) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| Error::Io(e).context("http proxy reply"))?;
    stream
        .flush()
        .await
        .map_err(|e| Error::Io(e).context("http proxy reply flush"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    async fn socks5_handshake_with(request: Vec<u8>) -> (Result<Target>, Vec<u8>) {
        let (mut client, mut server) = duplex(1024);
        let client_task = tokio::spawn(async move {
            client.write_all(&request).await.unwrap();
            let mut output = Vec::new();
            let mut buf = [0u8; 16];
            let _ = tokio::time::timeout(Duration::from_millis(50), async {
                loop {
                    match client.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => output.extend_from_slice(&buf[..n]),
                    }
                }
            })
            .await;
            output
        });
        let result = accept_socks5(&mut server, Duration::from_secs(2)).await;
        if result.is_err() {
            drop(server);
        }
        let output = client_task.await.unwrap();
        (result, output)
    }

    #[tokio::test]
    async fn socks5_accepts_domain_target() {
        let mut request = vec![0x05, 0x01, 0x00];
        request.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, 11]);
        request.extend_from_slice(b"example.com");
        request.extend_from_slice(&443u16.to_be_bytes());
        let (result, output) = socks5_handshake_with(request).await;
        let target = result.unwrap();
        assert_eq!(
            target,
            Target::new(Address::Domain("example.com".to_string()), 443)
        );
        assert_eq!(&output[..2], &[0x05, 0x00]);
    }

    #[tokio::test]
    async fn socks5_accepts_ipv4_and_ipv6_targets() {
        let mut request = vec![0x05, 0x02, 0x00, 0x02, 0x05, 0x01, 0x00, 0x01];
        request.extend_from_slice(&[10, 0, 0, 1]);
        request.extend_from_slice(&80u16.to_be_bytes());
        let (result, _) = socks5_handshake_with(request).await;
        assert_eq!(
            result.unwrap(),
            Target::new(Address::Ip("10.0.0.1".parse().unwrap()), 80)
        );

        let mut request = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x04];
        request.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        request.extend_from_slice(&8080u16.to_be_bytes());
        let (result, _) = socks5_handshake_with(request).await;
        assert_eq!(
            result.unwrap(),
            Target::new(Address::Ip("::1".parse().unwrap()), 8080)
        );
    }

    #[tokio::test]
    async fn socks5_rejects_missing_no_auth_and_unsupported_command() {
        // 客户端只提供用户名密码认证
        let request = vec![0x05, 0x01, 0x02];
        let (mut client, mut server) = duplex(256);
        let task = tokio::spawn(async move {
            client.write_all(&request).await.unwrap();
            let mut reply = [0u8; 2];
            client.read_exact(&mut reply).await.unwrap();
            reply
        });
        let error = accept_socks5(&mut server, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Auth(_)));
        assert_eq!(task.await.unwrap(), [0x05, 0xff]);

        // UDP ASSOCIATE 命令
        let request = vec![0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 53];
        let (result, output) = socks5_handshake_with(request).await;
        assert!(matches!(result, Err(Error::Unsupported(_))));
        assert_eq!(&output[2..4], &[0x05, REP_COMMAND_NOT_SUPPORTED]);

        // 非法版本
        let (result, _) = socks5_handshake_with(vec![0x04, 0x01, 0x00]).await;
        assert!(matches!(result, Err(Error::Protocol(_))));
    }

    #[tokio::test]
    async fn socks5_udp_associate_command_is_recognized() {
        let request = vec![0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let (mut client, mut server) = duplex(256);
        let task = tokio::spawn(async move {
            client.write_all(&request).await.unwrap();
            let mut reply = [0u8; 2];
            client.read_exact(&mut reply).await.unwrap();
            reply
        });
        let command = accept_socks5_command(&mut server, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(command, Socks5Command::UdpAssociate);
        assert_eq!(task.await.unwrap(), [0x05, 0x00]);

        // BIND 命令仍应被拒绝
        let request = vec![0x05, 0x01, 0x00, 0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 53];
        let (result, output) = socks5_handshake_with(request).await;
        assert!(matches!(result, Err(Error::Unsupported(_))));
        assert_eq!(&output[2..4], &[0x05, REP_COMMAND_NOT_SUPPORTED]);
    }

    #[tokio::test]
    async fn socks5_udp_reply_encodes_bound_address() {
        let mut out = Vec::new();
        send_reply_addr(&mut out, REP_SUCCEEDED, Some("127.0.0.1:5353".parse().unwrap()))
            .await
            .unwrap();
        assert_eq!(out, vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x14, 0xe9]);

        let mut out = Vec::new();
        send_reply_addr(
            &mut out,
            REP_SUCCEEDED,
            Some("[::1]:1".parse().unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(&out[..4], &[0x05, 0x00, 0x00, 0x04]);
        assert_eq!(out.len(), 4 + 16 + 2);
        assert_eq!(&out[20..], &[0, 1]);
    }

    #[test]
    fn socks5_udp_datagram_round_trips_ipv4_domain_ipv6() {
        for (address, port) in [
            (Address::Ip("1.2.3.4".parse().unwrap()), 53u16),
            (Address::Domain("dns.example.com".to_string()), 5353),
            (Address::Ip("2001:db8::1".parse().unwrap()), 8080),
        ] {
            let mut datagram = vec![0, 0, 0];
            match &address {
                Address::Ip(std::net::IpAddr::V4(ip)) => {
                    datagram.push(ADDR_IPV4);
                    datagram.extend_from_slice(&ip.octets());
                }
                Address::Ip(std::net::IpAddr::V6(ip)) => {
                    datagram.push(ADDR_IPV6);
                    datagram.extend_from_slice(&ip.octets());
                }
                Address::Domain(domain) => {
                    datagram.push(ADDR_DOMAIN);
                    datagram.push(domain.len() as u8);
                    datagram.extend_from_slice(domain.as_bytes());
                }
            }
            datagram.extend_from_slice(&port.to_be_bytes());
            datagram.extend_from_slice(b"payload");
            let (target, payload) = parse_udp_request(&datagram).unwrap();
            assert_eq!(target, Target::new(address.clone(), port));
            assert_eq!(payload, b"payload");

            let response = encode_udp_response(&address, port, payload);
            let (source, echoed) = parse_udp_request(&response).unwrap();
            assert_eq!(source, target);
            assert_eq!(echoed, b"payload");
        }
    }

    #[test]
    fn socks5_udp_rejects_fragments_and_truncated_datagrams() {
        let mut fragmented = vec![0, 0, 1, ADDR_IPV4, 1, 2, 3, 4, 0, 53];
        fragmented.extend_from_slice(b"x");
        assert!(matches!(
            parse_udp_request(&fragmented),
            Err(Error::Unsupported(_))
        ));
        assert!(parse_udp_request(&[0, 0, 0]).is_err());
        assert!(parse_udp_request(&[0, 0, 0, ADDR_IPV4, 1, 2]).is_err());
        assert!(parse_udp_request(&[1, 0, 0, ADDR_IPV4, 1, 2, 3, 4, 0, 53]).is_err());
        let mut zero_port = vec![0, 0, 0, ADDR_IPV4, 1, 2, 3, 4, 0, 0];
        zero_port.push(1);
        assert!(parse_udp_request(&zero_port).is_err());
    }

    #[tokio::test]
    async fn socks5_reply_has_expected_wire_format() {
        let mut out = Vec::new();
        send_reply(&mut out, REP_SUCCEEDED).await.unwrap();
        assert_eq!(out, vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        let mut out = Vec::new();
        send_reply(&mut out, REP_HOST_UNREACHABLE).await.unwrap();
        assert_eq!(out[1], REP_HOST_UNREACHABLE);
    }

    #[tokio::test]
    async fn http_connect_parses_domain_and_ipv6() {
        let request = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        let mut io = &request[..];
        let parsed = accept_http_proxy(&mut io, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            parsed,
            HttpProxyRequest::Connect(Target::new(
                Address::Domain("example.com".to_string()),
                443
            ))
        );

        let request = b"CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n\r\n";
        let mut io = &request[..];
        let parsed = accept_http_proxy(&mut io, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            parsed,
            HttpProxyRequest::Connect(Target::new(
                Address::Ip("2001:db8::1".parse().unwrap()),
                8443
            ))
        );

        let request = b"CONNECT example.com HTTP/1.1\r\n\r\n";
        let mut io = &request[..];
        assert!(accept_http_proxy(&mut io, Duration::from_secs(2))
            .await
            .is_err());

        let request = b"CONNECT example.com:443 HTTP/2.0\r\n\r\n";
        let mut io = &request[..];
        assert!(accept_http_proxy(&mut io, Duration::from_secs(2))
            .await
            .is_err());
    }

    async fn forwarded_head(request: &[u8]) -> (Target, String, Vec<u8>) {
        let mut io = request;
        let parsed = accept_http_proxy(&mut io, Duration::from_secs(2))
            .await
            .unwrap();
        match parsed {
            HttpProxyRequest::Forward { target, head } => {
                (target, String::from_utf8(head).unwrap(), io.to_vec())
            }
            other => panic!("expected forward request, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn http_absolute_form_is_rewritten_to_origin_form() {
        let request = b"GET http://example.com:8080/a/b?x=1#frag HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Connection: keep-alive\r\nUser-Agent: test\r\nConnection: keep-alive\r\nProxy-Authorization: Basic xx\r\n\r\nbodydata";
        let (target, head, remaining) = forwarded_head(request).await;
        assert_eq!(
            target,
            Target::new(Address::Domain("example.com".to_string()), 8080)
        );
        assert_eq!(remaining, b"bodydata");
        assert_eq!(
            head,
            "GET /a/b?x=1 HTTP/1.1\r\nHost: example.com:8080\r\nUser-Agent: test\r\nConnection: close\r\n\r\n"
        );

        // 缺 Host 时按绝对 URI 补写；只有查询串时路径补 "/"
        let request = b"POST http://example.com?q=1 HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
        let (target, head, remaining) = forwarded_head(request).await;
        assert_eq!(
            target,
            Target::new(Address::Domain("example.com".to_string()), 80)
        );
        assert_eq!(remaining, b"abc");
        assert_eq!(
            head,
            "POST /?q=1 HTTP/1.1\r\nContent-Length: 3\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        );

        // origin-form + Host 头（默认端口 80）
        let request = b"GET /path?y=2 HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
        let (target, head, _) = forwarded_head(request).await;
        assert_eq!(
            target,
            Target::new(Address::Domain("example.com".to_string()), 8080)
        );
        assert!(head.starts_with("GET /path?y=2 HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn http_forward_rejects_bad_targets() {
        // https 绝对形式必须走 CONNECT
        let mut io = &b"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..];
        let error = accept_http_proxy(&mut io, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Unsupported(_)));

        // origin-form 缺 Host
        let mut io = &b"GET / HTTP/1.1\r\n\r\n"[..];
        assert!(accept_http_proxy(&mut io, Duration::from_secs(2))
            .await
            .is_err());

        // 非法端口 / 非 HTTP 1.x
        let mut io = &b"GET http://example.com:0/ HTTP/1.1\r\n\r\n"[..];
        assert!(accept_http_proxy(&mut io, Duration::from_secs(2))
            .await
            .is_err());
        let mut io = &b"GET / HTTP/2.0\r\nHost: a\r\n\r\n"[..];
        assert!(accept_http_proxy(&mut io, Duration::from_secs(2))
            .await
            .is_err());
    }
}
