//! TUIC v5 出站协议（QUIC 传输）。
//!
//! 协议规范：
//! - 通用帧头：`VER(1) = 0x05 | TYPE(1) | OPT(...)`
//! - `0x00 Authenticate`（单向流）：`UUID(16) | TOKEN(32)`，其中 `TOKEN` 通过 TLS
//!   `export_keying_material(label = uuid_str, context = password)` 派生。
//! - `0x01 Connect`（双向流）：`ADDR` 后紧跟原始 TCP 载荷。
//! - `0x02 Packet`（QUIC Datagram）：`ASSOC_ID(2) | PKT_ID(2) | FRAG_TOTAL(1) | FRAG_ID(1) | SIZE(2) | ADDR | PAYLOAD`。
//! - `0x03 Dissociate`（单向流）：`ASSOC_ID(2)`。
//! - `ADDR` 格式：`0xff` None、`0x00` Domain(`len(1)+bytes`)、`0x01` IPv4(4)、`0x02` IPv6(16) + `PORT(2 BE)`。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::config::NodeConfig;
use crate::dial::timeout_at;
use crate::error::{Error, Result};
use crate::node::quic::QuicConfig;
use crate::node::ProtocolAuth;
use crate::protocol::address::Address;
use crate::protocol::hysteria2::{quinn_client_config_with_alpn, resolve_server, shared_endpoint};

const TUIC_VERSION: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;

const ADDR_NONE: u8 = 0xff;
const ADDR_DOMAIN: u8 = 0x00;
const ADDR_IPV4: u8 = 0x01;
const ADDR_IPV6: u8 = 0x02;

static NEXT_ASSOC_ID: AtomicU16 = AtomicU16::new(1);

fn node_tuic_config(node: &NodeConfig) -> Result<&QuicConfig> {
    match &node.auth {
        ProtocolAuth::Tuic(config) => Ok(config),
        other => Err(Error::internal(format!(
            "tuic outbound called with non-tuic auth {:?}",
            std::mem::discriminant(other)
        ))),
    }
}

/// 解析 `uuid:password` 认证串，返回 `(uuid_bytes, canonical_uuid, password)`。
pub fn parse_tuic_auth(auth: &str) -> Result<([u8; 16], String, String)> {
    let (raw_uuid, password) = auth
        .split_once(':')
        .ok_or_else(|| Error::Config("tuic auth requires uuid:password".to_string()))?;
    let uuid_bytes = parse_uuid_bytes(raw_uuid.trim())?;
    let canonical = format_uuid(&uuid_bytes);
    Ok((uuid_bytes, canonical, password.to_string()))
}

fn parse_uuid_bytes(input: &str) -> Result<[u8; 16]> {
    let hex: String = input.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(Error::Config(format!("invalid tuic uuid: {input:?}")));
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = &hex[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| Error::Config(format!("invalid tuic uuid: {input:?}")))?;
    }
    Ok(out)
}

fn format_uuid(bytes: &[u8; 16]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// 编码 TUIC v5 目标地址。
pub fn encode_address(address: &Address, port: u16, out: &mut Vec<u8>) -> Result<()> {
    match address {
        Address::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(Error::Config(format!(
                    "tuic domain length out of range: {}",
                    bytes.len()
                )));
            }
            out.push(ADDR_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        Address::Ip(IpAddr::V4(ip)) => {
            out.push(ADDR_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ip(IpAddr::V6(ip)) => {
            out.push(ADDR_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

/// 解码 TUIC v5 地址，返回 `(Option<(Address, port)>, consumed_bytes)`。
pub fn decode_address(buf: &[u8]) -> Result<(Option<(Address, u16)>, usize)> {
    let atyp = *buf
        .first()
        .ok_or_else(|| Error::protocol("tuic address missing type byte"))?;
    match atyp {
        ADDR_NONE => Ok((None, 1)),
        ADDR_DOMAIN => {
            let len = *buf
                .get(1)
                .ok_or_else(|| Error::protocol("tuic domain address missing length"))?
                as usize;
            let end = 2 + len + 2;
            if buf.len() < end {
                return Err(Error::protocol("tuic domain address truncated"));
            }
            let domain = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| Error::protocol("tuic domain is not valid UTF-8"))?;
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok((Some((Address::parse(domain)?, port)), end))
        }
        ADDR_IPV4 => {
            if buf.len() < 1 + 4 + 2 {
                return Err(Error::protocol("tuic ipv4 address truncated"));
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Some((Address::Ip(IpAddr::V4(ip)), port)), 7))
        }
        ADDR_IPV6 => {
            if buf.len() < 1 + 16 + 2 {
                return Err(Error::protocol("tuic ipv6 address truncated"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Some((Address::Ip(IpAddr::V6(Ipv6Addr::from(octets))), port)), 19))
        }
        other => Err(Error::protocol(format!(
            "tuic unsupported address type {other:#04x}"
        ))),
    }
}

/// 编码 `Authenticate` 命令帧。
pub fn encode_authenticate(uuid: &[u8; 16], token: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 16 + 32);
    out.push(TUIC_VERSION);
    out.push(CMD_AUTHENTICATE);
    out.extend_from_slice(uuid);
    out.extend_from_slice(token);
    out
}

/// 编码 `Connect` 命令头。
pub fn encode_connect(address: &Address, port: u16) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    out.push(TUIC_VERSION);
    out.push(CMD_CONNECT);
    encode_address(address, port, &mut out)?;
    Ok(out)
}

/// 编码 `Packet` 数据报（单分片）。
pub fn encode_packet(
    assoc_id: u16,
    pkt_id: u16,
    address: &Address,
    port: u16,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(Error::protocol("tuic udp payload exceeds 65535 bytes"));
    }
    let mut out = Vec::with_capacity(10 + 32 + payload.len());
    out.push(TUIC_VERSION);
    out.push(CMD_PACKET);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.push(1); // frag_total
    out.push(0); // frag_id
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    encode_address(address, port, &mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// 解码后的 `Packet` 数据报。
pub type DecodedPacket<'a> = (u16, u16, u8, u8, Option<(Address, u16)>, &'a [u8]);

/// 解码收到的 `Packet` 数据报，返回 `(assoc_id, pkt_id, frag_total, frag_id, Option<(Address, port)>, payload)`。
pub fn decode_packet(buf: &[u8]) -> Result<DecodedPacket<'_>> {
    if buf.len() < 10 {
        return Err(Error::protocol("tuic packet too short"));
    }
    if buf[0] != TUIC_VERSION || buf[1] != CMD_PACKET {
        return Err(Error::protocol("not a tuic v5 packet"));
    }
    let assoc_id = u16::from_be_bytes([buf[2], buf[3]]);
    let pkt_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_total = buf[6];
    let frag_id = buf[7];
    let size = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let (addr, addr_len) = decode_address(&buf[10..])?;
    let payload_start = 10 + addr_len;
    let payload_end = payload_start + size;
    if buf.len() < payload_end {
        return Err(Error::protocol("tuic packet payload truncated"));
    }
    Ok((
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        addr,
        &buf[payload_start..payload_end],
    ))
}

fn tuic_pool() -> &'static tokio::sync::Mutex<HashMap<String, quinn::Connection>> {
    static POOL: OnceLock<tokio::sync::Mutex<HashMap<String, quinn::Connection>>> = OnceLock::new();
    POOL.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

fn tuic_pool_key(node: &NodeConfig, config: &QuicConfig) -> String {
    format!(
        "{}:{}|{}|{}|{}|{}",
        node.server,
        node.port,
        config.sni.as_deref().unwrap_or(""),
        config.alpn.join(","),
        config.allow_insecure,
        config.auth
    )
}

async fn get_or_establish_pooled(
    node: &NodeConfig,
    deadline: tokio::time::Instant,
) -> Result<quinn::Connection> {
    let config = node_tuic_config(node)?;
    let key = tuic_pool_key(node, config);
    {
        let mut guard = tuic_pool().lock().await;
        if let Some(conn) = guard.get(&key) {
            if conn.close_reason().is_none() {
                return Ok(conn.clone());
            }
            guard.remove(&key);
        }
    }
    let conn = establish(node, config, deadline).await?;
    tuic_pool().lock().await.insert(key, conn.clone());
    Ok(conn)
}

async fn evict_pooled(node: &NodeConfig) {
    if let Ok(config) = node_tuic_config(node) {
        tuic_pool()
            .lock()
            .await
            .remove(&tuic_pool_key(node, config));
    }
}

async fn establish(
    node: &NodeConfig,
    config: &QuicConfig,
    deadline: tokio::time::Instant,
) -> Result<quinn::Connection> {
    let (uuid_bytes, uuid_str, password) = parse_tuic_auth(&config.auth)?;
    let endpoint = shared_endpoint()?;
    let remote = resolve_server(&node.server, node.port, deadline).await?;
    let alpn: Vec<Vec<u8>> = if config.alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        config.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    let client_config = quinn_client_config_with_alpn(config, &alpn)?;
    let server_name = config
        .sni
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or(&node.server);

    let connection = timeout_at(
        deadline,
        async {
            endpoint
                .connect_with(client_config, remote, server_name)
                .map_err(|error| Error::Protocol(format!("tuic quic connect: {error}")))?
                .await
                .map_err(|error| Error::Protocol(format!("tuic quic handshake: {error}")))
        },
        "tuic quic handshake",
    )
    .await?;

    let mut token = [0u8; 32];
    connection
        .export_keying_material(&mut token, uuid_str.as_bytes(), password.as_bytes())
        .map_err(|error| Error::Auth(format!("tuic keying material export: {error:?}")))?;
    let auth_frame = encode_authenticate(&uuid_bytes, &token);

    timeout_at(
        deadline,
        async {
            let mut uni = connection
                .open_uni()
                .await
                .map_err(|error| Error::Protocol(format!("tuic open auth stream: {error}")))?;
            uni.write_all(&auth_frame)
                .await
                .map_err(|error| Error::Protocol(format!("tuic write auth: {error}")))?;
            uni.finish()
                .map_err(|error| Error::Protocol(format!("tuic finish auth: {error}")))?;
            Ok::<(), Error>(())
        },
        "tuic authenticate",
    )
    .await?;

    Ok(connection)
}

async fn open_tcp_stream(
    connection: &quinn::Connection,
    address: &Address,
    port: u16,
    deadline: tokio::time::Instant,
) -> Result<(quinn::SendStream, quinn::RecvStream)> {
    let head = encode_connect(address, port)?;
    timeout_at(
        deadline,
        async {
            let (mut send, recv) = connection
                .open_bi()
                .await
                .map_err(|error| Error::Protocol(format!("tuic open_bi: {error}")))?;
            send.write_all(&head)
                .await
                .map_err(|error| Error::Protocol(format!("tuic write connect: {error}")))?;
            Ok((send, recv))
        },
        "tuic connect stream",
    )
    .await
}

/// TCP 出站：经 TUIC v5 节点转发到 `address:port`。
pub async fn connect(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<Box<dyn crate::outbound::AsyncStream>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let connection = get_or_establish_pooled(node, deadline).await?;
    match open_tcp_stream(&connection, address, port, deadline).await {
        Ok((send, recv)) => Ok(Box::new(TuicTcpStream { send, recv })),
        Err(_) => {
            evict_pooled(node).await;
            let fresh = get_or_establish_pooled(node, deadline).await?;
            let (send, recv) = open_tcp_stream(&fresh, address, port, deadline).await?;
            Ok(Box::new(TuicTcpStream { send, recv }))
        }
    }
}

/// UDP 出站：经 TUIC v5 节点建立 UDP 会话（QUIC Datagram）。
pub async fn connect_udp(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<TuicUdpSession> {
    let deadline = tokio::time::Instant::now() + timeout;
    let connection = get_or_establish_pooled(node, deadline).await?;
    let assoc_id = NEXT_ASSOC_ID.fetch_add(1, Ordering::Relaxed);
    Ok(TuicUdpSession {
        connection,
        assoc_id,
        pkt_id: AtomicU16::new(1),
        target_addr: address.clone(),
        target_port: port,
    })
}

/// TUIC v5 TCP 双向流适配器。
pub struct TuicTcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for TuicTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(io::Error::other)
    }
}

/// TUIC v5 UDP 会话（通过 QUIC Unreliable Datagram 发送与接收）。
pub struct TuicUdpSession {
    connection: quinn::Connection,
    assoc_id: u16,
    pkt_id: AtomicU16,
    target_addr: Address,
    target_port: u16,
}

impl TuicUdpSession {
    pub async fn send(&self, payload: &[u8]) -> Result<()> {
        let pkt_id = self.pkt_id.fetch_add(1, Ordering::Relaxed);
        let frame = encode_packet(
            self.assoc_id,
            pkt_id,
            &self.target_addr,
            self.target_port,
            payload,
        )?;
        self.connection
            .send_datagram(Bytes::from(frame))
            .map_err(|error| Error::Protocol(format!("tuic send datagram: {error}")))
    }

    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            let datagram = match self.connection.read_datagram().await {
                Ok(data) => data,
                Err(_) => return Ok(None),
            };
            let Ok((assoc_id, _pkt_id, frag_total, frag_id, _addr, payload)) =
                decode_packet(&datagram)
            else {
                continue;
            };
            if assoc_id != self.assoc_id {
                continue;
            }
            if frag_total <= 1 || frag_id == 0 {
                return Ok(Some(payload.to_vec()));
            }
        }
    }
}

impl Drop for TuicUdpSession {
    fn drop(&mut self) {
        let conn = self.connection.clone();
        let assoc_id = self.assoc_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Ok(mut uni) = conn.open_uni().await {
                    let mut frame = [0u8; 4];
                    frame[0] = TUIC_VERSION;
                    frame[1] = CMD_DISSOCIATE;
                    frame[2..4].copy_from_slice(&assoc_id.to_be_bytes());
                    let _ = uni.write_all(&frame).await;
                    let _ = uni.finish();
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_addresses() {
        let mut buf = Vec::new();
        encode_address(&Address::Domain("example.com".to_string()), 443, &mut buf).unwrap();
        let (decoded, len) = decode_address(&buf).unwrap();
        assert_eq!(len, buf.len());
        assert_eq!(
            decoded,
            Some((Address::Domain("example.com".to_string()), 443))
        );

        buf.clear();
        encode_address(&Address::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), 53, &mut buf).unwrap();
        let (decoded, len) = decode_address(&buf).unwrap();
        assert_eq!(len, 7);
        assert_eq!(
            decoded,
            Some((Address::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), 53))
        );
    }

    #[test]
    fn encodes_and_decodes_packet() {
        let frame = encode_packet(
            7,
            42,
            &Address::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            53,
            b"hello-dns",
        )
        .unwrap();
        let (assoc, pkt, total, id, addr, payload) = decode_packet(&frame).unwrap();
        assert_eq!(assoc, 7);
        assert_eq!(pkt, 42);
        assert_eq!(total, 1);
        assert_eq!(id, 0);
        assert_eq!(
            addr,
            Some((Address::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), 53))
        );
        assert_eq!(payload, b"hello-dns");
    }

    #[test]
    fn parses_tuic_auth_pair() {
        let (uuid, canonical, pass) =
            parse_tuic_auth("11111111-2222-3333-4444-555555555555:secret").unwrap();
        assert_eq!(uuid[0], 0x11);
        assert_eq!(canonical, "11111111-2222-3333-4444-555555555555");
        assert_eq!(pass, "secret");
    }
}
