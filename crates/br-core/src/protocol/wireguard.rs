//! WireGuard 纯用户态出站（Noise_IKpsk2 + 用户态 IPv4/UDP/TCP）。
//!
//! 无需系统 WireGuard 驱动或管理员权限，直接通过 `UdpSocket` 完成：
//! 1. Noise_IKpsk2 握手（Type 1 Initiation / Type 2 Response，支持 `reserved` 字节）；
//! 2. Type 4 传输加密（ChaCha20-Poly1305）；
//! 3. 隧道内 DNS 解析（向 `1.1.1.1:53` 查询 A 记录）与用户态 UDP / TCP 会话。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::UdpSocket;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

use crate::config::NodeConfig;
use crate::dial::timeout_at;
use crate::error::{Error, Result};
use crate::node::wireguard::{AmneziaWgConfig, WireGuardConfig};
use crate::node::ProtocolAuth;
use crate::protocol::address::Address;
use crate::tun::packet::{
    build_ipv4_tcp, build_ipv4_udp, build_ipv6_tcp, build_ipv6_udp, IpPacket, TcpSegment,
    UdpDatagram,
};

const MSG_INITIATION: u8 = 1;
const MSG_RESPONSE: u8 = 2;
const MSG_DATA: u8 = 4;

const NOISE_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_ACK: u8 = 0x10;

// -------------------- BLAKE2s-256（RFC 7693）--------------------

const BLAKE2S_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn blake2s_compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    let mut m = [0u32; 16];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        m[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    macro_rules! g {
        ($a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($x);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(12);
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($y);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(8);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(7);
        };
    }
    for s in BLAKE2S_SIGMA {
        g!(0, 4, 8, 12, m[s[0]], m[s[1]]);
        g!(1, 5, 9, 13, m[s[2]], m[s[3]]);
        g!(2, 6, 10, 14, m[s[4]], m[s[5]]);
        g!(3, 7, 11, 15, m[s[6]], m[s[7]]);
        g!(0, 5, 10, 15, m[s[8]], m[s[9]]);
        g!(1, 6, 11, 12, m[s[10]], m[s[11]]);
        g!(2, 7, 8, 13, m[s[12]], m[s[13]]);
        g!(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

fn blake2s(key: &[u8], data: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = BLAKE2S_IV;
    h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ (out_len as u32);
    let mut buf = Vec::new();
    if !key.is_empty() {
        buf.extend_from_slice(key);
        buf.resize(64, 0);
    }
    buf.extend_from_slice(data);
    if buf.is_empty() {
        let block = [0u8; 64];
        blake2s_compress(&mut h, &block, 0, true);
    } else {
        let chunks = buf.chunks(64);
        let total = chunks.len();
        let mut t = 0u64;
        for (idx, chunk) in chunks.enumerate() {
            let mut block = [0u8; 64];
            block[..chunk.len()].copy_from_slice(chunk);
            t += chunk.len() as u64;
            blake2s_compress(&mut h, &block, t, idx + 1 == total);
        }
    }
    let mut out = Vec::with_capacity(32);
    for word in h {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.truncate(out_len);
    out
}

fn blake2s_256(data: &[u8]) -> [u8; 32] {
    let v = blake2s(&[], data, 32);
    v.try_into().unwrap()
}

fn blake2s_hash2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(a.len() + b.len());
    buf.extend_from_slice(a);
    buf.extend_from_slice(b);
    blake2s_256(&buf)
}

fn blake2s_mac16(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let v = blake2s(key, data, 16);
    v.try_into().unwrap()
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let hashed = blake2s_256(key);
        k_pad[..32].copy_from_slice(&hashed);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = blake2s_256(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    blake2s_256(&outer)
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let mut t2_in = [0u8; 33];
    t2_in[..32].copy_from_slice(&t1);
    t2_in[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &t2_in);
    (t1, t2)
}

fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let mut t2_in = [0u8; 33];
    t2_in[..32].copy_from_slice(&t1);
    t2_in[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &t2_in);
    let mut t3_in = [0u8; 33];
    t3_in[..32].copy_from_slice(&t2);
    t3_in[32] = 0x03;
    let t3 = hmac_blake2s(&prk, &t3_in);
    (t1, t2, t3)
}

fn aead_seal(key: &[u8; 32], counter: u64, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|_| Error::Protocol("wireguard chacha20 key init".to_string()))?;
    let less_safe = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext.to_vec();
    less_safe
        .seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| Error::Protocol("wireguard aead seal failed".to_string()))?;
    Ok(in_out)
}

fn aead_open(key: &[u8; 32], counter: u64, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
        .map_err(|_| Error::Protocol("wireguard chacha20 key init".to_string()))?;
    let less_safe = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = ciphertext.to_vec();
    let plain_len = less_safe
        .open_in_place(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| Error::Auth("wireguard aead open failed".to_string()))?
        .len();
    in_out.truncate(plain_len);
    Ok(in_out)
}

fn tai64n_now() -> [u8; 12] {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs().wrapping_add(0x4000_0000_0000_000a);
    let nanos = dur.subsec_nanos();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

fn node_wg_config(node: &NodeConfig) -> Result<&WireGuardConfig> {
    match &node.auth {
        ProtocolAuth::WireGuard(config) => Ok(config),
        other => Err(Error::internal(format!(
            "wireguard outbound called with non-wireguard auth {:?}",
            std::mem::discriminant(other)
        ))),
    }
}

fn parse_local_ipv4(address: &str) -> Result<Ipv4Addr> {
    for part in address.split(',') {
        let ip_part = part.trim().split('/').next().unwrap_or("").trim();
        if let Ok(ip) = ip_part.parse::<Ipv4Addr>() {
            return Ok(ip);
        }
    }
    Err(Error::Config(format!(
        "wireguard address has no IPv4: {address:?}"
    )))
}

/// 从 `address` 配置里取可选的 IPv6 地址（没有时为 None）。
fn parse_local_ipv6(address: &str) -> Option<Ipv6Addr> {
    for part in address.split(',') {
        let ip_part = part.trim().split('/').next().unwrap_or("").trim();
        if let Ok(ip) = ip_part.parse::<Ipv6Addr>() {
            return Some(ip);
        }
    }
    None
}

struct WgTunnel {
    socket: Arc<UdpSocket>,
    local_ip: Ipv4Addr,
    /// 隧道接口的 IPv6 地址（配置里给出时才有，用于 IPv6 目标出站）。
    local_v6: Option<Ipv6Addr>,
    reserved: [u8; 3],
    amnezia: Option<AmneziaWgConfig>,
    remote_index: u32,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_counter: AtomicU64,
}

impl WgTunnel {
    async fn handshake(node: &NodeConfig, config: &WireGuardConfig) -> Result<Self> {
        let local_ip = parse_local_ipv4(&config.address)?;
        let local_v6 = parse_local_ipv6(&config.address);
        let mut addrs = tokio::net::lookup_host((node.server.as_str(), node.port))
            .await
            .map_err(|e| Error::Io(io::Error::new(e.kind(), format!("resolve {}: {e}", node.server))))?;
        let remote = addrs
            .next()
            .ok_or_else(|| Error::NotFound(format!("no address for {}", node.server)))?;

        let bind_addr = if remote.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], config.listen_port))
        } else {
            SocketAddr::from(([0u16; 8], config.listen_port))
        };
        let socket = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| Error::Io(e).context("wireguard udp bind"))?;
        socket
            .connect(remote)
            .await
            .map_err(|e| Error::Io(e).context("wireguard udp connect"))?;

        let static_public = x25519(config.private_key, X25519_BASEPOINT_BYTES);
        let peer_public = config.peer_public_key;

        let eph_secret = random_32_bytes()?;
        let eph_public = x25519(eph_secret, X25519_BASEPOINT_BYTES);

        let mut ck = blake2s_256(NOISE_CONSTRUCTION);
        let mut h = blake2s_hash2(&ck, WG_IDENTIFIER);
        h = blake2s_hash2(&h, &peer_public);

        // C := KDF1(C, E_priv_pub) -> ck = HMAC-BLAKE2s(HMAC-BLAKE2s(ck, eph_pub), 0x01)
        let prk_e = hmac_blake2s(&ck, &eph_public);
        ck = hmac_blake2s(&prk_e, &[0x01]);
        h = blake2s_hash2(&h, &eph_public);

        // es = DH(E_priv, S_peer_pub)
        let es = x25519(eph_secret, peer_public);
        let (new_ck, k1) = kdf2(&ck, &es);
        ck = new_ck;
        let enc_static = aead_seal(&k1, 0, &h, &static_public)?;
        h = blake2s_hash2(&h, &enc_static);

        // ss = DH(S_priv, S_peer_pub)
        let ss = x25519(config.private_key, peer_public);
        let (new_ck, k2) = kdf2(&ck, &ss);
        ck = new_ck;
        let timestamp = tai64n_now();
        let enc_ts = aead_seal(&k2, 0, &h, &timestamp)?;
        h = blake2s_hash2(&h, &enc_ts);

        let sender_index: u32 = 0x5747_0001;
        let mut init = Vec::with_capacity(148);
        if let Some(awg) = &config.amnezia {
            if awg.h1 != u32::from(MSG_INITIATION) {
                init.extend_from_slice(&awg.h1.to_le_bytes());
            } else {
                init.push(MSG_INITIATION);
                init.extend_from_slice(&config.reserved);
            }
        } else {
            init.push(MSG_INITIATION);
            init.extend_from_slice(&config.reserved);
        }
        init.extend_from_slice(&sender_index.to_le_bytes());
        init.extend_from_slice(&eph_public);
        init.extend_from_slice(&enc_static);
        init.extend_from_slice(&enc_ts);

        let mac1_key = blake2s_hash2(LABEL_MAC1, &peer_public);
        let mac1 = blake2s_mac16(&mac1_key, &init);
        init.extend_from_slice(&mac1);
        init.extend_from_slice(&[0u8; 16]); // mac2

        if let Some(awg) = &config.amnezia {
            for junk in build_amnezia_junk_packets(awg) {
                let _ = socket.send(&junk).await;
            }
        }
        let wire_init = wrap_amnezia_init(&init, config.amnezia.as_ref());
        socket
            .send(&wire_init)
            .await
            .map_err(|e| Error::Io(e).context("wireguard send initiation"))?;

        let s2 = config.amnezia.as_ref().map(|a| a.s2 as usize).unwrap_or(0);
        let mut resp_buf = vec![0u8; 256 + s2];
        let n = socket
            .recv(&mut resp_buf)
            .await
            .map_err(|e| Error::Io(e).context("wireguard recv response"))?;
        let resp = unwrap_amnezia_response(&resp_buf[..n], config.amnezia.as_ref())?;
        let remote_index = u32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]]);
        let recv_index = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
        if recv_index != sender_index {
            return Err(Error::Auth("wireguard handshake receiver index mismatch".to_string()));
        }
        let mut peer_eph = [0u8; 32];
        peer_eph.copy_from_slice(&resp[12..44]);

        let prk_re = hmac_blake2s(&ck, &peer_eph);
        ck = hmac_blake2s(&prk_re, &[0x01]);
        h = blake2s_hash2(&h, &peer_eph);

        let ee = x25519(eph_secret, peer_eph);
        let prk_ee = hmac_blake2s(&ck, &ee);
        ck = hmac_blake2s(&prk_ee, &[0x01]);

        let se = x25519(config.private_key, peer_eph);
        let prk_se = hmac_blake2s(&ck, &se);
        ck = hmac_blake2s(&prk_se, &[0x01]);

        let psk = config.preshared_key.unwrap_or([0u8; 32]);
        let (new_ck, tau, k3) = kdf3(&ck, &psk);
        ck = new_ck;
        h = blake2s_hash2(&h, &tau);

        let _nothing = aead_open(&k3, 0, &h, &resp[44..60])?;
        let (send_key, recv_key) = kdf2(&ck, &[]);

        Ok(Self {
            socket: Arc::new(socket),
            local_ip,
            local_v6,
            reserved: config.reserved,
            amnezia: config.amnezia.clone(),
            remote_index,
            send_key,
            recv_key,
            send_counter: AtomicU64::new(0),
        })
    }

    async fn send_ip_packet(&self, ip_packet: &[u8]) -> Result<()> {
        let counter = self.send_counter.fetch_add(1, Ordering::Relaxed);
        let mut padded = ip_packet.to_vec();
        let rem = padded.len() % 16;
        if rem != 0 {
            padded.resize(padded.len() + (16 - rem), 0);
        }
        let sealed = aead_seal(&self.send_key, counter, &[], &padded)?;
        let mut msg = Vec::with_capacity(16 + sealed.len());
        if let Some(awg) = &self.amnezia {
            if awg.h4 != u32::from(MSG_DATA) {
                msg.extend_from_slice(&awg.h4.to_le_bytes());
            } else {
                msg.push(MSG_DATA);
                msg.extend_from_slice(&self.reserved);
            }
        } else {
            msg.push(MSG_DATA);
            msg.extend_from_slice(&self.reserved);
        }
        msg.extend_from_slice(&self.remote_index.to_le_bytes());
        msg.extend_from_slice(&counter.to_le_bytes());
        msg.extend_from_slice(&sealed);
        self.socket
            .send(&msg)
            .await
            .map_err(|e| Error::Io(e).context("wireguard send data"))?;
        Ok(())
    }

    async fn recv_ip_packet(&self) -> Result<Option<Vec<u8>>> {
        let mut buf = [0u8; 4096];
        loop {
            let n = match self.socket.recv(&mut buf).await {
                Ok(n) => n,
                Err(_) => return Ok(None),
            };
            if n < 32 {
                continue;
            }
            let type_ok = match &self.amnezia {
                Some(awg) if awg.h4 != u32::from(MSG_DATA) => {
                    u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) == awg.h4
                }
                _ => buf[0] == MSG_DATA,
            };
            if !type_ok {
                continue;
            }
            let counter = u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]);
            if let Ok(plain) = aead_open(&self.recv_key, counter, &[], &buf[16..n]) {
                if !plain.is_empty() {
                    return Ok(Some(plain));
                }
            }
        }
    }
}

fn random_32_bytes() -> Result<[u8; 32]> {
    use ring::rand::SecureRandom;
    let mut seed = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| Error::Protocol("wireguard rng failed".to_string()))?;
    Ok(seed)
}

/// 解析出站目标（域名经隧道内 DNS 解析；IPv4 / IPv6 目标均支持）。
///
/// 域名先查 A 记录；没有 A 且隧道接口配置了 IPv6 地址时再查 AAAA。
async fn resolve_target(tunnel: &WgTunnel, address: &Address) -> Result<IpAddr> {
    match address {
        Address::Ip(ip) => Ok(*ip),
        Address::Domain(domain) => {
            let a_error = match dns_query_via_tunnel(tunnel, domain, crate::dns::QTYPE_A).await {
                Ok(records) => {
                    if let Some(record) = records.into_iter().next() {
                        return Ok(record);
                    }
                    Error::NotFound(format!("wireguard dns: no A record for {domain}"))
                }
                Err(error) => error,
            };
            if tunnel.local_v6.is_none() {
                return Err(a_error);
            }
            let records = dns_query_via_tunnel(tunnel, domain, crate::dns::QTYPE_AAAA).await?;
            records
                .into_iter()
                .next()
                .ok_or_else(|| Error::NotFound(format!("wireguard dns: no records for {domain}")))
        }
    }
}

/// 在隧道内向 1.1.1.1:53 发一次 DNS 查询并等待应答。
async fn dns_query_via_tunnel(tunnel: &WgTunnel, domain: &str, qtype: u16) -> Result<Vec<IpAddr>> {
    let id = 0x1234;
    let query = crate::dns::build_query(domain, qtype, id)?;
    let src_port = 53000 + (tai64n_now()[11] as u16);
    let udp = UdpDatagram::build(src_port, crate::dns::DNS_PORT, &query);
    let pkt = build_ipv4_udp(tunnel.local_ip.octets(), [1, 1, 1, 1], &udp);
    tunnel.send_ip_packet(&pkt).await?;
    for _ in 0..16 {
        let Some(raw) = tunnel.recv_ip_packet().await? else {
            break;
        };
        let Ok(ip) = IpPacket::parse(&raw) else { continue };
        if ip.transport() != Some(17) {
            continue;
        }
        let Ok(dgram) = UdpDatagram::parse(&ip.payload) else { continue };
        if dgram.destination_port == src_port && dgram.source_port == crate::dns::DNS_PORT {
            if let Some(records) = crate::dns::parse_response(&dgram.payload, id, qtype) {
                if !records.is_empty() {
                    return Ok(records);
                }
            }
        }
    }
    Err(Error::NotFound(format!(
        "wireguard dns resolve failed for {domain}"
    )))
}

/// 按地址族封装 TCP 段（WG 用户态隧道内使用）。
fn build_tcp_packet(is_ipv6: bool, source: [u8; 16], remote: [u8; 16], segment: &[u8]) -> Vec<u8> {
    if is_ipv6 {
        build_ipv6_tcp(source, remote, segment)
    } else {
        build_ipv4_tcp(
            source[..4].try_into().unwrap_or([0, 0, 0, 0]),
            remote[..4].try_into().unwrap_or([0, 0, 0, 0]),
            segment,
        )
    }
}

/// UDP 出站：经 WireGuard 隧道建立 UDP 会话。
pub async fn connect_udp(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<WgUdpSession> {
    let config = node_wg_config(node)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let tunnel = timeout_at(deadline, WgTunnel::handshake(node, config), "wireguard handshake").await?;
    let remote_ip = timeout_at(deadline, resolve_target(&tunnel, address), "wireguard dns").await?;
    let local_port = 40000 + (tai64n_now()[11] as u16) * 3;
    Ok(WgUdpSession {
        tunnel,
        local_port,
        remote_ip,
        remote_port: port,
    })
}

pub struct WgUdpSession {
    tunnel: WgTunnel,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

impl WgUdpSession {
    pub async fn send(&self, payload: &[u8]) -> Result<()> {
        let udp = UdpDatagram::build(self.local_port, self.remote_port, payload);
        let pkt = match self.remote_ip {
            IpAddr::V4(remote) => {
                build_ipv4_udp(self.tunnel.local_ip.octets(), remote.octets(), &udp)
            }
            IpAddr::V6(remote) => {
                let local = self.tunnel.local_v6.ok_or_else(|| {
                    Error::Unsupported(
                        "wireguard interface has no IPv6 address for an IPv6 target".to_string(),
                    )
                })?;
                build_ipv6_udp(local.octets(), remote.octets(), &udp)
            }
        };
        self.tunnel.send_ip_packet(&pkt).await
    }

    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            let Some(raw) = self.tunnel.recv_ip_packet().await? else {
                return Ok(None);
            };
            let Ok(ip) = IpPacket::parse(&raw) else { continue };
            if ip.transport() != Some(17) {
                continue;
            }
            let Ok(dgram) = UdpDatagram::parse(&ip.payload) else { continue };
            if dgram.destination_port == self.local_port && dgram.source_port == self.remote_port {
                return Ok(Some(dgram.payload));
            }
        }
    }
}

/// TCP 出站：经 WireGuard 隧道建立用户态 TCP 流。
pub async fn connect(
    node: &NodeConfig,
    address: &Address,
    port: u16,
    timeout: Duration,
) -> Result<Box<dyn crate::outbound::AsyncStream>> {
    let config = node_wg_config(node)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let tunnel = Arc::new(
        timeout_at(deadline, WgTunnel::handshake(node, config), "wireguard handshake").await?,
    );
    let remote_ip =
        timeout_at(deadline, resolve_target(&tunnel, address), "wireguard dns").await?;
    let local_port = 41000 + (tai64n_now()[11] as u16) * 5;
    let mut seq = u32::from_be_bytes([
        tai64n_now()[8],
        tai64n_now()[9],
        tai64n_now()[10],
        tai64n_now()[11],
    ]);

    // 隧道内封装参数：按目标地址族选择 IPv4 / IPv6 头；IPv6 目标要求
    // 隧道接口配置了 IPv6 地址，否则直接报错。
    let (source_octets, remote_octets, is_ipv6) = match remote_ip {
        IpAddr::V4(remote) => {
            let mut source = [0u8; 16];
            source[..4].copy_from_slice(&tunnel.local_ip.octets());
            let mut remote_octets = [0u8; 16];
            remote_octets[..4].copy_from_slice(&remote.octets());
            (source, remote_octets, false)
        }
        IpAddr::V6(remote) => {
            let local = tunnel.local_v6.ok_or_else(|| {
                Error::Unsupported(
                    "wireguard interface has no IPv6 address for an IPv6 target".to_string(),
                )
            })?;
            (local.octets(), remote.octets(), true)
        }
    };

    // 1. 发送 SYN
    let syn = TcpSegment::build(local_port, port, seq, 0, TCP_FLAG_SYN, 65535, &[]);
    let syn_pkt = build_tcp_packet(is_ipv6, source_octets, remote_octets, &syn);
    tunnel.send_ip_packet(&syn_pkt).await?;
    seq = seq.wrapping_add(1);

    // 2. 等待 SYN-ACK
    let mut ack = timeout_at(
        deadline,
        async {
            loop {
                let Some(raw) = tunnel.recv_ip_packet().await? else {
                    return Err(Error::Protocol("wireguard closed during tcp syn-ack".to_string()));
                };
                let Ok(ip) = IpPacket::parse(&raw) else { continue };
                if ip.transport() != Some(6) {
                    continue;
                }
                let Ok(seg) = TcpSegment::parse(&ip.payload) else { continue };
                if seg.destination_port == local_port
                    && seg.source_port == port
                    && (seg.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK)
                {
                    return Ok(seg.sequence.wrapping_add(1));
                }
                if seg.destination_port == local_port && seg.source_port == port && (seg.flags & TCP_FLAG_RST) != 0 {
                    return Err(Error::Protocol("wireguard tcp connection reset".to_string()));
                }
            }
        },
        "wireguard tcp syn-ack",
    )
    .await?;

    // 3. 发送 ACK 完成三次握手
    let ack_seg = TcpSegment::build(local_port, port, seq, ack, TCP_FLAG_ACK, 65535, &[]);
    tunnel
        .send_ip_packet(&build_tcp_packet(
            is_ipv6,
            source_octets,
            remote_octets,
            &ack_seg,
        ))
        .await?;

    let (client_stream, mut relay_stream) = tokio::io::duplex(64 * 1024);
    let mtu = (config.mtu as usize).saturating_sub(60).clamp(512, 1360);

    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut read_buf = vec![0u8; mtu];
        loop {
            tokio::select! {
                res = relay_stream.read(&mut read_buf) => {
                    match res {
                        Ok(0) => {
                            let fin = TcpSegment::build(local_port, port, seq, ack, TCP_FLAG_FIN | TCP_FLAG_ACK, 65535, &[]);
                            let _ = tunnel.send_ip_packet(&build_tcp_packet(is_ipv6, source_octets, remote_octets, &fin)).await;
                            break;
                        }
                        Ok(n) => {
                            let seg = TcpSegment::build(local_port, port, seq, ack, TCP_FLAG_PSH | TCP_FLAG_ACK, 65535, &read_buf[..n]);
                            if tunnel.send_ip_packet(&build_tcp_packet(is_ipv6, source_octets, remote_octets, &seg)).await.is_err() {
                                break;
                            }
                            seq = seq.wrapping_add(n as u32);
                        }
                        Err(_) => break,
                    }
                }
                pkt = tunnel.recv_ip_packet() => {
                    match pkt {
                        Ok(Some(raw)) => {
                            let Ok(ip) = IpPacket::parse(&raw) else { continue };
                            if ip.transport() != Some(6) { continue; }
                            let Ok(seg) = TcpSegment::parse(&ip.payload) else { continue };
                            if seg.destination_port != local_port || seg.source_port != port { continue; }
                            if (seg.flags & TCP_FLAG_RST) != 0 {
                                break;
                            }
                            if !seg.payload.is_empty() && seg.sequence == ack {
                                if relay_stream.write_all(&seg.payload).await.is_err() {
                                    break;
                                }
                                ack = ack.wrapping_add(seg.payload.len() as u32);
                                let ack_seg = TcpSegment::build(local_port, port, seq, ack, TCP_FLAG_ACK, 65535, &[]);
                                let _ = tunnel.send_ip_packet(&build_tcp_packet(is_ipv6, source_octets, remote_octets, &ack_seg)).await;
                            }
                            if (seg.flags & TCP_FLAG_FIN) != 0 {
                                ack = ack.wrapping_add(1);
                                let fin_ack = TcpSegment::build(local_port, port, seq, ack, TCP_FLAG_ACK, 65535, &[]);
                                let _ = tunnel.send_ip_packet(&build_tcp_packet(is_ipv6, source_octets, remote_octets, &fin_ack)).await;
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
    });

    Ok(Box::new(DuplexAsyncStream(client_stream)))
}

struct DuplexAsyncStream(DuplexStream);

impl AsyncRead for DuplexAsyncStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for DuplexAsyncStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn build_amnezia_junk_packets(awg: &AmneziaWgConfig) -> Vec<Vec<u8>> {
    if awg.jc == 0 {
        return Vec::new();
    }
    let min_len = awg.jmin.min(1400) as usize;
    let max_len = awg.jmax.max(awg.jmin).min(1400) as usize;
    let rng = SystemRandom::new();
    let mut out = Vec::with_capacity(awg.jc as usize);
    for _ in 0..awg.jc {
        let mut seed = [0u8; 2];
        let _ = rng.fill(&mut seed);
        let span = max_len - min_len + 1;
        let len = min_len + (u16::from_le_bytes(seed) as usize % span);
        let mut pkt = vec![0u8; len];
        let _ = rng.fill(&mut pkt);
        out.push(pkt);
    }
    out
}

fn wrap_amnezia_init(init: &[u8], awg: Option<&AmneziaWgConfig>) -> Vec<u8> {
    let s1 = awg.map(|a| a.s1 as usize).unwrap_or(0);
    if s1 == 0 {
        return init.to_vec();
    }
    let mut out = vec![0u8; s1 + init.len()];
    let _ = SystemRandom::new().fill(&mut out[..s1]);
    out[s1..].copy_from_slice(init);
    out
}

fn unwrap_amnezia_response<'a>(
    raw: &'a [u8],
    awg: Option<&AmneziaWgConfig>,
) -> Result<&'a [u8]> {
    let s2 = awg.map(|a| a.s2 as usize).unwrap_or(0);
    if raw.len() < s2 + 92 {
        return Err(Error::Auth(
            "wireguard invalid handshake response".to_string(),
        ));
    }
    let resp = &raw[s2..];
    let ok = match awg {
        Some(a) if a.h2 != u32::from(MSG_RESPONSE) => {
            u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]) == a.h2
        }
        _ => resp[0] == MSG_RESPONSE,
    };
    if !ok {
        return Err(Error::Auth(
            "wireguard invalid handshake response".to_string(),
        ));
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2s_matches_rfc7693_empty() {
        let hash = blake2s_256(b"");
        assert_eq!(
            hex_of(&hash),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
    }

    #[test]
    fn builds_and_parses_dns_a_query() {
        let q = crate::dns::build_query("example.com", crate::dns::QTYPE_A, 0x1234).unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        // Construct minimal response: header(12) + question + answer(name ptr c00c, A, IN, ttl=60, len=4, 93.184.216.34)
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1; // ancount = 1
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34]);
        let records = crate::dns::parse_response(&resp, 0x1234, crate::dns::QTYPE_A).unwrap();
        assert_eq!(
            records,
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );
    }

    #[test]
    fn parse_local_ipv6_picks_the_v6_address() {
        assert_eq!(
            parse_local_ipv6("10.0.0.2/32, fd00:1::2/64"),
            Some("fd00:1::2".parse().unwrap())
        );
        assert_eq!(parse_local_ipv6("10.0.0.2/32"), None);
    }

    #[test]
    fn build_tcp_packet_selects_family() {
        let segment = TcpSegment::build(1, 2, 3, 4, TCP_FLAG_ACK, 65535, b"x");
        let mut source = [0u8; 16];
        source[..4].copy_from_slice(&[10, 0, 0, 2]);
        let mut remote = [0u8; 16];
        remote[..4].copy_from_slice(&[93, 184, 216, 34]);
        let v4 = build_tcp_packet(false, source, remote, &segment);
        assert_eq!(IpPacket::parse(&v4).unwrap().protocol, crate::tun::packet::IpProtocol::V4);
        let v6 = build_tcp_packet(
            true,
            [0xfd_u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            [0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11],
            &segment,
        );
        assert_eq!(IpPacket::parse(&v6).unwrap().protocol, crate::tun::packet::IpProtocol::V6);
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn amneziawg_wraps_init_and_unwraps_response() {
        let awg = AmneziaWgConfig {
            jc: 3,
            jmin: 40,
            jmax: 80,
            s1: 16,
            s2: 12,
            h1: 1001,
            h2: 1002,
            h3: 1003,
            h4: 1004,
        };
        let junk = build_amnezia_junk_packets(&awg);
        assert_eq!(junk.len(), 3);
        for pkt in &junk {
            assert!((40..=80).contains(&pkt.len()));
        }

        let init = vec![0xAAu8; 148];
        let wrapped = wrap_amnezia_init(&init, Some(&awg));
        assert_eq!(wrapped.len(), 16 + 148);
        assert_eq!(&wrapped[16..], init.as_slice());

        let mut resp = vec![0x55u8; 12 + 92];
        resp[12..16].copy_from_slice(&1002u32.to_le_bytes());
        let unwrapped = unwrap_amnezia_response(&resp, Some(&awg)).unwrap();
        assert_eq!(unwrapped.len(), 92);
        assert_eq!(&unwrapped[..4], &1002u32.to_le_bytes());
    }
}
