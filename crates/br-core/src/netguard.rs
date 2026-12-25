//! 私网目标阻断（跳板节点的双端校验共用）。
//!
//! 跳板节点会把别人的流量从自己的出口发出去，如果允许访问家庭 / 公司内网，
//! 就会变成进入内网的入口。因此 relay 与 agent 两侧都要做同样的判定：
//! 目标解析成 IP 后落在私网段，或域名本身就是内网名字，一律拒绝。

use std::net::IpAddr;

use crate::error::{Error, Result};

/// 需要阻断的 IPv4 网段（网络地址 + 前缀长度）。
const BLOCKED_IPV4: &[([u8; 4], u8)] = &[
    ([0, 0, 0, 0], 8),       // 0.0.0.0/8      本网络
    ([10, 0, 0, 0], 8),      // 10.0.0.0/8     私有
    ([100, 64, 0, 0], 10),   // 100.64.0.0/10  运营商级 NAT
    ([127, 0, 0, 0], 8),     // 127.0.0.0/8    回环
    ([169, 254, 0, 0], 16),  // 169.254.0.0/16 链路本地
    ([172, 16, 0, 0], 12),   // 172.16.0.0/12  私有
    ([192, 168, 0, 0], 16),  // 192.168.0.0/16 私有
    ([198, 18, 0, 0], 15),   // 198.18.0.0/15 基准测试
    ([224, 0, 0, 0], 4),     // 224.0.0.0/4    组播
    ([240, 0, 0, 0], 4),     // 240.0.0.0/4    保留
];

/// 需要阻断的 IPv6 网段（前缀长度 + CIDR）。
const BLOCKED_IPV6: &[(u8, &str)] = &[
    (128, "::/128"),      // 未指定地址
    (128, "::1/128"),     // 回环
    (7, "fc00::/7"),      // 唯一本地地址
    (10, "fe80::/10"),    // 链路本地
];

/// 内网域名后缀（不解析 DNS 也能拦）。
const BLOCKED_HOST_SUFFIXES: &[&str] = &[
    ".local",
    ".localhost",
    ".lan",
    ".home.arpa",
    ".internal",
    ".intranet",
];

/// 判定一个 IP 是否属于应当阻断的私网 / 保留网段。
pub fn is_blocked_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            BLOCKED_IPV4
                .iter()
                .any(|(network, bits)| matches_v4(octets, *network, *bits))
        }
        IpAddr::V6(v6) => BLOCKED_IPV6.iter().any(|(bits, cidr)| {
            let Some(network) = parse_cidr_v6(cidr) else {
                return false;
            };
            let mask = if *bits == 0 {
                0u128
            } else {
                u128::MAX << (128 - *bits)
            };
            (u128::from(*v6) & mask) == (u128::from(network) & mask)
        }),
    }
}

/// 判定一个域名（主机名）是否明显属于内网。
pub fn is_blocked_host(host: &str) -> bool {
    let lowered = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lowered == "localhost" || lowered == "localhost.localdomain" {
        return true;
    }
    if lowered.ends_with(".localhost") {
        return true;
    }
    BLOCKED_HOST_SUFFIXES
        .iter()
        .any(|suffix| lowered.ends_with(suffix))
}

/// 目标地址是否应被阻断（域名未解析时只能按名字判断）。
pub fn is_blocked_target(host: &str, resolved: Option<IpAddr>) -> bool {
    if is_blocked_host(host) {
        return true;
    }
    match resolved {
        Some(ip) => is_blocked_ip(&ip),
        None => false,
    }
}

/// 解析出可连接的地址：优先用给定的 IP，否则解析域名并拒绝私网地址。
pub fn resolve_public_target(host: &str, resolved: Option<IpAddr>) -> Result<IpAddr> {
    if is_blocked_host(host) {
        return Err(Error::config(format!(
            "target {host:?} resolves to an internal network and is blocked"
        )));
    }
    let ip = match resolved {
        Some(ip) => ip,
        None => {
            use std::net::ToSocketAddrs;
            let mut addresses = (host, 0u16).to_socket_addrs().map_err(|error| {
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("resolve {host:?}: {error}"),
                ))
            })?;
            match addresses.next() {
                Some(socket) => socket.ip(),
                None => {
                    return Err(Error::config(format!(
                        "target {host:?} did not resolve to any address"
                    )))
                }
            }
        }
    };
    if is_blocked_ip(&ip) {
        return Err(Error::config(format!(
            "target {host:?} ({ip}) is inside a private network and is blocked"
        )));
    }
    Ok(ip)
}

/// 判断 IPv4 地址是否落在给定网段内。
fn matches_v4(ip: [u8; 4], network: [u8; 4], bits: u8) -> bool {
    for index in 0..4usize {
        let remaining = bits.saturating_sub(index as u8 * 8);
        if remaining == 0 {
            break;
        }
        let take = remaining.min(8);
        let mask = if take == 8 { 0xFFu8 } else { 0xFFu8 << (8 - take) };
        if (ip[index] & mask) != (network[index] & mask) {
            return false;
        }
    }
    true
}

/// 解析 `网络/前缀` 形式的 IPv6 CIDR，返回网络地址。
fn parse_cidr_v6(text: &str) -> Option<std::net::Ipv6Addr> {
    let (network, _bits) = text.split_once('/')?;
    network.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_ipv4_ranges() {
        for address in [
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
        ] {
            assert!(is_blocked_ip(&address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn allows_public_ipv4_ranges() {
        for address in ["1.1.1.1", "8.8.8.8", "172.15.0.1", "172.32.0.1", "100.63.255.255", "100.128.0.1"] {
            assert!(!is_blocked_ip(&address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn blocks_private_ipv6_ranges() {
        for address in ["::1", "fc00::1", "fd12:3456::1", "fe80::1"] {
            assert!(is_blocked_ip(&address.parse().unwrap()), "{address}");
        }
        assert!(!is_blocked_ip(&"2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn blocks_internal_hostnames() {
        for host in [
            "localhost",
            "router.local",
            "nas.local",
            "db.home.arpa",
            "wiki.internal",
            "printer.lan",
        ] {
            assert!(is_blocked_host(host), "{host}");
        }
        assert!(!is_blocked_host("example.com"));
        assert!(!is_blocked_host("cloudflare-dns.com"));
    }

    #[test]
    fn resolve_rejects_internal_targets() {
        let error = resolve_public_target("example.local", None).unwrap_err();
        assert!(error.to_string().contains("blocked"));
        let error = resolve_public_target("example.com", Some("10.0.0.5".parse().unwrap())).unwrap_err();
        assert!(error.to_string().contains("private"));
        let ok = resolve_public_target("example.com", Some("1.1.1.1".parse().unwrap())).unwrap();
        assert_eq!(ok.to_string(), "1.1.1.1");
    }
}
