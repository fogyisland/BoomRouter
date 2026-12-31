//! TUN 适配器的网络配置：IPv4 地址、默认路由与回环规避路由。
//!
//! 透明代理要真正接管流量，需要在系统层面完成三件事：
//!
//! 1. 给 TUN 适配器配置一个 IPv4 地址，并把它拉起来；
//! 2. 把默认流量导向 TUN（Windows 调低接口度量；Linux 使用独立策略路由表）；
//! 3. 为代理服务器地址添加 `/32` 主机路由，绕过 TUN 直连，否则代理自身的
//!    连接会再次被 TUN 捕获，形成死循环。
//!
//! 关闭守护进程时按相反顺序回滚，保证系统路由表不留残留。
use std::net::IpAddr;

use br_core::error::Result;

/// TUN 适配器的网络参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    /// 适配器自身的 IPv4 地址。
    pub address: std::net::Ipv4Addr,
    /// 地址的前缀长度。
    pub prefix_length: u8,
    /// 默认路由的度量值（越小越优先）。
    pub route_metric: u32,
    /// 接口自身的度量值（越小越优先）。
    pub interface_metric: u32,
    /// 是否启用 IPv6 双栈（为适配器配置 IPv6 地址与 `::/0` 路由）。
    pub ipv6: bool,
}

/// IPv6 双栈时给 TUN 适配器配置的 ULA 地址（文档前缀 fd00::/8，仅内网可达）。
pub const IPV6_ADDRESS: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xfd00, 0x4242, 0x4242, 0, 0, 0, 0, 1);
/// TUN 适配器 IPv6 地址的前缀长度。
pub const IPV6_PREFIX: u8 = 64;

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            address: std::net::Ipv4Addr::new(10, 0, 0, 1),
            prefix_length: 24,
            route_metric: 0,
            interface_metric: 5,
            ipv6: false,
        }
    }
}

/// 绕过 TUN 的路由条目（目标地址 + 前缀长度）。
///
/// `/32`（IPv4）或 `/128`（IPv6）表示单台主机；更短的前缀表示整段网段
/// （例如 `192.168.10.0/24` 的流量根本不进 TUN 设备）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BypassTarget {
    /// 目标地址（网段时为网络地址）。
    pub address: IpAddr,
    /// 前缀长度。
    pub prefix_len: u8,
}

impl BypassTarget {
    /// 单台主机（IPv4 `/32` / IPv6 `/128`）。
    pub fn host(address: IpAddr) -> Self {
        let prefix_len = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self {
            address,
            prefix_len,
        }
    }

    /// 解析 CIDR 文本（如 `192.168.10.0/24`）；不含前缀时按主机处理。
    pub fn parse(text: &str) -> Result<Self> {
        let (address, prefix_len) = br_core::config::parse_tun_bypass(text)?;
        Ok(Self {
            address,
            prefix_len,
        })
    }
}

#[cfg(windows)]
mod platform;

#[cfg(windows)]
pub use platform::Guard;

#[cfg(target_os = "linux")]
mod netlink;

#[cfg(target_os = "linux")]
mod netlink_msg;

#[cfg(target_os = "linux")]
pub use linux::Guard;

/// Android 等非 Linux Unix：网络配置由系统 VpnService 完成，这里只需要空句柄。
#[cfg(all(unix, not(target_os = "linux")))]
pub struct Guard;

#[cfg(all(unix, not(target_os = "linux")))]
impl Guard {
    pub fn interface_index(&self) -> u32 {
        0
    }

    pub fn update_bypass(&mut self, _targets: &[BypassTarget]) -> Result<()> {
        Ok(())
    }
}

/// 应用网络配置，返回的回滚句柄在释放时撤销全部改动。
pub fn apply(
    adapter: &str,
    config: &NetworkConfig,
    bypass: &[BypassTarget],
) -> Result<Guard> {
    #[cfg(windows)]
    {
        platform::apply(adapter, config, bypass)
    }
    #[cfg(target_os = "linux")]
    {
        linux::apply(adapter, config, bypass)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = (adapter, config, bypass);
        Ok(Guard)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (adapter, config, bypass);
        Err(br_core::error::Error::unsupported(
            "the TUN network setup is not supported on this platform",
        ))
    }
}

/// Linux 下记录原始默认出口网卡，供直连流量用 `SO_BINDTODEVICE` 绕过 TUN。
#[cfg(target_os = "linux")]
pub fn direct_egress_device() -> Option<String> {
    linux::direct_egress_device()
}

#[cfg(target_os = "linux")]
mod linux {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::{Mutex, OnceLock};

    use br_core::error::{Error, Result};

    use super::netlink::Netlink;
    use super::netlink_msg::RouteEntry;
    use super::{BypassTarget, NetworkConfig, IPV6_ADDRESS, IPV6_PREFIX};

    /// 独立策略路由表，避免改动 main 表。
    const ROUTE_TABLE: u32 = 2022;
    /// 本机流量走 main 表的规则优先级（高于 TUN 规则）。
    ///
    /// 路由器上只有转发流量（LAN 客户端）需要进入 TUN；守护进程自身的
    /// 出站套接字、DNS 解析等本机流量必须继续走物理出口，否则会形成回环。
    /// Linux 上本机流量匹配 `iif lo`，因此先放一条 `iif lo lookup main`。
    const LOCAL_RULE_PREF: u32 = 2021;
    /// 转发流量进入 TUN 的规则优先级。
    const RULE_PREF: u32 = 2022;
    /// 局域网 / 保留网段直通规则优先级（早于本机流量与 TUN 规则）。
    ///
    /// 必须存在：TUN 规则（pref 2022）查表 2022 时有一条默认路由指向 TUN，
    /// 若没有更早的 `to <局域网网段> lookup main` 规则，跨 VLAN 的本地互访、
    /// mDNS / SSDP 组播、DHCP 广播等会被吸进 TUN 并按 WAN 出口直连，导致
    /// 全屋智能设备与本地设备“跑偏”断连。
    const LAN_RULE_PREF: u32 = 2020;
    /// 始终走主路由表（不进 TUN）的 IPv4 网段。
    const LAN_V4_CIDRS: &[(Ipv4Addr, u8)] = &[
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
        (Ipv4Addr::new(240, 0, 0, 0), 4),
    ];
    /// 始终走主路由表（不进 TUN）的 IPv6 网段。
    const LAN_V6_CIDRS: &[(Ipv6Addr, u8)] = &[
        (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), 128),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ];
    /// 内核主路由表。
    const MAIN_TABLE: u32 = 254;
    /// 路由类型：单播。
    const ROUTE_TYPE_UNICAST: u8 = 1;
    /// 规则地址族。
    const FAMILY_V4: u8 = libc::AF_INET as u8;
    const FAMILY_V6: u8 = libc::AF_INET6 as u8;

    static DIRECT_DEVICE: OnceLock<Mutex<Option<String>>> = OnceLock::new();

    fn device_slot() -> &'static Mutex<Option<String>> {
        DIRECT_DEVICE.get_or_init(|| Mutex::new(None))
    }

    pub fn direct_egress_device() -> Option<String> {
        match device_slot().lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn set_direct_egress_device(device: Option<String>) {
        match device_slot().lock() {
            Ok(mut guard) => *guard = device,
            Err(poisoned) => *poisoned.into_inner() = device,
        }
    }

    /// 回滚或清理时忽略失败，只记录调试日志。
    fn best_effort(result: Result<()>, operation: &str) {
        if let Err(error) = result {
            br_core::debug!("best-effort netlink {operation} failed: {error}");
        }
    }

    /// 上游（物理出口）默认路由信息。
    struct Upstream {
        index: u32,
        gateway: Option<Ipv4Addr>,
        name: String,
        /// IPv6 上游默认网关（上游无 IPv6 时为 None）。
        v6_gateway: Option<Ipv6Addr>,
    }

    /// 已应用的 TUN 网络配置；释放时回滚。
    pub struct Guard {
        netlink: Netlink,
        adapter_index: u32,
        address: Ipv4Addr,
        prefix: u8,
        upstream_index: u32,
        gateway: Option<Ipv4Addr>,
        /// 已安装的绕过路由（代理服务器主机路由 + 自定义网段）。
        bypass: Vec<BypassTarget>,
        rules_installed: bool,
        /// 是否已写入 IPv4 局域网直通规则（用于回滚）。
        lan_rules_v4: bool,
        /// 是否已写入 IPv6 局域网直通规则（用于回滚）。
        lan_rules_v6: bool,
        /// IPv6 双栈配置（地址与前缀）；上游无 IPv6 时为 None。
        ipv6: Option<(Ipv6Addr, u8)>,
        ipv6_upstream_index: u32,
        ipv6_gateway: Option<Ipv6Addr>,
        v6_rules_installed: bool,
    }

    /// 从路由转储中挑选 main 表里优先级最高的默认路由，排除 TUN 自身。
    fn find_upstream(routes: &[RouteEntry], adapter_index: u32) -> Option<Upstream> {
        let route = routes
            .iter()
            .filter(|route| {
                route.table == MAIN_TABLE
                    && route.prefix == 0
                    && route.route_type == ROUTE_TYPE_UNICAST
                    && route.out_index != 0
                    && route.out_index != adapter_index
                    && !route.is_ipv6()
            })
            .min_by_key(|route| route.priority)?;
        let name = Netlink::interface_name(route.out_index).unwrap_or_default();
        // IPv6 上游默认路由（可能不存在，路由器可能只接了 IPv4）。
        let v6_gateway = routes
            .iter()
            .filter(|route| {
                route.table == MAIN_TABLE
                    && route.prefix == 0
                    && route.route_type == ROUTE_TYPE_UNICAST
                    && route.out_index != 0
                    && route.out_index != adapter_index
                    && route.is_ipv6()
            })
            .min_by_key(|route| route.priority)
            .and_then(|route| route.gateway)
            .and_then(|gateway| match gateway {
                IpAddr::V6(value) => Some(value),
                IpAddr::V4(_) => None,
            });
        Some(Upstream {
            index: route.out_index,
            gateway: route.gateway.and_then(|gateway| match gateway {
                IpAddr::V4(value) => Some(value),
                IpAddr::V6(_) => None,
            }),
            name,
            v6_gateway,
        })
    }

    pub fn apply(
        adapter: &str,
        config: &NetworkConfig,
        bypass: &[BypassTarget],
    ) -> Result<Guard> {
        let adapter_index = Netlink::interface_index(adapter)?;
        let mut netlink = Netlink::open()?;
        let routes = netlink.dump_routes()?;
        let upstream = find_upstream(&routes, adapter_index).ok_or_else(|| {
            Error::internal(format!(
                "no upstream default route in table {MAIN_TABLE}, refusing to install the tun route"
            ))
        })?;
        br_core::info!(
            "tun interface {adapter:?} index={adapter_index}, upstream={:?} index={} gateway={} ipv6_gateway={}",
            upstream.name,
            upstream.index,
            upstream
                .gateway
                .map(|value| value.to_string())
                .unwrap_or_else(|| "(none)".to_string()),
            upstream
                .v6_gateway
                .map(|value| value.to_string())
                .unwrap_or_else(|| "(none)".to_string()),
        );

        netlink.link_up(adapter_index)?;
        netlink.add_address(adapter_index, IpAddr::V4(config.address), config.prefix_length)?;

        let mut guard = Guard {
            netlink,
            adapter_index,
            address: config.address,
            prefix: config.prefix_length,
            upstream_index: upstream.index,
            gateway: upstream.gateway,
            bypass: Vec::new(),
            rules_installed: false,
            lan_rules_v4: false,
            lan_rules_v6: false,
            ipv6: None,
            ipv6_upstream_index: upstream.index,
            ipv6_gateway: upstream.v6_gateway,
            v6_rules_installed: false,
        };

        // IPv6 双栈：为适配器配置 ULA 地址；上游无 IPv6 时降级为仅 IPv4。
        if config.ipv6 {
            match guard
                .netlink
                .add_address(adapter_index, IpAddr::V6(IPV6_ADDRESS), IPV6_PREFIX)
            {
                Ok(()) => guard.ipv6 = Some((IPV6_ADDRESS, IPV6_PREFIX)),
                Err(error) => {
                    br_core::warn!(
                        "failed to add the tun ipv6 address, falling back to ipv4 only: {error}"
                    );
                }
            }
        }

        // 清掉上一次异常退出可能残留的策略规则（不存在时忽略）
        best_effort(
            guard
                .netlink
                .delete_rule(RULE_PREF, ROUTE_TABLE, None, FAMILY_V4),
            "delete stale tun rule",
        );
        best_effort(
            guard
                .netlink
                .delete_rule(LOCAL_RULE_PREF, MAIN_TABLE, Some("lo"), FAMILY_V4),
            "delete stale local rule",
        );
        best_effort(
            guard
                .netlink
                .delete_rule(RULE_PREF, ROUTE_TABLE, None, FAMILY_V6),
            "delete stale tun v6 rule",
        );
        best_effort(
            guard
                .netlink
                .delete_rule(LOCAL_RULE_PREF, MAIN_TABLE, Some("lo"), FAMILY_V6),
            "delete stale local v6 rule",
        );
        // 清掉上一次异常退出可能残留的局域网直通规则（不存在时忽略）
        for (address, prefix) in LAN_V4_CIDRS {
            best_effort(
                guard.netlink.delete_rule_to(
                    LAN_RULE_PREF,
                    MAIN_TABLE,
                    IpAddr::V4(*address),
                    *prefix,
                    FAMILY_V4,
                ),
                "delete stale lan v4 rule",
            );
        }
        for (address, prefix) in LAN_V6_CIDRS {
            best_effort(
                guard.netlink.delete_rule_to(
                    LAN_RULE_PREF,
                    MAIN_TABLE,
                    IpAddr::V6(*address),
                    *prefix,
                    FAMILY_V6,
                ),
                "delete stale lan v6 rule",
            );
        }

        // 默认路由写入独立路由表，不动 main 表
        guard.netlink.replace_route(
            guard.adapter_index,
            ROUTE_TABLE,
            FAMILY_V4,
            None,
            0,
            None,
        )?;
        if guard.ipv6.is_some() {
            guard.netlink.replace_route(
                guard.adapter_index,
                ROUTE_TABLE,
                FAMILY_V6,
                None,
                0,
                None,
            )?;
        }
        guard.update_bypass(bypass)?;
        // LAN / 保留网段直通：pref 2020 查 main，避免被表 2022 的 TUN 默认路由吞掉
        guard.lan_rules_v4 = true;
        for (address, prefix) in LAN_V4_CIDRS {
            guard
                .netlink
                .add_rule_to(
                    LAN_RULE_PREF,
                    MAIN_TABLE,
                    IpAddr::V4(*address),
                    *prefix,
                    FAMILY_V4,
                )
                .map_err(|error| error.context("install LAN bypass rule (ipv4)"))?;
        }
        // 先让本机流量继续走 main 表，再让转发流量（LAN 客户端）进入 TUN
        guard
            .netlink
            .add_rule(LOCAL_RULE_PREF, MAIN_TABLE, Some("lo"), FAMILY_V4)?;
        guard.netlink.add_rule(RULE_PREF, ROUTE_TABLE, None, FAMILY_V4)?;
        guard.rules_installed = true;
        if guard.ipv6.is_some() {
            guard.lan_rules_v6 = true;
            for (address, prefix) in LAN_V6_CIDRS {
                guard
                    .netlink
                    .add_rule_to(
                        LAN_RULE_PREF,
                        MAIN_TABLE,
                        IpAddr::V6(*address),
                        *prefix,
                        FAMILY_V6,
                    )
                    .map_err(|error| error.context("install LAN bypass rule (ipv6)"))?;
            }
            guard
                .netlink
                .add_rule(LOCAL_RULE_PREF, MAIN_TABLE, Some("lo"), FAMILY_V6)?;
            guard.netlink.add_rule(RULE_PREF, ROUTE_TABLE, None, FAMILY_V6)?;
            guard.v6_rules_installed = true;
        }

        if !upstream.name.is_empty() {
            set_direct_egress_device(Some(upstream.name));
        }
        Ok(guard)
    }

    impl Guard {
        pub fn interface_index(&self) -> u32 {
            self.adapter_index
        }

        /// 删除一条绕过路由（按地址族选择前缀与网关）。
        fn delete_bypass_route(&mut self, target: BypassTarget) {
            match target.address {
                IpAddr::V4(address) => best_effort(
                    self.netlink.delete_route(
                        self.upstream_index,
                        ROUTE_TABLE,
                        FAMILY_V4,
                        Some(IpAddr::V4(address)),
                        target.prefix_len,
                        self.gateway.map(IpAddr::V4),
                    ),
                    "delete bypass route",
                ),
                IpAddr::V6(address) => best_effort(
                    self.netlink.delete_route(
                        self.ipv6_upstream_index,
                        ROUTE_TABLE,
                        FAMILY_V6,
                        Some(IpAddr::V6(address)),
                        target.prefix_len,
                        self.ipv6_gateway.map(IpAddr::V6),
                    ),
                    "delete bypass v6 route",
                ),
            }
        }

        /// 添加一条绕过路由（按地址族选择前缀与网关）。
        fn add_bypass_route(&mut self, target: BypassTarget) -> Result<()> {
            match target.address {
                IpAddr::V4(address) => self.netlink.replace_route(
                    self.upstream_index,
                    ROUTE_TABLE,
                    FAMILY_V4,
                    Some(IpAddr::V4(address)),
                    target.prefix_len,
                    self.gateway.map(IpAddr::V4),
                ),
                IpAddr::V6(address) => self.netlink.replace_route(
                    self.ipv6_upstream_index,
                    ROUTE_TABLE,
                    FAMILY_V6,
                    Some(IpAddr::V6(address)),
                    target.prefix_len,
                    self.ipv6_gateway.map(IpAddr::V6),
                ),
            }
        }

        pub fn update_bypass(&mut self, targets: &[BypassTarget]) -> Result<()> {
            // IPv6 绕过路由只有在上游确有 IPv6 默认路由时才有意义。
            let wanted: Vec<BypassTarget> = targets
                .iter()
                .filter(|target| match target.address {
                    IpAddr::V6(_) => self.ipv6.is_some() && self.ipv6_gateway.is_some(),
                    IpAddr::V4(_) => true,
                })
                .copied()
                .collect();
            // 先收集失效路由再逐条删除：Rust 借用规则禁止在遍历 self.bypass 时调用 &mut self 方法。
            let stale_routes: Vec<BypassTarget> = self
                .bypass
                .iter()
                .filter(|stale| !wanted.contains(stale))
                .copied()
                .collect();
            for stale in stale_routes {
                self.delete_bypass_route(stale);
            }
            for fresh in &wanted {
                if self.bypass.contains(fresh) {
                    continue;
                }
                self.add_bypass_route(*fresh)?;
            }
            self.bypass = wanted;
            Ok(())
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            if self.rules_installed {
                best_effort(
                    self.netlink
                        .delete_rule(RULE_PREF, ROUTE_TABLE, None, FAMILY_V4),
                    "delete tun rule",
                );
                best_effort(
                    self.netlink.delete_rule(
                        LOCAL_RULE_PREF,
                        MAIN_TABLE,
                        Some("lo"),
                        FAMILY_V4,
                    ),
                    "delete local rule",
                );
            }
            if self.v6_rules_installed {
                best_effort(
                    self.netlink
                        .delete_rule(RULE_PREF, ROUTE_TABLE, None, FAMILY_V6),
                    "delete tun v6 rule",
                );
                best_effort(
                    self.netlink.delete_rule(
                        LOCAL_RULE_PREF,
                        MAIN_TABLE,
                        Some("lo"),
                        FAMILY_V6,
                    ),
                    "delete local v6 rule",
                );
            }
            if self.lan_rules_v4 {
                for (address, prefix) in LAN_V4_CIDRS {
                    best_effort(
                        self.netlink.delete_rule_to(
                            LAN_RULE_PREF,
                            MAIN_TABLE,
                            IpAddr::V4(*address),
                            *prefix,
                            FAMILY_V4,
                        ),
                        "delete LAN bypass rule (ipv4)",
                    );
                }
            }
            if self.lan_rules_v6 {
                for (address, prefix) in LAN_V6_CIDRS {
                    best_effort(
                        self.netlink.delete_rule_to(
                            LAN_RULE_PREF,
                            MAIN_TABLE,
                            IpAddr::V6(*address),
                            *prefix,
                            FAMILY_V6,
                        ),
                        "delete LAN bypass rule (ipv6)",
                    );
                }
            }
            best_effort(
                self.netlink.delete_route(
                    self.adapter_index,
                    ROUTE_TABLE,
                    FAMILY_V4,
                    None,
                    0,
                    None,
                ),
                "delete tun default route",
            );
            if self.ipv6.is_some() {
                best_effort(
                    self.netlink.delete_route(
                        self.adapter_index,
                        ROUTE_TABLE,
                        FAMILY_V6,
                        None,
                        0,
                        None,
                    ),
                    "delete tun default v6 route",
                );
            }
            // 掏空本地路由表后逐条删除（teardown 结束后不应残留任何绕过路由记录）。
            for address in std::mem::take(&mut self.bypass) {
                self.delete_bypass_route(address);
            }
            best_effort(
                self.netlink.delete_address(
                    self.adapter_index,
                    IpAddr::V4(self.address),
                    self.prefix,
                ),
                "delete tun address",
            );
            if let Some((address, prefix)) = self.ipv6 {
                best_effort(
                    self.netlink.delete_address(
                        self.adapter_index,
                        IpAddr::V6(address),
                        prefix,
                    ),
                    "delete tun ipv6 address",
                );
            }
            set_direct_egress_device(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bypass_target_parses_cidr_and_host() {
        let network = BypassTarget::parse("192.168.10.0/24").unwrap();
        assert_eq!(network.address, "192.168.10.0".parse::<IpAddr>().unwrap());
        assert_eq!(network.prefix_len, 24);

        let host = BypassTarget::parse("10.0.0.5").unwrap();
        assert_eq!(host.address, "10.0.0.5".parse::<IpAddr>().unwrap());
        assert_eq!(host.prefix_len, 32);

        let v6 = BypassTarget::parse("fd00::/64").unwrap();
        assert_eq!(v6.address, "fd00::".parse::<IpAddr>().unwrap());
        assert_eq!(v6.prefix_len, 64);
    }

    #[test]
    fn bypass_target_rejects_invalid_entries() {
        assert!(BypassTarget::parse("").is_err());
        assert!(BypassTarget::parse("nope").is_err());
        assert!(BypassTarget::parse("10.0.0.0/40").is_err());
        assert!(BypassTarget::parse("fd00::/129").is_err());
    }

    #[test]
    fn bypass_target_host_defaults_match_address_family() {
        assert_eq!(
            BypassTarget::host("10.0.0.5".parse::<IpAddr>().unwrap()).prefix_len,
            32
        );
        assert_eq!(
            BypassTarget::host("fd00::1".parse::<IpAddr>().unwrap()).prefix_len,
            128
        );
    }
}
