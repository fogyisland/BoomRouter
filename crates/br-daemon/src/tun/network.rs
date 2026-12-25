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
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            address: std::net::Ipv4Addr::new(10, 0, 0, 1),
            prefix_length: 24,
            route_metric: 0,
            interface_metric: 5,
        }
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

    pub fn update_bypass(&mut self, _addresses: &[IpAddr]) -> Result<()> {
        Ok(())
    }
}

/// 应用网络配置，返回的回滚句柄在释放时撤销全部改动。
pub fn apply(adapter: &str, config: &NetworkConfig, bypass: &[IpAddr]) -> Result<Guard> {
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
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Mutex, OnceLock};

    use br_core::error::{Error, Result};

    use super::netlink::Netlink;
    use super::netlink_msg::RouteEntry;
    use super::NetworkConfig;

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
    /// 内核主路由表。
    const MAIN_TABLE: u32 = 254;
    /// 主机路由的前缀长度。
    const HOST_PREFIX: u8 = 32;
    /// 路由类型：单播。
    const ROUTE_TYPE_UNICAST: u8 = 1;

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
    }

    /// 已应用的 TUN 网络配置；释放时回滚。
    pub struct Guard {
        netlink: Netlink,
        adapter_index: u32,
        address: Ipv4Addr,
        prefix: u8,
        upstream_index: u32,
        gateway: Option<Ipv4Addr>,
        bypass: Vec<Ipv4Addr>,
        rules_installed: bool,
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
            })
            .min_by_key(|route| route.priority)?;
        let name = Netlink::interface_name(route.out_index).unwrap_or_default();
        Some(Upstream {
            index: route.out_index,
            gateway: route.gateway,
            name,
        })
    }

    pub fn apply(adapter: &str, config: &NetworkConfig, bypass: &[IpAddr]) -> Result<Guard> {
        let adapter_index = Netlink::interface_index(adapter)?;
        let mut netlink = Netlink::open()?;
        let routes = netlink.dump_routes()?;
        let upstream = find_upstream(&routes, adapter_index).ok_or_else(|| {
            Error::internal(format!(
                "no upstream default route in table {MAIN_TABLE}, refusing to install the tun route"
            ))
        })?;
        br_core::info!(
            "tun interface {adapter:?} index={adapter_index}, upstream={:?} index={} gateway={}",
            upstream.name,
            upstream.index,
            upstream
                .gateway
                .map(|value| value.to_string())
                .unwrap_or_else(|| "(none)".to_string())
        );

        netlink.link_up(adapter_index)?;
        netlink.add_address(adapter_index, config.address, config.prefix_length)?;

        let mut guard = Guard {
            netlink,
            adapter_index,
            address: config.address,
            prefix: config.prefix_length,
            upstream_index: upstream.index,
            gateway: upstream.gateway,
            bypass: Vec::new(),
            rules_installed: false,
        };

        // 清掉上一次异常退出可能残留的策略规则（不存在时忽略）
        best_effort(
            guard.netlink.delete_rule(RULE_PREF, ROUTE_TABLE, None),
            "delete stale tun rule",
        );
        best_effort(
            guard
                .netlink
                .delete_rule(LOCAL_RULE_PREF, MAIN_TABLE, Some("lo")),
            "delete stale local rule",
        );

        // 默认路由写入独立路由表，不动 main 表
        guard
            .netlink
            .replace_route(guard.adapter_index, ROUTE_TABLE, None, 0, None)?;
        guard.update_bypass(bypass)?;
        // 先让本机流量继续走 main 表，再让转发流量（LAN 客户端）进入 TUN
        guard
            .netlink
            .add_rule(LOCAL_RULE_PREF, MAIN_TABLE, Some("lo"))?;
        guard.netlink.add_rule(RULE_PREF, ROUTE_TABLE, None)?;
        guard.rules_installed = true;

        if !upstream.name.is_empty() {
            set_direct_egress_device(Some(upstream.name));
        }
        Ok(guard)
    }

    impl Guard {
        pub fn interface_index(&self) -> u32 {
            self.adapter_index
        }

        pub fn update_bypass(&mut self, addresses: &[IpAddr]) -> Result<()> {
            let wanted: Vec<Ipv4Addr> = addresses
                .iter()
                .filter_map(|address| match address {
                    IpAddr::V4(value) => Some(*value),
                    IpAddr::V6(_) => None,
                })
                .collect();
            for stale in &self.bypass {
                if wanted.contains(stale) {
                    continue;
                }
                best_effort(
                    self.netlink.delete_route(
                        self.upstream_index,
                        ROUTE_TABLE,
                        Some(*stale),
                        HOST_PREFIX,
                        self.gateway,
                    ),
                    "delete bypass route",
                );
            }
            for fresh in &wanted {
                if self.bypass.contains(fresh) {
                    continue;
                }
                self.netlink.replace_route(
                    self.upstream_index,
                    ROUTE_TABLE,
                    Some(*fresh),
                    HOST_PREFIX,
                    self.gateway,
                )?;
            }
            self.bypass = wanted;
            Ok(())
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            if self.rules_installed {
                best_effort(
                    self.netlink.delete_rule(RULE_PREF, ROUTE_TABLE, None),
                    "delete tun rule",
                );
                best_effort(
                    self.netlink
                        .delete_rule(LOCAL_RULE_PREF, MAIN_TABLE, Some("lo")),
                    "delete local rule",
                );
            }
            best_effort(
                self.netlink
                    .delete_route(self.adapter_index, ROUTE_TABLE, None, 0, None),
                "delete tun default route",
            );
            for address in &self.bypass {
                best_effort(
                    self.netlink.delete_route(
                        self.upstream_index,
                        ROUTE_TABLE,
                        Some(*address),
                        HOST_PREFIX,
                        self.gateway,
                    ),
                    "delete bypass route",
                );
            }
            best_effort(
                self.netlink
                    .delete_address(self.adapter_index, self.address, self.prefix),
                "delete tun address",
            );
            set_direct_egress_device(None);
        }
    }
}
