//! Windows 平台上的 TUN 网络配置实现（IP Helper API）。
//!
//! 使用 `iphlpapi` 的路由表接口直接增删地址与路由，不依赖 `netsh`，
//! 避免子进程带来的本地化与权限问题。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use br_core::error::{Error, Result};
use windows::core::PCSTR;

use crate::tun::network::BypassTarget;
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceNameToLuidA, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, GetBestRoute2, GetIfEntry2,
    GetIpInterfaceEntry, IP_ADDRESS_PREFIX, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN6_ADDR, IN_ADDR, MIB_IPPROTO_NETMGMT, NL_DAD_STATE, NL_PREFIX_ORIGIN,
    NL_ROUTE_ORIGIN, NL_SUFFIX_ORIGIN, SOCKADDR_INET, SOCKADDR_IN, SOCKADDR_IN6,
};

use super::{NetworkConfig, IPV6_ADDRESS, IPV6_PREFIX};

/// 路由来源：由本程序手动添加。
const ROUTE_ORIGIN_NETMGMT: NL_ROUTE_ORIGIN = NL_ROUTE_ORIGIN(0);
/// 地址前缀来源：手动配置。
const PREFIX_ORIGIN_MANUAL: NL_PREFIX_ORIGIN = NL_PREFIX_ORIGIN(1);
/// 地址后缀来源：手动配置。
const SUFFIX_ORIGIN_MANUAL: NL_SUFFIX_ORIGIN = NL_SUFFIX_ORIGIN(1);
/// 重复地址检测状态：首选地址。
const DAD_STATE_PREFERRED: NL_DAD_STATE = NL_DAD_STATE(0);
/// 永不过期。
const LIFETIME_FOREVER: u32 = 0xFFFF_FFFF;
/// 用于探测物理出口的目标地址（安装 TUN 路由之前查询）。
const PROBE_TARGET: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
/// 用于探测 IPv6 物理出口的目标地址。
const PROBE_TARGET_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
/// 已应用的适配器网络配置；释放时回滚。
pub struct Guard {
    /// TUN 接口索引。
    interface_index: u32,
    /// 适配器的地址行，删除时需要原样传回。
    address_row: MIB_UNICASTIPADDRESS_ROW,
    /// 默认路由行。
    default_route: MIB_IPFORWARD_ROW2,
    /// 已安装的绕过路由（目标 → 路由行；删除时需要原样传回）。
    bypass_routes: Vec<(BypassTarget, MIB_IPFORWARD_ROW2)>,
    /// 每个绕过地址对应的物理出口（接口索引 + 下一跳）。
    upstream_cache: HashMap<Ipv4Addr, (u32, Ipv4Addr)>,
    /// 安装 TUN 路由之前捕获的物理默认出口。
    upstream: Option<(u32, Ipv4Addr)>,
    /// 接口原来的度量值，关闭时恢复。
    original_metric: Option<u32>,
    /// IPv6 地址行（双栈时才有）。
    ipv6_address_row: Option<MIB_UNICASTIPADDRESS_ROW>,
    /// IPv6 默认路由行（`::/0`，双栈时才有）。
    ipv6_default_route: Option<MIB_IPFORWARD_ROW2>,
    /// 安装 TUN 路由之前捕获的 IPv6 物理默认出口。
    ipv6_upstream: Option<(u32, Ipv6Addr)>,
    /// IPv6 绕过地址对应的物理出口。
    ipv6_upstream_cache: HashMap<Ipv6Addr, (u32, Ipv6Addr)>,
    /// 接口原来的 IPv6 度量值，关闭时恢复。
    original_ipv6_metric: Option<u32>,
}

impl Guard {
    /// TUN 接口的索引。
    pub fn interface_index(&self) -> u32 {
        self.interface_index
    }

    /// 更新绕过 TUN 的路由集合（切换代理节点 / 配置变更后调用，IPv4 / IPv6）。
    ///
    /// 每个条目自带前缀长度：主机路由（/32、/128）或用户配置的自定义网段。
    /// 采用增量更新：只删除失效条目、只补装缺失条目，避免整表抖动。
    pub fn update_bypass(&mut self, targets: &[BypassTarget]) -> Result<()> {
        // IPv6 绕过路由只有在捕获过 IPv6 物理出口时才有意义。
        let wanted: Vec<BypassTarget> = targets
            .iter()
            .filter(|target| match target.address {
                IpAddr::V6(_) => self.ipv6_upstream.is_some(),
                IpAddr::V4(_) => true,
            })
            .copied()
            .collect();

        // 1) 先补装缺失的路由：任一失败就回滚本次新增的条目并返回错误，
        //    原有路由（包括下一次刷新需要的旧条目）保持原样。
        let mut added: Vec<BypassTarget> = Vec::new();
        for target in &wanted {
            if self
                .bypass_routes
                .iter()
                .any(|(installed, _)| installed == target)
            {
                continue;
            }
            let outcome = match target.address {
                IpAddr::V4(_) => self.add_bypass(*target),
                IpAddr::V6(_) => self.add_bypass_v6(*target),
            };
            match outcome {
                Ok(()) => added.push(*target),
                Err(error) => {
                    for rollback in added.drain(..) {
                        if let Some(position) = self
                            .bypass_routes
                            .iter()
                            .position(|(installed, _)| installed == &rollback)
                        {
                            let (_, route) = self.bypass_routes.remove(position);
                            let code = unsafe { DeleteIpForwardEntry2(&route) };
                            if code != WIN32_ERROR(0) {
                                br_core::warn!(
                                    "failed to roll back a bypass route: {}",
                                    code.0
                                );
                            }
                        }
                        match rollback.address {
                            IpAddr::V4(address) => {
                                self.upstream_cache.remove(&address);
                            }
                            IpAddr::V6(address) => {
                                self.ipv6_upstream_cache.remove(&address);
                            }
                        }
                    }
                    return Err(error);
                }
            }
        }

        // 2) 再删除已失效的路由，保留仍然需要的。
        let installed = std::mem::take(&mut self.bypass_routes);
        let mut kept: Vec<(BypassTarget, MIB_IPFORWARD_ROW2)> = Vec::new();
        for (target, route) in installed {
            if wanted.contains(&target) {
                kept.push((target, route));
                continue;
            }
            let code = unsafe { DeleteIpForwardEntry2(&route) };
            if code != WIN32_ERROR(0) {
                br_core::warn!("failed to remove a bypass route: {}", code.0);
                // 删除失败：继续保留跟踪，下次刷新或退出时还能再删。
                kept.push((target, route));
            }
        }
        self.bypass_routes = kept;

        // 3) 出口缓存只保留仍在使用的地址。
        let v4_addresses: Vec<Ipv4Addr> = self
            .bypass_routes
            .iter()
            .filter_map(|(target, _)| match target.address {
                IpAddr::V4(value) => Some(value),
                IpAddr::V6(_) => None,
            })
            .collect();
        self.upstream_cache
            .retain(|address, _| v4_addresses.contains(address));
        let v6_addresses: Vec<Ipv6Addr> = self
            .bypass_routes
            .iter()
            .filter_map(|(target, _)| match target.address {
                IpAddr::V6(value) => Some(value),
                IpAddr::V4(_) => None,
            })
            .collect();
        self.ipv6_upstream_cache
            .retain(|address, _| v6_addresses.contains(address));
        Ok(())
    }

    /// 为一个目标添加绕过 TUN 的路由（主机路由或用户网段）。
    fn add_bypass(&mut self, target: BypassTarget) -> Result<()> {
        let address = match target.address {
            IpAddr::V4(value) => value,
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        };
        let cached = self.upstream_cache.get(&address).copied();
        let (interface_index, next_hop) = match cached {
            Some(entry) => entry,
            None => {
                // 注意：TUN 的默认路由装好之后，最佳路由会指向 TUN 自己，
                // 这时必须改用启动时捕获的物理出口，否则会形成回环。
                let resolved = best_route(IpAddr::V4(address)).ok().and_then(|route| {
                    if route.InterfaceIndex == self.interface_index {
                        return None;
                    }
                    let next_hop =
                        ipv4_from_sockaddr(&route.NextHop).unwrap_or(Ipv4Addr::UNSPECIFIED);
                    Some((route.InterfaceIndex, next_hop))
                });
                let entry = match resolved {
                    Some(entry) => entry,
                    None => {
                        // 拿不到最佳路由时退回到启动时捕获的物理出口。
                        self.upstream
                            .ok_or_else(|| Error::internal(format!("no usable route to {address}")))?
                    }
                };
                self.upstream_cache.insert(address, entry);
                entry
            }
        };
        let row = host_route_row(
            interface_index,
            sockaddr_in(IpAddr::V4(address)),
            target.prefix_len,
            sockaddr_in(IpAddr::V4(next_hop)),
        );
        let code = unsafe { CreateIpForwardEntry2(&row) };
        if code != WIN32_ERROR(0) {
            return Err(Error::internal(format!(
                "CreateIpForwardEntry2 failed for {address}: {}",
                code.0
            )));
        }
        self.bypass_routes.push((target, row));
        Ok(())
    }

    /// 为一个 IPv6 目标添加绕过 TUN 的路由（主机路由或用户网段）。
    fn add_bypass_v6(&mut self, target: BypassTarget) -> Result<()> {
        let address = match target.address {
            IpAddr::V6(value) => value,
            IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
        };
        let cached = self.ipv6_upstream_cache.get(&address).copied();
        let (interface_index, next_hop) = match cached {
            Some(entry) => entry,
            None => {
                let resolved = best_route(IpAddr::V6(address)).ok().and_then(|route| {
                    if route.InterfaceIndex == self.interface_index {
                        return None;
                    }
                    let next_hop =
                        ipv6_from_sockaddr(&route.NextHop).unwrap_or(Ipv6Addr::UNSPECIFIED);
                    Some((route.InterfaceIndex, next_hop))
                });
                let entry = match resolved {
                    Some(entry) => entry,
                    None => self.ipv6_upstream.ok_or_else(|| {
                        Error::internal(format!("no usable route to {address}"))
                    })?,
                };
                self.ipv6_upstream_cache.insert(address, entry);
                entry
            }
        };
        let row = host_route_row(
            interface_index,
            sockaddr_in6(address),
            target.prefix_len,
            sockaddr_in6(next_hop),
        );
        let code = unsafe { CreateIpForwardEntry2(&row) };
        if code != WIN32_ERROR(0) {
            return Err(Error::internal(format!(
                "CreateIpForwardEntry2 failed for {address}: {}",
                code.0
            )));
        }
        self.bypass_routes.push((target, row));
        Ok(())
    }
}

/// 构造一条主机路由行（IPv4 / IPv6 通用）。
fn host_route_row(
    interface_index: u32,
    prefix: SOCKADDR_INET,
    prefix_length: u8,
    next_hop: SOCKADDR_INET,
) -> MIB_IPFORWARD_ROW2 {
    MIB_IPFORWARD_ROW2 {
        InterfaceIndex: interface_index,
        DestinationPrefix: IP_ADDRESS_PREFIX {
            Prefix: prefix,
            PrefixLength: prefix_length,
        },
        NextHop: next_hop,
        Metric: 1,
        Protocol: MIB_IPPROTO_NETMGMT,
        Origin: ROUTE_ORIGIN_NETMGMT,
        ValidLifetime: LIFETIME_FOREVER,
        PreferredLifetime: LIFETIME_FOREVER,
        ..Default::default()
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        for (_, route) in std::mem::take(&mut self.bypass_routes) {
            let code = unsafe { DeleteIpForwardEntry2(&route) };
            if code != WIN32_ERROR(0) {
                br_core::warn!("failed to remove a bypass route: {}", code.0);
            }
        }
        let code = unsafe { DeleteIpForwardEntry2(&self.default_route) };
        if code != WIN32_ERROR(0) {
            br_core::warn!("failed to remove the tun default route: {}", code.0);
        }
        let code = unsafe { DeleteUnicastIpAddressEntry(&self.address_row) };
        if code != WIN32_ERROR(0) {
            br_core::warn!("failed to remove the tun address: {}", code.0);
        }
        if let Some(metric) = self.original_metric {
            restore_interface_metric(self.interface_index, metric, AF_INET);
        }
        if let Some(route) = self.ipv6_default_route.take() {
            let code = unsafe { DeleteIpForwardEntry2(&route) };
            if code != WIN32_ERROR(0) {
                br_core::warn!("failed to remove the tun ipv6 default route: {}", code.0);
            }
        }
        if let Some(row) = self.ipv6_address_row.take() {
            let code = unsafe { DeleteUnicastIpAddressEntry(&row) };
            if code != WIN32_ERROR(0) {
                br_core::warn!("failed to remove the tun ipv6 address: {}", code.0);
            }
        }
        if let Some(metric) = self.original_ipv6_metric {
            restore_interface_metric(self.interface_index, metric, AF_INET6);
        }
    }
}

/// 应用网络配置。
pub fn apply(
    adapter: &str,
    config: &NetworkConfig,
    bypass: &[BypassTarget],
) -> Result<Guard> {
    let interface_index = interface_index(adapter)?;
    br_core::info!("tun interface {adapter:?} resolved to index {interface_index}");

    // 1) 先捕获物理出口：此时系统里还没有 TUN 的默认路由。
    let upstream = match best_route(IpAddr::V4(PROBE_TARGET)) {
        Ok(route) => {
            let next_hop = ipv4_from_sockaddr(&route.NextHop).unwrap_or(Ipv4Addr::UNSPECIFIED);
            Some((route.InterfaceIndex, next_hop))
        }
        Err(error) => {
            // 捕获不到物理出口时如果继续安装 TUN 默认路由，所有流量（包括代理自身回连）
            // 都会陷入 TUN 回环。宁可启动失败，也不要把设备变成断网状态。
            return Err(Error::internal(format!(
                "failed to detect the physical default route: {error}; refusing to install the tun default route"
            )));
        }
    };
    let ipv6_upstream = if config.ipv6 {
        match best_route(IpAddr::V6(PROBE_TARGET_V6)) {
            Ok(route) => {
                let next_hop =
                    ipv6_from_sockaddr(&route.NextHop).unwrap_or(Ipv6Addr::UNSPECIFIED);
                Some((route.InterfaceIndex, next_hop))
            }
            Err(error) => {
                br_core::warn!("no physical ipv6 default route, ipv6 disabled: {error}");
                None
            }
        }
    } else {
        None
    };

    // 2) 同样在默认路由装好之前，解析每个绕过目标真正使用的出口。
    let mut upstream_cache: HashMap<Ipv4Addr, (u32, Ipv4Addr)> = HashMap::new();
    for target in bypass {
        let IpAddr::V4(address) = target.address else { continue };
        if let Ok(route) = best_route(IpAddr::V4(address)) {
            let next_hop = ipv4_from_sockaddr(&route.NextHop).unwrap_or(Ipv4Addr::UNSPECIFIED);
            upstream_cache.insert(address, (route.InterfaceIndex, next_hop));
        }
    }
    let mut ipv6_upstream_cache: HashMap<Ipv6Addr, (u32, Ipv6Addr)> = HashMap::new();
    if ipv6_upstream.is_some() {
        for target in bypass {
            let IpAddr::V6(address) = target.address else { continue };
            if let Ok(route) = best_route(IpAddr::V6(address)) {
                let next_hop =
                    ipv6_from_sockaddr(&route.NextHop).unwrap_or(Ipv6Addr::UNSPECIFIED);
                ipv6_upstream_cache.insert(address, (route.InterfaceIndex, next_hop));
            }
        }
    }

    // 3) 调低接口度量值，让 TUN 的默认路由优先于物理网卡。
    let original_metric = lower_interface_metric(interface_index, config.interface_metric, AF_INET);
    let original_ipv6_metric = if config.ipv6 {
        lower_interface_metric(interface_index, config.interface_metric, AF_INET6)
    } else {
        None
    };

    // 4) 配置适配器地址。
    let address_row = MIB_UNICASTIPADDRESS_ROW {
        Address: sockaddr_in(IpAddr::V4(config.address)),
        InterfaceIndex: interface_index,
        PrefixOrigin: PREFIX_ORIGIN_MANUAL,
        SuffixOrigin: SUFFIX_ORIGIN_MANUAL,
        ValidLifetime: LIFETIME_FOREVER,
        PreferredLifetime: LIFETIME_FOREVER,
        OnLinkPrefixLength: 255,
        SkipAsSource: false,
        DadState: DAD_STATE_PREFERRED,
        ..Default::default()
    };
    // 同名地址可能已经存在（上次没有正常退出），先删一次。
    let _ = unsafe { DeleteUnicastIpAddressEntry(&address_row) };
    let code = unsafe { CreateUnicastIpAddressEntry(&address_row) };
    if code != WIN32_ERROR(0) {
        restore_metrics(original_metric, original_ipv6_metric, interface_index);
        return Err(Error::internal(format!(
            "failed to assign {} to the tun interface: {}",
            config.address, code.0
        )));
    }

    // 4b) IPv6 双栈：为适配器配置 ULA 地址。
    let ipv6_address_row = if config.ipv6 {
        let row = MIB_UNICASTIPADDRESS_ROW {
            Address: sockaddr_in6(IPV6_ADDRESS),
            InterfaceIndex: interface_index,
            PrefixOrigin: PREFIX_ORIGIN_MANUAL,
            SuffixOrigin: SUFFIX_ORIGIN_MANUAL,
            ValidLifetime: LIFETIME_FOREVER,
            PreferredLifetime: LIFETIME_FOREVER,
            OnLinkPrefixLength: IPV6_PREFIX,
            SkipAsSource: false,
            DadState: DAD_STATE_PREFERRED,
            ..Default::default()
        };
        let _ = unsafe { DeleteUnicastIpAddressEntry(&row) };
        let code = unsafe { CreateUnicastIpAddressEntry(&row) };
        match code {
            WIN32_ERROR(0) => Some(row),
            _ => {
                br_core::warn!(
                    "failed to assign {IPV6_ADDRESS} to the tun interface: {} (falling back to ipv4 only)",
                    code.0
                );
                restore_metrics(original_metric, original_ipv6_metric, interface_index);
                None
            }
        }
    } else {
        None
    };

    // 5) 添加默认路由。
    let default_route = MIB_IPFORWARD_ROW2 {
        InterfaceIndex: interface_index,
        DestinationPrefix: IP_ADDRESS_PREFIX {
            Prefix: sockaddr_in(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            PrefixLength: 0,
        },
        NextHop: sockaddr_in(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Metric: config.route_metric,
        Protocol: MIB_IPPROTO_NETMGMT,
        Origin: ROUTE_ORIGIN_NETMGMT,
        ValidLifetime: LIFETIME_FOREVER,
        PreferredLifetime: LIFETIME_FOREVER,
        ..Default::default()
    };
    let code = unsafe { CreateIpForwardEntry2(&default_route) };
    if code != WIN32_ERROR(0) {
        let _ = unsafe { DeleteUnicastIpAddressEntry(&address_row) };
        if let Some(row) = &ipv6_address_row {
            let _ = unsafe { DeleteUnicastIpAddressEntry(row) };
        }
        restore_metrics(original_metric, original_ipv6_metric, interface_index);
        return Err(Error::internal(format!(
            "failed to install the tun default route: {}",
            code.0
        )));
    }

    // 5b) IPv6 双栈：添加 `::/0` 默认路由（地址已就绪时）。
    let ipv6_default_route = if ipv6_address_row.is_some() {
        let route = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: interface_index,
            DestinationPrefix: IP_ADDRESS_PREFIX {
                Prefix: sockaddr_in6(Ipv6Addr::UNSPECIFIED),
                PrefixLength: 0,
            },
            NextHop: sockaddr_in6(Ipv6Addr::UNSPECIFIED),
            Metric: config.route_metric,
            Protocol: MIB_IPPROTO_NETMGMT,
            Origin: ROUTE_ORIGIN_NETMGMT,
            ValidLifetime: LIFETIME_FOREVER,
            PreferredLifetime: LIFETIME_FOREVER,
            ..Default::default()
        };
        let code = unsafe { CreateIpForwardEntry2(&route) };
        match code {
            WIN32_ERROR(0) => Some(route),
            _ => {
                br_core::warn!(
                    "failed to install the tun ipv6 default route: {} (falling back to ipv4 only)",
                    code.0
                );
                None
            }
        }
    } else {
        None
    };

    let mut guard = Guard {
        interface_index,
        address_row,
        default_route,
        bypass_routes: Vec::new(),
        upstream_cache,
        upstream,
        original_metric,
        ipv6_address_row,
        ipv6_default_route,
        ipv6_upstream,
        ipv6_upstream_cache,
        original_ipv6_metric,
    };

    // 6) 添加绕过 TUN 的路由（代理服务器主机路由 + 用户自定义网段）。
    //    绕过路由不完整意味着代理自身的连接会被 TUN 二次捕获（回环）：
    //    失败必须回滚整个 Guard，而不是带着残缺路由继续运行。
    let targets: Vec<BypassTarget> = bypass.to_vec();
    if let Err(error) = guard.update_bypass(&targets) {
        drop(guard);
        return Err(Error::internal(format!(
            "failed to install the tun bypass routes: {error}"
        )));
    }
    Ok(guard)
}

/// 恢复 IPv4 / IPv6 接口度量值（失败路径上的部分回滚）。
fn restore_metrics(
    v4_metric: Option<u32>,
    v6_metric: Option<u32>,
    interface_index: u32,
) {
    if let Some(metric) = v4_metric {
        restore_interface_metric(interface_index, metric, AF_INET);
    }
    if let Some(metric) = v6_metric {
        restore_interface_metric(interface_index, metric, AF_INET6);
    }
}

/// 查找适配器的接口索引。
fn interface_index(name: &str) -> Result<u32> {
    // 先按网络连接名查找。
    let mut luid = NET_LUID_LH::default();
    let mut raw = name.as_bytes().to_vec();
    raw.push(0);
    let code = unsafe { ConvertInterfaceNameToLuidA(PCSTR(raw.as_ptr()), &mut luid) };
    if code == WIN32_ERROR(0) {
        let mut row = MIB_IF_ROW2 {
            InterfaceLuid: luid,
            ..Default::default()
        };
        let code = unsafe { GetIfEntry2(&mut row) };
        if code == WIN32_ERROR(0) {
            return Ok(row.InterfaceIndex);
        }
    }
    // 退回到按别名 / 描述逐个扫描。
    for index in 1..512u32 {
        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: index,
            ..Default::default()
        };
        if unsafe { GetIfEntry2(&mut row) } != WIN32_ERROR(0) {
            continue;
        }
        let alias = wide_string(&row.Alias);
        let description = wide_string(&row.Description);
        if alias.eq_ignore_ascii_case(name) || description.eq_ignore_ascii_case(name) {
            return Ok(row.InterfaceIndex);
        }
    }
    Err(Error::not_found(format!(
        "the network interface {name:?} does not exist"
    )))
}

/// 查询到目标地址的最佳路由（IPv4 / IPv6）。
fn best_route(destination: IpAddr) -> Result<MIB_IPFORWARD_ROW2> {
    let target = match destination {
        IpAddr::V4(address) => sockaddr_in(IpAddr::V4(address)),
        IpAddr::V6(address) => sockaddr_in6(address),
    };
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let code = unsafe { GetBestRoute2(None, 0, None, &target, 0, &mut route, &mut source) };
    if code != WIN32_ERROR(0) {
        return Err(Error::internal(format!(
            "GetBestRoute2 failed for {destination}: {}",
            code.0
        )));
    }
    Ok(route)
}

/// 调低接口度量值，返回原来的度量值（用于回滚）。`family` 选择地址族。
fn lower_interface_metric(interface_index: u32, metric: u32, family: windows::Win32::Networking::WinSock::ADDRESS_FAMILY) -> Option<u32> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceIndex: interface_index,
        ..Default::default()
    };
    let code = unsafe { GetIpInterfaceEntry(&mut row) };
    if code != WIN32_ERROR(0) {
        br_core::warn!("failed to read the interface metric: {}", code.0);
        return None;
    }
    let original = row.Metric;
    if original == metric {
        return Some(original);
    }
    row.Metric = metric;
    row.UseAutomaticMetric = false;
    let code = unsafe { SetIpInterfaceEntry(&mut row) };
    if code != WIN32_ERROR(0) {
        br_core::warn!("failed to lower the interface metric: {}", code.0);
        return None;
    }
    Some(original)
}

/// 恢复接口度量值。`family` 选择地址族。
fn restore_interface_metric(interface_index: u32, metric: u32, family: windows::Win32::Networking::WinSock::ADDRESS_FAMILY) {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceIndex: interface_index,
        ..Default::default()
    };
    if unsafe { GetIpInterfaceEntry(&mut row) } != WIN32_ERROR(0) {
        return;
    }
    if row.Metric == metric {
        return;
    }
    row.Metric = metric;
    row.UseAutomaticMetric = false;
    let code = unsafe { SetIpInterfaceEntry(&mut row) };
    if code != WIN32_ERROR(0) {
        br_core::warn!("failed to restore the interface metric: {}", code.0);
    }
}

/// 把 IPv4 地址转换成 `SOCKADDR_INET`（IPv6 地址委托给 [`sockaddr_in6`]，不 panic）。
fn sockaddr_in(address: IpAddr) -> SOCKADDR_INET {
    let address = match address {
        IpAddr::V4(address) => address,
        IpAddr::V6(address) => return sockaddr_in6(address),
    };
    let mut sin_addr = IN_ADDR::default();
    sin_addr.S_un.S_addr = u32::from_be_bytes(address.octets());
    let mut out = SOCKADDR_INET::default();
    out.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr,
        sin_zero: [0; 8],
    };
    out
}

/// 把 IPv6 地址转换成 `SOCKADDR_INET`。
fn sockaddr_in6(address: Ipv6Addr) -> SOCKADDR_INET {
    let mut sin6_addr = IN6_ADDR::default();
    sin6_addr.u.Byte = address.octets();
    let mut out = SOCKADDR_INET::default();
    out.Ipv6 = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr,
        Anonymous: Default::default(),
    };
    out
}

/// 从 `SOCKADDR_INET` 读回 IPv4 地址。
fn ipv4_from_sockaddr(address: &SOCKADDR_INET) -> Option<Ipv4Addr> {
    // 读取联合体字段是不安全的：这里读的都是刚由本进程写入的地址。
    unsafe {
        if address.si_family != AF_INET {
            return None;
        }
        let raw = address.Ipv4.sin_addr.S_un.S_addr;
        Some(Ipv4Addr::from(raw.to_be_bytes()))
    }
}

/// 从 `SOCKADDR_INET` 读回 IPv6 地址。
fn ipv6_from_sockaddr(address: &SOCKADDR_INET) -> Option<Ipv6Addr> {
    // 读取联合体字段是不安全的：这里读的都是内核填写的地址。
    unsafe {
        if address.si_family != AF_INET6 {
            return None;
        }
        let octets = address.Ipv6.sin6_addr.u.Byte;
        Some(Ipv6Addr::from(octets))
    }
}

/// 把定长 UTF-16 缓冲区转成字符串。
fn wide_string(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|value| *value == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}
