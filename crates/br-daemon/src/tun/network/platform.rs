//! Windows 平台上的 TUN 网络配置实现（IP Helper API）。
//!
//! 使用 `iphlpapi` 的路由表接口直接增删地址与路由，不依赖 `netsh`，
//! 避免子进程带来的本地化与权限问题。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use br_core::error::{Error, Result};
use windows::core::PCSTR;
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceNameToLuidA, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, GetBestRoute2, GetIfEntry2,
    GetIpInterfaceEntry, IP_ADDRESS_PREFIX, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, MIB_IPPROTO_NETMGMT, NL_DAD_STATE, NL_PREFIX_ORIGIN, NL_ROUTE_ORIGIN,
    NL_SUFFIX_ORIGIN, SOCKADDR_INET, SOCKADDR_IN,
};

use super::NetworkConfig;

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
/// 主机路由的前缀长度。
const HOST_PREFIX_LENGTH: u8 = 32;

/// 已应用的适配器网络配置；释放时回滚。
pub struct Guard {
    /// TUN 接口索引。
    interface_index: u32,
    /// 适配器的地址行，删除时需要原样传回。
    address_row: MIB_UNICASTIPADDRESS_ROW,
    /// 默认路由行。
    default_route: MIB_IPFORWARD_ROW2,
    /// 回环规避用的主机路由行。
    bypass_routes: Vec<MIB_IPFORWARD_ROW2>,
    /// 每个绕过地址对应的物理出口（接口索引 + 下一跳）。
    upstream_cache: HashMap<Ipv4Addr, (u32, Ipv4Addr)>,
    /// 安装 TUN 路由之前捕获的物理默认出口。
    upstream: Option<(u32, Ipv4Addr)>,
    /// 接口原来的度量值，关闭时恢复。
    original_metric: Option<u32>,
}

impl Guard {
    /// TUN 接口的索引。
    pub fn interface_index(&self) -> u32 {
        self.interface_index
    }

    /// 更新回环规避的地址集合（切换代理节点后调用）。
    pub fn update_bypass(&mut self, addresses: &[IpAddr]) -> Result<()> {
        let wanted: Vec<Ipv4Addr> = addresses
            .iter()
            .filter_map(|address| match address {
                IpAddr::V4(value) => Some(*value),
                IpAddr::V6(_) => None,
            })
            .collect();
        // 先删掉旧的路由，避免同一地址出现两条记录。
        let stale = std::mem::take(&mut self.bypass_routes);
        for route in stale {
            let code = unsafe { DeleteIpForwardEntry2(&route) };
            if code != WIN32_ERROR(0) {
                br_core::warn!("failed to remove a bypass route: {}", code.0);
            }
        }
        self.upstream_cache.retain(|address, _| wanted.contains(address));
        for address in wanted {
            if let Err(error) = self.add_bypass(address) {
                br_core::warn!("failed to add a bypass route for {address}: {error}");
            }
        }
        Ok(())
    }

    /// 为一个地址添加绕过 TUN 的主机路由。
    fn add_bypass(&mut self, address: Ipv4Addr) -> Result<()> {
        let cached = self.upstream_cache.get(&address).copied();
        let (interface_index, next_hop) = match cached {
            Some(entry) => entry,
            None => {
                // 注意：TUN 的默认路由装好之后，最佳路由会指向 TUN 自己，
                // 这时必须改用启动时捕获的物理出口，否则会形成回环。
                let resolved = best_route(address).ok().and_then(|route| {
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
        let row = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: interface_index,
            DestinationPrefix: IP_ADDRESS_PREFIX {
                Prefix: sockaddr_in(address),
                PrefixLength: HOST_PREFIX_LENGTH,
            },
            NextHop: sockaddr_in(next_hop),
            Metric: 1,
            Protocol: MIB_IPPROTO_NETMGMT,
            Origin: ROUTE_ORIGIN_NETMGMT,
            ValidLifetime: LIFETIME_FOREVER,
            PreferredLifetime: LIFETIME_FOREVER,
            ..Default::default()
        };
        let code = unsafe { CreateIpForwardEntry2(&row) };
        if code != WIN32_ERROR(0) {
            return Err(Error::internal(format!(
                "CreateIpForwardEntry2 failed for {address}: {}",
                code.0
            )));
        }
        self.bypass_routes.push(row);
        Ok(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        for route in std::mem::take(&mut self.bypass_routes) {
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
            restore_interface_metric(self.interface_index, metric);
        }
    }
}

/// 应用网络配置。
pub fn apply(adapter: &str, config: &NetworkConfig, bypass: &[IpAddr]) -> Result<Guard> {
    let interface_index = interface_index(adapter)?;
    br_core::info!("tun interface {adapter:?} resolved to index {interface_index}");

    // 1) 先捕获物理出口：此时系统里还没有 TUN 的默认路由。
    let upstream = match best_route(PROBE_TARGET) {
        Ok(route) => {
            let next_hop = ipv4_from_sockaddr(&route.NextHop).unwrap_or(Ipv4Addr::UNSPECIFIED);
            Some((route.InterfaceIndex, next_hop))
        }
        Err(error) => {
            br_core::warn!("failed to detect the physical default route: {error}");
            None
        }
    };

    // 2) 同样在默认路由装好之前，解析每个绕过地址真正使用的出口。
    let mut upstream_cache: HashMap<Ipv4Addr, (u32, Ipv4Addr)> = HashMap::new();
    for address in bypass {
        let IpAddr::V4(address) = address else { continue };
        if let Ok(route) = best_route(*address) {
            let next_hop = ipv4_from_sockaddr(&route.NextHop).unwrap_or(Ipv4Addr::UNSPECIFIED);
            upstream_cache.insert(*address, (route.InterfaceIndex, next_hop));
        }
    }

    // 3) 调低接口度量值，让 TUN 的默认路由优先于物理网卡。
    let original_metric = lower_interface_metric(interface_index, config.interface_metric);

    // 4) 配置适配器地址。
    let address_row = MIB_UNICASTIPADDRESS_ROW {
        Address: sockaddr_in(config.address),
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
        if let Some(metric) = original_metric {
            restore_interface_metric(interface_index, metric);
        }
        return Err(Error::internal(format!(
            "failed to assign {} to the tun interface: {}",
            config.address, code.0
        )));
    }

    // 5) 添加默认路由。
    let default_route = MIB_IPFORWARD_ROW2 {
        InterfaceIndex: interface_index,
        DestinationPrefix: IP_ADDRESS_PREFIX {
            Prefix: sockaddr_in(Ipv4Addr::UNSPECIFIED),
            PrefixLength: 0,
        },
        NextHop: sockaddr_in(Ipv4Addr::UNSPECIFIED),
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
        if let Some(metric) = original_metric {
            restore_interface_metric(interface_index, metric);
        }
        return Err(Error::internal(format!(
            "failed to install the tun default route: {}",
            code.0
        )));
    }

    let mut guard = Guard {
        interface_index,
        address_row,
        default_route,
        bypass_routes: Vec::new(),
        upstream_cache,
        upstream,
        original_metric,
    };

    // 6) 添加回环规避路由。
    let addresses: Vec<IpAddr> = bypass.to_vec();
    if let Err(error) = guard.update_bypass(&addresses) {
        br_core::warn!("failed to update the bypass routes: {error}");
    }
    Ok(guard)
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

/// 查询到目标地址的最佳路由。
fn best_route(destination: Ipv4Addr) -> Result<MIB_IPFORWARD_ROW2> {
    let target = sockaddr_in(destination);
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

/// 调低接口度量值，返回原来的度量值（用于回滚）。
fn lower_interface_metric(interface_index: u32, metric: u32) -> Option<u32> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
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

/// 恢复接口度量值。
fn restore_interface_metric(interface_index: u32, metric: u32) {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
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

/// 把 IPv4 地址转换成 `SOCKADDR_INET`。
fn sockaddr_in(address: Ipv4Addr) -> SOCKADDR_INET {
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

/// 把定长 UTF-16 缓冲区转成字符串。
fn wide_string(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|value| *value == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}
