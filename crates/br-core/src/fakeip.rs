//! Fake-IP 池：给域名分配保留段里的假 IP，并保存双向映射。
//!
//! 用途（TUN 透明代理）：客户端只跟假 IP 打交道，代理在出站时用**真实域名**连接——
//! ① 路由可以按**域名**匹配（TUN 模式下原本只有 IP，域名规则永远不生效）；
//! ② 真实 DNS 由节点在境外解析，**本地 DNS 污染不会影响连接目标**。
//!
//! 分配策略：域名哈希决定起始槽位，冲突时向后线性探测；同一域名始终得到同一个假 IP。

use std::collections::HashMap;
use std::net::Ipv4Addr;

/// 默认假 IP 网段（基准测试保留段，RFC 2544；sing-box / mihomo 也用它）。
pub const DEFAULT_FAKEIP_BASE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 0);
/// 默认假 IP 网段大小（/15）。
pub const DEFAULT_FAKEIP_SIZE: u32 = 1 << 15;

/// 假 IP 池：域名 ↔ 假 IP 的双向映射。
#[derive(Debug)]
pub struct FakeIpPool {
    /// 网段起始地址（主机序）。
    base: u32,
    /// 网段大小（可用地址数）。
    size: u32,
    /// 域名（小写）→ 假 IP（主机序）。
    forward: HashMap<String, u32>,
    /// 假 IP（主机序）→ 域名。
    backward: HashMap<u32, String>,
}

impl FakeIpPool {
    /// 用网段起始地址与大小创建池。
    pub fn new(base: Ipv4Addr, size: u32) -> Self {
        let size = size.max(1);
        Self {
            base: u32::from(base),
            size,
            forward: HashMap::new(),
            backward: HashMap::new(),
        }
    }

    /// 用默认网段创建池。
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_FAKEIP_BASE, DEFAULT_FAKEIP_SIZE)
    }

    /// 取出网段起始地址。
    pub fn base(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.base)
    }

    /// 取出网段大小。
    pub fn size(&self) -> u32 {
        self.size
    }

    /// 当前映射条目数。
    pub fn len(&self) -> usize {
        self.forward.len()
    }

    /// 是否没有映射。
    pub fn is_empty(&self) -> bool {
        self.forward.is_empty()
    }

    /// 判断某个地址是否属于假 IP 网段。
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let value = u32::from(address);
        value >= self.base && value < self.base.saturating_add(self.size)
    }

    /// 为域名分配（稳定）一个假 IP。
    ///
    /// 同一域名始终返回同一个地址；槽位被别的域名占用时向后线性探测，
    /// 必要时覆盖旧映射（旧域名随即可回收）。
    pub fn allocate(&mut self, domain: &str) -> Ipv4Addr {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return Ipv4Addr::UNSPECIFIED;
        }
        if let Some(existing) = self.forward.get(&domain) {
            return Ipv4Addr::from(*existing);
        }
        let start = self.slot_for(&domain);
        // 先找空槽位；全满时覆盖起始槽位（旧域名的映射随之回收）。
        let mut chosen = None;
        for step in 0..self.size {
            let slot = (start + step) % self.size;
            let value = self.base + slot;
            if !self.backward.contains_key(&value) {
                chosen = Some(value);
                break;
            }
        }
        let value = chosen.unwrap_or(self.base + start);
        if let Some(old) = self.backward.insert(value, domain.clone()) {
            self.forward.remove(&old);
        }
        self.forward.insert(domain, value);
        Ipv4Addr::from(value)
    }

    /// 查出假 IP 对应的域名。
    pub fn lookup(&self, address: Ipv4Addr) -> Option<&str> {
        self.backward.get(&u32::from(address)).map(|value| value.as_str())
    }

    /// 清空映射。
    pub fn clear(&mut self) {
        self.forward.clear();
        self.backward.clear();
    }

    /// 域名 → 起始槽位（FNV-1a 哈希）。
    fn slot_for(&self, domain: &str) -> u32 {
        let mut hash: u32 = 0x811c_9dc5;
        for byte in domain.as_bytes() {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        hash % self.size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocation_is_stable_and_reversible() {
        let mut pool = FakeIpPool::with_defaults();
        let first = pool.allocate("www.example.com");
        let second = pool.allocate("www.example.com");
        assert_eq!(first, second, "同一域名必须始终得到同一个假 IP");
        assert!(pool.contains(first));
        assert_eq!(pool.lookup(first), Some("www.example.com"));
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn domain_case_and_trailing_dot_are_normalized() {
        let mut pool = FakeIpPool::with_defaults();
        let a = pool.allocate("WWW.Example.COM.");
        let b = pool.allocate("www.example.com");
        assert_eq!(a, b);
        assert_eq!(pool.lookup(a), Some("www.example.com"));
    }

    #[test]
    fn unknown_addresses_are_not_mapped() {
        let pool = FakeIpPool::with_defaults();
        assert_eq!(pool.lookup(Ipv4Addr::new(1, 2, 3, 4)), None);
        assert!(!pool.contains(Ipv4Addr::new(1, 2, 3, 4)));
    }

    #[test]
    fn pool_stays_inside_its_range() {
        let mut pool = FakeIpPool::with_defaults();
        for index in 0..500 {
            let domain = format!("host{index}.example.com");
            let address = pool.allocate(&domain);
            assert!(pool.contains(address), "{address} 超出网段");
        }
    }

    #[test]
    fn allocation_reclaims_slots_when_full() {
        // 只给 4 个槽位，分配 8 个域名后旧映射被回收，总条目数不会超出容量。
        let mut pool = FakeIpPool::new(DEFAULT_FAKEIP_BASE, 4);
        for index in 0..8 {
            pool.allocate(&format!("host{index}.example.com"));
        }
        assert!(pool.len() <= 4, "映射条目数不应超过网段大小");
        assert!(!pool.is_empty());
    }
}
