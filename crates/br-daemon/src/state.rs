//! 运行期状态：当前配置、分流器、流量统计、历史数据库、节点健康与热重载。

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use br_core::config::{Config, NodeConfig, Strategy};
use br_core::db::{self, Db};
use br_core::dotenv::{self, EnvOverrides};
use br_core::error::{Error, Result};
use br_core::http_client;
use br_core::router::{AddressForm, AiService, NodeSelector, Router};
use br_core::stats::{ConnMetrics, Traffic};

use crate::pool::{PoolSnapshot, PoolSupervisor};

/// 一份不可变的运行期快照。连接处理只需拿一次，避免配置在中途被替换。
pub struct Runtime {
    pub config: Config,
    pub router: Router,
    pub generation: u64,
}

impl Runtime {
    pub fn selected_node(&self) -> Option<&NodeConfig> {
        self.config.selected_node()
    }
}

/// 重载结果摘要，用于日志与控制接口返回。
pub struct ReloadInfo {
    pub generation: u64,
    pub nodes: usize,
    pub rules: usize,
    pub selected: Option<String>,
}

/// 单个节点的健康状态（来自后台测速与实际建连结果）。
#[derive(Debug, Clone, Default)]
pub struct NodeHealth {
    pub latency_ms: Option<f64>,
    pub ok: bool,
    pub fail_streak: u32,
    pub last_ok_ms: Option<i64>,
    pub last_error: Option<String>,
}

/// 订阅更新结果。
#[derive(Debug, Clone)]
pub struct SubUpdateInfo {
    pub nodes: usize,
    pub selected: Option<String>,
    pub generation: u64,
    pub from_cache: bool,
}

/// 一条活跃 TCP 连接的实时信息（供 `/connections` 与面板展示）。
#[derive(Debug)]
pub struct ConnectionEntry {
    pub id: u64,
    pub target: String,
    pub action: String,
    pub route: String,
    pub process: Option<String>,
    pub started_ms: i64,
    pub metrics: Arc<ConnMetrics>,
}

/// 旁路探测（如 Gemini 连通性评估）的单标签结果汇总。
#[derive(Debug, Clone, Default)]
pub struct ExtraProbeSnapshot {
    /// 探测标签（如 `gemini`）。
    pub label: String,
    /// 参与探测的节点数。
    pub evaluated: usize,
    /// 探测成功的节点数。
    pub ok: usize,
    /// 每个节点的结果。
    pub nodes: HashMap<String, NodeHealth>,
}

/// 共享状态。
pub struct AppState {
    pub config_path: PathBuf,
    runtime: RwLock<Arc<Runtime>>,
    pub traffic: Arc<Traffic>,
    pub started_at: Instant,
    generation: AtomicU64,
    pub db: Option<Arc<Db>>,
    health: Mutex<HashMap<String, NodeHealth>>,
    /// 旁路探测结果：标签 → 节点名 → 健康（不参与故障切换与主延迟展示）。
    extra_health: Mutex<HashMap<String, HashMap<String, NodeHealth>>>,
    /// 地区可用性探测结果（节点名 → 地区判定）。
    region_health: Mutex<HashMap<String, crate::region::RegionInfo>>,
    /// 地区可用性评估结果的写入时刻（Unix 秒；0 表示还没有评估过）。
    /// 结果保留一小时：超过一小时的快照视为过期，后台任务会重新评估。
    region_updated_at: AtomicU64,
    /// 订阅来源 → 该来源提供的节点名（用于展示节点归属）。
    subscription_sources: Mutex<HashMap<String, Vec<String>>>,
    connections: Mutex<HashMap<u64, Arc<ConnectionEntry>>>,
    next_connection_id: AtomicU64,
    shutdown_requested: AtomicBool,
    shutdown_notify: tokio::sync::Notify,
    /// 配置变更通知（TUN 绕过路由等需要立即重建的派生状态用它触发刷新）。
    config_notify: tokio::sync::Notify,
    /// 云端节点池 supervisor（注册/心跳状态机）。
    pub pool: Arc<tokio::sync::Mutex<PoolSupervisor>>,
    /// 节点池状态快照（供控制接口展示）。
    pool_snapshot: Mutex<PoolSnapshot>,
    /// 当前生效配置来自哪个 profile（空字符串表示默认配置）。
    current_profile: Mutex<String>,
    /// `.env` 带来的端口覆盖（保存配置时用它还原 BOOMRouter.conf 原值）。
    env: RwLock<EnvOverrides>,
    /// 程序代理启动器：pid → 被启动进程。
    pub launcher: crate::launcher::LauncherRegistry,
    /// 共享 DNS 解析器（TUN 劫持与「按需解析」共用一份缓存）。
    dns_resolver: RwLock<SharedDnsResolver>,
}

/// 国内公共 DNS 的**内置默认**（直连解析用，用户未配置 `dns_domestic` 时生效）。
///
/// 直连解析走这些服务器：8.8.4.4 / 1.1.1.1 在境内会被污染，
/// 返回的是假地址（微信这类会解析到海外边缘 IP → 连不上）。
pub const CHINA_DNS_SERVERS: [&str; 4] = ["223.5.5.5", "119.29.29.29", "114.114.114.114", "180.76.76.76"];

/// 国际公共 DNS 的**内置默认**（代理解析用，用户未配置 `dns` 时生效）。
pub const DEFAULT_INTERNATIONAL_DNS: [&str; 2] = ["8.8.4.4", "1.1.1.1"];

/// 地区可用性评估结果的保留时长（秒）：一小时。
///
/// 评估结果只在这段时间内有效；超过后后台任务会重新评估一轮，
/// 结果本身也会被清理（数据库里不累积）。
pub const REGION_RESULTS_TTL_SECS: u64 = 3600;

/// 挑出适合**直连解析**的 DNS 上游（国内 DNS）。
///
/// 优先用用户配置的 `dns_domestic`；没配时兼容旧配置——从 `dns` 列表里
/// 挑出国内公共 DNS；都没有则用内置列表。
fn domestic_dns_servers(configured: &[String], domestic: &[String]) -> Vec<String> {
    if !domestic.is_empty() {
        return domestic.to_vec();
    }
    let picked: Vec<String> = configured
        .iter()
        .filter(|server| CHINA_DNS_SERVERS.contains(&server.as_str()))
        .cloned()
        .collect();
    if !picked.is_empty() {
        return picked;
    }
    CHINA_DNS_SERVERS
        .iter()
        .map(|server| server.to_string())
        .collect()
}

/// 挑出**代理解析**用的 DNS 上游（国际 DNS）。
///
/// 用用户配置的 `dns`；没配时用内置国际公共 DNS（经节点在境外查询，
/// 用 8.8.4.4 / 1.1.1.1 最不容易拿到被污染的答案）。
fn international_dns_servers(configured: &[String]) -> Vec<String> {
    if !configured.is_empty() {
        return configured.to_vec();
    }
    DEFAULT_INTERNATIONAL_DNS
        .iter()
        .map(|server| server.to_string())
        .collect()
}

/// 共享 DNS 解析器：上游列表 / 代理开关 / 选中节点变化时重建。
#[derive(Debug, Default)]
struct SharedDnsResolver {
    /// 构建当前解析器时使用的上游快照（国际 / 代理）。
    servers: Vec<String>,
    /// 直连解析器的上游快照（国内 DNS）。
    domestic: Vec<String>,
    /// 是否经代理节点查询。
    proxy: bool,
    /// 走代理时使用的节点名。
    node: Option<String>,
    /// 解析器实例（首次使用时创建）。
    resolver: Option<Arc<br_core::dns::DnsResolver>>,
    /// 直连解析器（DNS 传输方式跟随路由判定时用：直连域名直连解析）。
    direct: Option<Arc<br_core::dns::DnsResolver>>,
}

impl AppState {
    /// 加载初始配置；文件不存在时使用默认配置（首次运行）。
    pub fn new(config_path: PathBuf) -> Result<Arc<Self>> {
        let mut config = Config::load_or_default(&config_path)?;
        // `.env` 里的端口覆盖优先于 BOOMRouter.conf（守护进程与前端共用同一份来源）。
        let env = EnvOverrides::from_env(&dotenv::load(&dotenv::env_path(&config_path)), &config);
        env.apply(&mut config);
        if !env.is_empty() {
            br_core::info!("env overrides applied: {}", env.describe().join(", "));
        }
        let router = Router::new(config.effective_rules(), config.effective_default_action());
        apply_geoip_file(&config);
        // 例外名单以独立文件为准（配置文件被整体覆盖时也不丢）。
        apply_bypass_file(&mut config, &config_path);
        let db_handle = open_database(&config, &config_path);
        // 配置文件首部的 `# profile:` 注释（须在 config_path 被移动前读取）。
        let current_profile = read_profile_marker(&config_path);
        let state = Arc::new(Self {
            config_path,
            runtime: RwLock::new(Arc::new(Runtime {
                config,
                router,
                generation: 1,
            })),
            traffic: Arc::new(Traffic::new()),
            started_at: Instant::now(),
            generation: AtomicU64::new(1),
            db: db_handle,
            health: Mutex::new(HashMap::new()),
            extra_health: Mutex::new(HashMap::new()),
            region_health: Mutex::new(HashMap::new()),
            region_updated_at: AtomicU64::new(0),
            subscription_sources: Mutex::new(HashMap::new()),
            connections: Mutex::new(HashMap::new()),
            next_connection_id: AtomicU64::new(0),
            shutdown_requested: AtomicBool::new(false),
            shutdown_notify: tokio::sync::Notify::new(),
            config_notify: tokio::sync::Notify::new(),
            dns_resolver: RwLock::new(SharedDnsResolver::default()),
            pool: Arc::new(tokio::sync::Mutex::new(PoolSupervisor::new())),
            pool_snapshot: Mutex::new(PoolSnapshot::default()),
            current_profile: Mutex::new(current_profile),
            env: RwLock::new(env),
            launcher: crate::launcher::LauncherRegistry::default(),
        });
        // 最近一小时内的地区评估结果直接复用（重启不用重新评估一遍）。
        state.restore_region_results();
        Ok(state)
    }

    /// 保存配置到 `BOOMRouter.conf`：端口类字段由 `.env` 管理，先还原原值再写回，
    /// 避免把 `.env` 的端口固化进配置文件。
    fn save_config(&self, config: &Config) -> Result<()> {
        let mut to_save = config.clone();
        if let Ok(guard) = self.env.read() {
            guard.restore(&mut to_save);
        }
        to_save.save(&self.config_path)
    }

    /// 共享的 DNS 解析器（上游列表变化时重建）。
    ///
    /// TUN 的 DNS 劫持与路由层的「按需解析」共用同一个实例 → 同一份 TTL 缓存，
    /// 同一个域名不会被重复查询。
    pub fn dns_resolver(&self) -> Arc<br_core::dns::DnsResolver> {
        let runtime = self.runtime();
        let configured = runtime.config.dns_servers.clone();
        // 代理解析用「国际 DNS」（`dns`），直连解析用「国内 DNS」（`dns_domestic`）。
        let servers = international_dns_servers(&configured);
        let domestic = domestic_dns_servers(&configured, &runtime.config.dns_domestic);
        // DNS 是否走代理：auto 时除直连模式外都走（国内直连 DNS 会被污染）。
        let proxy = runtime.config.dns_proxy.enabled_for(runtime.config.mode);
        // 走代理时用当前选中的节点；节点名变化也要重建解析器。
        let node = if proxy {
            runtime.config.selected.clone()
        } else {
            None
        };
        let node_config = node.as_ref().and_then(|name| {
            runtime
                .config
                .nodes
                .iter()
                .find(|item| &item.name == name)
                .cloned()
        });
        let mut guard = match self.dns_resolver.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let stale = guard.resolver.is_none()
            || guard.servers != servers
            || guard.domestic != domestic
            || guard.proxy != proxy
            || guard.node != node;
        if stale {
            guard.servers = servers.clone();
            guard.domestic = domestic.clone();
            guard.proxy = proxy;
            guard.node = node;
            // 走代理但没选中节点时退回直连（否则 DNS 全废）。
            let transport = match (&proxy, node_config) {
                (true, Some(node_config)) => {
                    br_core::dns::DnsTransport::Proxy(Box::new(node_config))
                }
                _ => br_core::dns::DnsTransport::Direct,
            };
            guard.resolver = Some(Arc::new(br_core::dns::DnsResolver::with_transport(
                servers.clone(),
                transport,
            )));
            // 直连解析器：按路由判定分流 DNS 时用（国内域名直连解析）。
            // **分离 DNS**：直连解析必须用国内 DNS —— 配置里的 8.8.4.4 这类在境内
            // 会被污染/劫持，返回的是假地址（微信这类就会解析到海外边缘 IP）。
            guard.direct = Some(Arc::new(br_core::dns::DnsResolver::with_transport(
                domestic.clone(),
                br_core::dns::DnsTransport::Direct,
            )));
        }
        guard.resolver.clone().unwrap()
    }

    /// 直连 DNS 解析器（不经代理节点）。
    pub fn dns_direct_resolver(&self) -> Arc<br_core::dns::DnsResolver> {
        // 确保解析器已构建（顺带刷新上游与节点快照）。
        let _ = self.dns_resolver();
        let guard = match self.dns_resolver.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .direct
            .clone()
            .unwrap_or_else(|| Arc::new(br_core::dns::DnsResolver::new(Vec::new())))
    }

    /// 按域名挑选 DNS 解析器（respect-rules）。
    ///
    /// 语义对齐 mihomo 的 `respect-rules` / sing-box 的路由-DNS 耦合：
    /// - `dns_proxy on`：一律走代理（用户强制）；
    /// - `dns_proxy off`：一律直连；
    /// - `dns_proxy auto`：**按路由判定**——判定为直连的域名用直连解析，
    ///   判定为代理的域名用代理解析。
    ///
    /// 这一步很关键：国内域名若在境外解析，会拿到海外 CDN 边缘地址，
    /// 随后「非国内」模式会把它当国外流量走代理 —— 微信 / 淘宝这类就会连不上。
    pub fn dns_resolver_for(&self, domain: &str) -> Arc<br_core::dns::DnsResolver> {
        use br_core::config::DnsProxy;
        match self.runtime().config.dns_proxy {
            DnsProxy::On => self.dns_resolver(),
            DnsProxy::Off => self.dns_direct_resolver(),
            DnsProxy::Auto => {
                let runtime = self.runtime();
                let action = runtime.router.route(&br_core::router::Target {
                    host: Some(domain),
                    ip: None,
                    port: 443,
                    process: None,
                });
                drop(runtime);
                match action {
                    br_core::router::Action::Direct => self.dns_direct_resolver(),
                    _ => self.dns_resolver(),
                }
            }
        }
    }

    /// 直连解析用的国内上游列表（TUN 内置 DNS 转发非 A/AAAA 查询时使用）。
    pub fn domestic_dns_upstreams(&self) -> Vec<String> {
        let runtime = self.runtime();
        domestic_dns_servers(&runtime.config.dns_servers, &runtime.config.dns_domestic)
    }

    /// 为路由判定解析域名（按需）：优先 IPv4，失败退回任意地址族。
    ///
    /// 只用于**判定**（`ip:` / `geoip:cn` 规则匹配），
    /// **实际连接仍使用域名**、由节点在境外解析 —— 本地 DNS 污染不会影响连接目标
    /// （语义对齐 sing-box 的 `action:"resolve"` + `route_only: true`）。
    pub async fn resolve_for_routing(&self, host: &str) -> Option<IpAddr> {
        let resolver = self.dns_resolver();
        match resolver.resolve_ipv4(host).await {
            Ok(address) => {
                let address = IpAddr::V4(address);
                br_core::debug!("routing resolve {host} -> {address}");
                // 国内域名解析出来的 IP 记成「国内 IP」，后续按国内流量处理。
                if br_core::geoip::is_china_domain(host) {
                    br_core::geoip::learn_china_ip(address);
                }
                Some(address)
            }
            Err(error) => {
                // 解析失败意味着 ip:/geoip:cn 规则可能判错，值得用 info 提示。
                br_core::info!("routing resolve of {host} failed: {error}");
                resolver
                    .resolve(host)
                    .await
                    .ok()
                    .and_then(|records| records.into_iter().next())
            }
        }
    }

    /// 载入外部中国地址段表（配置项 `geoip_file`）；失败时保留内置表。
    pub fn reload_geoip_file(&self) {
        let runtime = self.runtime();
        apply_geoip_file(&runtime.config);
    }

    /// 当前 `.env` 带来的端口覆盖（供设置接口提示用）。
    pub fn env_overrides(&self) -> EnvOverrides {
        match self.env.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// 当前生效配置来自哪个 profile（空字符串表示默认配置）。
    pub fn current_profile(&self) -> String {
        match self.current_profile.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// 记录当前生效的 profile 名。
    pub fn set_current_profile(&self, name: &str) {
        match self.current_profile.lock() {
            Ok(mut guard) => *guard = name.to_string(),
            Err(poisoned) => *poisoned.into_inner() = name.to_string(),
        }
    }

    fn connections_lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<ConnectionEntry>>> {
        match self.connections.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// 登记一条新连接，返回可共享的条目；连接结束时用 `unregister_connection` 移除。
    pub fn register_connection(
        &self,
        target: String,
        action: String,
        route: String,
        process: Option<String>,
    ) -> Arc<ConnectionEntry> {
        let id = self.next_connection_id.fetch_add(1, Ordering::Relaxed) + 1;
        let entry = Arc::new(ConnectionEntry {
            id,
            target,
            action,
            route,
            process,
            started_ms: db::now_ms(),
            metrics: Arc::new(ConnMetrics::new()),
        });
        self.connections_lock().insert(id, entry.clone());
        entry
    }

    pub fn unregister_connection(&self, id: u64) {
        self.connections_lock().remove(&id);
    }

    /// 当前活跃连接快照，按 id 降序（最新的在前）。
    pub fn connections_snapshot(&self) -> Vec<Arc<ConnectionEntry>> {
        let mut entries: Vec<Arc<ConnectionEntry>> =
            self.connections_lock().values().cloned().collect();
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.id));
        entries
    }

    /// 当前活跃连接数（避免克隆与排序整张连接表）。
    pub fn active_connection_count(&self) -> usize {
        self.connections_lock().len()
    }

    pub fn runtime(&self) -> Arc<Runtime> {
        match self.runtime.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn next_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// 从磁盘重新加载配置并替换运行期快照。失败时保留旧配置。
    pub fn reload(&self) -> Result<ReloadInfo> {
        let mut config = Config::load_or_default(&self.config_path)?;
        // `.env` 同样参与重载：改 .env 后 reload 即可生效（监听端口变化仍需重启进程）。
        let env = EnvOverrides::from_env(&dotenv::load(&dotenv::env_path(&self.config_path)), &config);
        env.apply(&mut config);
        if let Ok(mut guard) = self.env.write() {
            *guard = env;
        }
        // 例外名单以独立文件为准（切换档案 / 改配置都不影响它）。
        apply_bypass_file(&mut config, &self.config_path);
        let router = Router::new(config.effective_rules(), config.effective_default_action());
        let mut guard = match self.runtime.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let generation = self.next_generation();
        let info = ReloadInfo {
            generation,
            nodes: config.nodes.len(),
            rules: config.rules.len(),
            selected: config.selected.clone(),
        };
        *guard = Arc::new(Runtime {
            config,
            router,
            generation,
        });
        Ok(info)
    }

    /// 修改入站监听地址（**热生效**：入站循环会重新绑定，无需重启进程）。
    ///
    /// 把 `127.0.0.1:10808` 改成 `0.0.0.0:10808` 就能让局域网设备连本机代理。
    pub fn set_listen(&self, address: &str) -> Result<()> {
        let address = address.trim();
        br_core::config::parse_host_port(address)
            .map_err(|error| error.context("listen address"))?;
        self.update_config(|config| config.listen = address.to_string())
    }

    /// 切换选中节点：写回配置文件并立即生效。
    pub fn select(&self, name: &str) -> Result<()> {
        let mut guard = match self.runtime.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut config = guard.config.clone();
        if config.find_node(name).is_none() {
            return Err(Error::not_found(format!(
                "node {name:?} does not exist"
            )));
        }
        config.selected = Some(name.to_string());
        config.validate()?;
        self.save_config(&config)?;
        let generation = self.next_generation();
        let router = Router::new(config.effective_rules(), config.effective_default_action());
        *guard = Arc::new(Runtime {
            config,
            router,
            generation,
        });
        Ok(())
    }

    /// 切换节点选择策略并写回配置文件。
    pub fn set_strategy(&self, strategy: Strategy) -> Result<()> {
        let mut guard = match self.runtime.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut config = guard.config.clone();
        config.strategy = strategy;
        config.validate()?;
        self.save_config(&config)?;
        let generation = self.next_generation();
        let router = Router::new(config.effective_rules(), config.effective_default_action());
        *guard = Arc::new(Runtime {
            config,
            router,
            generation,
        });
        Ok(())
    }

    /// 更新配置并写回配置文件（校验失败时不落盘、不替换运行期快照）。
    ///
    /// 用于控制接口修改设置（例如节点池开关），行为与 [`Self::select`] 一致：
    /// 保存成功后立即替换运行期快照并推进配置代次。
    pub fn update_config<F>(&self, mutator: F) -> Result<()>
    where
        F: FnOnce(&mut Config),
    {
        let mut guard = match self.runtime.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut config = guard.config.clone();
        mutator(&mut config);
        config.validate()?;
        self.save_config(&config)?;
        let generation = self.next_generation();
        let router = Router::new(config.effective_rules(), config.effective_default_action());
        *guard = Arc::new(Runtime {
            config,
            router,
            generation,
        });
        // 通知派生组件（如下 TUN 绕过路由）配置已变更。
        self.config_notify.notify_one();
        Ok(())
    }

    /// 等待配置变更（返回后调用方应重建派生状态，如 TUN 绕过路由）。
    pub async fn wait_config_change(&self) {
        self.config_notify.notified().await;
    }

    /// 记录节点池状态快照。
    pub fn set_pool_snapshot(&self, snapshot: PoolSnapshot) {
        match self.pool_snapshot.lock() {
            Ok(mut guard) => *guard = snapshot,
            Err(poisoned) => *poisoned.into_inner() = snapshot,
        }
    }

    /// 读取节点池状态快照。
    pub fn pool_snapshot(&self) -> PoolSnapshot {
        match self.pool_snapshot.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// 当前配置文件的 (mtime, len) 指纹，用于检测外部修改。
    pub fn file_stamp(&self) -> FileStamp {
        FileStamp::read(&self.config_path)
    }

    // ---- 节点选择与健康 ----

    fn health_lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, NodeHealth>> {
        match self.health.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn node_health(&self, name: &str) -> NodeHealth {
        self.health_lock().get(name).cloned().unwrap_or_default()
    }

    pub fn health_snapshot(&self) -> HashMap<String, NodeHealth> {
        self.health_lock().clone()
    }

    // ---- 旁路探测（Gemini 连通性评估等）----

    fn extra_health_lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, HashMap<String, NodeHealth>>> {
        match self.extra_health.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// 记录一次旁路探测结果（仅内存，不写主健康表与数据库）。
    pub fn record_extra_probe_result(
        &self,
        label: &str,
        node: &str,
        result: &Result<Duration>,
    ) {
        let mut extra = self.extra_health_lock();
        let nodes = extra.entry(label.to_string()).or_default();
        let entry = nodes.entry(node.to_string()).or_default();
        match result {
            Ok(elapsed) => {
                entry.latency_ms = Some(elapsed.as_secs_f64() * 1000.0);
                entry.ok = true;
                entry.fail_streak = 0;
                entry.last_ok_ms = Some(db::now_ms());
                entry.last_error = None;
            }
            Err(error) => {
                entry.ok = false;
                entry.fail_streak = entry.fail_streak.saturating_add(1);
                entry.last_error = Some(error.to_string());
            }
        }
    }

    /// 记录订阅来源与节点名的对应关系。
    pub fn record_subscription_sources(&self, sources: HashMap<String, Vec<String>>) {
        match self.subscription_sources.lock() {
            Ok(mut guard) => *guard = sources,
            Err(poisoned) => *poisoned.into_inner() = sources,
        }
    }

    /// 查询节点所属的订阅来源（URL）。
    pub fn subscription_source_of(&self, node: &str) -> Option<String> {
        let guard = match self.subscription_sources.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .iter()
            .find(|(_, names)| names.iter().any(|name| name == node))
            .map(|(url, _)| url.clone())
    }

    /// 取全部订阅来源与节点名的对应关系。
    pub fn subscription_sources_snapshot(&self) -> Vec<(String, Vec<String>)> {
        match self.subscription_sources.lock() {
            Ok(guard) => guard
                .iter()
                .map(|(url, names)| (url.clone(), names.clone()))
                .collect(),
            Err(poisoned) => poisoned
                .into_inner()
                .iter()
                .map(|(url, names)| (url.clone(), names.clone()))
                .collect(),
        }
    }

    /// 记录一次地区可用性判定结果（仅内存）。
    pub fn record_region_result(&self, node: &str, info: &crate::region::RegionInfo) {
        match self.region_health.lock() {
            Ok(mut guard) => {
                guard.insert(node.to_string(), info.clone());
            }
            Err(poisoned) => {
                poisoned.into_inner().insert(node.to_string(), info.clone());
            }
        }
    }

    /// 取全部节点的地区判定结果。
    pub fn region_snapshot(&self) -> HashMap<String, crate::region::RegionInfo> {
        match self.region_health.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// 地区评估结果的写入时刻（Unix 秒；0 表示还没有评估过）。
    pub fn region_updated_at(&self) -> u64 {
        self.region_updated_at.load(Ordering::Relaxed)
    }

    /// 记录「一轮地区评估刚完成」：更新写入时刻并把**整轮结果写成一条记录**。
    ///
    /// 只保留最新一轮（数据库里一行记录，覆盖写入），不会按节点累积；
    /// 节点太多时整轮 JSON 也只是一个字段。
    pub fn mark_region_results(&self, ts: u64) {
        self.region_updated_at.store(ts, Ordering::Relaxed);
        let results = self.region_snapshot();
        if results.is_empty() {
            return;
        }
        if let Some(db) = &self.db {
            let mut payload = String::from("{");
            for (index, (node, info)) in results.iter().enumerate() {
                if index > 0 {
                    payload.push(',');
                }
                payload.push_str(&crate::json::string(node));
                payload.push(':');
                payload.push_str(&info.to_json());
            }
            payload.push('}');
            if let Err(error) = db.save_region_snapshot(ts as i64, &payload) {
                br_core::warn!("failed to persist region snapshot: {error}");
            }
        }
    }

    /// 启动时从数据库恢复最近一小时内的地区评估结果（超过一小时丢弃）。
    pub fn restore_region_results(&self) {
        let Some(db) = &self.db else {
            return;
        };
        let (ts, payload) = match db.load_region_snapshot() {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return,
            Err(error) => {
                br_core::warn!("failed to load region snapshot: {error}");
                return;
            }
        };
        let now = db::now_secs();
        // 超过一小时的结果视为过期：不恢复，让后台任务重新评估。
        if ts <= 0 || now.saturating_sub(ts) > REGION_RESULTS_TTL_SECS as i64 {
            return;
        }
        let Ok(value) = br_core::json::Value::parse(&payload) else {
            br_core::warn!("region snapshot is not valid JSON; ignoring it");
            return;
        };
        let mut restored = HashMap::new();
        if let br_core::json::Value::Object(entries) = value {
            for (node, info) in entries {
                if let Some(parsed) = crate::region::RegionInfo::from_json(&info.to_json()) {
                    restored.insert(node, parsed);
                }
            }
        }
        if restored.is_empty() {
            return;
        }
        let count = restored.len();
        if let Ok(mut guard) = self.region_health.lock() {
            *guard = restored;
        }
        self.region_updated_at.store(ts as u64, Ordering::Relaxed);
        br_core::info!("restored {count} region evaluation result(s) (ts {ts})");
    }

    /// 取某个标签的旁路探测结果汇总。
    pub fn extra_probe_snapshot(&self, label: &str) -> ExtraProbeSnapshot {
        let extra = self.extra_health_lock();
        let Some(nodes) = extra.get(label) else {
            return ExtraProbeSnapshot {
                label: label.to_string(),
                ..Default::default()
            };
        };
        ExtraProbeSnapshot {
            label: label.to_string(),
            evaluated: nodes.len(),
            ok: nodes.values().filter(|entry| entry.ok).count(),
            nodes: nodes.clone(),
        }
    }

    /// 取全部标签的旁路探测结果（标签 → 节点结果）。
    pub fn all_extra_probe_snapshots(&self) -> Vec<ExtraProbeSnapshot> {
        let extra = self.extra_health_lock();
        extra
            .iter()
            .map(|(label, nodes)| ExtraProbeSnapshot {
                label: label.clone(),
                evaluated: nodes.len(),
                ok: nodes.values().filter(|entry| entry.ok).count(),
                nodes: nodes.clone(),
            })
            .collect()
    }

    /// 实际生效的节点名：手动模式为配置的 selected；自动模式为延迟最低的健康节点。
    pub fn effective_selected_name(&self, runtime: &Runtime) -> Option<String> {
        let config = &runtime.config;
        if config.strategy == Strategy::Auto {
            if let Some((name, _)) = self.best_healthy_node(&config.nodes, &[]) {
                return Some(name);
            }
        }
        config.selected.clone()
    }

    /// 按规则第四段的节点选择器（`node:`）挑一个候选节点。
    ///
    /// - `Fixed(name)`：固定节点；被 `exclude` 排除（刚失败过）时返回 `None`，
    ///   不再换别的节点（调用方决定是否回退到全局选节点逻辑）；
    /// - `Auto`：先挑「对该 AI 服务可用 + 健康 + 延迟最低」的节点
    ///   （数据来自地区可用性评估与后台测速）；没有可用节点或没有服务归属时
    ///   退回全局选节点逻辑（`pick_node`）。
    ///
    /// `service` 是目标域名所属的内置 AI 服务（[`br_core::router::AI_SERVICE_DOMAINS`]）；
    /// 非 AI 域名传 `None`，`Auto` 等价于全局选节点。
    pub fn pick_node_for_rule(
        &self,
        selector: Option<&NodeSelector>,
        service: Option<AiService>,
        exclude: &[&str],
    ) -> Option<NodeConfig> {
        let Some(selector) = selector else {
            return self.pick_node(exclude);
        };
        match selector {
            NodeSelector::Fixed(name) => {
                if exclude.contains(&name.as_str()) {
                    return None;
                }
                match self.runtime().config.find_node(name) {
                    Some(node) => Some(node.clone()),
                    // 规则指向的节点已不存在（被订阅刷新删掉等）：退回全局选节点。
                    None => self.pick_node(exclude),
                }
            }
            NodeSelector::Auto => {
                if let Some(service) = service {
                    if let Some(node) = self.best_service_node(service, exclude) {
                        return Some(node);
                    }
                }
                self.pick_node(exclude)
            }
        }
    }

    /// 为某个 AI 服务挑「可用且最快」的节点。
    ///
    /// 数据来源：`/probe/region` 的地区可用性结果（按节点 × 地址族）× 健康延迟。
    /// 节点自身的出站地址族决定看哪一族的可用性结论（IPv6 出口用 `v6`）。
    /// 没有任何对该服务可用的节点时返回 `None`（调用方退回全局选节点）。
    fn best_service_node(&self, service: AiService, exclude: &[&str]) -> Option<NodeConfig> {
        let runtime = self.runtime();
        let regions = self.region_snapshot();
        let health = self.health_snapshot();
        let mut best: Option<(NodeConfig, f64)> = None;
        for node in &runtime.config.nodes {
            if exclude.contains(&node.name.as_str()) {
                continue;
            }
            let Some(info) = regions.get(&node.name) else {
                continue;
            };
            // 按节点生效的出站地址族选对应那一族的判定。
            let want_v6 =
                runtime.config.effective_egress_family(&node.name) == AddressForm::IPv6;
            if !info.service_available(service, want_v6) {
                continue;
            }
            // 健康节点优先；没有测速记录的排在后面（延迟记为最大值）。
            let latency = health
                .get(&node.name)
                .filter(|entry| entry.ok && entry.fail_streak == 0)
                .map(|entry| entry.latency_ms.unwrap_or(f64::MAX))
                .unwrap_or(f64::MAX);
            if best
                .as_ref()
                .map(|(_, value)| latency < *value)
                .unwrap_or(true)
            {
                best = Some((node.clone(), latency));
            }
        }
        best.map(|(node, _)| node)
    }

    fn best_healthy_node(
        &self,
        nodes: &[NodeConfig],
        exclude: &[&str],
    ) -> Option<(String, f64)> {
        let health = self.health_lock();
        let mut best: Option<(String, f64)> = None;
        for node in nodes {
            if exclude.contains(&node.name.as_str()) {
                continue;
            }
            let entry = health.get(&node.name);
            let Some(entry) = entry else { continue };
            let Some(latency) = entry.latency_ms else { continue };
            if !entry.ok || entry.fail_streak > 0 {
                continue;
            }
            if best.as_ref().map(|(_, value)| latency < *value).unwrap_or(true) {
                best = Some((node.name.clone(), latency));
            }
        }
        best
    }

    /// 为一次新的代理连接挑选节点。
    ///
    /// - 手动模式：只使用 `selected`；`exclude` 非空时直接返回 `None`（不故障切换）。
    /// - 自动模式：优先选延迟最低的健康节点（跳过 `exclude` 中刚失败的节点）；
    ///   没有健康记录时退回 `selected`，再退回第一个节点。
    pub fn pick_node(&self, exclude: &[&str]) -> Option<NodeConfig> {
        let runtime = self.runtime();
        let config = &runtime.config;
        if config.strategy == Strategy::Auto {
            if let Some((name, _)) = self.best_healthy_node(&config.nodes, exclude) {
                if let Some(node) = config.find_node(&name) {
                    return Some(node.clone());
                }
            }
            let fallback = config
                .selected_node()
                .filter(|node| !exclude.contains(&node.name.as_str()))
                .or_else(|| {
                    config
                        .nodes
                        .iter()
                        .find(|node| !exclude.contains(&node.name.as_str()))
                });
            return fallback.cloned();
        }
        if !exclude.is_empty() {
            return None;
        }
        config.selected_node().cloned()
    }

    /// 记录一次后台测速结果（同时写入历史数据库）。
    pub fn record_probe_result(&self, node: &str, target: &str, result: &Result<Duration>) {
        let now_ms = db::now_ms();
        match result {
            Ok(elapsed) => {
                let ms = elapsed.as_secs_f64() * 1000.0;
                {
                    let mut health = self.health_lock();
                    let entry = health.entry(node.to_string()).or_default();
                    entry.latency_ms = Some(ms);
                    entry.ok = true;
                    entry.fail_streak = 0;
                    entry.last_ok_ms = Some(now_ms);
                    entry.last_error = None;
                }
                if let Some(db) = &self.db {
                    if let Err(error) = db.record_latency(now_ms, node, target, Some(ms), None) {
                        br_core::warn!("failed to persist latency sample for {node:?}: {error}");
                    }
                }
            }
            Err(error) => {
                let message = error.to_string();
                {
                    let mut health = self.health_lock();
                    let entry = health.entry(node.to_string()).or_default();
                    entry.ok = false;
                    entry.fail_streak = entry.fail_streak.saturating_add(1);
                    entry.last_error = Some(message.clone());
                }
                if let Some(db) = &self.db {
                    if let Err(error) =
                        db.record_latency(now_ms, node, target, None, Some(&message))
                    {
                        br_core::warn!("failed to persist latency sample for {node:?}: {error}");
                    }
                }
            }
        }
    }

    /// 实际建连失败时更新健康状态。
    pub fn note_connect_failure(&self, node: &str, error: &str) {
        let mut health = self.health_lock();
        let entry = health.entry(node.to_string()).or_default();
        entry.ok = false;
        entry.fail_streak = entry.fail_streak.saturating_add(1);
        entry.last_error = Some(error.to_string());
    }

    /// 实际建连成功时更新健康状态。
    pub fn note_connect_success(&self, node: &str) {
        let mut health = self.health_lock();
        let entry = health.entry(node.to_string()).or_default();
        let now_ms = db::now_ms();
        entry.ok = true;
        entry.fail_streak = 0;
        entry.last_error = None;
        if entry.last_ok_ms.is_none() {
            entry.last_ok_ms = Some(now_ms);
        }
    }

    /// 把后台测速结果写回内存健康表（供测试与状态恢复使用）。
    pub fn set_health(&self, node: &str, entry: NodeHealth) {
        self.health_lock().insert(node.to_string(), entry);
    }

    /// 清理已不存在的节点的健康记录。
    pub fn retain_health_for(&self, nodes: &[NodeConfig]) {
        let mut health = self.health_lock();
        health.retain(|name, _| nodes.iter().any(|node| &node.name == name));
    }

    // ---- 订阅更新 ----

    /// 拉取订阅并替换节点，同时写回配置文件与本地缓存。
    ///
    /// 网络拉取失败时回退到数据库里的最后一次成功缓存，并在返回值里标明 `from_cache`。
    pub async fn update_subscription(&self) -> Result<SubUpdateInfo> {
        self.update_subscription_with_proxy(false).await
    }

    /// 拉取全部订阅并替换节点；`use_proxy = true` 时通过本地 `listen` SOCKS5 代理拉取。
    pub async fn update_subscription_with_proxy(&self, use_proxy: bool) -> Result<SubUpdateInfo> {
        let runtime = self.runtime();
        let urls: Vec<String> = {
            let config = &runtime.config;
            let mut list = config.subscriptions.clone();
            if list.is_empty() {
                if let Some(url) = &config.subscription {
                    list.push(url.clone());
                }
            }
            list
        };
        drop(runtime);
        if urls.is_empty() {
            return Err(Error::config("no subscription URL configured"));
        }
        let mut all_nodes: Vec<br_core::node::NodeConfig> = Vec::new();
        let mut sources: HashMap<String, Vec<String>> = HashMap::new();
        let mut from_cache = false;
        for url in urls {
            let body = match self.fetch_subscription_body(&url, use_proxy).await {
                Ok(body) => body,
                Err(error) => {
                    br_core::warn!("subscription fetch failed for {url}: {error}");
                    match self.cached_subscription_body(&url) {
                        Some(cached) => {
                            from_cache = true;
                            cached
                        }
                        None => continue,
                    }
                }
            };
            let parsed = br_core::config::parse_subscription_detailed(&body)?;
            for item in &parsed.skipped {
                br_core::warn!(
                    "subscription {} skipped {} ({}): {}",
                    url,
                    if item.name.is_empty() { "<unnamed>" } else { item.name.as_str() },
                    item.proxy_type,
                    item.reason
                );
            }
            let mut names = Vec::new();
            for mut node in parsed.nodes {
                // 多来源重名时加序号后缀，保证节点名唯一。
                let base = node.name.clone();
                let mut name = base.clone();
                let mut index = 1usize;
                while all_nodes.iter().any(|item| item.name == name) {
                    name = format!("{base} #{index}");
                    index += 1;
                }
                node.name = name.clone();
                names.push(name);
                all_nodes.push(node);
            }
            br_core::info!("subscription {url} provided {} node(s)", names.len());
            sources.insert(url, names);
        }
        if all_nodes.is_empty() {
            return Err(Error::config("no subscription produced any usable node"));
        }
        let info = self.apply_nodes(all_nodes, sources)?;
        Ok(SubUpdateInfo {
            nodes: info.nodes,
            selected: info.selected,
            generation: info.generation,
            from_cache,
        })
    }

    /// 仅更新单个订阅来源，保留其他来源及手动节点，按来源映射增量替换。
    pub async fn update_single_subscription(&self, target_url: &str) -> Result<SubUpdateInfo> {
        self.update_single_subscription_with_proxy(target_url, false)
            .await
    }

    /// 仅更新单个订阅来源；`use_proxy = true` 时通过本地 `listen` SOCKS5 代理拉取。
    pub async fn update_single_subscription_with_proxy(
        &self,
        target_url: &str,
        use_proxy: bool,
    ) -> Result<SubUpdateInfo> {
        let target_url = target_url.trim().to_string();
        if target_url.is_empty() {
            return Err(Error::config("subscription url must not be empty"));
        }
        let (existing_nodes, mut sources, known) = {
            let runtime = self.runtime();
            let known = runtime.config.subscriptions.iter().any(|u| u == &target_url)
                || runtime.config.subscription.as_deref() == Some(target_url.as_str());
            (
                runtime.config.nodes.clone(),
                self.subscription_sources_snapshot()
                    .into_iter()
                    .collect::<HashMap<String, Vec<String>>>(),
                known,
            )
        };
        if !known {
            return Err(Error::not_found(format!(
                "subscription {target_url:?} is not configured"
            )));
        }
        let mut from_cache = false;
        let body = match self.fetch_subscription_body(&target_url, use_proxy).await {
            Ok(body) => body,
            Err(error) => {
                br_core::warn!("subscription fetch failed for {target_url}: {error}");
                match self.cached_subscription_body(&target_url) {
                    Some(cached) => {
                        from_cache = true;
                        cached
                    }
                    None => return Err(error),
                }
            }
        };
        let parsed = br_core::config::parse_subscription_detailed(&body)?;
        for item in &parsed.skipped {
            br_core::warn!(
                "subscription {} skipped {} ({}): {}",
                target_url,
                if item.name.is_empty() { "<unnamed>" } else { item.name.as_str() },
                item.proxy_type,
                item.reason
            );
        }
        let old_names: std::collections::HashSet<String> = sources
            .remove(&target_url)
            .unwrap_or_default()
            .into_iter()
            .collect();
        let mut merged: Vec<br_core::node::NodeConfig> = existing_nodes
            .into_iter()
            .filter(|node| !old_names.contains(&node.name))
            .collect();
        let mut new_names = Vec::new();
        for mut node in parsed.nodes {
            let base = node.name.clone();
            let mut name = base.clone();
            let mut index = 1usize;
            while merged.iter().any(|item| item.name == name) {
                name = format!("{base} #{index}");
                index += 1;
            }
            node.name = name.clone();
            new_names.push(name);
            merged.push(node);
        }
        if merged.is_empty() {
            return Err(Error::config("no subscription produced any usable node"));
        }
        sources.insert(target_url, new_names);
        let info = self.apply_nodes(merged, sources)?;
        Ok(SubUpdateInfo {
            nodes: info.nodes,
            selected: info.selected,
            generation: info.generation,
            from_cache,
        })
    }

    /// 拉取订阅内容（成功时写入本地缓存）；`use_proxy = true` 时经由本地 `listen` 代理请求。
    async fn fetch_subscription_body(&self, url: &str, use_proxy: bool) -> Result<String> {
        let response = if use_proxy {
            let proxy_addr = crate::local_proxy_addr(&self.runtime().config.listen);
            http_client::get_via_socks5(url, &proxy_addr, Duration::from_secs(30)).await?
        } else {
            http_client::get(url, Duration::from_secs(30)).await?
        };
        if response.status != 200 {
            return Err(Error::protocol(format!(
                "subscription fetch returned HTTP {}",
                response.status
            )));
        }
        let text = String::from_utf8(response.body)
            .map_err(|_| Error::protocol("subscription body is not valid UTF-8"))?;
        if let Some(db) = &self.db {
            if let Err(error) = db.save_subscription(url, &text, db::now_ms()) {
                br_core::warn!("failed to cache subscription: {error}");
            }
        }
        Ok(text)
    }

    /// 读取订阅缓存副本。
    fn cached_subscription_body(&self, url: &str) -> Option<String> {
        let db = self.db.as_ref()?;
        let cache = db.load_subscription(url).ok()??;
        br_core::warn!(
            "using cached subscription copy for {url} (updated {})",
            br_core::log::format_time(cache.updated_ts as u64)
        );
        Some(cache.body)
    }

    /// 用合并后的节点列表替换配置（并记录来源映射）。
    pub fn apply_nodes(
        &self,
        nodes: Vec<br_core::node::NodeConfig>,
        sources: HashMap<String, Vec<String>>,
    ) -> Result<ReloadInfo> {
        let mut guard = match self.runtime.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut config = guard.config.clone();
        if let Some(selected) = &config.selected {
            if !nodes.iter().any(|node| &node.name == selected) {
                config.selected = None;
            }
        }
        let count = nodes.len();
        config.nodes = nodes;
        // 订阅刷新不冲掉手动节点。
        config.append_manual_nodes();
        // 指向已消失节点的出站族覆盖项不再有意义，清掉避免写回配置文件。
        config.prune_node_egress();
        config.validate()?;
        self.save_config(&config)?;
        let generation = self.next_generation();
        let router = Router::new(config.effective_rules(), config.effective_default_action());
        let info = ReloadInfo {
            generation,
            nodes: count,
            rules: config.rules.len(),
            selected: config.selected.clone(),
        };
        *guard = Arc::new(Runtime {
            config,
            router,
            generation,
        });
        drop(guard);
        self.record_subscription_sources(sources);
        Ok(info)
    }

    /// 用订阅正文替换节点列表并写回配置文件。
    pub fn apply_subscription_body(&self, body: &str) -> Result<ReloadInfo> {
        let mut guard = match self.runtime.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut config = guard.config.clone();
        let (nodes, skipped) = config.replace_nodes_from_subscription_detailed(body)?;
        for item in &skipped {
            br_core::warn!(
                "subscription skipped {} ({}): {}",
                if item.name.is_empty() { "<unnamed>" } else { item.name.as_str() },
                item.proxy_type,
                item.reason
            );
        }
        config.validate()?;
        self.save_config(&config)?;
        let generation = self.next_generation();
        let router = Router::new(config.effective_rules(), config.effective_default_action());
        let info = ReloadInfo {
            generation,
            nodes,
            rules: config.rules.len(),
            selected: config.selected.clone(),
        };
        *guard = Arc::new(Runtime {
            config,
            router,
            generation,
        });
        Ok(info)
    }

    // ---- 退出 ----

    pub fn request_shutdown(&self) {
        if !self.shutdown_requested.swap(true, Ordering::SeqCst) {
            self.shutdown_notify.notify_one();
        }
    }

    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::SeqCst)
    }

    /// 等待退出信号（`POST /shutdown`）。
    pub async fn wait_for_shutdown(&self) {
        loop {
            if self.is_shutdown_requested() {
                return;
            }
            self.shutdown_notify.notified().await;
        }
    }
}

/// 从配置文件首部的 `# profile: <name>` 注释恢复当前 profile 名。
///
/// 文件不存在或没有该注释时返回空字符串（表示默认配置）。
fn read_profile_marker(config_path: &Path) -> String {
    let Ok(text) = std::fs::read_to_string(config_path) else {
        return String::new();
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('#') {
            continue;
        }
        if let Some(name) = trimmed.strip_prefix("# profile:") {
            return name.trim().to_string();
        }
    }
    String::new()
}

fn open_database(config: &Config, config_path: &Path) -> Option<Arc<Db>> {
    let path = config.resolve_db_path(config_path)?;
    match Db::open(&path) {
        Ok(db) => {
            br_core::info!("history database: {}", path.display());
            Some(db)
        }
        Err(error) => {
            br_core::error!(
                "failed to open history database {}, continuing without persistence: {error}",
                path.display()
            );
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
}

impl FileStamp {
    fn read(path: &Path) -> Self {
        match fs::metadata(path) {
            Ok(meta) => Self {
                modified: meta.modified().ok(),
                len: meta.len(),
            },
            Err(_) => Self {
                modified: None,
                len: 0,
            },
        }
    }
}

/// 每秒检查一次配置文件指纹；发现变化就热重载。
///
/// 重载失败时只记录日志并保留旧配置，等下一次文件变化再尝试。
pub async fn watch_config(state: Arc<AppState>) {
    let mut last = state.file_stamp();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let current = state.file_stamp();
        if current == last {
            continue;
        }
        last = current;
        match state.reload() {
            Ok(info) => {
                let runtime = state.runtime();
                state.retain_health_for(&runtime.config.nodes);
                br_core::info!(
                    "config reloaded (generation {}, {} nodes, {} rules, selected {})",
                    info.generation,
                    info.nodes,
                    info.rules,
                    info.selected.as_deref().unwrap_or("(none)")
                );
            }
            Err(error) => br_core::error!(
                "config reload failed, keeping previous config: {error}"
            ),
        }
    }
}

/// 按配置载入外部中国地址段表（`geoip_file`）；失败时保留内置表并记告警。
/// 套用独立例外文件里的名单。
///
/// 文件存在 → 以文件为准；文件不存在 → 保留配置里的 `bypass` 行（旧行为）。
fn apply_bypass_file(config: &mut Config, config_path: &std::path::Path) {
    let path = crate::bypassfile::path_for(config_path);
    if let Some(entries) = crate::bypassfile::load(&path) {
        if entries != config.bypass {
            br_core::info!(
                "bypass list loaded from {} ({} entries)",
                path.display(),
                entries.len()
            );
        }
        config.bypass = entries;
    }
}

fn apply_geoip_file(config: &Config) {
    let Some(raw) = &config.geoip_file else {
        br_core::geoip::use_embedded();
        return;
    };
    let path = PathBuf::from(raw);
    match br_core::geoip::load_external(&path) {
        Ok(count) => br_core::info!("geoip table loaded from {} ({count} ranges)", path.display()),
        Err(error) => {
            br_core::warn!(
                "failed to load geoip table {}: {error}; keeping the built-in table",
                path.display()
            );
            br_core::geoip::use_embedded();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use br_core::router::Action;

    fn temp_path(name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("br-state-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join(format!("{name}-{unique}.conf"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("db"));
        let _ = fs::remove_file(path.with_extension("db-wal"));
        let _ = fs::remove_file(path.with_extension("db-shm"));
        path
    }

    fn state_with_nodes(names: &[&str], strategy: Strategy) -> Arc<AppState> {
        let path = temp_path("state");
        let mut config = Config {
            strategy,
            rules: Vec::new(),
            default_action: Action::Direct,
            ..Config::default()
        };
        for (index, name) in names.iter().enumerate() {
            let node = NodeConfig::parse_uri(&format!(
                "vless://01020304-0506-0708-090a-0b0c0d0e0f10@127.0.0.1:{}?security=none#{}",
                20000 + index,
                name
            ))
            .unwrap();
            config.nodes.push(node);
        }
        config.selected = names.first().map(|name| name.to_string());
        config.save(&path).unwrap();
        AppState::new(path).unwrap()
    }

    #[test]
    fn manual_mode_picks_selected_and_never_fails_over() {
        let state = state_with_nodes(&["a", "b"], Strategy::Manual);
        assert_eq!(state.pick_node(&[]).unwrap().name, "a");
        assert!(state.pick_node(&["a"]).is_none());
        state.set_health(
            "b",
            NodeHealth {
                latency_ms: Some(1.0),
                ok: true,
                ..NodeHealth::default()
            },
        );
        assert_eq!(state.pick_node(&[]).unwrap().name, "a");
    }

    #[test]
    fn auto_mode_prefers_lowest_latency_healthy_node_and_skips_failed() {
        let state = state_with_nodes(&["a", "b", "c"], Strategy::Auto);
        // 没有健康记录时退回 selected
        assert_eq!(state.pick_node(&[]).unwrap().name, "a");
        state.set_health(
            "a",
            NodeHealth {
                latency_ms: Some(80.0),
                ok: true,
                ..NodeHealth::default()
            },
        );
        state.set_health(
            "b",
            NodeHealth {
                latency_ms: Some(20.0),
                ok: true,
                ..NodeHealth::default()
            },
        );
        state.set_health(
            "c",
            NodeHealth {
                latency_ms: Some(5.0),
                ok: false,
                fail_streak: 2,
                ..NodeHealth::default()
            },
        );
        let runtime = state.runtime();
        assert_eq!(state.effective_selected_name(&runtime).as_deref(), Some("b"));
        assert_eq!(state.pick_node(&[]).unwrap().name, "b");
        assert_eq!(state.pick_node(&["b"]).unwrap().name, "a");
        // b 与 a 都被排除后只剩（当前不健康的）c，仍作为最后兜底
        assert_eq!(state.pick_node(&["b", "a"]).unwrap().name, "c");
        assert!(state.pick_node(&["b", "a", "c"]).is_none());

        state.note_connect_failure("b", "timeout");
        assert_eq!(state.pick_node(&[]).unwrap().name, "a");
        state.note_connect_success("b");
        assert_eq!(state.pick_node(&[]).unwrap().name, "b");
    }

    /// 规则第四段的节点选择器：`node:<节点名>` 固定节点，`node:auto` 按服务可用性 + 延迟挑。
    #[test]
    fn rule_node_selector_picks_fixed_and_auto_service_node() {
        use br_core::router::{AiService, NodeSelector};
        let state = state_with_nodes(&["a", "b"], Strategy::Manual);
        // 手工健康状态 + 地区可用性：a 对 Claude 可用（延迟 80ms），b 可用但更快（20ms）。
        state.set_health(
            "a",
            NodeHealth { latency_ms: Some(80.0), ok: true, ..NodeHealth::default() },
        );
        state.set_health(
            "b",
            NodeHealth { latency_ms: Some(20.0), ok: true, ..NodeHealth::default() },
        );
        state.record_region_result(
            "a",
            &crate::region::RegionInfo { claude: true, ..Default::default() },
        );
        state.record_region_result(
            "b",
            &crate::region::RegionInfo { claude: true, ..Default::default() },
        );

        // 固定节点：与全局选路无关，直接返回指定节点。
        let fixed = NodeSelector::Fixed("b".to_string());
        assert_eq!(
            state.pick_node_for_rule(Some(&fixed), None, &[]).unwrap().name,
            "b"
        );
        // 固定节点被 exclude（刚失败过）时返回 None，不换别的节点。
        assert!(state.pick_node_for_rule(Some(&fixed), None, &["b"]).is_none());
        // 固定节点不存在：退回全局选节点（当前选中 a）。
        let missing = NodeSelector::Fixed("不存在".to_string());
        assert_eq!(
            state.pick_node_for_rule(Some(&missing), None, &[]).unwrap().name,
            "a"
        );

        // Auto + AI 服务：在「可用」的节点里挑延迟最低的（b，20ms < a 80ms）。
        assert_eq!(
            state
                .pick_node_for_rule(Some(&NodeSelector::Auto), Some(AiService::Claude), &[])
                .unwrap()
                .name,
            "b"
        );
        // Auto + 对该服务不可用：退回全局选节点（当前选中 a）。
        state.record_region_result(
            "a",
            &crate::region::RegionInfo {
                gemini: false,
                ..Default::default()
            },
        );
        state.record_region_result(
            "b",
            &crate::region::RegionInfo {
                gemini: false,
                ..Default::default()
            },
        );
        assert_eq!(
            state
                .pick_node_for_rule(Some(&NodeSelector::Auto), Some(AiService::Gemini), &[])
                .unwrap()
                .name,
            "a"
        );
        // Auto + 非 AI 域名：等价于全局选节点。
        assert_eq!(
            state
                .pick_node_for_rule(Some(&NodeSelector::Auto), None, &[])
                .unwrap()
                .name,
            "a"
        );
        // 没有选择器：等价于全局选节点。
        assert_eq!(
            state.pick_node_for_rule(None, None, &[]).unwrap().name,
            "a"
        );
    }

    #[test]
    fn probe_results_update_health_and_database() {
        let state = state_with_nodes(&["a"], Strategy::Manual);
        assert!(state.db.is_some());
        state.record_probe_result("a", "example.com:80", &Ok(Duration::from_millis(35)));
        let health = state.node_health("a");
        assert!(health.ok);
        assert_eq!(health.fail_streak, 0);
        assert!((health.latency_ms.unwrap() - 35.0).abs() < 0.01);

        state.record_probe_result(
            "a",
            "example.com:80",
            &Err(Error::timeout()),
        );
        let health = state.node_health("a");
        assert!(!health.ok);
        assert_eq!(health.fail_streak, 1);
        let db = state.db.as_ref().unwrap();
        let rows = db.query_latency(Some("a"), 0, 10).unwrap();
        // 采样表只保留最近一轮：节点 a 只剩最新一次测速结果（失败那条）。
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].ok);
    }

    #[test]
    fn applying_subscription_body_replaces_nodes_and_preserves_selection() {
        let state = state_with_nodes(&["a"], Strategy::Manual);
        let body = "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=tls#a\nvless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=tls#b\n";
        let info = state.apply_subscription_body(body).unwrap();
        assert_eq!(info.nodes, 2);
        assert_eq!(info.selected.as_deref(), Some("a"));
        let runtime = state.runtime();
        assert_eq!(runtime.config.nodes.len(), 2);
        let reloaded = Config::load(&state.config_path).unwrap();
        assert_eq!(reloaded.nodes.len(), 2);

        let info = state
            .apply_subscription_body(
                "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=tls#c\n",
            )
            .unwrap();
        assert_eq!(info.selected, None);
        assert!(state.apply_subscription_body("not a subscription").is_err());
    }

    #[test]
    fn shutdown_notification_is_observable() {
        let state = state_with_nodes(&["a"], Strategy::Manual);
        assert!(!state.is_shutdown_requested());
        let clone = state.clone();
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(clone.wait_for_shutdown());
        });
        std::thread::sleep(Duration::from_millis(50));
        state.request_shutdown();
        handle.join().unwrap();
        assert!(state.is_shutdown_requested());
        // 退出信号发出后再等待应立即返回
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(state.wait_for_shutdown());
    }

    /// 地区评估结果：记录写入时刻、整轮落库、重启后一小时内恢复。
    #[test]
    fn region_results_persist_and_restore_within_one_hour() {
        let path = temp_path("region-persist");
        let mut config = Config {
            default_action: Action::Direct,
            ..Config::default()
        };
        config.db_enabled = true;
        config.save(&path).unwrap();
        let state = AppState::new(path.clone()).unwrap();
        assert!(state.db.is_some(), "database must be open for this test");
        state.record_region_result(
            "a",
            &crate::region::RegionInfo {
                region: Some("SG".to_string()),
                gemini: true,
                claude: true,
                ..Default::default()
            },
        );
        let now = db::now_secs() as u64;
        state.mark_region_results(now);
        assert_eq!(state.region_updated_at(), now);

        // 重新打开（模拟重启）：一小时内 → 直接恢复，不需要重新评估。
        let reopened = AppState::new(path.clone()).unwrap();
        assert_eq!(reopened.region_updated_at(), now);
        let restored = reopened.region_snapshot();
        assert_eq!(restored.get("a").map(|info| info.region.clone()), Some(Some("SG".to_string())));
        assert!(restored.get("a").unwrap().gemini);

        // 过期（超过一小时）：不恢复。
        reopened.mark_region_results(now.saturating_sub(REGION_RESULTS_TTL_SECS + 5));
        let expired = AppState::new(path).unwrap();
        assert!(expired.region_snapshot().is_empty());
        assert_eq!(expired.region_updated_at(), 0);
    }
}
