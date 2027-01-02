//! daemon 控制接口客户端与 UI 快照结构。
//!
//! 地址来自 `BOOMRouter.conf` 的 `api` 指令（与 WPF 客户端一致，绝不硬编码端口）；
//! HTTP 用 br-core 的零依赖客户端（支持明文与自研 TLS，回环地址走明文）。

use std::time::Duration;

use br_core::http_client::{self, RequestOptions};

/// 常规请求超时。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// 全量测速超时（probe 全并行，耗时约等于 probe_timeout，放宽到 90s）。
const PROBE_TIMEOUT: Duration = Duration::from_secs(90);

/// daemon 运行状态快照。
#[derive(Debug, Clone, Default)]
pub struct StatusSnapshot {
    pub listen: String,
    pub selected: Option<String>,
    pub effective: Option<String>,
    pub strategy: String,
    pub nodes: u32,
    pub uptime_secs: u64,
}

/// 单个节点快照。
#[derive(Debug, Clone)]
pub struct NodeSnapshot {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub protocol: String,
    pub transport: String,
    pub security: String,
    pub flow: Option<String>,
    /// 所属订阅来源（URL）。
    pub source: Option<String>,
    pub latency_ms: Option<f64>,
    pub ok: bool,
    pub fail_streak: u32,
    pub effective: bool,
}

/// 节点列表快照。
#[derive(Debug, Clone, Default)]
pub struct NodesSnapshot {
    pub nodes: Vec<NodeSnapshot>,
}

impl NodesSnapshot {
    /// 解析 `/nodes` JSON 响应。
    pub fn parse(value: &crate::json::Json) -> Result<Self, String> {
        let mut snapshot = NodesSnapshot::default();
        if let Some(crate::json::Json::Arr(items)) = value.get("nodes") {
            for item in items {
                snapshot.nodes.push(NodeSnapshot {
                    name: item.str_field("name").unwrap_or("?").to_string(),
                    server: item.str_field("server").unwrap_or("?").to_string(),
                    port: item.num_field("port").unwrap_or(0.0) as u16,
                    protocol: item.str_field("protocol").unwrap_or("?").to_string(),
                    transport: item.str_field("transport").unwrap_or("-").to_string(),
                    security: item.str_field("security").unwrap_or("-").to_string(),
                    flow: item.str_field("flow").map(str::to_string),
                    source: item.str_field("source").map(str::to_string),
                    latency_ms: item.num_field("latency_ms"),
                    ok: item.bool_field("ok").unwrap_or(false),
                    fail_streak: item.num_field("fail_streak").unwrap_or(0.0) as u32,
                    effective: item.bool_field("effective").unwrap_or(false),
                });
            }
        }
        Ok(snapshot)
    }
}

/// 流量统计快照。
#[derive(Debug, Clone, Copy, Default)]
pub struct StatsSnapshot {
    pub up: u64,
    pub down: u64,
    pub up_rate: u64,
    pub down_rate: u64,
    pub conns_total: u64,
    pub conns_active: u64,
}

/// 系统代理快照（mode: off / global / pac / geo）。
#[derive(Debug, Clone, Default)]
pub struct SysProxySnapshot {
    pub mode: String,
    pub pac_url: Option<String>,
}

/// 监听信息快照（`GET /listen`）：入站监听地址与局域网共享状态。
#[derive(Debug, Clone, Default)]
pub struct ListenSnapshot {
    /// 当前监听地址（如 `127.0.0.1:10808`）。
    pub listen: String,
    /// 监听主机部分。
    #[allow(dead_code)]
    pub host: String,
    /// 监听端口。
    pub port: u16,
    /// 是否对局域网开放（监听地址不是回环）。
    pub lan_open: bool,
    /// Windows 防火墙里是否已有放行规则。
    pub firewall: bool,
    /// 本机局域网 IPv4 地址列表。
    pub addresses: Vec<String>,
}

impl ListenSnapshot {
    /// 解析 `/listen` 响应。
    pub fn parse(value: &crate::json::Json) -> Result<Self, String> {
        let mut snapshot = ListenSnapshot {
            listen: value.str_field("listen").unwrap_or("").to_string(),
            host: value.str_field("host").unwrap_or("").to_string(),
            port: value.num_field("port").unwrap_or(0.0) as u16,
            lan_open: value.bool_field("lan_open").unwrap_or(false),
            firewall: value.bool_field("firewall").unwrap_or(false),
            addresses: Vec::new(),
        };
        if let Some(crate::json::Json::Arr(items)) = value.get("addresses") {
            for item in items {
                if let crate::json::Json::Str(address) = item {
                    snapshot.addresses.push(address.clone());
                }
            }
        }
        Ok(snapshot)
    }
}

/// 单个节点某一地址族出口的判定结果（`GET /probe/region` 的 `v6` 字段）。
#[derive(Debug, Clone, Default)]
pub struct RegionFamily {
    pub region: Option<String>,
    pub gemini: bool,
    pub antigravity: bool,
    pub chatgpt: bool,
    pub claude: bool,
    pub grok: bool,
    pub detail: String,
}

/// 单个节点的地区判定结果（`GET /probe/region`）。
#[derive(Debug, Clone, Default)]
pub struct RegionNode {
    /// 出口国家码（2 位 ISO-3166，如 `SG`）；**以下字段是 IPv4 出口**的结论。
    pub region: Option<String>,
    /// 是否可用于 Gemini（网页版）。
    pub gemini: bool,
    /// 是否可用于 Google Antigravity。
    pub antigravity: bool,
    /// 是否可用于 ChatGPT / OpenAI。
    pub chatgpt: bool,
    /// 是否可用于 Claude / Anthropic。
    pub claude: bool,
    /// 是否可用于 Grok / xAI。
    pub grok: bool,
    /// 两者皆可用（兼容旧字段；UI 已改用 gemini / antigravity 两字段）。
    #[allow(dead_code)]
    pub available: bool,
    /// 中文说明。
    pub detail: String,
    /// IPv6 出口的判定结果；节点没有 IPv6 出口时为 `None`。
    pub v6: Option<RegionFamily>,
    /// IPv4 与 IPv6 两族结论是否不同。
    pub family_diff: bool,
}

/// 单个云端贡献者节点快照。
#[derive(Debug, Clone)]
pub struct ContributorNode {
    pub agent_id: String,
    pub name: String,
    pub platform: String,
    pub tunnel_connected: bool,
    pub active_conns: u32,
}

/// 单个活跃连接快照（`GET /connections`）。
#[derive(Debug, Clone)]
pub struct ConnectionSnapshot {
    pub id: u64,
    pub target: String,
    pub action: String,
    pub route: String,
    pub process: Option<String>,
    #[allow(dead_code)]
    pub duration_ms: u64,
    pub up: u64,
    pub down: u64,
}

/// 单条日志快照（`GET /logs`）。
#[derive(Debug, Clone)]
pub struct LogEntrySnapshot {
    #[allow(dead_code)]
    pub seq: u64,
    /// UTC 时间串（兼容旧接口；界面用 `time_local`）。
    #[allow(dead_code)]
    pub time: String,
    /// 本地时区时间串（接口新字段；缺失时回落到 `time`）。
    pub time_local: String,
    pub level: String,
    pub target: String,
    pub message: String,
}

/// 地区判定快照（`GET /probe/region`）。
#[derive(Debug, Clone, Default)]
pub struct RegionSnapshot {
    pub nodes: Vec<(String, RegionNode)>,
}

impl RegionSnapshot {
    /// 解析 `/probe/region` 响应。
    pub fn parse(value: &crate::json::Json) -> Result<Self, String> {
        let mut snapshot = RegionSnapshot::default();
        if let Some(crate::json::Json::Arr(items)) = value.get("nodes") {
            for item in items {
                let node = item.str_field("node").unwrap_or("").to_string();
                if node.is_empty() {
                    continue;
                }
                let available = item.bool_field("available").unwrap_or(false);
                // IPv6 出口：节点没有 IPv6 出口时 daemon 给的是 null。
                let v6 = item.get("v6").filter(|value| !matches!(value, crate::json::Json::Null)).map(|v6| {
                    RegionFamily {
                        region: v6.str_field("region").map(str::to_string),
                        gemini: v6.bool_field("gemini").unwrap_or(false),
                        antigravity: v6.bool_field("antigravity").unwrap_or(false),
                        chatgpt: v6.bool_field("chatgpt").unwrap_or(false),
                        claude: v6.bool_field("claude").unwrap_or(false),
                        grok: v6.bool_field("grok").unwrap_or(false),
                        detail: v6.str_field("detail").unwrap_or("").to_string(),
                    }
                });
                snapshot.nodes.push((
                    node,
                    RegionNode {
                        region: item.str_field("region").map(str::to_string),
                        // 兼容旧 daemon 响应：无新字段时回退到聚合结果。
                        gemini: item.bool_field("gemini").unwrap_or(available),
                        antigravity: item.bool_field("antigravity").unwrap_or(available),
                        chatgpt: item.bool_field("chatgpt").unwrap_or(false),
                        claude: item.bool_field("claude").unwrap_or(false),
                        grok: item.bool_field("grok").unwrap_or(false),
                        available,
                        detail: item.str_field("detail").unwrap_or("").to_string(),
                        v6,
                        family_diff: item.bool_field("family_diff").unwrap_or(false),
                    },
                ));
            }
        }
        Ok(snapshot)
    }

    /// 取某个节点的地区判定结果。
    pub fn node_result(&self, node_name: &str) -> Option<&RegionNode> {
        self.nodes
            .iter()
            .find(|(name, _)| name == node_name)
            .map(|(_, info)| info)
    }
}

/// 可编辑配置快照（`GET /config`）。
#[derive(Debug, Clone, Default)]
pub struct ConfigSnapshot {
    pub listen: String,
    pub api: String,
    pub tun: bool,
    pub probe_target: String,
    pub probe_interval: u64,
    pub probe_timeout: u64,
    #[allow(dead_code)]
    pub strategy: String,
    #[allow(dead_code)]
    pub subscription: Option<String>,
    pub selected: Option<String>,
    /// 按进程分流的规则（进程名 → 动作）。
    pub process_rules: Vec<(String, String)>,
    /// 已保存的配置档案名。
    pub profiles: Vec<String>,
    /// 当前生效配置来自哪个档案（空字符串表示默认配置）。
    pub current_profile: String,
    /// TUN 绕过网段（CIDR）：这些目标的流量直接走物理网卡，不进 TUN 设备。
    pub tun_bypass: Vec<String>,
}

impl ConfigSnapshot {
    /// 解析 `/config` JSON 响应。
    pub fn parse(value: &crate::json::Json) -> Result<Self, String> {
        let mut snapshot = ConfigSnapshot {
            listen: value.str_field("listen").unwrap_or("").to_string(),
            api: value.str_field("api").unwrap_or("").to_string(),
            tun: value.bool_field("tun").unwrap_or(false),
            probe_target: value.str_field("probe_target").unwrap_or("").to_string(),
            probe_interval: value.num_field("probe_interval").unwrap_or(0.0) as u64,
            probe_timeout: value.num_field("probe_timeout").unwrap_or(0.0) as u64,
            strategy: value.str_field("strategy").unwrap_or("manual").to_string(),
            subscription: value.str_field("subscription").map(str::to_string),
            selected: value.str_field("selected").map(str::to_string),
            current_profile: value.str_field("current_profile").unwrap_or("").to_string(),
            ..ConfigSnapshot::default()
        };
        if let Some(crate::json::Json::Arr(items)) = value.get("tun_bypass") {
            for item in items {
                let entry = item.as_str().unwrap_or("").trim().to_string();
                if !entry.is_empty() {
                    snapshot.tun_bypass.push(entry);
                }
            }
        }
        if let Some(crate::json::Json::Arr(items)) = value.get("process_rules") {
            for item in items {
                let process = item.str_field("process").unwrap_or("").to_string();
                let action = item.str_field("action").unwrap_or("proxy").to_string();
                if !process.is_empty() {
                    snapshot.process_rules.push((process, action));
                }
            }
        }
        if let Some(crate::json::Json::Arr(items)) = value.get("profiles") {
            for item in items {
                if let Some(name) = item.as_str() {
                    snapshot.profiles.push(name.to_string());
                }
            }
        }
        Ok(snapshot)
    }
}

/// 配置档案列表快照（`GET /profiles`）。
#[derive(Debug, Clone, Default)]
pub struct ProfilesSnapshot {
    pub current: String,
    pub profiles: Vec<String>,
}

impl ProfilesSnapshot {
    /// 解析 `/profiles` JSON 响应。
    pub fn parse(value: &crate::json::Json) -> Result<Self, String> {
        let mut snapshot = ProfilesSnapshot {
            current: value.str_field("current").unwrap_or("").to_string(),
            ..ProfilesSnapshot::default()
        };
        if let Some(crate::json::Json::Arr(items)) = value.get("profiles") {
            for item in items {
                if let Some(name) = item.as_str() {
                    snapshot.profiles.push(name.to_string());
                }
            }
        }
        Ok(snapshot)
    }
}

/// 订阅来源列表（`GET /subscriptions`）。
#[derive(Debug, Clone, Default)]
pub struct SubscriptionsSnapshot {
    /// 订阅 URL 与其提供的节点数。
    pub subscriptions: Vec<(String, u32)>,
}

impl SubscriptionsSnapshot {
    /// 解析 `/subscriptions` 响应。
    pub fn parse(value: &crate::json::Json) -> Result<Self, String> {
        let mut snapshot = SubscriptionsSnapshot::default();
        if let Some(crate::json::Json::Arr(items)) = value.get("subscriptions") {
            for item in items {
                let url = item.str_field("url").unwrap_or("").to_string();
                if url.is_empty() {
                    continue;
                }
                let count = item.num_field("nodes").unwrap_or(0.0) as u32;
                snapshot.subscriptions.push((url, count));
            }
        }
        Ok(snapshot)
    }
}

/// 节点池快照（`GET /pool`）。
#[derive(Debug, Clone, Default)]
pub struct PoolSnapshot {
    /// 总开关（以 daemon 配置为准）。
    pub enabled: bool,
    /// 配置的节点池控制面地址（供表单回填）。
    pub pool_url: Option<String>,
    /// 配置的展示名（供表单回填）。
    pub pool_name: Option<String>,
    /// agent 状态：disabled / idle / active / fatal。
    pub state: String,
    /// WiFi 状态：connected / disconnected / unknown。
    pub wifi: String,
    pub agent_id: String,
    /// 云端中继分配的隧道地址（已注册时非空）。
    pub relay_url: Option<String>,
    /// 是否正在等待存量会话排空。
    pub draining: bool,
    pub heartbeat_interval_secs: u64,
    pub expires_at: i64,
    pub registrations: u64,
    pub last_error: Option<String>,
    /// 最近一次错误的类别（`unauthorized` / `forbidden` / `network` 等；无错误为空）。
    pub last_error_kind: Option<String>,
    pub max_bandwidth_kbps: u32,
    pub max_conns: u32,
    pub daily_quota_mb: u32,
    pub blocked_ports: Vec<u16>,
}

impl PoolSnapshot {
    /// 解析 `GET /pool` 的 JSON 响应。
    pub fn parse(value: &crate::json::Json) -> Result<Self, String> {
        let mut blocked_ports = Vec::new();
        if let Some(crate::json::Json::Arr(items)) = value.get("blocked_ports") {
            for item in items {
                if let crate::json::Json::Num(port) = item {
                    blocked_ports.push(*port as u16);
                }
            }
        }
        Ok(Self {
            enabled: value.bool_field("enabled").unwrap_or(false),
            pool_url: value.str_field("pool_url").map(str::to_string),
            pool_name: value.str_field("pool_name").map(str::to_string),
            state: value.str_field("state").unwrap_or("unknown").to_string(),
            wifi: value.str_field("wifi").unwrap_or("unknown").to_string(),
            agent_id: value.str_field("agent_id").unwrap_or("").to_string(),
            relay_url: value.str_field("relay_url").map(str::to_string),
            draining: value.bool_field("draining").unwrap_or(false),
            heartbeat_interval_secs: value
                .num_field("heartbeat_interval_secs")
                .unwrap_or(0.0) as u64,
            expires_at: value.num_field("expires_at").unwrap_or(0.0) as i64,
            registrations: value.num_field("registrations").unwrap_or(0.0) as u64,
            last_error: value.str_field("last_error").map(str::to_string),
            last_error_kind: value.str_field("last_error_kind").map(str::to_string),
            max_bandwidth_kbps: value.num_field("max_bandwidth_kbps").unwrap_or(0.0) as u32,
            max_conns: value.num_field("max_conns").unwrap_or(0.0) as u32,
            daily_quota_mb: value.num_field("daily_quota_mb").unwrap_or(0.0) as u32,
            blocked_ports,
        })
    }

    /// 状态的人类可读描述。
    pub fn state_label(&self) -> &str {
        match self.state.as_str() {
            "disabled" => "已停用",
            "idle" => "已就绪（等待 WiFi 连接）",
            "active" => "共享中",
            "fatal" => match self.last_error_kind.as_deref() {
                Some("unauthorized") => "已停止：设备令牌无效",
                Some("forbidden") => "已停止：设备被平台拒绝",
                _ => "已停止（致命错误）",
            },
            other => other,
        }
    }

    /// 致命状态下的行动指引（指明用户该去平台做什么）；正常或非致命状态为 `None`。
    pub fn action_hint(&self) -> Option<&'static str> {
        if self.state != "fatal" {
            return None;
        }
        match self.last_error_kind.as_deref() {
            Some("unauthorized") => Some(
                "设备令牌无效或已在平台轮换：请打开节点池控制台，在「我的设备」中复制最新令牌并更新到下方表单",
            ),
            Some("forbidden") => Some(
                "设备被平台拒绝接入：请查看控制台站内通知确认原因——待审批请等待审核，已过期需重新申请或联系管理员延期",
            ),
            _ => Some("请检查节点池地址与设备令牌是否正确，或联系平台管理员"),
        }
    }
}

/// 程序代理启动器预设视图。
#[derive(Debug, Clone, Default)]
pub struct LauncherPresetView {
    pub name: String,
    pub program: String,
    pub args: String,
}

/// 运行中的被启动进程视图。
#[derive(Debug, Clone, Default)]
pub struct LauncherProcessView {
    pub pid: u32,
    /// 来源预设名（自定义启动时为空；展示用，UI 暂未消费）。
    #[allow(dead_code)]
    pub preset: String,
    pub program: String,
    pub args: String,
}

/// 程序代理启动器快照（`GET /launcher`）。
#[derive(Debug, Clone, Default)]
pub struct LauncherSnapshot {
    pub presets: Vec<LauncherPresetView>,
    pub running: Vec<LauncherProcessView>,
}

impl LauncherSnapshot {
    /// 解析 `/launcher` JSON 响应。
    pub fn parse(value: &crate::json::Json) -> Result<Self, String> {
        let mut snapshot = LauncherSnapshot::default();
        if let Some(crate::json::Json::Arr(items)) = value.get("presets") {
            for item in items {
                snapshot.presets.push(LauncherPresetView {
                    name: item.str_field("name").unwrap_or("").to_string(),
                    program: item.str_field("program").unwrap_or("").to_string(),
                    args: item.str_field("args").unwrap_or("").to_string(),
                });
            }
        }
        if let Some(crate::json::Json::Arr(items)) = value.get("running") {
            for item in items {
                snapshot.running.push(LauncherProcessView {
                    pid: item.num_field("pid").unwrap_or(0.0) as u32,
                    preset: item.str_field("preset").unwrap_or("").to_string(),
                    program: item.str_field("program").unwrap_or("").to_string(),
                    args: item.str_field("args").unwrap_or("").to_string(),
                });
            }
        }
        Ok(snapshot)
    }
}

/// 代理例外列表快照（`GET /proxy-bypass`）。
#[derive(Debug, Clone, Default)]
pub struct ProxyBypassSnapshot {
    pub items: Vec<String>,
}
impl ProxyBypassSnapshot {
    /// 解析 `/proxy-bypass` JSON 响应。
    pub fn parse(value: &crate::json::Json) -> Result<Self, String> {
        let mut snapshot = ProxyBypassSnapshot::default();
        if let Some(crate::json::Json::Arr(items)) = value.get("bypass") {
            for item in items {
                if let Some(text) = item.as_str() {
                    snapshot.items.push(text.to_string());
                }
            }
        }
        Ok(snapshot)
    }
}

/// 单个节点的旁路探测结果。
#[derive(Debug, Clone, Copy, Default)]
pub struct ExtraProbeNode {
    pub ok: bool,
    pub latency_ms: Option<f64>,
}

/// 一个旁路标签（如 `gemini`）的汇总。
#[derive(Debug, Clone, Default)]
pub struct ExtraProbeLabel {
    pub evaluated: u32,
    pub ok: u32,
    pub nodes: Vec<(String, ExtraProbeNode)>,
}

/// 旁路探测结果快照（`GET /probe/extra`）。
#[derive(Debug, Clone, Default)]
pub struct ExtraProbeSnapshot {
    pub labels: Vec<(String, ExtraProbeLabel)>,
}

impl ExtraProbeSnapshot {
    /// 解析 `/probe/extra` 响应。
    pub fn parse(value: &crate::json::Json) -> Result<Self, String> {
        let mut snapshot = ExtraProbeSnapshot::default();
        if let Some(crate::json::Json::Obj(labels)) = value.get("labels") {
            for (label, summary) in labels {
                let evaluated = summary.get("evaluated").and_then(crate::json::Json::as_f64);
                let ok = summary.get("ok").and_then(crate::json::Json::as_f64);
                let mut nodes = Vec::new();
                if let Some(crate::json::Json::Obj(node_map)) = summary.get("nodes") {
                    for (name, info) in node_map {
                        nodes.push((
                            name.clone(),
                            ExtraProbeNode {
                                ok: info.get("ok").and_then(crate::json::Json::as_bool).unwrap_or(false),
                                latency_ms: info.get("latency_ms").and_then(crate::json::Json::as_f64),
                            },
                        ));
                    }
                }
                snapshot.labels.push((
                    label.clone(),
                    ExtraProbeLabel {
                        evaluated: evaluated.unwrap_or(0.0) as u32,
                        ok: ok.unwrap_or(0.0) as u32,
                        nodes,
                    },
                ));
            }
        }
        Ok(snapshot)
    }

    /// 取指定标签的汇总（如 `gemini`）。
    pub fn label(&self, name: &str) -> Option<&ExtraProbeLabel> {
        self.labels
            .iter()
            .find(|(label, _)| label == name)
            .map(|(_, data)| data)
    }

    /// 取某个节点的旁路探测结果。
    pub fn node_result(&self, label_name: &str, node_name: &str) -> Option<ExtraProbeNode> {
        self.label(label_name)?
            .nodes
            .iter()
            .find(|(name, _)| name == node_name)
            .map(|(_, info)| *info)
    }
}

/// daemon 控制接口客户端。
pub struct DaemonClient {
    base: String,
    token: Option<String>,
}

impl DaemonClient {
    pub fn new(base: String, token: Option<String>) -> Self {
        Self { base: base.trim().trim_end_matches('/').to_string(), token }
    }

    /// 当前控制接口基地址（如 `127.0.0.1:19091`）。
    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.base, path)
    }

    /// 发送一次请求并返回响应体文本；非 200 视为错误。
    async fn call(&self, method: &str, path: &str, timeout: Duration) -> Result<String, String> {
        let headers: Vec<(&str, &str)> = match self.token.as_deref() {
            Some(token) if !token.is_empty() => vec![("x-api-token", token)],
            _ => Vec::new(),
        };
        let response = http_client::request(
            &self.url(path),
            RequestOptions {
                method,
                headers: &headers,
                body: &[],
                max_body: 8 * 1024 * 1024,
            },
            timeout,
        )
        .await
        .map_err(|error| format!("{method} {path} failed: {error}"))?;
        if response.status != 200 {
            let message = String::from_utf8_lossy(&response.body);
            return Err(format!(
                "{method} {path} returned HTTP {} {}",
                response.status,
                message.trim()
            ));
        }
        String::from_utf8(response.body)
            .map_err(|_| format!("{method} {path} body is not valid UTF-8"))
    }

    /// 发送一次**带正文**的请求并返回响应体文本；非 200 视为错误。
    async fn call_with_body(
        &self,
        method: &str,
        path: &str,
        body: &str,
        timeout: Duration,
    ) -> Result<String, String> {
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(token) = self.token.as_deref() {
            if !token.is_empty() {
                headers.push(("x-api-token", token));
            }
        }
        headers.push(("content-type", "text/plain; charset=utf-8"));
        let response = http_client::request(
            &self.url(path),
            RequestOptions {
                method,
                headers: &headers,
                body: body.as_bytes(),
                max_body: 8 * 1024 * 1024,
            },
            timeout,
        )
        .await
        .map_err(|error| format!("{method} {path} failed: {error}"))?;
        if response.status != 200 {
            let message = String::from_utf8_lossy(&response.body);
            return Err(format!(
                "{method} {path} returned HTTP {} {}",
                response.status,
                message.trim()
            ));
        }
        String::from_utf8(response.body)
            .map_err(|_| format!("{method} {path} body is not valid UTF-8"))
    }

    /// 解析 JSON 快照的公共路径。
    async fn call_json(
        &self,
        method: &str,
        path: &str,
        timeout: Duration,
    ) -> Result<crate::json::Json, String> {
        let text = self.call(method, path, timeout).await?;
        crate::json::Json::parse(&text).map_err(|error| format!("{method} {path}: {error}"))
    }

    pub async fn status(&self) -> Result<StatusSnapshot, String> {
        let value = self.call_json("GET", "/status", REQUEST_TIMEOUT).await?;
        Ok(StatusSnapshot {
            listen: value.str_field("listen").unwrap_or("?").to_string(),
            selected: value.str_field("selected").map(str::to_string),
            effective: value.str_field("effective").map(str::to_string),
            strategy: value.str_field("strategy").unwrap_or("?").to_string(),
            nodes: value.num_field("nodes").unwrap_or(0.0) as u32,
            uptime_secs: value.num_field("uptime_secs").unwrap_or(0.0) as u64,
        })
    }

    pub async fn nodes(&self) -> Result<NodesSnapshot, String> {
        let value = self.call_json("GET", "/nodes", REQUEST_TIMEOUT).await?;
        NodesSnapshot::parse(&value)
    }

    pub async fn stats(&self) -> Result<StatsSnapshot, String> {
        let value = self.call_json("GET", "/stats", REQUEST_TIMEOUT).await?;
        let num = |key: &str| value.num_field(key).unwrap_or(0.0) as u64;
        Ok(StatsSnapshot {
            up: num("up"),
            down: num("down"),
            up_rate: num("up_rate"),
            down_rate: num("down_rate"),
            conns_total: num("conns_total"),
            conns_active: num("conns_active"),
        })
    }

    pub async fn sysproxy(&self) -> Result<SysProxySnapshot, String> {
        let value = self.call_json("GET", "/system-proxy", REQUEST_TIMEOUT).await?;
        Ok(SysProxySnapshot {
            mode: value.str_field("mode").unwrap_or("off").to_string(),
            pac_url: value.str_field("pac_url").map(str::to_string),
        })
    }

    /// 切换当前节点（`POST /select?name=...`）。
    pub async fn select(&self, name: &str) -> Result<(), String> {
        let path = format!("/select?name={}", percent_encode(name));
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 全量测速（`POST /probe`，同步并行，约等于 probe_timeout）。
    pub async fn probe(&self) -> Result<(), String> {
        self.call("POST", "/probe", PROBE_TIMEOUT).await.map(|_| ())
    }

    /// 切换系统代理模式：`off` / `global` / `pac`。
    pub async fn set_proxy_mode(&self, mode: &str) -> Result<SysProxySnapshot, String> {
        match mode {
            "off" => {
                self.call("POST", "/system-proxy/disable", REQUEST_TIMEOUT)
                    .await?;
            }
            "global" => {
                self.call("POST", "/system-proxy/enable?mode=global", REQUEST_TIMEOUT)
                    .await?;
            }
            "pac" => {
                self.call("POST", "/system-proxy/enable?mode=pac", REQUEST_TIMEOUT)
                    .await?;
            }
            "geo" => {
                self.call("POST", "/system-proxy/enable?mode=geo", REQUEST_TIMEOUT)
                    .await?;
            }
            other => return Err(format!("unknown proxy mode {other:?}")),
        }
        self.sysproxy().await
    }

    /// 旁路探测结果快照（`GET /probe/extra`）。
    pub async fn extra_probe(&self) -> Result<ExtraProbeSnapshot, String> {
        let value = self.call_json("GET", "/probe/extra", REQUEST_TIMEOUT).await?;
        ExtraProbeSnapshot::parse(&value)
    }

    /// 代理例外列表（`GET /proxy-bypass`）。
    pub async fn proxy_bypass(&self) -> Result<ProxyBypassSnapshot, String> {
        let value = self.call_json("GET", "/proxy-bypass", REQUEST_TIMEOUT).await?;
        ProxyBypassSnapshot::parse(&value)
    }

    /// 发起一轮地区可用性探测（`POST /probe/region`，真实 HTTPS 请求）。
    ///
    /// 每个节点要跑 IPv4 / IPv6 两族各约 10 个请求，147 个节点可能要几分钟，
    /// 所以这里用比普通探测更长的超时（与 Web 面板 / 手机端一致：5 分钟）。
    pub async fn probe_region(&self) -> Result<(), String> {
        self.call("POST", "/probe/region", Duration::from_secs(300))
            .await
            .map(|_| ())
    }

    /// 地区判定结果（`GET /probe/region`）。
    pub async fn region_probe(&self) -> Result<RegionSnapshot, String> {
        let value = self.call_json("GET", "/probe/region", REQUEST_TIMEOUT).await?;
        RegionSnapshot::parse(&value)
    }

    /// 覆盖代理例外列表（`POST /proxy-bypass/set?items=...`，逗号分隔）。
    pub async fn set_proxy_bypass(&self, items: &[String]) -> Result<ProxyBypassSnapshot, String> {
        let joined = items.join(",");
        let path = format!("/proxy-bypass/set?items={}", percent_encode(&joined));
        let value = self.call_json("POST", &path, REQUEST_TIMEOUT).await?;
        ProxyBypassSnapshot::parse(&value)
    }

    /// 订阅来源列表（`GET /subscriptions`）。
    pub async fn subscriptions(&self) -> Result<SubscriptionsSnapshot, String> {
        let value = self.call_json("GET", "/subscriptions", REQUEST_TIMEOUT).await?;
        SubscriptionsSnapshot::parse(&value)
    }

    /// 新增订阅来源（`POST /subscriptions/add?url=`）。
    pub async fn add_subscription(&self, url: &str) -> Result<(), String> {
        let path = format!("/subscriptions/add?url={}", percent_encode(url));
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 移除订阅来源（`POST /subscriptions/remove?url=`）。
    pub async fn remove_subscription(&self, url: &str) -> Result<(), String> {
        let path = format!("/subscriptions/remove?url={}", percent_encode(url));
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 立即更新全部订阅（`POST /subscription/update`）。
    pub async fn update_subscriptions(&self, use_proxy: bool) -> Result<(), String> {
        let path = if use_proxy {
            "/subscription/update?proxy=true"
        } else {
            "/subscription/update"
        };
        self.call("POST", path, PROBE_TIMEOUT).await.map(|_| ())
    }

    /// 手动添加一个节点（`POST /nodes/add?uri=`）；返回落地后的节点名。
    pub async fn add_node(&self, uri: &str) -> Result<String, String> {
        let path = format!("/nodes/add?uri={}", percent_encode(uri));
        let value = self.call("POST", &path, REQUEST_TIMEOUT).await?;
        let name = crate::json::Json::parse(&value)
            .ok()
            .and_then(|json| json.get("name").and_then(|item| item.as_str().map(String::from)))
            .unwrap_or_default();
        Ok(name)
    }

    /// 批量导入节点（`POST /nodes/import`，正文为链接列表 / base64 / Clash YAML）。
    ///
    /// 返回（导入条数, 被跳过条数）。
    pub async fn import_nodes(&self, body: &str) -> Result<(usize, usize), String> {
        let value = self
            .call_with_body("POST", "/nodes/import", body, PROBE_TIMEOUT)
            .await?;
        let json = crate::json::Json::parse(&value)
            .map_err(|error| format!("daemon returned invalid JSON: {error}"))?;
        let added = json
            .get("added")
            .and_then(|item| item.as_f64())
            .map(|value| value.max(0.0) as usize)
            .unwrap_or(0);
        let skipped = json
            .get("skipped")
            .and_then(|item| item.as_f64())
            .map(|value| value.max(0.0) as usize)
            .unwrap_or(0);
        Ok((added, skipped))
    }

    /// 删除节点（`POST /nodes/remove?name=`）。
    pub async fn remove_node(&self, name: &str) -> Result<(), String> {
        let path = format!("/nodes/remove?name={}", percent_encode(name));
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 监听信息（`GET /listen`）。
    pub async fn listen(&self) -> Result<ListenSnapshot, String> {
        let value = self.call_json("GET", "/listen", REQUEST_TIMEOUT).await?;
        ListenSnapshot::parse(&value)
    }

    /// 切换入站监听地址（`POST /listen/set?address=&lan=`）。
    ///
    /// 返回防火墙状态：`added` / `present` / `missing` / `elevated_required`。
    pub async fn set_listen(&self, address: &str, firewall: bool) -> Result<String, String> {
        let path = format!(
            "/listen/set?address={}&lan={}",
            percent_encode(address),
            if firewall { "1" } else { "0" }
        );
        let value = self.call("POST", &path, REQUEST_TIMEOUT).await?;
        let json = crate::json::Json::parse(&value)
            .map_err(|error| format!("daemon returned invalid JSON: {error}"))?;
        Ok(json
            .get("firewall")
            .and_then(|item| item.as_str())
            .unwrap_or("missing")
            .to_string())
    }

    /// 切换选路策略（`POST /strategy?value=auto|manual`）。
    pub async fn set_strategy(&self, strategy: &str) -> Result<(), String> {
        let path = format!("/strategy?value={}", percent_encode(strategy));
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 活跃连接列表（`GET /connections`）。
    pub async fn connections(&self) -> Result<Vec<ConnectionSnapshot>, String> {
        let value = self.call_json("GET", "/connections", REQUEST_TIMEOUT).await?;
        let Some(crate::json::Json::Arr(arr)) = value.get("connections") else {
            return Ok(Vec::new());
        };
        Ok(arr
            .iter()
            .filter_map(|item| {
                Some(ConnectionSnapshot {
                    id: item.num_field("id")? as u64,
                    target: item.str_field("target").unwrap_or("").to_string(),
                    action: item.str_field("action").unwrap_or("").to_string(),
                    route: item.str_field("route").unwrap_or("").to_string(),
                    process: item.str_field("process").map(str::to_string),
                    duration_ms: item.num_field("duration_ms").unwrap_or(0.0) as u64,
                    up: item.num_field("up").unwrap_or(0.0) as u64,
                    down: item.num_field("down").unwrap_or(0.0) as u64,
                })
            })
            .collect())
    }

    /// 最近日志（`GET /logs?limit=200`）。
    pub async fn logs(&self) -> Result<Vec<LogEntrySnapshot>, String> {
        let value = self
            .call_json("GET", "/logs?limit=200", REQUEST_TIMEOUT)
            .await?;
        let Some(crate::json::Json::Arr(arr)) = value.get("records") else {
            return Ok(Vec::new());
        };
        Ok(arr
            .iter()
            .map(|item| {
                let time = item.str_field("time").unwrap_or("").to_string();
                LogEntrySnapshot {
                    seq: item.num_field("seq").unwrap_or(0.0) as u64,
                    // 本地时区优先；老版本守护进程没有该字段时用 UTC 串。
                    time_local: item
                        .str_field("time_local")
                        .filter(|value| !value.is_empty())
                        .unwrap_or(&time)
                        .to_string(),
                    time,
                    level: item.str_field("level").unwrap_or("INFO").to_string(),
                    target: item.str_field("target").unwrap_or("").to_string(),
                    message: item.str_field("message").unwrap_or("").to_string(),
                }
            })
            .collect())
    }

    /// 查询开机自启状态（`GET /autostart`）。
    pub async fn autostart(&self) -> Result<bool, String> {
        let value = self.call_json("GET", "/autostart", REQUEST_TIMEOUT).await?;
        Ok(value.bool_field("enabled").unwrap_or(false))
    }

    /// 开关开机自启（`POST /autostart/enable` 或 `/disable`）。
    pub async fn set_autostart(&self, enable: bool) -> Result<bool, String> {
        let path = if enable {
            "/autostart/enable"
        } else {
            "/autostart/disable"
        };
        let value = self.call_json("POST", path, REQUEST_TIMEOUT).await?;
        Ok(value.bool_field("enabled").unwrap_or(enable))
    }

    /// 创建桌面快捷方式（`POST /shortcut`）。
    pub async fn create_shortcut(&self) -> Result<(), String> {
        self.call("POST", "/shortcut", REQUEST_TIMEOUT)
            .await
            .map(|_| ())
    }

    /// 热重载配置文件（`POST /reload`）。
    pub async fn reload(&self) -> Result<(), String> {
        self.call("POST", "/reload", REQUEST_TIMEOUT)
            .await
            .map(|_| ())
    }

    /// 清理过期历史（`POST /prune`）。
    pub async fn prune(&self) -> Result<u64, String> {
        let value = self.call_json("POST", "/prune", REQUEST_TIMEOUT).await?;
        Ok(value.num_field("pruned").unwrap_or(0.0) as u64)
    }

    /// 清空全部历史记录（`POST /history/clear`）。
    pub async fn clear_history(&self) -> Result<(), String> {
        self.call("POST", "/history/clear", REQUEST_TIMEOUT)
            .await
            .map(|_| ())
    }

    /// 更新单个订阅来源（`POST /subscription/update?url=`）。
    pub async fn update_single_subscription(
        &self,
        url: &str,
        use_proxy: bool,
    ) -> Result<(), String> {
        let mut path = format!("/subscription/update?url={}", percent_encode(url));
        if use_proxy {
            path.push_str("&proxy=true");
        }
        self.call("POST", &path, PROBE_TIMEOUT)
            .await
            .map(|_| ())
    }

    /// 节点池快照（`GET /pool`）。
    pub async fn pool(&self) -> Result<PoolSnapshot, String> {
        let value = self.call_json("GET", "/pool", REQUEST_TIMEOUT).await?;
        PoolSnapshot::parse(&value)
    }

    /// 拉取云端在线贡献者节点（`GET /pool/contributors`）。
    pub async fn contributors(&self, url: &str, token: &str) -> Result<Vec<ContributorNode>, String> {
        let mut params = Vec::new();
        if !url.trim().is_empty() {
            params.push(format!("url={}", percent_encode(url.trim())));
        }
        if !token.trim().is_empty() {
            params.push(format!("token={}", percent_encode(token.trim())));
        }
        let path = if params.is_empty() {
            "/pool/contributors".to_string()
        } else {
            format!("/pool/contributors?{}", params.join("&"))
        };
        let value = self.call_json("GET", &path, PROBE_TIMEOUT).await?;
        let Some(crate::json::Json::Arr(arr)) = value.get("nodes") else {
            return Err("contributors response missing nodes array".to_string());
        };
        Ok(arr
            .iter()
            .filter_map(|item| {
                let agent_id = item.get("agent_id").and_then(|v| v.as_str())?.to_string();
                let name = item
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&agent_id)
                    .to_string();
                let platform = item
                    .get("platform")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let tunnel_connected = item
                    .get("tunnel_connected")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let active_conns = item
                    .get("active_conns")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0) as u32;
                Some(ContributorNode {
                    agent_id,
                    name,
                    platform,
                    tunnel_connected,
                    active_conns,
                })
            })
            .collect())
    }

    /// 接入并选中一个云端贡献者节点（`POST /pool/connect`）。
    pub async fn connect_contributor(
        &self,
        agent_id: &str,
        name: &str,
        url: &str,
        token: &str,
    ) -> Result<String, String> {
        let mut params = vec![format!("agent_id={}", percent_encode(agent_id))];
        if !name.trim().is_empty() {
            params.push(format!("name={}", percent_encode(name.trim())));
        }
        if !url.trim().is_empty() {
            params.push(format!("url={}", percent_encode(url.trim())));
        }
        if !token.trim().is_empty() {
            params.push(format!("token={}", percent_encode(token.trim())));
        }
        let path = format!("/pool/connect?{}", params.join("&"));
        let value = self.call_json("POST", &path, PROBE_TIMEOUT).await?;
        let selected = value
            .get("selected")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        Ok(selected)
    }

    /// 保存节点池设置（`POST /pool/settings`；空字段不下发，避免误清空）。
    pub async fn set_pool_settings(
        &self,
        url: &str,
        token: &str,
        name: &str,
    ) -> Result<PoolSnapshot, String> {
        let mut params = Vec::new();
        if !url.is_empty() {
            params.push(format!("url={}", percent_encode(url)));
        }
        if !token.is_empty() {
            params.push(format!("token={}", percent_encode(token)));
        }
        if !name.is_empty() {
            params.push(format!("name={}", percent_encode(name)));
        }
        if params.is_empty() {
            return Err("请至少填写节点池地址".to_string());
        }
        let path = format!("/pool/settings?{}", params.join("&"));
        let value = self.call_json("POST", &path, REQUEST_TIMEOUT).await?;
        PoolSnapshot::parse(&value)
    }

    /// 启用节点池共享（`POST /pool/enable?ack=1`）。
    pub async fn pool_enable(&self) -> Result<PoolSnapshot, String> {
        let value = self
            .call_json("POST", "/pool/enable?ack=1", REQUEST_TIMEOUT)
            .await?;
        PoolSnapshot::parse(&value)
    }

    /// 停用节点池共享（`POST /pool/disable`）。
    pub async fn pool_disable(&self) -> Result<PoolSnapshot, String> {
        let value = self
            .call_json("POST", "/pool/disable", REQUEST_TIMEOUT)
            .await?;
        PoolSnapshot::parse(&value)
    }

    /// 程序代理启动器快照（`GET /launcher`）。
    pub async fn launcher(&self) -> Result<LauncherSnapshot, String> {
        let value = self.call_json("GET", "/launcher", REQUEST_TIMEOUT).await?;
        LauncherSnapshot::parse(&value)
    }

    /// 按预设启动程序（`POST /launcher/start?name=`）。
    pub async fn launcher_start_preset(&self, name: &str) -> Result<(), String> {
        let path = format!("/launcher/start?name={}", percent_encode(name));
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 直接启动程序并注入代理环境变量（`POST /launcher/start?program=&args=`）。
    pub async fn launcher_start_custom(&self, program: &str, args: &str) -> Result<(), String> {
        let path = format!(
            "/launcher/start?program={}&args={}",
            percent_encode(program),
            percent_encode(args)
        );
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 停止被启动的进程（`POST /launcher/stop?pid=`）。
    pub async fn launcher_stop(&self, pid: u32) -> Result<(), String> {
        let path = format!("/launcher/stop?pid={pid}");
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 新增或覆盖预设（`POST /launcher/preset/set`）。
    pub async fn launcher_save_preset(
        &self,
        name: &str,
        program: &str,
        args: &str,
    ) -> Result<(), String> {
        let path = format!(
            "/launcher/preset/set?name={}&program={}&args={}",
            percent_encode(name),
            percent_encode(program),
            percent_encode(args)
        );
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 删除预设（`POST /launcher/preset/remove?name=`）。
    pub async fn launcher_delete_preset(&self, name: &str) -> Result<(), String> {
        let path = format!("/launcher/preset/remove?name={}", percent_encode(name));
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 停止守护进程（`POST /shutdown`）。
    pub async fn shutdown(&self) -> Result<(), String> {
        self.call("POST", "/shutdown", REQUEST_TIMEOUT)
            .await
            .map(|_| ())
    }

    /// 可编辑配置快照（`GET /config`）。
    pub async fn config(&self) -> Result<ConfigSnapshot, String> {
        let value = self.call_json("GET", "/config", REQUEST_TIMEOUT).await?;
        ConfigSnapshot::parse(&value)
    }

    /// 更新单个配置字段（`POST /config/set?key=&value=`）。
    pub async fn set_config_field(&self, key: &str, value: &str) -> Result<ConfigSnapshot, String> {
        let path = format!(
            "/config/set?key={}&value={}",
            percent_encode(key),
            percent_encode(value)
        );
        let text = self.call("POST", &path, REQUEST_TIMEOUT).await?;
        // 需重启的字段返回的不是完整配置快照，改为重新拉取。
        if text.trim_start().starts_with('{') && text.contains("restart_required") {
            return self.config().await;
        }
        let parsed = crate::json::Json::parse(&text).map_err(|error| error.to_string())?;
        ConfigSnapshot::parse(&parsed)
    }

    /// 更新按进程分流的规则表（`POST /config/process-rules?items=name:action,...`）。
    pub async fn set_process_rules(
        &self,
        items: &[(String, String)],
    ) -> Result<ConfigSnapshot, String> {
        let joined = items
            .iter()
            .map(|(process, action)| format!("{process}:{action}"))
            .collect::<Vec<_>>()
            .join(",");
        let path = format!("/config/process-rules?items={}", percent_encode(&joined));
        let text = self.call("POST", &path, REQUEST_TIMEOUT).await?;
        let parsed = crate::json::Json::parse(&text).map_err(|error| error.to_string())?;
        ConfigSnapshot::parse(&parsed)
    }

    /// 配置档案列表（`GET /profiles`）。
    pub async fn profiles(&self) -> Result<ProfilesSnapshot, String> {
        let value = self.call_json("GET", "/profiles", REQUEST_TIMEOUT).await?;
        ProfilesSnapshot::parse(&value)
    }

    /// 切换配置档案（`POST /profile/switch?name=`）。
    pub async fn switch_profile(&self, name: &str) -> Result<(), String> {
        let path = format!("/profile/switch?name={}", percent_encode(name));
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 把当前配置另存为档案（`POST /profile/save?name=`）。
    pub async fn save_profile(&self, name: &str) -> Result<(), String> {
        let path = format!("/profile/save?name={}", percent_encode(name));
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 新建配置档案（`POST /profile/create?name=`）。
    pub async fn create_profile(&self, name: &str) -> Result<(), String> {
        let path = format!("/profile/create?name={}", percent_encode(name));
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }

    /// 删除配置档案（`POST /profile/delete?name=`）。
    pub async fn delete_profile(&self, name: &str) -> Result<(), String> {
        let path = format!("/profile/delete?name={}", percent_encode(name));
        self.call("POST", &path, REQUEST_TIMEOUT).await.map(|_| ())
    }
}

/// RFC 3986 unreserved 字符之外的字节全部转义，用于 query 参数。
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encode_keeps_unreserved_and_escapes_rest() {
        assert_eq!(percent_encode("node-1_x.2~ok"), "node-1_x.2~ok");
        assert_eq!(percent_encode("香港 01"), "%E9%A6%99%E6%B8%AF%2001");
        assert_eq!(percent_encode("a/b?c=d&e"), "a%2Fb%3Fc%3Dd%26e");
    }

    #[test]
    fn client_url_trims_trailing_slash() {
        let client = DaemonClient::new("127.0.0.1:19091/".to_string(), Some("t".to_string()));
        assert_eq!(client.url("/status"), "http://127.0.0.1:19091/status");
        let plain = DaemonClient::new("127.0.0.1:19091".to_string(), None);
        assert_eq!(plain.url("/nodes"), "http://127.0.0.1:19091/nodes");
    }

    /// 临时诊断（`cargo test -- --ignored diag_live`）：用桌面端完整链路
    /// 对真实 daemon 执行一次节点切换，验证 json 解析与 percent 编码无损坏。
    #[test]
    #[ignore]
    fn diag_live_daemon_select_b01() {
        let client = DaemonClient::new("127.0.0.1:19091".to_string(), None);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("diag runtime");
        runtime.block_on(async {
            let nodes = client.nodes().await.expect("fetch nodes");
            let target = nodes
                .nodes
                .iter()
                .find(|node| node.name.contains("B01"))
                .expect("B01 node present");
            eprintln!("diag target name = {:?} ({} bytes)", target.name, target.name.len());
            client.select(&target.name).await.expect("select via desktop chain");
            let status = client.status().await.expect("status");
            eprintln!("diag selected now = {:?}", status.selected);
            assert_eq!(status.selected.as_deref(), Some(target.name.as_str()));
        });
    }
}
