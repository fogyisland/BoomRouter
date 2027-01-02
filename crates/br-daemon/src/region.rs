//! AI 服务（Gemini / Antigravity / ChatGPT / Claude / Grok）的地区可用性探测。
//!
//! 单纯 TCP 连通 / HTTP 200 ≠ 地区可用：出口 IP 被 Google 判定为不支持地区时，
//! 页面照样 200，只是内容变成「Gemini 目前不支持你所在的地区。敬请期待！」/
//! 「Gemini isn’t currently supported in your country. Stay tuned!」（error 1060）。
//! 本模块经**每个节点分别**发起真实 HTTPS 请求（由节点侧解析 DNS 与建连，
//! 不使用当前已选中的出口），对 Google 系使用四条实证判据判定：
//!
//! 1. **`https://www.google.com/` 是否被重定向到 `google.com.hk`**——
//!    拿到该 302 说明出口在香港/澳门（大陆出口连 google.com 都无法建连）；
//!    Gemini 网页版不支持港澳，命中即判不可用；
//! 2. **`https://gemini.google.com/` 页面里的 `,2,1,200,"` + 3 位国家码**——
//!    Gemini 网页端把出口国家码嵌在应用外壳里（实测在页面约 93% 处）；
//! 3. **`https://gemini.google.com/` 页面正文是否出现「地区不支持」提示**——
//!    会话级判定：即使状态码是 200、国家码也在白名单，只要页面提示不支持即判不可用；
//! 4. **`https://aicode.googleapis.com/v1alpha:fetchLicenses` 无认证请求**——
//!    Antigravity 后端的权威位置检查：支持地区返回 `401 UNAUTHENTICATED`
//!    （服务可达且位置未被拒）；不支持地区返回 `400 FAILED_PRECONDITION
//!    "User location is not supported"` 或 `403 LOCATION_NOT_ELIGIBLE
//!    "Detected location: XX"`，响应里直接回显 Google 判定的 2 位位置码。
//!
//! ChatGPT / Claude / Grok 三家沿用社区开源脚本（vpscheck、clash-verge）的
//! 「trace 国家码 + 无认证接口」实证判据：
//!
//! 1. **Cloudflare trace（`/cdn-cgi/trace` 的 `loc=XX`）**——由 Cloudflare 边缘
//!    按出口 IP 给出国家码，作为地区判定的权威来源；
//! 2. **无认证 API 请求是否被地区拦截**——支持地区返回 `401`/`404` 等
//!    「缺凭证/方法错误」响应（服务可达且未按地区拒绝）；受限地区返回 `403`/
//!    `451` 且正文带 `unsupported_country_region_territory` /
//!    `not available in your country` / `Request not allowed` 等地区文案
//!    （Claude 用 GET `api.anthropic.com/v1/models`，Grok 用 GET `api.x.ai/v1/models`）；
//! 3. **ChatGPT 额外使用移动端状态接口**——`ios.chat.openai.com/public-api/mobile/
//!    server_status/v1` 正常返回 `{"status":"normal"}`，受地区/VPN 限制时返回
//!    `unsupported_country` / `vpn_detected` / `cf_details`，可避开 Cloudflare
//!    Turnstile 403 误判。
//!
//! API/状态接口明确地区拒绝优先判不可用；trace 国家码命中该服务不支持名单判
//! 不可用；API 可达或 trace 未命中黑名单判可用；两者都无法判定才判不可用。
//!
//! Gemini 网页版不支持名单（2 位 ISO-3166）：`CN`/`RU`/`BY`/`IR`/`KP`/`SY`/`CU`
//! 以及 `HK`/`MO`（港澳实测仍返回「不支持你所在的地区」）；
//! Antigravity 同样含港澳：`aicode` 位置检查在港澳可能放行，但 Antigravity CLI
//! 实际后端（`daily-cloudcode-pa.googleapis.com`）在港澳被拒（实测 2027-01）。
//!
//! **IPv4 / IPv6 两个出口分开探测**：同一节点的两族出口常在不同地区
//! （实测某 HK 节点的 IPv6 出口在 JP/SG/US 间漂移），按出口 IP 判定的服务
//! 会给出不同结论。探测目标先按**指定地址族**解析（经节点做 DNS），再用
//! **地址**连节点 —— 交给节点自己解析的话它会按自己的偏好挑族，结论就无法
//! 归因到 IPv4 还是 IPv6。IPv6 全部请求失败即视为「该节点没有 IPv6 出口」。

use std::net::IpAddr;
use std::time::Duration;

use br_core::dns::{DnsResolver, DnsTransport};
use br_core::node::NodeConfig;
use br_core::outbound;
use br_core::protocol::address::Address;
use br_core::tls::{self, TlsConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::json;

/// 地区探测用的国际 DNS（经节点在境外解析，与节点自己解析同源）。
const PROBE_DNS_SERVERS: [&str; 2] = ["8.8.4.4", "1.1.1.1"];

/// 探测用的地址族：显式指定，避免节点自己挑族导致结论无法归因到 IPv4 / IPv6。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn label(self) -> &'static str {
        match self {
            Family::V4 => "IPv4",
            Family::V6 => "IPv6",
        }
    }

    fn wants_v6(self) -> bool {
        matches!(self, Family::V6)
    }
}

/// 经节点解析目标域名的指定地址族地址；没有该族记录时返回 `None`。
async fn resolve_family(resolver: &DnsResolver, host: &str, family: Family) -> Option<IpAddr> {
    let records = resolver.resolve(host).await.ok()?;
    records
        .into_iter()
        .find(|address| address.is_ipv6() == family.wants_v6())
}

/// Gemini 网页端域名。
pub const GEMINI_HOST: &str = "gemini.google.com";
/// Google 主站域名（用于检测地区降级重定向）。
pub const GOOGLE_HOST: &str = "www.google.com";
/// Antigravity 后端域名（无认证位置检查）。
pub const AICODE_HOST: &str = "aicode.googleapis.com";
/// Antigravity 后端位置检查路径（与官方客户端同一端点，无认证请求）。
pub const AICODE_PATH: &str = "/v1alpha:fetchLicenses";
/// ChatGPT 站点域名（Cloudflare trace 取出口国家码）。
pub const CHATGPT_TRACE_HOST: &str = "chatgpt.com";
/// OpenAI API 域名（无认证请求判定地区/可达性）。
pub const CHATGPT_API_HOST: &str = "api.openai.com";
/// OpenAI API 探测路径（无认证返回 401，受限地区返回 403）。
pub const CHATGPT_API_PATH: &str = "/v1/models";
/// ChatGPT 移动端状态接口（社区脚本用来识别 unsupported_country/vpn_detected）。
pub const CHATGPT_STATUS_HOST: &str = "ios.chat.openai.com";
/// ChatGPT 移动端状态接口路径。
pub const CHATGPT_STATUS_PATH: &str = "/public-api/mobile/server_status/v1";
/// Claude 站点域名（Cloudflare trace 取出口国家码）。
pub const CLAUDE_TRACE_HOST: &str = "claude.ai";
/// Anthropic API 域名（无认证请求判定地区/可达性）。
pub const CLAUDE_API_HOST: &str = "api.anthropic.com";
/// Anthropic API 探测路径（无认证返回 401，受限地区返回 403）。
pub const CLAUDE_API_PATH: &str = "/v1/models";
/// Grok 站点域名（Cloudflare trace 取出口国家码）。
pub const GROK_TRACE_HOST: &str = "grok.com";
/// xAI API 域名（无认证请求判定地区/可达性）。
pub const GROK_API_HOST: &str = "api.x.ai";
/// xAI API 探测路径（无认证返回 401，受限地区返回 403）。
pub const GROK_API_PATH: &str = "/v1/models";
/// 页面里国家码的定位标记。
const REGION_MARKER: &str = ",2,1,200,\"";
/// Gemini 网页版不支持的地区码（2 位 ISO-3166）。
/// 港澳实测（2026-12）访问 gemini.google.com 仍返回「Gemini 目前不支持你所在的地区」。
pub const GEMINI_UNSUPPORTED_REGIONS: [&str; 9] = [
    "CN", "RU", "BY", "IR", "KP", "SY", "CU", "HK", "MO",
];
/// Antigravity 不支持的地区（2 位 ISO-3166）。
///
/// 实测（2027-01）Antigravity CLI 的 cloudcode 后端在港澳同样被拒
/// （`User location is not supported for the API use`），所以港澳一并列入黑名单 ——
/// 之前只靠「后端位置检查」推断，港澳节点被误判为可用，`node:auto` 会把流量挑过去。
pub const ANTIGRAVITY_UNSUPPORTED_REGIONS: [&str; 9] = [
    "CN", "RU", "BY", "IR", "KP", "SY", "CU", "HK", "MO",
];
/// ChatGPT / OpenAI 不支持的地区（2 位 ISO-3166，官方支持列表之外的主要地区）。
/// 仅在 API 未给出明确结论时作为兜底；API 明确返回地区拒绝时以 API 为准。
pub const CHATGPT_UNSUPPORTED_REGIONS: [&str; 9] = [
    "CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU",
];
/// Claude / Anthropic 不支持的地区（对齐社区脚本：官方支持列表之外的主要地区）。
pub const CLAUDE_UNSUPPORTED_REGIONS: [&str; 10] = [
    "AF", "BY", "CN", "CU", "HK", "IR", "KP", "MO", "RU", "SY",
];
/// Grok / xAI 不支持的地区（对齐社区脚本，不含港澳）。
pub const GROK_UNSUPPORTED_REGIONS: [&str; 7] = ["BY", "CN", "CU", "IR", "KP", "RU", "SY"];
/// 三家 AI 服务 API 返回「地区/位置不支持」或节点受限时的文案标记（小写、直引号）。
const SERVICE_DENIAL_MARKERS: [&str; 19] = [
    "unsupported_country",
    "country_not_supported",
    "country, region, or territory not supported",
    "country or region not supported",
    "not available in your country",
    "not available in your region",
    "not available in your location",
    "not available in this country",
    "not available in this region",
    "not supported in your country",
    "not supported in your region",
    "services are not available in your country",
    "location is not supported",
    "user location is not supported",
    "unsupported region",
    "vpn_detected",
    "cf_details",
    "request not allowed",
    "request blocked before it reached",
];
/// Gemini 页面提示「地区不支持」的文案（已转小写、直引号；中英双语 + 繁体）。
const BLOCKED_PAGE_MARKERS: [&str; 20] = [
    "isn't currently supported in your country",
    "is not currently supported in your country",
    "not currently supported in your country",
    "isn't currently available in your country",
    "is not currently available in your country",
    "not currently available in your country",
    "isn't available in your country",
    "is not available in your country",
    "not available in your country",
    "doesn't currently support your country",
    "does not currently support your country",
    "目前不支持你所在的地区",
    "目前不支援你所在地區",
    "目前不支持你所在的国家",
    "目前不支援你所在的國家",
    "目前不支援你所在的地區",
    "gemini 目前不支持",
    "在您所在的国家/地区目前无法使用",
    "在您所在的國家/地區無法使用",
    "お使いの国や地域ではご利用いただけません",
];
/// 单次响应体上限（Gemini 外壳约 850KB，国家码在其后段）。
const MAX_BODY: usize = 2 * 1024 * 1024;
/// Antigravity 位置检查响应体上限（JSON 错误体很小）。
const MAX_AICODE_BODY: usize = 64 * 1024;
/// ChatGPT / Claude / Grok 探测响应体上限（JSON 错误体或 trace 都很小）。
const MAX_SERVICE_BODY: usize = 64 * 1024;

/// 常见 3 位国家码 → 2 位 ISO-3166 映射（黑名单判定与展示统一用 2 位）。
///
/// 只需覆盖黑名单国家与主流节点出口地区；未收录的码按「未知」处理，
/// 不参与黑名单判定（不误杀）。
const REGION3_TO_REGION2: [(&str, &str); 65] = [
    ("CHN", "CN"), ("RUS", "RU"), ("BLR", "BY"), ("IRN", "IR"), ("PRK", "KP"),
    ("SYR", "SY"), ("CUB", "CU"), ("HKG", "HK"), ("MAC", "MO"), ("SGP", "SG"),
    ("TWN", "TW"), ("JPN", "JP"), ("KOR", "KR"), ("USA", "US"), ("GBR", "GB"),
    ("DEU", "DE"), ("FRA", "FR"), ("CAN", "CA"), ("AUS", "AU"), ("NZL", "NZ"),
    ("BRA", "BR"), ("ARG", "AR"), ("CHL", "CL"), ("COL", "CO"), ("IND", "IN"),
    ("THA", "TH"), ("VNM", "VN"), ("MYS", "MY"), ("IDN", "ID"), ("PHL", "PH"),
    ("TUR", "TR"), ("ARE", "AE"), ("SAU", "SA"), ("ITA", "IT"), ("ESP", "ES"),
    ("NLD", "NL"), ("BEL", "BE"), ("AUT", "AT"), ("LUX", "LU"), ("POL", "PL"),
    ("UKR", "UA"), ("KAZ", "KZ"), ("ISR", "IL"), ("CHE", "CH"), ("SWE", "SE"),
    ("NOR", "NO"), ("DNK", "DK"), ("FIN", "FI"), ("IRL", "IE"), ("PRT", "PT"),
    ("GRC", "GR"), ("CZE", "CZ"), ("HUN", "HU"), ("ROU", "RO"), ("BGR", "BG"),
    ("HRV", "HR"), ("SVK", "SK"), ("LTU", "LT"), ("LVA", "LV"), ("EST", "EE"),
    ("ISL", "IS"), ("ZAF", "ZA"), ("GEO", "GE"), ("MDA", "MD"), ("MEX", "MX"),
];

/// Antigravity 后端位置检查结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgProbe {
    /// 服务可达且位置未被拒（`401 UNAUTHENTICATED` 等）。
    Available,
    /// 位置被拒（响应带 `Detected location: XX` 时携带该 2 位码）。
    Denied(Option<String>),
    /// 请求失败或响应形态未知。
    Unknown,
}

/// 无认证 API 探测的归类结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceProbe {
    /// 服务可达且未被地区拒绝（支持地区返回 401/400/404 等）。
    Available,
    /// 服务按地区/法律拒绝访问（403/451 且带地区文案）。
    Denied(String),
    /// 响应形态无法判定（Cloudflare 挑战页、5xx 等）。
    Unknown,
}

/// 单个节点的地区判定结果。
#[derive(Debug, Clone, Default)]
pub struct RegionInfo {
    /// 出口国家码（2 位 ISO-3166，如 `SG`）；未能解析时为空。
    /// 以下字段描述 **IPv4 出口**（与旧版语义一致）。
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
    /// Gemini 与 Antigravity 皆可用（兼容旧字段语义）。
    pub available: bool,
    /// 中文说明（失败原因与各项判定依据）。
    pub detail: String,
    /// **IPv6 出口**的判定结果：节点没有 IPv6 出口（全部探测失败）时为 `None`。
    ///
    /// 同一节点的 IPv4 与 IPv6 出口常常落在不同地区（例如 IPv4 走 HK、IPv6 走 JP），
    /// 按出口 IP 判定的 AI 服务会给出**不同结论** —— 必须分开看。
    pub v6: Option<FamilyOutcome>,
}

/// 某个地址族出口的判定结果（IPv6 用；IPv4 直接展开在 [`RegionInfo`] 顶层）。
#[derive(Debug, Clone, Default)]
pub struct FamilyOutcome {
    /// 出口国家码（2 位 ISO-3166）。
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
    /// 中文说明。
    pub detail: String,
}

impl FamilyOutcome {
    /// 该出口是否对某个内置 AI 服务可用。
    pub fn service_available(&self, service: br_core::router::AiService) -> bool {
        match service {
            br_core::router::AiService::Gemini => self.gemini,
            br_core::router::AiService::Antigravity => self.antigravity,
            br_core::router::AiService::ChatGpt => self.chatgpt,
            br_core::router::AiService::Claude => self.claude,
            br_core::router::AiService::Grok => self.grok,
        }
    }

    /// 摘要里的一行：`SG Gemini✓ AG✓ GPT✓ Claude✗ Grok✓`。
    pub fn summary(&self) -> String {
        let region = self.region.clone().unwrap_or_else(|| "??".to_string());
        let mark = |ok: bool| if ok { "✓" } else { "✗" };
        format!(
            "{region} Gemini{} AG{} GPT{} Claude{} Grok{}",
            mark(self.gemini),
            mark(self.antigravity),
            mark(self.chatgpt),
            mark(self.claude),
            mark(self.grok)
        )
    }

    /// 是否与另一族结论完全一致（五项服务 + 地区码）。
    pub fn same_as(&self, region: &Option<String>, other: (bool, bool, bool, bool, bool)) -> bool {
        self.region == *region
            && (self.gemini, self.antigravity, self.chatgpt, self.claude, self.grok) == other
    }
}

impl RegionInfo {
    /// 该节点（IPv4 出口）是否对某个内置 AI 服务可用。
    ///
    /// IPv6 出口另有一份结论（[`RegionInfo::v6`]），需要时单独传入判定。
    pub fn service_available(&self, service: br_core::router::AiService, want_ipv6: bool) -> bool {
        if want_ipv6 {
            return self
                .v6
                .as_ref()
                .is_some_and(|v6| v6.service_available(service));
        }
        match service {
            br_core::router::AiService::Gemini => self.gemini,
            br_core::router::AiService::Antigravity => self.antigravity,
            br_core::router::AiService::ChatGpt => self.chatgpt,
            br_core::router::AiService::Claude => self.claude,
            br_core::router::AiService::Grok => self.grok,
        }
    }

    /// 供 UI 展示的一行摘要（含 IPv6 出口，若存在）。
    pub fn summary(&self) -> String {
        let v4 = FamilyOutcome {
            region: self.region.clone(),
            gemini: self.gemini,
            antigravity: self.antigravity,
            chatgpt: self.chatgpt,
            claude: self.claude,
            grok: self.grok,
            detail: String::new(),
        }
        .summary();
        match &self.v6 {
            Some(v6) => format!("v4 {v4} | v6 {}", v6.summary()),
            None => v4,
        }
    }

    /// IPv4 与 IPv6 两族结论是否有差异（用于 UI 上打标记）。
    pub fn has_family_difference(&self) -> bool {
        match &self.v6 {
            Some(v6) => !v6.same_as(
                &self.region,
                (self.gemini, self.antigravity, self.chatgpt, self.claude, self.grok),
            ),
            None => false,
        }
    }

    /// 序列化为 JSON 文本（写入数据库用；字段与 `GET /probe/region` 一致）。
    pub fn to_json(&self) -> String {
        let v6 = match &self.v6 {
            Some(v6) => format!(
                "{{\"region\":{},\"gemini\":{},\"antigravity\":{},\"chatgpt\":{},\"claude\":{},\"grok\":{},\"detail\":{}}}",
                json::opt_string(v6.region.as_deref()),
                v6.gemini,
                v6.antigravity,
                v6.chatgpt,
                v6.claude,
                v6.grok,
                json::string(&v6.detail)
            ),
            None => "null".to_string(),
        };
        format!(
            "{{\"region\":{},\"gemini\":{},\"antigravity\":{},\"chatgpt\":{},\"claude\":{},\
\"grok\":{},\"available\":{},\"detail\":{},\"v6\":{},\"family_diff\":{}}}",
            json::opt_string(self.region.as_deref()),
            self.gemini,
            self.antigravity,
            self.chatgpt,
            self.claude,
            self.grok,
            self.available,
            json::string(&self.detail),
            v6,
            self.has_family_difference()
        )
    }

    /// 从 JSON 文本还原（数据库持久化用；格式不合法返回 `None`，不抛错）。
    pub fn from_json(text: &str) -> Option<Self> {
        let value = br_core::json::Value::parse(text).ok()?;
        let v6 = match value.get("v6") {
            Some(br_core::json::Value::Null) | None => None,
            Some(node) => Some(FamilyOutcome {
                region: node.get("region").and_then(|v| v.as_str()).map(str::to_string),
                gemini: node.get("gemini").and_then(|v| v.as_bool()).unwrap_or(false),
                antigravity: node.get("antigravity").and_then(|v| v.as_bool()).unwrap_or(false),
                chatgpt: node.get("chatgpt").and_then(|v| v.as_bool()).unwrap_or(false),
                claude: node.get("claude").and_then(|v| v.as_bool()).unwrap_or(false),
                grok: node.get("grok").and_then(|v| v.as_bool()).unwrap_or(false),
                detail: node.get("detail").and_then(|v| v.as_str()).unwrap_or_default().to_string(),
            }),
        };
        Some(Self {
            region: value.get("region").and_then(|v| v.as_str()).map(str::to_string),
            gemini: value.get("gemini").and_then(|v| v.as_bool()).unwrap_or(false),
            antigravity: value.get("antigravity").and_then(|v| v.as_bool()).unwrap_or(false),
            chatgpt: value.get("chatgpt").and_then(|v| v.as_bool()).unwrap_or(false),
            claude: value.get("claude").and_then(|v| v.as_bool()).unwrap_or(false),
            grok: value.get("grok").and_then(|v| v.as_bool()).unwrap_or(false),
            available: value.get("available").and_then(|v| v.as_bool()).unwrap_or(false),
            detail: value.get("detail").and_then(|v| v.as_str()).unwrap_or_default().to_string(),
            v6,
        })
    }
}

/// 探测单个节点：并发执行 Google 三条请求与 ChatGPT / Claude / Grok 的
/// trace + API 请求，**IPv4 与 IPv6 两个出口各测一轮**。
///
/// 同一节点的 IPv4 / IPv6 出口常常落在不同地区（实测某 HK 节点的 IPv6 出口
/// 会在 JP/SG/US 间漂移），按出口 IP 判定的 AI 服务会给出不同结论 ——
/// 所以两族分开测，UI 上也分开显示。
///
/// 探测目标一律先按**指定地址族**解析，再用**地址**连节点：
/// 交给节点自己解析的话它会按自己的偏好挑族，结论就无法归因到 IPv4 / IPv6。
/// 明文 HTTP 已足以完成「出口在香港/澳门」的判定；国家码与 Antigravity
/// 检查需要 TLS，若自研 TLS 与目标不兼容则按「信号未知」处理，不误杀。
pub async fn probe_node(node: &NodeConfig, timeout: Duration) -> RegionInfo {
    let resolver = DnsResolver::with_transport(
        PROBE_DNS_SERVERS.iter().map(|server| server.to_string()).collect(),
        DnsTransport::Proxy(Box::new(node.clone())),
    );
    let (v4, v6) = tokio::join!(
        probe_family(node, &resolver, Family::V4, timeout),
        probe_family(node, &resolver, Family::V6, timeout),
    );
    let v4_outcome = match v4 {
        Some(outcome) => outcome,
        None => FamilyOutcome {
            detail: "所有探测目标均无法连通".to_string(),
            ..FamilyOutcome::default()
        },
    };
    let v6_outcome = v6;
    let mut detail = v4_outcome.detail.clone();
    if let Some(v6) = &v6_outcome {
        if !detail.is_empty() {
            detail.push('；');
        }
        detail.push_str(&format!("IPv6 出口：{}", v6.detail));
    } else {
        if !detail.is_empty() {
            detail.push('；');
        }
        detail.push_str("无 IPv6 出口（AAAA 解析失败或不可达）");
    }
    RegionInfo {
        region: v4_outcome.region.clone(),
        gemini: v4_outcome.gemini,
        antigravity: v4_outcome.antigravity,
        available: v4_outcome.gemini && v4_outcome.antigravity,
        chatgpt: v4_outcome.chatgpt,
        claude: v4_outcome.claude,
        grok: v4_outcome.grok,
        detail,
        v6: v6_outcome,
    }
}

/// 按指定地址族探测一个出口：解析 → 并发请求 → 评估。
///
/// 返回 `None` 表示该族**完全不可用**（连解析都失败或全部请求失败）——
/// 对 IPv6 来说就是「这个节点没有 IPv6 出口」。
async fn probe_family(
    node: &NodeConfig,
    resolver: &DnsResolver,
    family: Family,
    timeout: Duration,
) -> Option<FamilyOutcome> {
    let (google_res, gemini_res, ag_res) = tokio::join!(
        http_get_family(node, resolver, GOOGLE_HOST, 80, false, "/", timeout, 0, family),
        http_get_family(node, resolver, GEMINI_HOST, 443, true, "/", timeout, MAX_BODY, family),
        http_get_family(
            node,
            resolver,
            AICODE_HOST,
            443,
            true,
            AICODE_PATH,
            timeout,
            MAX_AICODE_BODY,
            family
        ),
    );
    let (
        gpt_trace,
        gpt_api,
        gpt_status,
        claude_trace,
        claude_api,
        grok_trace,
        grok_api,
    ) = tokio::join!(
        probe_cf_loc_family(node, resolver, CHATGPT_TRACE_HOST, timeout, family),
        http_get_family(
            node,
            resolver,
            CHATGPT_API_HOST,
            443,
            true,
            CHATGPT_API_PATH,
            timeout,
            MAX_SERVICE_BODY,
            family
        ),
        http_get_family(
            node,
            resolver,
            CHATGPT_STATUS_HOST,
            443,
            true,
            CHATGPT_STATUS_PATH,
            timeout,
            MAX_SERVICE_BODY,
            family
        ),
        probe_cf_loc_family(node, resolver, CLAUDE_TRACE_HOST, timeout, family),
        http_get_family(
            node,
            resolver,
            CLAUDE_API_HOST,
            443,
            true,
            CLAUDE_API_PATH,
            timeout,
            MAX_SERVICE_BODY,
            family
        ),
        probe_cf_loc_family(node, resolver, GROK_TRACE_HOST, timeout, family),
        http_get_family(
            node,
            resolver,
            GROK_API_HOST,
            443,
            true,
            GROK_API_PATH,
            timeout,
            MAX_SERVICE_BODY,
            family
        ),
    );
    let all_failed = google_res.is_err()
        && gemini_res.is_err()
        && ag_res.is_err()
        && gpt_trace.is_err()
        && gpt_api.is_err()
        && gpt_status.is_err()
        && claude_trace.is_err()
        && claude_api.is_err()
        && grok_trace.is_err()
        && grok_api.is_err();
    if all_failed {
        return None;
    }
    let hk_redirect = google_res.as_ref().is_ok_and(is_hk_redirect);
    let gemini_reachable = gemini_res.is_ok();
    let blocked_page = gemini_res
        .as_ref()
        .ok()
        .is_some_and(|reply| is_region_blocked_page(&reply.body));
    let region3 = gemini_res
        .as_ref()
        .ok()
        .and_then(|reply| extract_region(&reply.body));
    let region2 = region3.as_deref().and_then(to_region2);
    let ag = match &ag_res {
        Ok(reply) => classify_ag_reply(reply),
        Err(_) => AgProbe::Unknown,
    };
    let ag_region = match &ag {
        AgProbe::Denied(Some(code)) => Some(code.as_str()),
        _ => None,
    };
    let gpt_loc = gpt_trace.as_ref().ok().map(String::as_str);
    let claude_loc = claude_trace.as_ref().ok().map(String::as_str);
    let grok_loc = grok_trace.as_ref().ok().map(String::as_str);
    let effective_region = region2
        .or(ag_region)
        .or(if hk_redirect { Some("HK") } else { None })
        .or(gpt_loc)
        .or(claude_loc)
        .or(grok_loc)
        .map(str::to_string);
    let (gemini, antigravity, mut detail) =
        evaluate(effective_region.as_deref(), blocked_page, hk_redirect, &ag);
    if !gemini_reachable {
        detail.push_str("（Gemini 页面请求失败）");
    } else if !blocked_page && region3.is_none() && region2.is_none() {
        detail.push_str("（Gemini 页面国家码未取到）");
    }
    let (chatgpt, chatgpt_detail) = evaluate_service(
        "ChatGPT",
        &[(&gpt_api, "OpenAI API"), (&gpt_status, "ChatGPT 状态接口")],
        gpt_loc,
        effective_region.as_deref(),
        &CHATGPT_UNSUPPORTED_REGIONS,
    );
    let (claude, claude_detail) = evaluate_service(
        "Claude",
        &[(&claude_api, "Anthropic API")],
        claude_loc,
        effective_region.as_deref(),
        &CLAUDE_UNSUPPORTED_REGIONS,
    );
    let (grok, grok_detail) = evaluate_service(
        "Grok",
        &[(&grok_api, "xAI API")],
        grok_loc,
        effective_region.as_deref(),
        &GROK_UNSUPPORTED_REGIONS,
    );
    for extra in [chatgpt_detail, claude_detail, grok_detail] {
        if !extra.is_empty() {
            if !detail.is_empty() {
                detail.push('；');
            }
            detail.push_str(&extra);
        }
    }
    Some(FamilyOutcome {
        region: effective_region,
        gemini,
        antigravity,
        chatgpt,
        claude,
        grok,
        detail,
    })
}

/// 经节点请求 Cloudflare trace，解析 `loc=` 给出的出口国家码。
async fn probe_cf_loc_family(
    node: &NodeConfig,
    resolver: &DnsResolver,
    host: &str,
    timeout: Duration,
    family: Family,
) -> Result<String, String> {
    let reply = http_get_family(node, resolver, host, 443, true, "/cdn-cgi/trace", timeout, 4096, family)
        .await?;
    extract_cf_loc(&reply.body).ok_or_else(|| format!("{host} trace 缺少 loc"))
}

/// 从 Cloudflare trace 文本解析 `loc=XX`（2 位国家码；`XX` 视为未知）。
pub fn extract_cf_loc(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("loc=") {
            let code = value.trim();
            if code.len() == 2
                && code != "XX"
                && code.bytes().all(|byte| byte.is_ascii_uppercase())
            {
                return Some(code.to_string());
            }
        }
    }
    None
}

/// 对 ChatGPT / Claude / Grok 的 API 响应归类。
///
/// - 正文含地区拒绝文案或状态码 451 → 地区/法律拒绝；
/// - 200/2xx、400、401、404、405、429 → 服务可达且未按地区拒绝；
/// - 403 的 Cloudflare 挑战页（`Just a moment` / `challenge-platform`）→ 未知（不误杀）；
/// - 403 且带 `permission_error` / `Request not allowed` → 拒绝（Anthropic 地区拦截形态）；
/// - 其余 5xx 等 → 未知。
pub fn classify_service_reply(status: u16, body: &[u8]) -> ServiceProbe {
    let text = String::from_utf8_lossy(body)
        .to_ascii_lowercase()
        .replace('\u{2019}', "'");
    if status == 451 || SERVICE_DENIAL_MARKERS.iter().any(|marker| text.contains(marker)) {
        return ServiceProbe::Denied(format!("API 返回地区限制（HTTP {status}）"));
    }
    match status {
        200..=299 | 400 | 401 | 404 | 405 | 429 => ServiceProbe::Available,
        403 => {
            if text.contains("just a moment")
                || text.contains("challenge-platform")
                || text.contains("cf-chl")
                || text.contains("cf_clearance")
            {
                ServiceProbe::Unknown
            } else if text.contains("permission_error") || text.contains("request not allowed") {
                ServiceProbe::Denied("API 拒绝访问（HTTP 403，可能受地区限制）".to_string())
            } else {
                ServiceProbe::Unknown
            }
        }
        _ => ServiceProbe::Unknown,
    }
}

/// 综合 API/状态接口判定与 trace 国家码给出某个服务的可用结论与说明。
///
/// 优先级：任一接口明确地区拒绝 → 不可用；trace/出口地区命中该服务黑名单 →
/// 不可用；任一接口可达（401/404 或状态 `normal`）→ 可用；接口无法判定但
/// trace 可达且未命中黑名单 → 可用（不误杀）；trace 与接口都无法判定 →
/// 不可用（无法连通）。
fn evaluate_service(
    name: &str,
    probes: &[(&Result<HttpReply, String>, &str)],
    trace_loc: Option<&str>,
    fallback_region: Option<&str>,
    unsupported: &[&str],
) -> (bool, String) {
    let mut denial: Option<String> = None;
    let mut is_available = false;
    let mut last_error: Option<String> = None;
    for (api_result, label) in probes {
        match api_result {
            Ok(reply) => match classify_service_reply(reply.status, &reply.body) {
                ServiceProbe::Denied(reason) => {
                    if denial.is_none() {
                        denial = Some(format!("{label} {reason}"));
                    }
                }
                ServiceProbe::Available => is_available = true,
                ServiceProbe::Unknown => {}
            },
            Err(error) => {
                if last_error.is_none() {
                    last_error = Some(error.clone());
                }
            }
        }
    }
    if let Some(reason) = denial {
        return (false, format!("{name} {reason}"));
    }
    if let Some(code) = trace_loc.or(fallback_region) {
        if unsupported.contains(&code) {
            return (false, format!("{name} 出口地区 {code} 不支持"));
        }
    }
    if is_available {
        return (true, format!("{name} API 可达"));
    }
    if trace_loc.is_some() {
        (true, format!("{name} 地区未命中黑名单"))
    } else {
        let error = last_error.unwrap_or_else(|| "响应无法判定".to_string());
        (false, format!("{name} 无法连通（{error}）"))
    }
}

/// 综合各条判据给出 Gemini 与 Antigravity 各自的结论。
///
/// - Gemini：页面出现「地区不支持」提示（会话被拒）→ 不可用；国家码在 Gemini 黑名单
///   （含港/澳）→ 不可用；有码不在黑名单 → 可用；无码但被降级到香港（google.com.hk）
///   → 出口在港/澳 → 不可用；其余未知情况保持不误杀。
/// - Antigravity：后端位置检查的结果优先（Google 权威判定）；但**黑名单地区一律不可用** ——
///   `aicode` 位置检查通过只代表那一个接口放行，Antigravity CLI 实际用的
///   `daily-cloudcode-pa` 后端在港澳会被拒（实测 2027-01）；
///   检查不可用时按国家码推断，未知不误杀。
pub fn evaluate(
    region: Option<&str>,
    blocked_page: bool,
    hk_redirect: bool,
    ag: &AgProbe,
) -> (bool, bool, String) {
    let mut details: Vec<String> = Vec::new();
    let region_blocked = region.is_some_and(is_ag_unsupported_region);
    let antigravity = match ag {
        AgProbe::Available => {
            if region_blocked {
                // 位置检查放行，但出口在 Antigravity 不支持的地区（港澳等）——
                // CLI 实际后端会拒，这里按黑名单判不可用。
                details.push(format!(
                    "出口地区 {} 不支持 Antigravity（后端位置检查虽放行）",
                    region.unwrap_or("??")
                ));
                false
            } else {
                details.push("Antigravity 后端位置检查通过".to_string());
                true
            }
        }
        AgProbe::Denied(code) => {
            details.push(format!(
                "Antigravity 位置被拒（Google 检出: {}）",
                code.clone().unwrap_or_else(|| "未知".to_string())
            ));
            false
        }
        AgProbe::Unknown => {
            if region_blocked {
                details.push(format!(
                    "出口地区 {} 不支持 Antigravity",
                    region.unwrap_or("??")
                ));
            } else {
                details.push("Antigravity 位置检查不可用（按地区名单推断）".to_string());
            }
            !region_blocked
        }
    };
    let gemini = if blocked_page {
        details.push("Gemini 页面提示该地区不支持（会话被拒）".to_string());
        false
    } else {
        match region {
            Some(code) if is_unsupported_region(code) => {
                details.push(format!("出口地区 {code} 不支持 Gemini"));
                false
            }
            Some(_) => true,
            None => {
                // 无码：HK 降级重定向说明出口在港/澳，Gemini 网页版不支持；
                // 否则保持「不误杀」。
                if hk_redirect {
                    details.push("出口在香港/澳门（Gemini 网页版不支持）".to_string());
                    false
                } else {
                    details.push("国家码未知（未命中地区黑名单）".to_string());
                    true
                }
            }
        }
    };
    (gemini, antigravity, details.join("；"))
}

/// 2 位国家码是否在 Gemini 不支持名单。
pub fn is_unsupported_region(code: &str) -> bool {
    GEMINI_UNSUPPORTED_REGIONS.contains(&code)
}

/// 2 位国家码是否在 Antigravity 兜底黑名单。
fn is_ag_unsupported_region(code: &str) -> bool {
    ANTIGRAVITY_UNSUPPORTED_REGIONS.contains(&code)
}

/// 页面正文是否出现「Gemini 不支持所在地区」提示（200 也可能是地区拦截页）。
///
/// 判定前统一转小写并把弯引号（’）折成直引号，兼容中英繁日等文案。
pub fn is_region_blocked_page(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body)
        .to_ascii_lowercase()
        .replace('\u{2019}', "'");
    BLOCKED_PAGE_MARKERS
        .iter()
        .any(|marker| text.contains(marker))
}

/// 3 位国家码折算成 2 位；未收录返回 `None`。
pub fn to_region2(code3: &str) -> Option<&'static str> {
    REGION3_TO_REGION2
        .iter()
        .find(|(key, _)| *key == code3)
        .map(|(_, value)| *value)
}

/// 是否为被降级到香港的重定向（出口在香港/澳门）。
fn is_hk_redirect(reply: &HttpReply) -> bool {
    if !(300..400).contains(&reply.status) {
        return false;
    }
    reply
        .location
        .as_deref()
        .is_some_and(|location| location.contains("google.com.hk"))
}

/// 从响应体里解析国家码（标记后紧跟 3 位大写字母，零分配扫描）。
pub fn extract_region(body: &[u8]) -> Option<String> {
    let marker = REGION_MARKER.as_bytes();
    let index = find_bytes(body, marker)?;
    let rest = &body[index + marker.len()..];
    if rest.len() >= 3 && rest[..3].iter().all(u8::is_ascii_uppercase) {
        Some(String::from_utf8_lossy(&rest[..3]).into_owned())
    } else {
        None
    }
}

/// 按 Antigravity 后端响应形态归类。
///
/// 实测（社区 issue 与本机验证）：
/// - `401 UNAUTHENTICATED`（CREDENTIALS_MISSING）→ 服务可达、位置未拒；
/// - `400 FAILED_PRECONDITION "User location is not supported..."` → 拒；
/// - `403 PERMISSION_DENIED` 带 `LOCATION_NOT_ELIGIBLE` / `Detected location: XX` → 拒。
fn classify_ag_reply(reply: &HttpReply) -> AgProbe {
    let body_text = String::from_utf8_lossy(&reply.body);
    let denied = body_text.contains("location is not supported")
        || body_text.contains("LOCATION_NOT_ELIGIBLE")
        || body_text.contains("Detected location")
        || body_text.contains("not currently available in your location");
    match reply.status {
        401 => AgProbe::Available,
        200..=299 => AgProbe::Available,
        400 | 403 => {
            if denied {
                AgProbe::Denied(extract_detected_location(&reply.body))
            } else {
                // 权限类拒绝（非位置）：服务可达且未拒位置。
                AgProbe::Available
            }
        }
        _ => AgProbe::Unknown,
    }
}

/// 从响应体提取 `Detected location: XX`（Google 判定的 2 位位置码，零分配扫描）。
pub fn extract_detected_location(body: &[u8]) -> Option<String> {
    let marker = b"Detected location: ";
    let index = find_bytes(body, marker)?;
    let rest = &body[index + marker.len()..];
    if rest.len() >= 2 && rest[..2].iter().all(u8::is_ascii_uppercase) {
        Some(String::from_utf8_lossy(&rest[..2]).into_owned())
    } else {
        None
    }
}

/// HTTP 响应（状态码 + 头 + 解码后的响应体）。
struct HttpReply {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

/// 经节点发起一次 HTTP(S) GET 并读取响应（整段操作受 `timeout` 约束）。
///
/// 目标域名先按**指定地址族**解析（经节点做 DNS），再用**地址**连节点 ——
/// 交给节点自己解析的话它会按自己的偏好挑族，结论就无法归因到 IPv4 / IPv6。
/// `use_tls` 为真时先做 TLS 握手；探测用途不校验证书链（只读取公开接口）。
/// `max_body == 0` 表示仅读取响应头（拿到 `\r\n\r\n` 即结束）。
#[allow(clippy::too_many_arguments)]
async fn http_get_family(
    node: &NodeConfig,
    resolver: &DnsResolver,
    host: &str,
    port: u16,
    use_tls: bool,
    path: &str,
    timeout: Duration,
    max_body: usize,
    family: Family,
) -> Result<HttpReply, String> {
    tokio::time::timeout(
        timeout,
        http_request_inner(
            node,
            resolver,
            host,
            port,
            use_tls,
            path,
            timeout,
            max_body,
            family,
        ),
    )
    .await
    .map_err(|_| format!("请求超时（>{}s）", timeout.as_secs()))?
}

#[allow(clippy::too_many_arguments)]
async fn http_request_inner(
    node: &NodeConfig,
    resolver: &DnsResolver,
    host: &str,
    port: u16,
    use_tls: bool,
    path: &str,
    timeout: Duration,
    max_body: usize,
    family: Family,
) -> Result<HttpReply, String> {
    let address = match resolve_family(resolver, host, family).await {
        Some(address) => Address::Ip(address),
        None => return Err(format!("{host} 没有 {} 记录", family.label())),
    };
    let stream = outbound::connect(node, &address, port, timeout)
        .await
        .map_err(|error| error.to_string())?;
    let mut boxed: Box<dyn HttpStream> = if use_tls {
        let config = TlsConfig::new(host)
            .insecure()
            .with_alpn(vec!["http/1.1".to_string()]);
        let tls = tls::connect(stream, &config)
            .await
            .map_err(|error| error.to_string())?;
        Box::new(tls)
    } else {
        Box::new(stream)
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; \
x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36\r\n\
Accept: */*\r\nAccept-Language: en-US,en;q=0.9\r\nAccept-Encoding: identity\r\nConnection: \
close\r\n\r\n"
    );
    boxed
        .write_all(request.as_bytes())
        .await
        .map_err(|error| format!("写请求失败: {error}"))?;
    boxed.flush().await.map_err(|error| format!("刷新失败: {error}"))?;

    let mut raw = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    let limit = if max_body == 0 { 16 * 1024 } else { max_body * 2 };
    loop {
        let read = match boxed.read(&mut buffer).await {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) => return Err(format!("读取响应失败: {error}")),
        };
        raw.extend_from_slice(&buffer[..read]);
        if max_body == 0 && find_bytes(&raw, b"\r\n\r\n").is_some() {
            break;
        }
        if raw.len() >= limit {
            break;
        }
    }
    parse_reply(&raw, max_body)
}

/// 可读写字节流（明文 TCP 流或 TLS 流）。
trait HttpStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> HttpStream for T {}

/// 解析 HTTP 响应（支持 chunked 传输编码）。
fn parse_reply(raw: &[u8], max_body: usize) -> Result<HttpReply, String> {
    let split = find_bytes(raw, b"\r\n\r\n")
        .ok_or_else(|| "响应头不完整".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let body_raw = &raw[split + 4..];
    let mut lines = head.lines();
    let status_line = lines.next().ok_or_else(|| "响应为空".to_string())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("无法解析状态行: {status_line}"))?;
    let mut location = None;
    let mut chunked = false;
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("location:") {
            location = Some(value.trim().to_string());
        } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            chunked = true;
        }
    }
    let body = if chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    let mut body = body;
    if body.len() > max_body {
        body.truncate(max_body);
    }
    Ok(HttpReply {
        status,
        location,
        body,
    })
}

/// 解码 chunked 传输编码的响应体。
fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut position = 0usize;
    while position < data.len() {
        let line_end = match find_bytes(&data[position..], b"\r\n") {
            Some(offset) => position + offset,
            None => break,
        };
        let size_line = String::from_utf8_lossy(&data[position..line_end]);
        let size_text = size_line.split(';').next().unwrap_or("").trim();
        let size = match usize::from_str_radix(size_text, 16) {
            Ok(size) => size,
            Err(_) => break,
        };
        position = line_end + 2;
        if size == 0 {
            break;
        }
        if position + size > data.len() {
            out.extend_from_slice(&data[position..]);
            break;
        }
        out.extend_from_slice(&data[position..position + size]);
        position += size + 2;
    }
    out
}

/// 查找子串位置。
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_marker_is_parsed() {
        let body = r#"xx,2,1,200,"SGP",null,null,"269","658",1,n"#;
        assert_eq!(extract_region(body.as_bytes()), Some("SGP".to_string()));
        let hk = r#"xx,2,1,200,"HKG",null"#;
        assert_eq!(extract_region(hk.as_bytes()), Some("HKG".to_string()));
    }

    #[test]
    fn region_marker_requires_three_uppercase_letters() {
        let body = r#",2,1,200,"12",null"#;
        assert_eq!(extract_region(body.as_bytes()), None);
        assert_eq!(extract_region(b"no marker here"), None);
    }

    #[test]
    fn region3_folds_to_region2() {
        assert_eq!(to_region2("SGP"), Some("SG"));
        assert_eq!(to_region2("CHN"), Some("CN"));
        assert_eq!(to_region2("HKG"), Some("HK"));
        assert_eq!(to_region2("XXX"), None);
    }

    #[test]
    fn unsupported_regions_are_blocked() {
        // 黑名单（2 位）覆盖大陆/俄/伊/白俄/朝/叙/古，港澳实测 Gemini 网页版仍拦截。
        assert!(!evaluate(Some("CN"), false, false, &AgProbe::Unknown).0);
        assert!(!evaluate(Some("RU"), false, false, &AgProbe::Unknown).0);
        assert!(!evaluate(Some("HK"), false, false, &AgProbe::Unknown).0);
        assert!(!evaluate(Some("MO"), false, false, &AgProbe::Unknown).0);
        assert!(evaluate(Some("SG"), false, false, &AgProbe::Unknown).0);
    }

    #[test]
    fn blocked_page_overrides_supported_region() {
        // 200 + 白名单国家码，但页面正文提示地区不支持 → 会话不可用。
        let (gemini, _, detail) = evaluate(Some("SG"), true, false, &AgProbe::Available);
        assert!(!gemini);
        assert!(detail.contains("会话被拒"));
    }

    #[test]
    fn blocked_page_detection_matches_localized_messages() {
        let en = "<div>Gemini isn\u{2019}t currently supported in your country. Stay tuned!</div>";
        assert!(is_region_blocked_page(en.as_bytes()));
        let en2 = "<div>Gemini isn't currently available in your country.</div>";
        assert!(is_region_blocked_page(en2.as_bytes()));
        let zh = "<div>轻松对话，让 Google AI 帮你写作。Gemini 目前不支持你所在的地区。敬请期待！</div>";
        assert!(is_region_blocked_page(zh.as_bytes()));
        let zh_tw = "<div>Gemini 目前不支援你所在地區。敬請期待！</div>";
        assert!(is_region_blocked_page(zh_tw.as_bytes()));
        assert!(!is_region_blocked_page(b"<html><title>Google Gemini</title></html>"));
    }

    #[test]
    fn ag_denial_overrides_region_signal() {
        // Antigravity 后端权威判定优先：检出 CN 即不可用。
        let (gemini, antigravity, _) =
            evaluate(None, false, false, &AgProbe::Denied(Some("CN".into())));
        assert!(gemini);
        assert!(!antigravity);
        let (_, antigravity, _) =
            evaluate(Some("SG"), false, false, &AgProbe::Denied(Some("CN".into())));
        assert!(!antigravity);
    }

    #[test]
    fn ag_available_grants_antigravity() {
        let (gemini, antigravity, detail) =
            evaluate(Some("SG"), false, false, &AgProbe::Available);
        assert!(gemini);
        assert!(antigravity);
        assert!(detail.contains("位置检查通过"));
    }

    /// 港澳出口即使 `aicode` 位置检查放行，Antigravity 也判不可用
    /// （CLI 实际后端 daily-cloudcode-pa 在港澳被拒，实测 2027-01）。
    #[test]
    fn hong_kong_is_blocked_for_antigravity_even_if_probe_passes() {
        let (_, antigravity, detail) =
            evaluate(Some("HK"), false, false, &AgProbe::Available);
        assert!(!antigravity);
        assert!(detail.contains("不支持 Antigravity"));
        // 澳门同理。
        let (_, antigravity, _) = evaluate(Some("MO"), false, false, &AgProbe::Available);
        assert!(!antigravity);
        // 非黑名单地区 + 位置检查通过 → 仍可用。
        let (_, antigravity, _) = evaluate(Some("JP"), false, false, &AgProbe::Available);
        assert!(antigravity);
    }

    #[test]
    fn unknown_region_is_not_treated_as_blocked() {
        // 国家码未知且无强信号时判定为可用（不误杀）。
        let (gemini, antigravity, detail) = evaluate(None, false, false, &AgProbe::Unknown);
        assert!(gemini);
        assert!(antigravity);
        assert!(detail.contains("国家码未知"));
    }

    #[test]
    fn hk_redirect_means_hong_kong_egress() {
        // 拿到 google.com.hk 302 = 出口在港澳，Gemini 网页版不支持。
        let (gemini, antigravity, detail) = evaluate(None, false, true, &AgProbe::Unknown);
        assert!(!gemini);
        assert!(antigravity);
        assert!(detail.contains("香港/澳门"));
    }

    #[test]
    fn detected_location_is_extracted() {
        let body = b"{\"message\":\"PERMISSION_DENIED ... Detected location: CN.\"}";
        assert_eq!(extract_detected_location(body), Some("CN".to_string()));
        assert_eq!(extract_detected_location(b"no location here"), None);
    }

    #[test]
    fn ag_reply_is_classified() {
        let unauthorized = HttpReply {
            status: 401,
            location: None,
            body: br#"{"error":{"code":401,"status":"UNAUTHENTICATED"}}"#.to_vec(),
        };
        assert_eq!(classify_ag_reply(&unauthorized), AgProbe::Available);
        let denied = HttpReply {
            status: 403,
            location: None,
            body: br#"{"error":{"message":"... Detected location: CN ...","status":"PERMISSION_DENIED"}}"#.to_vec(),
        };
        assert_eq!(
            classify_ag_reply(&denied),
            AgProbe::Denied(Some("CN".to_string()))
        );
        let precondition = HttpReply {
            status: 400,
            location: None,
            body: b"User location is not supported for the API use.".to_vec(),
        };
        assert_eq!(classify_ag_reply(&precondition), AgProbe::Denied(None));
        let server_error = HttpReply {
            status: 500,
            location: None,
            body: b"internal".to_vec(),
        };
        assert_eq!(classify_ag_reply(&server_error), AgProbe::Unknown);
    }

    #[test]
    fn chunked_body_is_decoded() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw), b"Wikipedia".to_vec());
    }

    #[test]
    fn reply_parsing_reads_status_and_location() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: https://www.google.com.hk/\r\n\r\n";
        let reply = parse_reply(raw, 1024).expect("parse");
        assert_eq!(reply.status, 302);
        assert!(is_hk_redirect(&reply));
    }

    #[test]
    fn reply_parsing_handles_chunked_bodies() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let reply = parse_reply(raw, 1024).expect("parse");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"hello".to_vec());
        assert!(!is_hk_redirect(&reply));
    }

    #[test]
    fn cf_trace_loc_is_extracted() {
        let trace = b"fl=998f29\nh=chatgpt.com\nip=1.2.3.4\nloc=SG\ntls=TLSv1.3\n";
        assert_eq!(extract_cf_loc(trace), Some("SG".to_string()));
        let unknown = b"fl=1\nloc=XX\n";
        assert_eq!(extract_cf_loc(unknown), None);
        assert_eq!(extract_cf_loc(b"no loc here"), None);
    }

    #[test]
    fn service_api_reply_is_classified() {
        // 支持地区：无认证 401 / 400 / 不存在 404 都算可达。
        assert_eq!(
            classify_service_reply(401, br#"{"error":{"message":"missing api key"}}"#),
            ServiceProbe::Available
        );
        assert_eq!(
            classify_service_reply(
                403,
                br#"{"error":{"message":"Country, region, or territory not supported","code":"unsupported_country_region_territory"}}"#
            ),
            ServiceProbe::Denied("API 返回地区限制（HTTP 403）".to_string())
        );
        assert_eq!(
            classify_service_reply(451, b"Unavailable For Legal Reasons"),
            ServiceProbe::Denied("API 返回地区限制（HTTP 451）".to_string())
        );
        // Anthropic 地区拦截：403 permission_error / Request not allowed。
        assert_eq!(
            classify_service_reply(
                403,
                br#"{"type":"error","error":{"type":"permission_error","message":"Request not allowed"}}"#
            ),
            ServiceProbe::Denied("API 返回地区限制（HTTP 403）".to_string())
        );
        assert_eq!(
            classify_service_reply(
                403,
                br#"{"type":"error","error":{"type":"permission_error","message":"forbidden"}}"#
            ),
            ServiceProbe::Denied("API 拒绝访问（HTTP 403，可能受地区限制）".to_string())
        );
        // Cloudflare 挑战页：可达但无法判定地区，不误杀。
        assert_eq!(
            classify_service_reply(403, b"<html><title>Just a moment...</title></html>"),
            ServiceProbe::Unknown
        );
        assert_eq!(classify_service_reply(500, b"internal error"), ServiceProbe::Unknown);
    }

    #[test]
    fn service_availability_combines_api_and_trace_region() {
        let api_ok: Result<HttpReply, String> = Ok(HttpReply {
            status: 401,
            location: None,
            body: br#"{"error":{"type":"authentication_error"}}"#.to_vec(),
        });
        let (ok, detail) = evaluate_service(
            "Claude",
            &[(&api_ok, "Anthropic API")],
            Some("US"),
            Some("US"),
            &CLAUDE_UNSUPPORTED_REGIONS,
        );
        assert!(ok);
        assert!(detail.contains("API 可达"));

        // API 被地区拒绝（即使 trace 显示支持地区）也判不可用。
        let api_denied: Result<HttpReply, String> = Ok(HttpReply {
            status: 403,
            location: None,
            body: b"Country, region, or territory not supported".to_vec(),
        });
        let (ok, detail) = evaluate_service(
            "ChatGPT",
            &[(&api_denied, "OpenAI API")],
            Some("US"),
            Some("US"),
            &CHATGPT_UNSUPPORTED_REGIONS,
        );
        assert!(!ok);
        assert!(detail.contains("地区限制"));

        // API 无法判定时按 trace 国家码对照黑名单（大陆不支持 Grok）。
        let api_unknown: Result<HttpReply, String> = Ok(HttpReply {
            status: 403,
            location: None,
            body: b"<html>Just a moment...</html>".to_vec(),
        });
        let (ok, detail) = evaluate_service(
            "Grok",
            &[(&api_unknown, "xAI API")],
            Some("CN"),
            Some("CN"),
            &GROK_UNSUPPORTED_REGIONS,
        );
        assert!(!ok);
        assert!(detail.contains("CN"));

        // Grok 黑名单不含港澳：trace 为 HK 且 API 无法判定时按未命中放行。
        let (ok, detail) = evaluate_service(
            "Grok",
            &[(&api_unknown, "xAI API")],
            Some("HK"),
            Some("HK"),
            &GROK_UNSUPPORTED_REGIONS,
        );
        assert!(ok);
        assert!(detail.contains("未命中黑名单"));

        // 两者都不可用（网络失败）时判不可用并给出错误。
        let api_error: Result<HttpReply, String> = Err("connection refused".to_string());
        let (ok, detail) = evaluate_service(
            "Claude",
            &[(&api_error, "Anthropic API")],
            None,
            None,
            &CLAUDE_UNSUPPORTED_REGIONS,
        );
        assert!(!ok);
        assert!(detail.contains("无法连通"));
    }

    #[test]
    fn chatgpt_status_probe_adds_second_signal() {
        // /v1/models 返回 Cloudflare 挑战（未知），但移动端状态接口正常 → 可用。
        let api_unknown: Result<HttpReply, String> = Ok(HttpReply {
            status: 403,
            location: None,
            body: b"<html>Just a moment...</html>".to_vec(),
        });
        let status_ok: Result<HttpReply, String> = Ok(HttpReply {
            status: 200,
            location: None,
            body: br#"{"status":"normal","message":null}"#.to_vec(),
        });
        let (ok, _) = evaluate_service(
            "ChatGPT",
            &[(&api_unknown, "OpenAI API"), (&status_ok, "ChatGPT 状态接口")],
            Some("SG"),
            Some("SG"),
            &CHATGPT_UNSUPPORTED_REGIONS,
        );
        assert!(ok);

        // 状态接口返回 unsupported_country / vpn_detected → 明确地区拒绝。
        let status_denied: Result<HttpReply, String> = Ok(HttpReply {
            status: 200,
            location: None,
            body: br#"{"status":"unsupported_country","message":"not available in your country"}"#
                .to_vec(),
        });
        let (ok, detail) = evaluate_service(
            "ChatGPT",
            &[(&api_unknown, "OpenAI API"), (&status_denied, "ChatGPT 状态接口")],
            Some("HK"),
            Some("HK"),
            &CHATGPT_UNSUPPORTED_REGIONS,
        );
        assert!(!ok);
        assert!(detail.contains("ChatGPT 状态接口"));

        // trace 国家码命中黑名单时即使 API 可达也判不可用（对齐 vpscheck）。
        let api_ok: Result<HttpReply, String> = Ok(HttpReply {
            status: 401,
            location: None,
            body: br#"{"error":{"message":"missing api key"}}"#.to_vec(),
        });
        let (ok, detail) = evaluate_service(
            "ChatGPT",
            &[(&api_ok, "OpenAI API")],
            Some("HK"),
            Some("HK"),
            &CHATGPT_UNSUPPORTED_REGIONS,
        );
        assert!(!ok);
        assert!(detail.contains("出口地区 HK"));
    }

    #[test]
    fn region_summary_lists_all_services() {
        let info = RegionInfo {
            region: Some("SG".to_string()),
            gemini: true,
            antigravity: true,
            chatgpt: true,
            claude: false,
            grok: true,
            available: true,
            detail: String::new(),
            v6: None,
        };
        assert_eq!(info.summary(), "SG Gemini✓ AG✓ GPT✓ Claude✗ Grok✓");
        // IPv6 出口不同地区时，摘要与差异标记都要体现出来。
        let dual = RegionInfo {
            v6: Some(FamilyOutcome {
                region: Some("JP".to_string()),
                gemini: true,
                antigravity: true,
                chatgpt: true,
                claude: true,
                grok: true,
                detail: String::new(),
            }),
            ..info.clone()
        };
        assert!(dual.summary().contains("v4 SG"));
        assert!(dual.summary().contains("v6 JP"));
        assert!(dual.has_family_difference());
        // 两族完全一致时不算差异。
        let same = RegionInfo {
            v6: Some(FamilyOutcome {
                region: Some("SG".to_string()),
                gemini: true,
                antigravity: true,
                chatgpt: true,
                claude: false,
                grok: true,
                detail: String::new(),
            }),
            ..info.clone()
        };
        assert!(!same.has_family_difference());
    }
}
