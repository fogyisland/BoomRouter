//! Google 系服务（Gemini / Antigravity）的地区可用性探测。
//!
//! 单纯 TCP 连通 / HTTP 200 ≠ 地区可用：出口 IP 被 Google 判定为不支持地区时，
//! 页面照样 200，只是内容变成「Gemini 目前不支持你所在的地区。敬请期待！」/
//! 「Gemini isn’t currently supported in your country. Stay tuned!」（error 1060）。
//! 本模块经**每个节点分别**发起真实 HTTPS 请求（由节点侧解析 DNS 与建连，
//! 不使用当前已选中的出口），用四条实证判据判定：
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
//! Gemini 网页版不支持名单（2 位 ISO-3166）：`CN`/`RU`/`BY`/`IR`/`KP`/`SY`/`CU`
//! 以及 `HK`/`MO`（港澳实测仍返回「不支持你所在的地区」）；
//! Antigravity 兜底名单不含港澳（其后端位置检查为准）。

use std::time::Duration;

use br_core::node::NodeConfig;
use br_core::outbound;
use br_core::protocol::address::Address;
use br_core::tls::{self, TlsConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Gemini 网页端域名。
pub const GEMINI_HOST: &str = "gemini.google.com";
/// Google 主站域名（用于检测地区降级重定向）。
pub const GOOGLE_HOST: &str = "www.google.com";
/// Antigravity 后端域名（无认证位置检查）。
pub const AICODE_HOST: &str = "aicode.googleapis.com";
/// Antigravity 后端位置检查路径（与官方客户端同一端点，无认证请求）。
pub const AICODE_PATH: &str = "/v1alpha:fetchLicenses";
/// 页面里国家码的定位标记。
const REGION_MARKER: &str = ",2,1,200,\"";
/// Gemini 网页版不支持的地区码（2 位 ISO-3166）。
/// 港澳实测（2026-12）访问 gemini.google.com 仍返回「Gemini 目前不支持你所在的地区」。
pub const GEMINI_UNSUPPORTED_REGIONS: [&str; 9] = [
    "CN", "RU", "BY", "IR", "KP", "SY", "CU", "HK", "MO",
];
/// Antigravity 后端位置检查不可用时的兜底黑名单（不含港澳，以其后端位置检查为准）。
pub const ANTIGRAVITY_UNSUPPORTED_REGIONS: [&str; 7] = ["CN", "RU", "BY", "IR", "KP", "SY", "CU"];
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

/// 单个节点的地区判定结果。
#[derive(Debug, Clone, Default)]
pub struct RegionInfo {
    /// 出口国家码（2 位 ISO-3166，如 `SG`）；未能解析时为空。
    pub region: Option<String>,
    /// 是否可用于 Gemini（网页版）。
    pub gemini: bool,
    /// 是否可用于 Google Antigravity。
    pub antigravity: bool,
    /// 两者皆可用（兼容旧字段语义）。
    pub available: bool,
    /// 中文说明（失败原因）。
    pub detail: String,
}

impl RegionInfo {
    /// 供 UI 展示的一行摘要。
    pub fn summary(&self) -> String {
        let region = self.region.clone().unwrap_or_else(|| "??".to_string());
        let mark = |ok: bool| if ok { "✓" } else { "✗" };
        format!(
            "{region} Gemini{} AG{}",
            mark(self.gemini),
            mark(self.antigravity)
        )
    }
}

/// 探测单个节点：并发执行 google 重定向 / Gemini 页面国家码 / Antigravity 位置检查。
///
/// 明文 HTTP 已足以完成「出口在香港/澳门」的判定；国家码与 Antigravity
/// 检查需要 TLS，若自研 TLS 与目标不兼容则按「信号未知」处理，不误杀。
pub async fn probe_node(node: &NodeConfig, timeout: Duration) -> RegionInfo {
    let (google_res, gemini_res, ag_res) = tokio::join!(
        http_get(node, GOOGLE_HOST, 80, false, "/", timeout, 0),
        http_get(node, GEMINI_HOST, 443, true, "/", timeout, MAX_BODY),
        http_get(
            node,
            AICODE_HOST,
            443,
            true,
            AICODE_PATH,
            timeout,
            MAX_AICODE_BODY
        ),
    );
    if let (Err(g_err), Err(_), Err(_)) = (&google_res, &gemini_res, &ag_res) {
        return RegionInfo {
            detail: format!("Google 服务均无法连通: {g_err}"),
            ..RegionInfo::default()
        };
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
    let effective_region = region2
        .or(ag_region)
        .or(if hk_redirect { Some("HK") } else { None });
    let (gemini, antigravity, mut detail) =
        evaluate(effective_region, blocked_page, hk_redirect, &ag);
    if !gemini_reachable {
        detail.push_str("（Gemini 页面请求失败）");
    } else if !blocked_page && region3.is_none() && region2.is_none() {
        detail.push_str("（Gemini 页面国家码未取到）");
    }
    RegionInfo {
        region: effective_region.map(str::to_string),
        gemini,
        antigravity,
        available: gemini && antigravity,
        detail,
    }
}

/// 综合各条判据给出 Gemini 与 Antigravity 各自的结论。
///
/// - Gemini：页面出现「地区不支持」提示（会话被拒）→ 不可用；国家码在 Gemini 黑名单
///   （含港/澳）→ 不可用；有码不在黑名单 → 可用；无码但被降级到香港（google.com.hk）
///   → 出口在港/澳 → 不可用；其余未知情况保持不误杀。
/// - Antigravity：后端位置检查的结果优先（Google 权威判定）；
///   检查不可用时按国家码/重定向推断，未知不误杀。
pub fn evaluate(
    region: Option<&str>,
    blocked_page: bool,
    hk_redirect: bool,
    ag: &AgProbe,
) -> (bool, bool, String) {
    let mut details: Vec<String> = Vec::new();
    let antigravity = match ag {
        AgProbe::Available => {
            details.push("Antigravity 后端位置检查通过".to_string());
            true
        }
        AgProbe::Denied(code) => {
            details.push(format!(
                "Antigravity 位置被拒（Google 检出: {}）",
                code.clone().unwrap_or_else(|| "未知".to_string())
            ));
            false
        }
        AgProbe::Unknown => {
            let blocked = region.is_some_and(is_ag_unsupported_region);
            if blocked {
                details.push(format!(
                    "出口地区 {} 不支持 Antigravity",
                    region.unwrap_or("??")
                ));
            } else {
                details.push("Antigravity 位置检查不可用（按地区名单推断）".to_string());
            }
            !blocked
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
/// `use_tls` 为真时先做 TLS 握手；探测用途不校验证书链（只读取公开接口）。
/// `max_body == 0` 表示仅读取响应头（拿到 `\r\n\r\n` 即结束）。
async fn http_get(
    node: &NodeConfig,
    host: &str,
    port: u16,
    use_tls: bool,
    path: &str,
    timeout: Duration,
    max_body: usize,
) -> Result<HttpReply, String> {
    tokio::time::timeout(
        timeout,
        http_get_inner(node, host, port, use_tls, path, timeout, max_body),
    )
    .await
    .map_err(|_| format!("请求超时（>{}s）", timeout.as_secs()))?
}

async fn http_get_inner(
    node: &NodeConfig,
    host: &str,
    port: u16,
    use_tls: bool,
    path: &str,
    timeout: Duration,
    max_body: usize,
) -> Result<HttpReply, String> {
    let address = Address::Domain(host.to_string());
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
}
