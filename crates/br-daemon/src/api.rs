//! 本地控制接口：明文 HTTP/1.1，仅监听配置中的 `api` 地址（默认 127.0.0.1）。
//!
//! 端点：
//!
//! - `GET /`：帮助文本
//! - `GET /ui`、`/ui.css`、`/ui.js`：内嵌 Web 管理面板（带 ETag，可 304 复用缓存）
//! - `GET /ui/wechat-pay.png`：关于页赞赏码（**需要令牌**；图片只以密文内嵌，运行时解密）
//! - `GET /status`：进程、配置与策略概况
//! - `GET /stats`：流量与连接统计
//! - `GET /nodes`：节点列表、选中项与健康状态
//! - `GET /connections`：活跃 TCP 连接（目标、路由、进程、实时字节数）
//! - `GET /logs?since=<seq>&limit=<n>`：环形日志（实时）
//! - `GET /history/logs?level=<level>&since_ms=<ms>&limit=<n>`：历史日志（数据库）
//! - `GET /history/traffic?since_secs=<sec>&until_secs=<sec>&limit=<n>`：流量采样（只保留最新一轮）
//! - `GET /history/latency?node=<name>&since_ms=<ms>&limit=<n>`：测速结果（每个节点只留最近一次）
//! - `GET /config/raw`、`POST /config/raw`：读写配置文件原文（面板的原始配置编辑器）
//! - `POST /reload`：重新读取配置文件
//! - `POST /select?name=<node>`：切换选中节点并写回配置
//! - `POST /strategy?value=auto|manual`：切换节点选择策略
//! - `POST /probe`：立即对所有节点测速
//! - `POST /subscription/update`：立即更新订阅
//! - `POST /prune`：按保留期清理历史
//! - `POST /history/clear`：清空历史记录
//! - `GET /system-proxy`、`POST /system-proxy/enable?mode=global|pac|disable`：系统代理
//! - `GET /pac`：生成 PAC 脚本（把配置分流规则编译成 `FindProxyForURL`）
//! - `GET /autostart`、`POST /autostart/enable|disable`：开机自启
//! - `POST /shortcut`：创建桌面快捷方式
//! - `POST /shutdown`：优雅退出守护进程
//! - `POST /restart`：调用同目录的 `start.sh restart` 重启守护进程（路由器部署）
//!
//! 配置了 `api_token` 时，除 `/`、`/ui` 与 `/pac` 外的端点都需要携带令牌：
//! `Authorization: Bearer <token>`、`X-Api-Token: <token>` 或 `?token=<token>`。
//! `/pac` 免鉴权是浏览器的硬约束（AutoConfigURL 无法携带令牌），
//! 该端点只输出分流规则编译结果，且 api 监听回环地址。
//! 所有端点默认返回 JSON；加 `format=text` 返回便于终端阅读的纯文本。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use br_core::config::{percent_decode, Strategy};
use br_core::db;
use br_core::error::{Error, Result};
use br_core::log;

use crate::json;
use crate::state::AppState;
use crate::tasks;

const MAX_REQUEST_HEAD: usize = 16 * 1024;
/// 请求正文上限（批量导入节点用；4 MiB 足够放几十万条链接）。
const MAX_REQUEST_BODY: usize = 4 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// keep-alive 连接在两次请求之间的最长空闲时间。
const KEEP_ALIVE_IDLE: Duration = Duration::from_secs(30);

const UI_HTML: &str = include_str!("ui.html");
const UI_CSS: &str = include_str!("ui.css");
const UI_JS: &str = include_str!("ui.js");

/// 关于页的微信赞赏收款码：**只以密文形式内嵌**，由 `br_core::donate` 在进程内解密。
///
/// 明文 PNG 不随二进制分发，磁盘上不存在可被替换 / 可被直接拷走的图片。
fn ui_qr_png() -> std::result::Result<&'static [u8], br_core::donate::DonateError> {
    br_core::donate::qr_png()
}

static HTML_ETAG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static CSS_ETAG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static JS_ETAG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static QR_ETAG: std::sync::OnceLock<String> = std::sync::OnceLock::new();

const HELP_TEXT: &str = "BOOMRouter control api\n\
GET  /status\n\
GET  /stats\n\
GET  /nodes\n\
GET  /connections                active tcp connections\n\
GET  /ui                         web management panel\n\
GET  /ui.css  /ui.js             panel assets (etag cached)\n\
GET  /ui/wechat-pay.png          donate qr image (needs api token, etag cached)\n\
GET  /logs?since=<seq>&limit=<n>\n\
GET  /history/logs?level=<level>&since_ms=<ms>&limit=<n>\n\
GET  /history/traffic?since_secs=<sec>&until_secs=<sec>&limit=<n>\n\
GET  /history/latency?node=<name>&since_ms=<ms>&limit=<n>\n\
POST /reload\n\
POST /select?name=<node>\n\
POST /strategy?value=auto|manual\n\
POST /probe\n\
POST /probe/extra?target=<host:port>&label=<tag>\n\
GET  /probe/extra                  all extra probe results\n\
POST /probe/region                 region availability probe (Gemini / Antigravity / ChatGPT / Claude / Grok)\n\
GET  /probe/region                 region availability results\n\
POST /subscription/update\n\
GET  /subscriptions                  subscription sources and node counts\n\
POST /subscriptions/add?url=<url>\n\
POST /subscriptions/remove?url=<url>\n\
POST /prune\n\
POST /history/clear\n\
GET  /system-proxy\n\
POST /system-proxy/enable?mode=global|pac|geo\n\
POST /system-proxy/disable\n\
GET  /proxy-bypass                proxy bypass entries (always DIRECT)\n\
POST /proxy-bypass/set?items=a.com,ip:10.0.0.0/8\n\
GET  /config                      editable configuration snapshot\n\
GET  /rules                       route rules (user rules + builtin AI rules)\n\
POST /rules/add?text=<rule>       add a user rule (e.g. domain:claude.ai proxy node:auto)\n\
POST /rules/remove?index=<n>      remove a user rule by 1-based index\n\
GET  /config/raw                  raw configuration file text\n\
POST /config/raw                  overwrite configuration file (body = text)\n\
POST /config/set?key=<field>&value=<value>\n\
POST /config/process-rules?items=<process>:<action>,...\n\
GET  /launcher                       launcher presets and running processes\n\
POST /launcher/start?name=<preset>   start program via preset\n\
POST /launcher/start?program=<exe>&args=<args>  start program with proxy env\n\
POST /launcher/stop?pid=<pid>\n\
POST /launcher/preset/set?name=<n>&program=<exe>&args=<args>\n\
POST /launcher/preset/remove?name=<n>\n\
GET  /profiles                    saved configuration profiles\n\
POST /profile/switch?name=<profile>\n\
POST /profile/save?name=<profile>\n\
POST /profile/create?name=<profile>\n\
POST /profile/delete?name=<profile>\n\
GET  /pac\n\
GET  /autostart\n\
POST /autostart/enable\n\
POST /autostart/disable\n\
POST /shortcut\n\
POST /shutdown\n\
POST /restart                     restart the daemon via start.sh restart\n\
add ?format=text for human readable output\n\
when api_token is configured send Authorization: Bearer <token>\n";

pub async fn serve(state: Arc<AppState>) -> Result<()> {
    let address = state.runtime().config.api.clone();
    let listener = TcpListener::bind(&address)
        .await
        .map_err(|e| Error::Io(e).context(&format!("bind api {address}")))?;
    let local = listener
        .local_addr()
        .map_err(|e| Error::Io(e).context("api local_addr"))?;
    br_core::info!("control api listening on {local}");
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let state = state.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_api(stream, state).await {
                        br_core::debug!("api connection from {peer} ended: {error}");
                    }
                });
            }
            Err(error) => {
                br_core::warn!("api accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

struct Request {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    /// HTTP/1.1 默认保持连接；HTTP/1.0 默认关闭。
    is_http11: bool,
    /// 请求正文（POST 用；按 Content-Length 读取）。
    body: String,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// 是否复用本次 TCP 连接继续处理下一个请求。
    fn wants_keep_alive(&self) -> bool {
        match self.header("connection") {
            Some(value) => {
                let lower = value.to_ascii_lowercase();
                if lower.contains("close") {
                    false
                } else if lower.contains("keep-alive") {
                    true
                } else {
                    self.is_http11
                }
            }
            None => self.is_http11,
        }
    }
}

struct Response {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: String,
    /// 二进制响应体（如 PNG 赞赏码）；为 `Some` 时忽略 `body`。
    binary: Option<&'static [u8]>,
    etag: Option<&'static str>,
    cache_control: &'static str,
}

impl Response {
    fn json(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            body,
            binary: None,
            etag: None,
            cache_control: "no-store",
        }
    }

    fn text(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type: "text/plain; charset=utf-8",
            body,
            binary: None,
            etag: None,
            cache_control: "no-store",
        }
    }

    /// PAC 脚本响应：MIME 必须是 `application/x-ns-proxy-autoconfig`，
    /// 否则部分浏览器会拒绝把响应体当 PAC 执行。
    fn pac(body: String) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: "application/x-ns-proxy-autoconfig",
            body,
            binary: None,
            etag: None,
            cache_control: "no-store",
        }
    }

    fn error(status: u16, reason: &'static str, message: &str) -> Self {
        let body = format!("{{\"ok\":false,\"error\":{}}}", json::string(message));
        Self::json(status, reason, body)
    }

    /// 带 ETag 的内嵌静态资源：命中 `If-None-Match` 时返回 304，省掉整段响应体。
    fn asset(content_type: &'static str, body: &'static str, etag: &'static str) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type,
            body: body.to_string(),
            binary: None,
            etag: Some(etag),
            cache_control: "no-cache",
        }
    }

    /// 二进制内嵌静态资源（PNG 等）：响应体直接写字节，不做 UTF-8 转换。
    fn binary_asset(content_type: &'static str, bytes: &'static [u8], etag: &'static str) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type,
            body: String::new(),
            binary: Some(bytes),
            etag: Some(etag),
            cache_control: "no-cache",
        }
    }

    fn not_modified(content_type: &'static str, etag: &'static str) -> Self {
        Self {
            status: 304,
            reason: "Not Modified",
            content_type,
            body: String::new(),
            binary: None,
            etag: Some(etag),
            cache_control: "no-cache",
        }
    }
}

async fn handle_api(mut stream: TcpStream, state: Arc<AppState>) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let mut pending: Vec<u8> = Vec::with_capacity(1024);
    let mut is_first = true;
    loop {
        let timeout = if is_first {
            REQUEST_TIMEOUT
        } else {
            KEEP_ALIVE_IDLE
        };
        let head = match read_request_head(&mut stream, &mut pending, timeout).await {
            Ok(Some(head)) => head,
            Ok(None) => return Ok(()),
            Err(error) => return Err(error),
        };
        is_first = false;
        let request = match parse_request(&head) {
            Ok(request) => request,
            Err(error) => {
                let response = Response::error(400, "Bad Request", &error.to_string());
                write_response(&mut stream, response, false).await?;
                return Ok(());
            }
        };
        let wants_text = query_param(&request.query, "format")
            .map(|value| value.eq_ignore_ascii_case("text"))
            .unwrap_or(false);
        // 带正文的 POST（如批量导入节点）要先把正文读出来。
        let mut request = request;
        if request.method.eq_ignore_ascii_case("POST") {
            let is_chunked = request
                .header("transfer-encoding")
                .map(|value| value.to_ascii_lowercase().contains("chunked"))
                .unwrap_or(false);
            let length = request
                .header("content-length")
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let read = if is_chunked {
                read_chunked_body(&mut stream, &mut pending, REQUEST_TIMEOUT).await
            } else if length > 0 {
                read_request_body(&mut stream, &mut pending, length, REQUEST_TIMEOUT).await
            } else {
                Ok(String::new())
            };
            if let Ok(body) = read {
                request.body = body;
            } else if let Err(error) = read {
                let response = Response::error(400, "Bad Request", &error.to_string());
                write_response(&mut stream, response, false).await?;
                return Ok(());
            }
        }
        if !is_valid_host(&state, &request) {
            let response = Response::error(403, "Forbidden", "invalid host header");
            write_response(&mut stream, response, false).await?;
            return Ok(());
        }
        if request.method.eq_ignore_ascii_case("POST") && !is_same_origin(&state, &request) {
            let response = Response::error(403, "Forbidden", "cross-origin post rejected");
            write_response(&mut stream, response, false).await?;
            return Ok(());
        }
        // /pac 是浏览器的 AutoConfigURL，无法携带 token；api 只监听回环地址，脚本仅含分流规则。
        // /ui/wechat-pay.png 不在公开名单里：赞赏码由面板脚本带 Authorization 头拉取，
        // 需要令牌才能取到，避免任何能访问控制端口的人直接拷走收款码。
        let is_public = is_public_path(&request.path);
        let response = if !is_public && !is_authorized(&state, &request) {
            Response::error(401, "Unauthorized", "missing or invalid api token")
        } else {
            route_request(&state, &request, wants_text).await
        };
        let keep_alive = request.wants_keep_alive() && response.status != 400;
        write_response(&mut stream, response, keep_alive).await?;
        if !keep_alive {
            return Ok(());
        }
    }
}

/// 无需令牌即可访问的路径（静态面板资源与 PAC 脚本）。
///
/// 赞赏码 `/ui/wechat-pay.png` **不在**名单里：它由面板脚本带 `Authorization`
/// 头拉取，需要令牌才能取到，避免任何能访问控制端口的人直接拷走收款码。
fn is_public_path(path: &str) -> bool {
    matches!(path, "/" | "/ui" | "/ui.css" | "/ui.js" | "/pac")
}

/// 校验控制接口令牌；未配置令牌时一律放行（仅建议监听回环地址）。
fn is_authorized(state: &AppState, request: &Request) -> bool {
    let runtime = state.runtime();
    let Some(expected) = runtime.config.api_token.as_deref() else {
        return true;
    };
    if let Some(value) = request.header("authorization") {
        let trimmed = value.trim();
        let token = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "));
        if let Some(token) = token {
            if constant_time_eq(token.trim(), expected) {
                return true;
            }
        }
    }
    if let Some(value) = request.header("x-api-token") {
        if constant_time_eq(value.trim(), expected) {
            return true;
        }
    }
    if let Some(value) = query_param(&request.query, "token") {
        if constant_time_eq(&value, expected) {
            return true;
        }
    }
    false
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    let max_len = left.len().max(right.len());
    let mut diff = u8::from(left.len() != right.len());
    for i in 0..max_len {
        let a = left.get(i).copied().unwrap_or(0);
        let b = right.get(i).copied().unwrap_or(0);
        diff |= a ^ b;
    }
    diff == 0
}

fn extract_host_without_port(authority: &str) -> &str {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return ip;
        }
    }
    trimmed
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(trimmed)
}

fn is_allowed_api_host(state: &AppState, host: &str) -> bool {
    let host = extract_host_without_port(host);
    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1" {
        return true;
    }
    let runtime = state.runtime();
    let api_host = extract_host_without_port(&runtime.config.api);
    if api_host == "0.0.0.0" || api_host == "::" {
        return host.parse::<std::net::IpAddr>().is_ok();
    }
    host.eq_ignore_ascii_case(api_host)
}

/// 防止 DNS 重绑定：校验 Host 头是否为回环或配置的监听地址。
fn is_valid_host(state: &AppState, request: &Request) -> bool {
    match request.header("host") {
        Some(host) => is_allowed_api_host(state, host),
        None => !request.is_http11,
    }
}

/// 防止跨站 POST（CSRF）：若浏览器携带 Origin / Referer，必须与允许的本地地址一致。
fn is_same_origin(state: &AppState, request: &Request) -> bool {
    if let Some(origin) = request.header("origin") {
        let trimmed = origin.trim();
        if trimmed.eq_ignore_ascii_case("null") {
            return false;
        }
        let authority = trimmed
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(trimmed)
            .split('/')
            .next()
            .unwrap_or("");
        return is_allowed_api_host(state, authority);
    }
    if let Some(referer) = request.header("referer") {
        let trimmed = referer.trim();
        if let Some((_, rest)) = trimmed.split_once("://") {
            let authority = rest.split('/').next().unwrap_or("");
            return is_allowed_api_host(state, authority);
        }
        return false;
    }
    true
}

async fn read_request_head(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
    timeout: Duration,
) -> Result<Option<String>> {
    let future = async {
        let mut chunk = [0u8; 2048];
        loop {
            if let Some(position) = pending.windows(4).position(|window| window == b"\r\n\r\n") {
                let head_bytes: Vec<u8> = pending.drain(..position).collect();
                // 丢掉分隔符 \r\n\r\n
                pending.drain(..4.min(pending.len()));
                return String::from_utf8(head_bytes)
                    .map(Some)
                    .map_err(|_| Error::protocol("api request head is not valid UTF-8"));
            }
            if pending.len() > MAX_REQUEST_HEAD {
                return Err(Error::protocol("api request head too large"));
            }
            let read = stream
                .read(&mut chunk)
                .await
                .map_err(|e| Error::Io(e).context("api request read"))?;
            if read == 0 {
                // 请求之间客户端正常断开：不算错误，直接结束连接。
                if pending.is_empty() {
                    return Ok(None);
                }
                return Err(Error::protocol(
                    "api connection closed before request head completed",
                ));
            }
            pending.extend_from_slice(&chunk[..read]);
        }
    };
    match tokio::time::timeout(timeout, future).await {
        Ok(result) => result,
        Err(_) => Err(Error::Timeout.context("api request head")),
    }
}

/// 按 Content-Length 读取请求正文（上限 `MAX_REQUEST_BODY`）。
async fn read_request_body(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
    length: usize,
    timeout: Duration,
) -> Result<String> {
    if length > MAX_REQUEST_BODY {
        return Err(Error::protocol("api request body too large"));
    }
    let future = async {
        while pending.len() < length {
            let mut chunk = [0u8; 8192];
            let read = stream
                .read(&mut chunk)
                .await
                .map_err(|e| Error::Io(e).context("api request body read"))?;
            if read == 0 {
                return Err(Error::protocol(
                    "api connection closed before request body completed",
                ));
            }
            pending.extend_from_slice(&chunk[..read]);
        }
        let body = pending.drain(..length).collect::<Vec<u8>>();
        String::from_utf8(body).map_err(|_| Error::protocol("api request body is not valid UTF-8"))
    };
    match tokio::time::timeout(timeout, future).await {
        Ok(result) => result,
        Err(_) => Err(Error::Timeout.context("api request body")),
    }
}

/// 按 chunked 传输编码读取请求正文（上限 `MAX_REQUEST_BODY`）。
///
/// 客户端未提供 Content-Length 时（Node 的 http.request、浏览器 fetch 等）会走这条路。
async fn read_chunked_body(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
    timeout: Duration,
) -> Result<String> {
    let future = async {
        let mut body: Vec<u8> = Vec::new();
        loop {
            let line = read_crlf_line(stream, pending).await?;
            // chunk-size 后面可能跟扩展（形如 ";key=value"）。
            let size_text = line.split(';').next().unwrap_or("").trim().to_string();
            if size_text.is_empty() {
                return Err(Error::protocol("api request chunk size is missing"));
            }
            let size = usize::from_str_radix(&size_text, 16)
                .map_err(|_| Error::protocol("api request chunk size is not hexadecimal"))?;
            if size == 0 {
                // 末块：后面可能还有 trailer 头，读到空行为止。
                let _ = read_crlf_line(stream, pending).await?;
                break;
            }
            if body.len() + size > MAX_REQUEST_BODY {
                return Err(Error::protocol("api request body too large"));
            }
            while pending.len() < size + 2 {
                let mut chunk = [0u8; 8192];
                let read = stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| Error::Io(e).context("api request chunk read"))?;
                if read == 0 {
                    return Err(Error::protocol(
                        "api connection closed before request chunk completed",
                    ));
                }
                pending.extend_from_slice(&chunk[..read]);
            }
            let data: Vec<u8> = pending.drain(..size).collect();
            body.extend_from_slice(&data);
            let terminator: Vec<u8> = pending.drain(..2).collect();
            if terminator != b"\r\n" {
                return Err(Error::protocol("api request chunk is not terminated by CRLF"));
            }
        }
        String::from_utf8(body).map_err(|_| Error::protocol("api request body is not valid UTF-8"))
    };
    match tokio::time::timeout(timeout, future).await {
        Ok(result) => result,
        Err(_) => Err(Error::Timeout.context("api request body")),
    }
}

/// 读取一行 CRLF 结尾的文本（不含行尾的 CRLF）。
async fn read_crlf_line(stream: &mut TcpStream, pending: &mut Vec<u8>) -> Result<String> {
    loop {
        if let Some(position) = pending.windows(2).position(|window| window == b"\r\n") {
            let line: Vec<u8> = pending.drain(..position).collect();
            pending.drain(..2);
            return String::from_utf8(line)
                .map_err(|_| Error::protocol("api request line is not valid UTF-8"));
        }
        if pending.len() > MAX_REQUEST_HEAD {
            return Err(Error::protocol("api request line too large"));
        }
        let mut chunk = [0u8; 1024];
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|e| Error::Io(e).context("api request line read"))?;
        if read == 0 {
            return Err(Error::protocol(
                "api connection closed before request line completed",
            ));
        }
        pending.extend_from_slice(&chunk[..read]);
    }
}

fn parse_request(head: &str) -> Result<Request> {
    let mut lines = head.split("\r\n");
    let first_line = lines
        .next()
        .ok_or_else(|| Error::protocol("empty HTTP request"))?;
    let mut parts = first_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| Error::protocol("missing HTTP method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| Error::protocol("missing HTTP target"))?;
    let version = parts
        .next()
        .ok_or_else(|| Error::protocol("missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(Error::protocol(format!(
            "unsupported HTTP version {version:?}"
        )));
    }
    let is_http11 = version == "HTTP/1.1";
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (target.to_string(), String::new()),
    };
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    Ok(Request {
        method,
        path,
        query,
        headers,
        is_http11,
        body: String::new(),
    })
}

async fn route_request(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let method = request.method.as_str();
    let path = request.path.as_str();
    match (method, path) {
        ("GET", "/") => Response::text(200, "OK", HELP_TEXT.to_string()),
        ("GET", "/ui") => asset_response(
            request,
            "text/html; charset=utf-8",
            UI_HTML,
            &HTML_ETAG,
        ),
        ("GET", "/ui.css") => asset_response(request, "text/css; charset=utf-8", UI_CSS, &CSS_ETAG),
        ("GET", "/ui.js") => asset_response(
            request,
            "application/javascript; charset=utf-8",
            UI_JS,
            &JS_ETAG,
        ),
        ("GET", "/ui/wechat-pay.png") => match ui_qr_png() {
            Ok(png) => binary_asset_response(request, "image/png", png, &QR_ETAG),
            Err(error) => Response::error(
                500,
                "Internal Server Error",
                &format!("donate qr unavailable: {error}"),
            ),
        },
        ("GET", "/status") => status_response(state, wants_text),
        ("GET", "/stats") => stats_response(state, wants_text),
        ("GET", "/pool") => pool_response(state, wants_text),
        ("GET", "/nodes") => nodes_response(state, wants_text),
        ("POST", "/nodes/add") => node_add_response(state, request, wants_text),
        ("POST", "/nodes/import") => node_import_response(state, request, wants_text),
        ("POST", "/nodes/remove") => node_remove_response(state, request, wants_text),
        ("GET", "/connections") => connections_response(state, wants_text),
        ("GET", "/logs") => logs_response(request, wants_text),
        ("GET", "/history/logs") => history_logs_response(state, request, wants_text),
        ("GET", "/history/traffic") => history_traffic_response(state, request, wants_text),
        ("GET", "/history/latency") => history_latency_response(state, request, wants_text),
        ("POST", "/reload") => reload_response(state, wants_text),
        ("POST", "/select") => select_response(state, request, wants_text),
        ("POST", "/strategy") => strategy_response(state, request, wants_text),
        ("POST", "/pool/enable") => pool_enable_response(state, request, wants_text),
        ("POST", "/pool/disable") => pool_disable_response(state, wants_text),
        ("POST", "/pool/settings") => pool_settings_response(state, request, wants_text),
        ("GET", "/pool/contributors") => pool_contributors_response(state, request).await,
        ("POST", "/pool/connect") => pool_connect_response(state, request).await,
        ("POST", "/probe") => probe_response(state, wants_text).await,
        ("POST", "/probe/extra") => extra_probe_response(state, request, wants_text).await,
        ("GET", "/probe/extra") => extra_probe_list_response(state, wants_text),
        ("POST", "/probe/region") => region_probe_response(state, wants_text).await,
        ("GET", "/probe/region") => region_probe_list_response(state, wants_text),
        ("POST", "/subscription/update") => subscription_update_response(state, request, wants_text).await,
        ("GET", "/subscriptions") => subscriptions_response(state, wants_text),
        ("POST", "/subscriptions/add") => subscription_add_response(state, request, wants_text),
        ("POST", "/subscriptions/remove") => subscription_remove_response(state, request, wants_text),
        ("POST", "/prune") => prune_response(state, wants_text),
        ("POST", "/history/clear") => clear_history_response(state, wants_text),
        ("GET", "/system-proxy") => system_proxy_response(wants_text),
        ("GET", "/pac") => pac_response(state, &request.query),
        ("GET", "/listen") => listen_response(state, wants_text),
        ("POST", "/listen/set") => listen_set_response(state, request, wants_text),
        ("GET", "/proxy-bypass") => proxy_bypass_response(state, wants_text),
        ("POST", "/proxy-bypass/set") => proxy_bypass_set_response(state, request, wants_text),
        ("GET", "/config") => config_response(state, wants_text),
        ("GET", "/rules") => rules_response(state, wants_text),
        ("POST", "/rules/add") => rule_add_response(state, request, wants_text),
        ("POST", "/rules/update") => rule_update_response(state, request, wants_text),
        ("POST", "/rules/remove") => rule_remove_response(state, request, wants_text),
        ("POST", "/rules/ai/add") => ai_rule_add_response(state, request, wants_text),
        ("POST", "/rules/ai/update") => ai_rule_update_response(state, request, wants_text),
        ("POST", "/rules/ai/remove") => ai_rule_remove_response(state, request, wants_text),
        ("GET", "/config/raw") => config_raw_response(state, wants_text),
        ("POST", "/config/raw") => config_raw_write_response(state, request, wants_text),
        ("POST", "/config/set") => config_set_response(state, request, wants_text),
        ("POST", "/config/process-rules") => process_rules_response(state, request, wants_text),
        ("GET", "/launcher") => launcher_response(state, wants_text),
        ("POST", "/launcher/start") => launcher_start_response(state, request, wants_text),
        ("POST", "/launcher/stop") => launcher_stop_response(state, request, wants_text),
        ("POST", "/launcher/preset/set") => launcher_preset_set_response(state, request, wants_text),
        ("POST", "/launcher/preset/remove") => {
            launcher_preset_remove_response(state, request, wants_text)
        }
        ("GET", "/profiles") => profiles_response(state, wants_text),
        ("POST", "/profile/switch") => profile_switch_response(state, request, wants_text),
        ("POST", "/profile/save") => profile_save_response(state, request, wants_text),
        ("POST", "/profile/create") => profile_create_response(state, request, wants_text),
        ("POST", "/profile/delete") => profile_delete_response(state, request, wants_text),
        ("POST", "/system-proxy/enable") => system_proxy_enable_response(state, request, wants_text),
        ("POST", "/system-proxy/disable") => system_proxy_disable_response(wants_text),
        ("GET", "/autostart") => autostart_response(wants_text),
        ("POST", "/autostart/enable") => autostart_enable_response(state, wants_text),
        ("POST", "/autostart/disable") => autostart_disable_response(wants_text),
        ("POST", "/shortcut") => shortcut_response(state, wants_text),
        ("POST", "/shutdown") => shutdown_response(state, wants_text),
        ("POST", "/restart") => restart_response(state, wants_text),
        (
            _,
            "/status"
            | "/stats"
            | "/pool"
            | "/nodes"
            | "/nodes/add"
            | "/nodes/import"
            | "/nodes/remove"
            | "/connections"
            | "/logs"
            | "/history/logs"
            | "/history/traffic"
            | "/history/latency"
            | "/reload"
            | "/select"
            | "/strategy"
            | "/pool/enable"
            | "/pool/disable"
            | "/pool/settings"
            | "/pool/contributors"
            | "/pool/connect"
            | "/probe"
            | "/probe/extra"
            | "/probe/region"
            | "/subscription/update"
            | "/subscriptions"
            | "/subscriptions/add"
            | "/subscriptions/remove"
            | "/prune"
            | "/history/clear"
            | "/system-proxy"
            | "/system-proxy/enable"
            | "/system-proxy/disable"
            | "/proxy-bypass"
            | "/proxy-bypass/set"
            | "/listen"
            | "/listen/set"
            | "/config"
            | "/rules"
            | "/rules/add"
            | "/rules/update"
            | "/rules/remove"
            | "/rules/ai/add"
            | "/rules/ai/update"
            | "/rules/ai/remove"
            | "/config/raw"
            | "/config/set"
            | "/config/process-rules"
            | "/profiles"
            | "/profile/switch"
            | "/profile/save"
            | "/profile/create"
            | "/profile/delete"
            | "/pac"
            | "/autostart"
            | "/autostart/enable"
            | "/autostart/disable"
            | "/shortcut"
            | "/shutdown"
            | "/restart",
        ) => Response::error(405, "Method Not Allowed", "method not allowed for this endpoint"),
        _ => Response::error(404, "Not Found", "unknown endpoint"),
    }
}

/// FNV-1a 64 位哈希，仅用于生成内嵌资源的 ETag（不用于安全目的）。
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn asset_etag(slot: &'static std::sync::OnceLock<String>, content: &[u8]) -> &'static str {
    slot.get_or_init(|| format!("\"{:016x}\"", fnv1a64(content)))
        .as_str()
}

/// 判断请求的 `If-None-Match` 是否命中给定 ETag（兼容弱校验 `W/` 前缀与多值列表）。
fn if_none_match_hits(request: &Request, etag: &str) -> bool {
    request.header("if-none-match").is_some_and(|value| {
        value.split(',').any(|part| {
            let candidate = part.trim();
            candidate == etag || candidate.trim_start_matches("W/") == etag
        })
    })
}

/// 静态资源响应：浏览器带 `If-None-Match` 且命中时返回 304，后续刷新只传几十字节头。
fn asset_response(
    request: &Request,
    content_type: &'static str,
    body: &'static str,
    slot: &'static std::sync::OnceLock<String>,
) -> Response {
    let etag = asset_etag(slot, body.as_bytes());
    if if_none_match_hits(request, etag) {
        return Response::not_modified(content_type, etag);
    }
    Response::asset(content_type, body, etag)
}

/// 二进制静态资源响应（带 ETag / 304 复用）。
fn binary_asset_response(
    request: &Request,
    content_type: &'static str,
    bytes: &'static [u8],
    slot: &'static std::sync::OnceLock<String>,
) -> Response {
    let etag = asset_etag(slot, bytes);
    if if_none_match_hits(request, etag) {
        return Response::not_modified(content_type, etag);
    }
    Response::binary_asset(content_type, bytes, etag)
}

/// 把内部错误映射成 HTTP 响应。
fn win_error_response(error: Error) -> Response {
    match error {
        Error::Config(_) | Error::Unsupported(_) => {
            Response::error(400, "Bad Request", &error.to_string())
        }
        other => Response::error(500, "Internal Server Error", &other.to_string()),
    }
}

/// 生成 PAC 脚本：把配置分流规则编译成 `FindProxyForURL`，代理地址取 `listen`。
fn pac_response(state: &AppState, query: &str) -> Response {
    // `?mode=geo` 生成 GEO 脚本（中国直连/其余代理）；缺省按配置规则编译。
    let mode = query_param(query, "mode").unwrap_or_default();
    Response::pac(pac_script(state, &mode))
}

/// 生成 PAC 脚本内容。
///
/// 两种脚本都注入用户例外（bypass）条目：命中的目标始终直连。
fn pac_script(state: &AppState, mode: &str) -> String {
    let config = &state.runtime().config;
    // 系统里手加的例外（Internet 选项 → 例外）在 PAC 模式下会被 WinINET 忽略，
    // 这里翻译成内部条目一并注入脚本，否则用户在系统里配的例外形同虚设。
    let mut bypass = config.bypass.clone();
    for entry in crate::win::system_bypass_entries() {
        if !bypass.contains(&entry) {
            bypass.push(entry);
        }
    }
    let proxy = crate::local_proxy_addr(&config.listen);
    if mode == "geo" {
        crate::geo::generate_geo(&proxy, &bypass)
    } else {
        // 按配置的代理模式生成：直连 / 全局 / 规则分流。
        // （`mode_rules()` 在非「规则分流」模式下不返回用户规则，
        //   `effective_default_action()` 决定未命中时的动作。）
        crate::pac::generate(
            &config.mode_rules(),
            &bypass,
            config.effective_default_action(),
            &proxy,
        )
    }
}

/// 脚本内容版本号（FNV-1a 64 位）。
///
/// 写进 PAC URL 的 `v=` 参数：脚本内容变了版本就变，客户端会重新拉取 PAC；
/// 内容没变版本不变，不会白白触发一次重拉。
fn script_version(script: &str) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for byte in script.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// 构造 PAC 地址（带内容版本号，避免客户端用缓存的旧脚本）。
fn pac_url(state: &AppState, mode: &str) -> String {
    let config = &state.runtime().config;
    let api = &config.api;
    // 浏览器访问的是回环地址：监听在 0.0.0.0 / [::] 时必须用映射后的地址。
    let api = crate::local_proxy_addr(api);
    let version = script_version(&pac_script(state, mode));
    if mode == "geo" {
        format!("http://{api}/pac?mode=geo&v={version}")
    } else {
        format!("http://{api}/pac?v={version}")
    }
}

fn system_proxy_response(wants_text: bool) -> Response {
    match crate::win::system_proxy_state() {
        Ok(state) => {
            if wants_text {
                let text = format!(
                    "mode: {}\nenabled: {}\nserver: {}\nbypass: {}\npac_url: {}\n",
                    state.mode,
                    state.enabled,
                    state.server.as_deref().unwrap_or("(none)"),
                    state.bypass.as_deref().unwrap_or("(none)"),
                    state.pac_url.as_deref().unwrap_or("(none)")
                );
                return Response::text(200, "OK", text);
            }
            let body = format!(
                "{{\"enabled\":{},\"server\":{},\"bypass\":{},\"mode\":{},\"pac_url\":{}}}",
                state.enabled,
                json::opt_string(state.server.as_deref()),
                json::opt_string(state.bypass.as_deref()),
                json::string(&state.mode),
                json::opt_string(state.pac_url.as_deref())
            );
            Response::json(200, "OK", body)
        }
        Err(error) => win_error_response(error),
    }
}

/// 本实例的代理监听地址与控制接口地址（均已映射为回环地址）。
fn own_endpoints(state: &AppState) -> (String, String) {
    let runtime = state.runtime();
    (
        crate::local_proxy_addr(&runtime.config.listen),
        crate::local_proxy_addr(&runtime.config.api),
    )
}

fn system_proxy_enable_response(state: &AppState, request: &Request, wants_text: bool) -> Response {
    // `?mode=pac` 走 PAC 模式（AutoConfigURL 指向 /pac），缺省仍是全局模式。
    let mode = query_param(&request.query, "mode").unwrap_or_else(|| "global".to_string());
    let (listen, api) = own_endpoints(state);
    let result = match mode.as_str() {
        "pac" => crate::win::enable_pac_system_proxy(&pac_url(state, "pac"), &listen, &api),
        "geo" => crate::win::enable_pac_system_proxy(&pac_url(state, "geo"), &listen, &api),
        "global" => {
            let config = &state.runtime().config;
            // 全局模式例外走 Windows ProxyOverride（分号分隔）。
            let bypass_extra = config.bypass.join(";");
            crate::win::enable_system_proxy(&listen, &bypass_extra, &api)
        }
        other => {
            return Response::error(
                400,
                "Bad Request",
                &format!("unknown system proxy mode {other:?} (expected global|pac|geo)"),
            );
        }
    };
    match result {
        Ok(_) => system_proxy_response(wants_text),
        Err(error) => win_error_response(error),
    }
}

fn system_proxy_disable_response(wants_text: bool) -> Response {
    match crate::win::disable_system_proxy() {
        Ok(_) => system_proxy_response(wants_text),
        Err(error) => win_error_response(error),
    }
}

/// 地区可用性探测（`POST /probe/region`）：逐节点模拟建连、做真实 HTTPS 判定。
///
/// 响应带 gemini / antigravity / chatgpt / claude / grok 可用节点数（IPv4 出口），
/// 以及 IPv6 出口的对应计数（`v6_nodes` 个节点有 IPv6 出口）。
async fn region_probe_response(state: &Arc<AppState>, wants_text: bool) -> Response {
    match crate::tasks::run_region_probe_round(state).await {
        Ok(total) => {
            let results = state.region_snapshot();
            let gemini = results.values().filter(|info| info.gemini).count();
            let antigravity = results.values().filter(|info| info.antigravity).count();
            let chatgpt = results.values().filter(|info| info.chatgpt).count();
            let claude = results.values().filter(|info| info.claude).count();
            let grok = results.values().filter(|info| info.grok).count();
            let v6_nodes = results.values().filter(|info| info.v6.is_some()).count();
            let v6_gemini = results
                .values()
                .filter(|info| info.v6.as_ref().is_some_and(|v6| v6.gemini))
                .count();
            let v6_antigravity = results
                .values()
                .filter(|info| info.v6.as_ref().is_some_and(|v6| v6.antigravity))
                .count();
            let v6_chatgpt = results
                .values()
                .filter(|info| info.v6.as_ref().is_some_and(|v6| v6.chatgpt))
                .count();
            let v6_claude = results
                .values()
                .filter(|info| info.v6.as_ref().is_some_and(|v6| v6.claude))
                .count();
            let v6_grok = results
                .values()
                .filter(|info| info.v6.as_ref().is_some_and(|v6| v6.grok))
                .count();
            let family_diff = results.values().filter(|info| info.has_family_difference()).count();
            br_core::info!(
                "region probe completed: gemini {gemini}/{total}, antigravity {antigravity}/{total}, \
chatgpt {chatgpt}/{total}, claude {claude}/{total}, grok {grok}/{total} node(s) usable; \
v6 egress {v6_nodes}/{total} node(s), family differences {family_diff}"
            );
            if wants_text {
                Response::text(
                    200,
                    "OK",
                    format!(
                        "region probe finished: {total} node(s), gemini {gemini}/{total}, \
antigravity {antigravity}/{total}, chatgpt {chatgpt}/{total}, claude {claude}/{total}, \
grok {grok}/{total}; ipv6 egress {v6_nodes}/{total}, \
gemini {v6_gemini}/{v6_nodes}, antigravity {v6_antigravity}/{v6_nodes}, \
chatgpt {v6_chatgpt}/{v6_nodes}, claude {v6_claude}/{v6_nodes}, grok {v6_grok}/{v6_nodes}; \
family differences {family_diff}\n"
                    ),
                )
            } else {
                Response::json(
                    200,
                    "OK",
                    format!(
                        "{{\"ok\":true,\"nodes\":{total},\"gemini\":{gemini},\"antigravity\":{antigravity},\
\"chatgpt\":{chatgpt},\"claude\":{claude},\"grok\":{grok},\"v6_nodes\":{v6_nodes},\
\"v6_gemini\":{v6_gemini},\"v6_antigravity\":{v6_antigravity},\"v6_chatgpt\":{v6_chatgpt},\
\"v6_claude\":{v6_claude},\"v6_grok\":{v6_grok},\"family_diff\":{family_diff}}}"
                    ),
                )
            }
        }
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 地区可用性探测结果（`GET /probe/region`）。
///
/// 除节点列表外还返回 `updated_at`（最近一轮评估的 Unix 秒，0 = 还没评估过）
/// 与 `ttl_secs`（结果保留时长，默认 3600 秒）：前端据此判断结果是否过期。
fn region_probe_list_response(state: &AppState, wants_text: bool) -> Response {
    let results = state.region_snapshot();
    let updated_at = state.region_updated_at();
    let ttl_secs = crate::state::REGION_RESULTS_TTL_SECS;
    if wants_text {
        let mut text = String::new();
        text.push_str(&format!("updated_at: {updated_at}\nttl_secs: {ttl_secs}\n"));
        for (node, info) in &results {
            text.push_str(&format!(
                "{node}: {} ({})\n",
                info.summary(),
                info.detail
            ));
        }
        return Response::text(200, "OK", text);
    }
    let mut entries: Vec<String> = Vec::new();
    for (node, info) in &results {
        // IPv6 出口：节点没有 IPv6 出口时为 null（与「IPv6 出口存在但不可用」区分开）。
        let v6 = match &info.v6 {
            Some(v6) => format!(
                "{{\"region\":{},\"gemini\":{},\"antigravity\":{},\"chatgpt\":{},\"claude\":{},\
\"grok\":{},\"detail\":{}}}",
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
        entries.push(format!(
            "{{\"node\":{},\"region\":{},\"gemini\":{},\"antigravity\":{},\"chatgpt\":{},\"claude\":{},\
\"grok\":{},\"available\":{},\"detail\":{},\"v6\":{},\"family_diff\":{}}}",
            json::string(node),
            json::opt_string(info.region.as_deref()),
            info.gemini,
            info.antigravity,
            info.chatgpt,
            info.claude,
            info.grok,
            info.available,
            json::string(&info.detail),
            v6,
            info.has_family_difference()
        ));
    }
    Response::json(
        200,
        "OK",
        format!(
            "{{\"updated_at\":{updated_at},\"ttl_secs\":{ttl_secs},\"nodes\":[{}]}}",
            entries.join(",")
        ),
    )
}

/// 配置快照响应（`GET /config`）。
fn config_response(state: &AppState, wants_text: bool) -> Response {
    let view = crate::settings::config_view(state);
    if wants_text {
        let mut text = String::new();
        text.push_str(&format!("listen: {}\n", view.listen));
        text.push_str(&format!("api: {}\n", view.api));
        text.push_str(&format!("probe_target: {}\n", view.probe_target));
        text.push_str(&format!("probe_interval: {}\n", view.probe_interval));
        text.push_str(&format!("probe_timeout: {}\n", view.probe_timeout));
        text.push_str(&format!("strategy: {}\n", view.strategy));
        text.push_str(&format!(
            "subscription: {}\n",
            view.subscription.as_deref().unwrap_or("(none)")
        ));
        text.push_str(&format!(
            "selected: {}\n",
            view.selected.as_deref().unwrap_or("(none)")
        ));
        text.push_str(&format!("tun_bypass: {}\n", view.tun_bypass.join(",")));
        text.push_str(&format!(
            "log_retention_minutes: {}\n",
            view.log_retention_minutes
        ));
        text.push_str(&format!("max_db_mb: {}\n", view.max_db_mb));
        text.push_str(&format!("config_path: {}\n", view.config_path));
        text.push_str(&format!("current_profile: {}\n", view.current_profile));
        return Response::text(200, "OK", text);
    }
    let rules: Vec<String> = view.rules.iter().map(|rule| json::string(rule)).collect();
    let builtin_ai_rules: Vec<String> = view
        .builtin_ai_rules
        .iter()
        .map(|rule| json::string(rule))
        .collect();
    let process_rules: Vec<String> = view
        .process_rules
        .iter()
        .map(|rule| {
            format!(
                "{{\"process\":{},\"action\":{}}}",
                json::string(&rule.process),
                json::string(rule.action.as_str())
            )
        })
        .collect();
    let bypass: Vec<String> = view.bypass.iter().map(|item| json::string(item)).collect();
    let tun_bypass: Vec<String> = view
        .tun_bypass
        .iter()
        .map(|item| json::string(item))
        .collect();
    let dns_servers: Vec<String> = view
        .dns_servers
        .iter()
        .map(|item| json::string(item))
        .collect();
    let dns_domestic: Vec<String> = view
        .dns_domestic
        .iter()
        .map(|item| json::string(item))
        .collect();
    let profiles: Vec<String> = view
        .profiles
        .iter()
        .map(|name| json::string(name))
        .collect();
    let body = format!(
        "{{\"listen\":{},\"api\":{},\"tun\":{},\"ipv6\":{},\"mode\":{},\"dns_proxy\":{},\"egress_family\":{},\"ai_rules\":{},\"probe_target\":{},\"probe_interval\":{},\"probe_timeout\":{},\
\"strategy\":{},\"subscription\":{},\"selected\":{},\"log_retention_minutes\":{},\"max_db_mb\":{},\
\"rules\":[{}],\"builtin_ai_rules\":[{}],\"process_rules\":[{}],\
\"bypass\":[{}],\"tun_bypass\":[{}],\"dns_servers\":[{}],\"dns_domestic\":[{}],\"config_path\":{},\"current_profile\":{},\"profiles\":[{}]}}",
        json::string(&view.listen),
        json::string(&view.api),
        view.tun,
        view.ipv6,
        json::string(&view.mode),
        json::string(&view.dns_proxy),
        json::string(&view.egress_family),
        view.ai_rules,
        json::string(&view.probe_target),
        view.probe_interval,
        view.probe_timeout,
        json::string(&view.strategy),
        json::opt_string(view.subscription.as_deref()),
        json::opt_string(view.selected.as_deref()),
        view.log_retention_minutes,
        view.max_db_mb,
        rules.join(","),
        builtin_ai_rules.join(","),
        process_rules.join(","),
        bypass.join(","),
        tun_bypass.join(","),
        dns_servers.join(","),
        dns_domestic.join(","),
        json::string(&view.config_path),
        json::string(&view.current_profile),
        profiles.join(","),
    );
    Response::json(200, "OK", body)
}

/// 规则列表（`GET /rules`）：用户规则 + 内置默认 AI 规则。
///
/// 返回里有 `rules`（用户规则文本）与 `builtin_ai_rules`（内置 AI 规则文本）
/// —— 内置规则**默认只是默认规则库**（`ai_rules` 默认关闭，不参与路由），
/// 但可在规则页逐条修改 / 删除（`/rules/ai/*`）。
fn rules_response(state: &AppState, wants_text: bool) -> Response {
    let view = crate::settings::config_view(state);
    if wants_text {
        let mut text = String::new();
        text.push_str(&format!("ai_rules: {}\n", if view.ai_rules { "on" } else { "off" }));
        text.push_str("user rules:\n");
        for (index, rule) in view.rules.iter().enumerate() {
            text.push_str(&format!("  {}: {rule}\n", index + 1));
        }
        text.push_str("builtin ai rules:\n");
        for (index, rule) in view.builtin_ai_rules.iter().enumerate() {
            text.push_str(&format!("  {}: {rule}\n", index + 1));
        }
        return Response::text(200, "OK", text);
    }
    let rules: Vec<String> = view.rules.iter().map(|rule| json::string(rule)).collect();
    let builtin: Vec<String> = view
        .builtin_ai_rules
        .iter()
        .map(|rule| json::string(rule))
        .collect();
    Response::json(
        200,
        "OK",
        format!(
            "{{\"ai_rules\":{},\"rules\":[{}],\"builtin_ai_rules\":[{}]}}",
            view.ai_rules,
            rules.join(","),
            builtin.join(",")
        ),
    )
}

/// 解析规则接口的 `text` 查询参数为一条规则（400 错误直接返回 Response）。
fn parse_rule_text(request: &Request) -> std::result::Result<br_core::router::Rule, Response> {
    let text = match query_param(&request.query, "text") {
        Some(text) if !text.trim().is_empty() => text,
        _ => {
            return Err(Response::error(
                400,
                "Bad Request",
                "missing non-empty 'text' query parameter",
            ));
        }
    };
    br_core::router::Rule::parse(&text)
        .map_err(|error| Response::error(400, "Bad Request", &error.to_string()))
}

/// 解析规则接口的 `index` 查询参数（1 起序号）。
fn parse_rule_index(request: &Request) -> std::result::Result<usize, Response> {
    let index_text = match query_param(&request.query, "index") {
        Some(value) if !value.trim().is_empty() => value,
        _ => return Err(Response::error(400, "Bad Request", "missing 'index' query parameter")),
    };
    index_text.trim().parse::<usize>().map_err(|_| {
        Response::error(400, "Bad Request", &format!("invalid rule index {index_text:?}"))
    })
}

/// 把 settings 层的规则错误映射成 HTTP 响应。
///
/// 越界序号 / 不存在的节点 → 404（资源不存在）；规则文本 / 配置非法 → 400。
fn rule_error_response(error: Error) -> Response {
    match error {
        Error::NotFound(_) => Response::error(404, "Not Found", &error.to_string()),
        Error::Config(_) | Error::Unsupported(_) => {
            Response::error(400, "Bad Request", &error.to_string())
        }
        other => Response::error(500, "Internal Server Error", &other.to_string()),
    }
}

/// 规则变更成功后的统一响应（JSON 里带回变更后的规则文本）。
fn rule_ok_response(ok: bool, key: &str, rule: &str, wants_text: bool) -> Response {
    if wants_text {
        let verb = if ok { "ok" } else { "removed" };
        return Response::text(200, "OK", format!("{verb}: {rule}\n"));
    }
    Response::json(
        200,
        "OK",
        format!("{{\"ok\":true,\"{key}\":{}}}", json::string(rule)),
    )
}

/// 新增一条规则（`POST /rules/add?text=<matcher> <action> [address_form] [node:<name|auto>]`）。
///
/// 规则文本整体经 URL 编码传入（含空格与中文节点名）；校验不通过返回 400。
fn rule_add_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let rule = match parse_rule_text(request) {
        Ok(rule) => rule,
        Err(response) => return response,
    };
    if let Err(error) = crate::settings::add_rule(state, rule.clone()) {
        return rule_error_response(error);
    }
    br_core::info!("route rule added via api: {rule}");
    rule_ok_response(true, "rule", &rule.to_string(), wants_text)
}

/// 修改一条用户规则（`POST /rules/update?index=<1 起序号>&text=<规则文本>`）。
fn rule_update_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let index = match parse_rule_index(request) {
        Ok(index) => index,
        Err(response) => return response,
    };
    let rule = match parse_rule_text(request) {
        Ok(rule) => rule,
        Err(response) => return response,
    };
    match crate::settings::update_rule(state, index, rule.clone()) {
        Ok(previous) => {
            br_core::info!("route rule {index} updated via api: {previous} -> {rule}");
            rule_ok_response(true, "rule", &rule.to_string(), wants_text)
        }
        Err(error) => rule_error_response(error),
    }
}

/// 删除一条用户规则（`POST /rules/remove?index=<1 起序号>`）。
fn rule_remove_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let index = match parse_rule_index(request) {
        Ok(index) => index,
        Err(response) => return response,
    };
    match crate::settings::remove_rule(state, index) {
        Ok(removed) => {
            br_core::info!("route rule {index} removed via api: {removed}");
            rule_ok_response(false, "removed", &removed.to_string(), wants_text)
        }
        Err(error) => rule_error_response(error),
    }
}

/// 新增一条内置 AI 规则（`POST /rules/ai/add?text=<规则文本>`）。
fn ai_rule_add_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let rule = match parse_rule_text(request) {
        Ok(rule) => rule,
        Err(response) => return response,
    };
    if let Err(error) = crate::settings::add_ai_rule(state, rule.clone()) {
        return rule_error_response(error);
    }
    br_core::info!("builtin ai rule added via api: {rule}");
    rule_ok_response(true, "rule", &rule.to_string(), wants_text)
}

/// 修改一条内置 AI 规则（`POST /rules/ai/update?index=<1 起序号>&text=<规则文本>`）。
fn ai_rule_update_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let index = match parse_rule_index(request) {
        Ok(index) => index,
        Err(response) => return response,
    };
    let rule = match parse_rule_text(request) {
        Ok(rule) => rule,
        Err(response) => return response,
    };
    match crate::settings::update_ai_rule(state, index, rule.clone()) {
        Ok(previous) => {
            br_core::info!("builtin ai rule {index} updated via api: {previous} -> {rule}");
            rule_ok_response(true, "rule", &rule.to_string(), wants_text)
        }
        Err(error) => rule_error_response(error),
    }
}

/// 删除一条内置 AI 规则（`POST /rules/ai/remove?index=<1 起序号>`）。
fn ai_rule_remove_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let index = match parse_rule_index(request) {
        Ok(index) => index,
        Err(response) => return response,
    };
    match crate::settings::remove_ai_rule(state, index) {
        Ok(removed) => {
            br_core::info!("builtin ai rule {index} removed via api: {removed}");
            rule_ok_response(false, "removed", &removed.to_string(), wants_text)
        }
        Err(error) => rule_error_response(error),
    }
}

/// 读取原始配置文件文本（`GET /config/raw`）。
///
/// 面板的「高级：原始配置」编辑器用它读取文件原文（保留注释与排版），
/// 桌面端与 Android 端共用同一份实现，不必各写一套文本编辑器。
fn config_raw_response(state: &AppState, wants_text: bool) -> Response {
    match std::fs::read_to_string(&state.config_path) {
        Ok(text) => {
            if wants_text {
                return Response::text(200, "OK", text);
            }
            let body = format!(
                "{{\"path\":{},\"text\":{}}}",
                json::string(&state.config_path.to_string_lossy()),
                json::string(&text)
            );
            Response::json(200, "OK", body)
        }
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 覆盖写入原始配置文件（`POST /config/raw`，正文为配置文本）。
///
/// 先解析校验再落盘，避免写坏配置导致守护进程起不来；
/// 写入成功后热重载（节点、规则立即生效，端口类字段仍需重启进程）。
fn config_raw_write_response(
    state: &Arc<AppState>,
    request: &Request,
    wants_text: bool,
) -> Response {
    if request.body.trim().is_empty() {
        return Response::error(400, "Bad Request", "empty request body");
    }
    // 校验：解析失败或校验不过都不落盘。
    let parsed = match br_core::config::Config::parse(&request.body) {
        Ok(config) => config,
        Err(error) => return Response::error(400, "Bad Request", &error.to_string()),
    };
    if let Err(error) = parsed.validate() {
        return Response::error(400, "Bad Request", &error.to_string());
    }
    if let Err(error) = std::fs::write(&state.config_path, request.body.as_bytes()) {
        return Response::error(500, "Internal Server Error", &error.to_string());
    }
    match state.reload() {
        Ok(info) => {
            br_core::info!(
                "config file rewritten via api ({} node(s), {} rule(s))",
                info.nodes,
                info.rules
            );
            if wants_text {
                return Response::text(
                    200,
                    "OK",
                    format!(
                        "ok nodes={} rules={} generation={}\n",
                        info.nodes, info.rules, info.generation
                    ),
                );
            }
            Response::json(
                200,
                "OK",
                format!(
                    "{{\"ok\":true,\"nodes\":{},\"rules\":{},\"generation\":{}}}",
                    info.nodes, info.rules, info.generation
                ),
            )
        }
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 更新单个配置字段（`POST /config/set?key=&value=`）。
fn config_set_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let key = match query_param(&request.query, "key") {
        Some(key) if !key.trim().is_empty() => key.trim().to_string(),
        _ => return Response::error(400, "Bad Request", "missing 'key' query parameter"),
    };
    // 允许空值（表示清空该字段），所以只要求 key 存在。
    let value = query_param(&request.query, "value").unwrap_or_default();
    match crate::settings::set_field(state, &key, &value) {
        Ok(crate::settings::SetOutcome::Applied) => {
            br_core::info!("config field {key} updated via api");
            config_response(state, wants_text)
        }
        Ok(crate::settings::SetOutcome::NeedsRestart) => {
            br_core::warn!("config field {key} written to file; restart daemon to apply");
            if wants_text {
                Response::text(
                    200,
                    "OK",
                    format!("{key}: {value}\n已写入配置，重启 daemon 后生效\n"),
                )
            } else {
                Response::json(
                    200,
                    "OK",
                    format!(
                        "{{\"ok\":true,\"key\":{},\"value\":{},\"restart_required\":true}}",
                        json::string(&key),
                        json::string(&value)
                    ),
                )
            }
        }
        Err(error @ Error::Config(_)) | Err(error @ Error::NotFound(_)) => {
            Response::error(400, "Bad Request", &error.to_string())
        }
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 更新按进程分流的规则表（`POST /config/process-rules?items=name:action,...`）。
fn process_rules_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let items = query_param(&request.query, "items").unwrap_or_default();
    let mut rules = Vec::new();
    for item in items.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (process, action) = match item.rsplit_once(':') {
            Some(pair) => pair,
            None => {
                return Response::error(
                    400,
                    "Bad Request",
                    &format!("invalid process rule {item:?} (expected <process>:<action>)"),
                )
            }
        };
        let action = match br_core::router::Action::parse(action.trim()) {
            Ok(action) => action,
            Err(error) => {
                return Response::error(400, "Bad Request", &error.to_string());
            }
        };
        rules.push(crate::settings::ProcessRule {
            process: process.trim().to_string(),
            action,
        });
    }
    match crate::settings::set_process_rules(state, &rules) {
        Ok(()) => {
            br_core::info!("process rules updated via api ({} rule(s))", rules.len());
            config_response(state, wants_text)
        }
        Err(error @ Error::Config(_)) => Response::error(400, "Bad Request", &error.to_string()),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 程序代理启动器快照（预设 + 运行中进程，`GET /launcher`）。
fn launcher_response(state: &AppState, wants_text: bool) -> Response {
    let presets = crate::launcher::load_presets(state).unwrap_or_default();
    let running = state.launcher.list();
    if wants_text {
        let mut text = String::from("presets:\n");
        for preset in &presets {
            text.push_str(&format!(
                "  {} <- {} {}\n",
                preset.name, preset.program, preset.args
            ));
        }
        text.push_str("running:\n");
        for view in &running {
            text.push_str(&format!(
                "  pid={} {} {} {}\n",
                view.pid, view.preset, view.program, view.args
            ));
        }
        return Response::text(200, "OK", text);
    }
    let preset_entries: Vec<String> = presets
        .iter()
        .map(|preset| {
            format!(
                "{{\"name\":{},\"program\":{},\"args\":{}}}",
                json::string(&preset.name),
                json::string(&preset.program),
                json::string(&preset.args)
            )
        })
        .collect();
    let running_entries: Vec<String> = running
        .iter()
        .map(|view| {
            format!(
                "{{\"pid\":{},\"preset\":{},\"program\":{},\"args\":{}}}",
                view.pid,
                json::string(&view.preset),
                json::string(&view.program),
                json::string(&view.args)
            )
        })
        .collect();
    Response::json(
        200,
        "OK",
        format!(
            "{{\"presets\":[{}],\"running\":[{}]}}",
            preset_entries.join(","),
            running_entries.join(",")
        ),
    )
}

/// 把启动器错误映射为响应（404 / 400 / 500）。
fn launcher_error_response(error: &Error) -> Response {
    match error {
        Error::NotFound(_) => Response::error(404, "Not Found", &error.to_string()),
        Error::Config(_) => Response::error(400, "Bad Request", &error.to_string()),
        _ => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 启动程序（`POST /launcher/start?name=` 或 `?program=&args=`）。
fn launcher_start_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let preset = query_param(&request.query, "name").unwrap_or_default();
    let program = query_param(&request.query, "program").unwrap_or_default();
    let args = query_param(&request.query, "args").unwrap_or_default();
    if preset.trim().is_empty() && program.trim().is_empty() {
        return Response::error(
            400,
            "Bad Request",
            "missing 'name' or 'program' query parameter",
        );
    }
    match state.launcher.start(state, &preset, &program, &args) {
        Ok(view) => {
            br_core::info!(
                "launcher started pid={} preset={:?} program={:?}",
                view.pid,
                view.preset,
                view.program
            );
            if wants_text {
                return Response::text(
                    200,
                    "OK",
                    format!("started pid={} program={}\n", view.pid, view.program),
                );
            }
            Response::json(
                200,
                "OK",
                format!(
                    "{{\"pid\":{},\"program\":{}}}",
                    view.pid,
                    json::string(&view.program)
                ),
            )
        }
        Err(error) => launcher_error_response(&error),
    }
}

/// 停止被启动的进程（`POST /launcher/stop?pid=`）。
fn launcher_stop_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let pid = match query_param(&request.query, "pid").and_then(|text| text.parse::<u32>().ok()) {
        Some(pid) => pid,
        None => return Response::error(400, "Bad Request", "missing or invalid 'pid' parameter"),
    };
    match state.launcher.stop(pid) {
        Ok(program) => {
            br_core::info!("launcher stopped pid={pid} program={program:?}");
            if wants_text {
                return Response::text(200, "OK", format!("stopped pid={pid} program={program}\n"));
            }
            Response::json(
                200,
                "OK",
                format!("{{\"stopped\":{},\"pid\":{}}}", json::string(&program), pid),
            )
        }
        Err(error) => launcher_error_response(&error),
    }
}

/// 新增或覆盖预设（`POST /launcher/preset/set?name=&program=&args=`）。
fn launcher_preset_set_response(
    state: &Arc<AppState>,
    request: &Request,
    wants_text: bool,
) -> Response {
    let Some(name) = query_param(&request.query, "name") else {
        return Response::error(400, "Bad Request", "missing 'name' query parameter");
    };
    let Some(program) = query_param(&request.query, "program") else {
        return Response::error(400, "Bad Request", "missing 'program' query parameter");
    };
    let args = query_param(&request.query, "args").unwrap_or_default();
    let item = crate::launcher::LauncherPreset {
        name: name.trim().to_string(),
        program: program.trim().to_string(),
        args,
    };
    match crate::launcher::upsert_preset(state, &item) {
        Ok(()) => {
            br_core::info!("launcher preset saved: {:?}", item.name);
            launcher_response(state, wants_text)
        }
        Err(error) => launcher_error_response(&error),
    }
}

/// 删除预设（`POST /launcher/preset/remove?name=`）。
fn launcher_preset_remove_response(
    state: &Arc<AppState>,
    request: &Request,
    wants_text: bool,
) -> Response {
    let Some(name) = query_param(&request.query, "name") else {
        return Response::error(400, "Bad Request", "missing 'name' query parameter");
    };
    match crate::launcher::delete_preset(state, &name) {
        Ok(removed) => {
            br_core::info!("launcher preset removed: {removed:?}");
            launcher_response(state, wants_text)
        }
        Err(error) => launcher_error_response(&error),
    }
}

/// 配置档案列表（`GET /profiles`）。
fn profiles_response(state: &AppState, wants_text: bool) -> Response {
    let names = crate::settings::list_profiles(state).unwrap_or_default();
    if wants_text {
        let mut text = format!("current: {}\n", state.current_profile());
        for name in &names {
            text.push_str(name);
            text.push('\n');
        }
        return Response::text(200, "OK", text);
    }
    let items: Vec<String> = names.iter().map(|name| json::string(name)).collect();
    Response::json(
        200,
        "OK",
        format!(
            "{{\"current\":{},\"profiles\":[{}]}}",
            json::string(&state.current_profile()),
            items.join(",")
        ),
    )
}

/// 切换配置档案（`POST /profile/switch?name=`）。
fn profile_switch_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let name = match query_param(&request.query, "name") {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ => return Response::error(400, "Bad Request", "missing 'name' query parameter"),
    };
    match crate::settings::switch_profile(state, &name) {
        Ok(file) => {
            br_core::info!("configuration profile switched to {file}");
            if wants_text {
                Response::text(200, "OK", format!("profile: {file}\n"))
            } else {
                Response::json(
                    200,
                    "OK",
                    format!(
                        "{{\"ok\":true,\"profile\":{}}}",
                        json::string(&file)
                    ),
                )
            }
        }
        Err(error @ Error::NotFound(_)) => Response::error(404, "Not Found", &error.to_string()),
        Err(error @ Error::Config(_)) => Response::error(400, "Bad Request", &error.to_string()),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 把当前配置另存为档案（`POST /profile/save?name=`）。
fn profile_save_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let name = match query_param(&request.query, "name") {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ => return Response::error(400, "Bad Request", "missing 'name' query parameter"),
    };
    match crate::settings::save_profile(state, &name) {
        Ok(file) => {
            br_core::info!("configuration saved as profile {file}");
            if wants_text {
                Response::text(200, "OK", format!("saved: {file}\n"))
            } else {
                Response::json(
                    200,
                    "OK",
                    format!("{{\"ok\":true,\"profile\":{}}}", json::string(&file)),
                )
            }
        }
        Err(error @ Error::Config(_)) => Response::error(400, "Bad Request", &error.to_string()),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 新建配置档案（同名已存在时报错）。
fn profile_create_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let name = match query_param(&request.query, "name") {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ => return Response::error(400, "Bad Request", "missing 'name' query parameter"),
    };
    match crate::settings::create_profile(state, &name) {
        Ok(file) => {
            br_core::info!("configuration profile {file} created");
            if wants_text {
                Response::text(200, "OK", format!("created: {file}\n"))
            } else {
                Response::json(
                    200,
                    "OK",
                    format!("{{\"ok\":true,\"profile\":{}}}", json::string(&file)),
                )
            }
        }
        Err(error @ Error::Config(_)) => Response::error(400, "Bad Request", &error.to_string()),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 删除配置档案（`POST /profile/delete?name=`）。
fn profile_delete_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let name = match query_param(&request.query, "name") {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ => return Response::error(400, "Bad Request", "missing 'name' query parameter"),
    };
    match crate::settings::delete_profile(state, &name) {
        Ok(file) => {
            br_core::info!("configuration profile {file} deleted");
            if wants_text {
                Response::text(200, "OK", format!("deleted: {file}\n"))
            } else {
                Response::json(
                    200,
                    "OK",
                    format!("{{\"ok\":true,\"profile\":{}}}", json::string(&file)),
                )
            }
        }
        Err(error @ Error::NotFound(_)) => Response::error(404, "Not Found", &error.to_string()),
        Err(error @ Error::Config(_)) => Response::error(400, "Bad Request", &error.to_string()),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 代理例外列表响应（`GET /proxy-bypass`）。
fn proxy_bypass_response(state: &AppState, wants_text: bool) -> Response {
    let bypass = &state.runtime().config.bypass;
    if wants_text {
        let mut text = String::new();
        for entry in bypass {
            text.push_str(entry);
            text.push('\n');
        }
        return Response::text(200, "OK", text);
    }
    let items: Vec<String> = bypass
        .iter()
        .map(|entry| json::string(entry))
        .collect();
    Response::json(200, "OK", format!("{{\"bypass\":[{}]}}", items.join(",")))
}

/// 监听信息（`GET /listen`）：当前监听地址、端口、局域网地址列表、防火墙规则状态。
fn listen_response(state: &AppState, wants_text: bool) -> Response {
    let config = &state.runtime().config;
    let (host, port) = match br_core::config::parse_host_port(&config.listen) {
        Ok((host, port)) => (host, port),
        Err(_) => (String::new(), 0),
    };
    let addresses: Vec<String> = crate::win::local_ipv4_addresses()
        .into_iter()
        .map(|address| address.to_string())
        .collect();
    // 监听在回环地址上就是「只本机可用」，否则算局域网已开放。
    let lan_open = !host.is_empty() && host != "127.0.0.1" && host != "localhost";
    let firewall = port > 0 && crate::win::lan_rule_exists(port);
    if wants_text {
        let text = format!(
            "listen: {}\nport: {}\nlan_open: {}\nfirewall: {}\naddresses: {}\n",
            config.listen,
            port,
            lan_open,
            firewall,
            addresses.join(", ")
        );
        return Response::text(200, "OK", text);
    }
    let body = format!(
        "{{\"listen\":{},\"host\":{},\"port\":{},\"lan_open\":{},\"firewall\":{},\"addresses\":[{}]}}",
        json::string(&config.listen),
        json::string(&host),
        port,
        lan_open,
        firewall,
        addresses
            .iter()
            .map(|address| json::string(address))
            .collect::<Vec<String>>()
            .join(",")
    );
    Response::json(200, "OK", body)
}

/// 切换入站监听地址（`POST /listen/set?address=0.0.0.0:10808&lan=1`）。
///
/// - `address`：`host:port`，`0.0.0.0` 表示对局域网开放，`127.0.0.1` 表示只本机；
/// - `lan=1`：同时尝试放行 Windows 防火墙入站端口（需要管理员权限）。
///
/// 监听地址**热生效**：入站循环会重新绑定，不需要重启进程。
fn listen_set_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let address = match query_param(&request.query, "address") {
        Some(address) if !address.trim().is_empty() => address.trim().to_string(),
        _ => return Response::error(400, "Bad Request", "missing 'address' query parameter"),
    };
    let (host, port) = match br_core::config::parse_host_port(&address) {
        Ok(parsed) => parsed,
        Err(error) => return Response::error(400, "Bad Request", &error.to_string()),
    };
    // 端口由 .env 管理时，改配置文件不生效——直接提示去改 .env。
    if state.env_overrides().listen.is_some() {
        return Response::error(
            400,
            "Bad Request",
            "listen port is managed by .env; edit .env and restart",
        );
    }
    let want_firewall = query_param(&request.query, "lan")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let lan_open = host != "127.0.0.1" && host != "localhost";
    let previous_listen = state.runtime().config.listen.clone();
    if let Err(error) = state.set_listen(&address) {
        return Response::error(500, "Internal Server Error", &error.to_string());
    }
    br_core::info!("inbound listen address changed to {address} (lan_open={lan_open})");
    reapply_system_proxy_if_owned(state, &[&previous_listen]);
    // 防火墙规则：能放行就放行；权限不足时如实回报，由界面提示用户。
    let mut firewall = if port > 0 && crate::win::lan_rule_exists(port) {
        "present".to_string()
    } else {
        "missing".to_string()
    };
    if want_firewall && lan_open && firewall != "present" {
        match crate::win::allow_lan_port(port) {
            Ok(()) => firewall = "added".to_string(),
            Err(error) => {
                br_core::warn!("failed to add firewall rule: {error}");
                firewall = "elevated_required".to_string();
            }
        }
    }
    if !lan_open && port > 0 {
        // 收回到只本机：顺手撤掉放行规则（失败只记日志）。
        if let Err(error) = crate::win::remove_lan_rule() {
            br_core::debug!("failed to remove firewall rule: {error}");
        }
    }
    if wants_text {
        let text = format!("ok listen={address} firewall={firewall}\n");
        return Response::text(200, "OK", text);
    }
    let body = format!(
        "{{\"ok\":true,\"listen\":{},\"port\":{},\"firewall\":{}}}",
        json::string(&address),
        port,
        json::string(&firewall)
    );
    Response::json(200, "OK", body)
}

/// 更新代理例外列表（`POST /proxy-bypass/set?items=a.com,ip:10.0.0.0/8`）。
///
/// 条目用逗号分隔，逐条归一化校验；保存后若系统代理处于 PAC/GEO/全局
/// 模式则立即重新应用，让例外马上生效（PAC 由浏览器下次拉取，全局改写
/// ProxyOverride）。
fn proxy_bypass_set_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let items = match query_param(&request.query, "items") {
        Some(items) => items,
        None => {
            return Response::error(400, "Bad Request", "missing 'items' query parameter");
        }
    };
    let mut entries = Vec::new();
    for item in items.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        match br_core::config::normalize_bypass(item) {
            Ok(entry) => {
                if !entries.contains(&entry) {
                    entries.push(entry);
                }
            }
            Err(error) => {
                return Response::error(400, "Bad Request", &error.to_string());
            }
        }
    }
    if let Err(error) = state.update_config(|config| config.bypass = entries.clone()) {
        return Response::error(500, "Internal Server Error", &error.to_string());
    }
    // 例外名单另存一份独立文件：配置文件被整体覆盖（切换档案等）时也不丢。
    let bypass_path = crate::bypassfile::path_for(&state.config_path);
    if let Err(error) = crate::bypassfile::save(&bypass_path, &entries) {
        br_core::warn!("failed to save bypass file {}: {error}", bypass_path.display());
    }
    br_core::info!("proxy bypass updated via api: {} entr{}", entries.len(), if entries.len() == 1 { "y" } else { "ies" });
    // 当前系统代理模式仍在开启时重新应用，例外立即生效。
    reapply_system_proxy_if_owned(state, &[]);
    proxy_bypass_response(state, wants_text)
}

/// 若当前系统代理指向本实例（PAC/GEO/全局），则按最新配置重新应用。
///
/// 指向别的实例时跳过并告警，避免测试或旁路实例顶掉用户的系统代理。
fn reapply_system_proxy_if_owned(state: &AppState, extra_listens: &[&str]) {
    let Ok(proxy) = crate::win::system_proxy_state() else {
        return;
    };
    let config = &state.runtime().config;
    let local_listen = crate::local_proxy_addr(&config.listen);
    let local_api = crate::local_proxy_addr(&config.api);
    let owns_pac = proxy
        .pac_url
        .as_deref()
        .map(|url| crate::win::pac_url_points_to_instance(url, &local_api))
        .unwrap_or(false);
    let owns_global = proxy
        .server
        .as_deref()
        .map(|server| {
            server.eq_ignore_ascii_case(&local_listen)
                || server.eq_ignore_ascii_case(config.listen.as_str())
                || extra_listens.iter().any(|prev| {
                    server.eq_ignore_ascii_case(prev)
                        || server.eq_ignore_ascii_case(&crate::local_proxy_addr(prev))
                })
        })
        .unwrap_or(false);
    let local_api = crate::local_proxy_addr(&config.api);
    let result = match proxy.mode.as_str() {
        "pac" if owns_pac => {
            crate::win::enable_pac_system_proxy(&pac_url(state, "pac"), &local_listen, &local_api)
        }
        "geo" if owns_pac => {
            crate::win::enable_pac_system_proxy(&pac_url(state, "geo"), &local_listen, &local_api)
        }
        "global" if owns_global => {
            crate::win::enable_system_proxy(&local_listen, &config.bypass.join(";"), &local_api)
        }
        "pac" | "geo" | "global" => {
            br_core::warn!(
                "system proxy is managed by another BOOMRouter instance; skip re-applying system proxy"
            );
            Ok(proxy)
        }
        _ => Ok(proxy),
    };
    if let Err(error) = result {
        br_core::warn!("failed to re-apply system proxy: {error}");
    }
}

fn autostart_response(wants_text: bool) -> Response {
    match crate::win::autostart_state() {
        Ok(state) => {
            if wants_text {
                let text = format!(
                    "enabled: {}\ncommand: {}\n",
                    state.enabled,
                    state.command.as_deref().unwrap_or("(none)")
                );
                return Response::text(200, "OK", text);
            }
            let body = format!(
                "{{\"enabled\":{},\"command\":{}}}",
                state.enabled,
                json::opt_string(state.command.as_deref())
            );
            Response::json(200, "OK", body)
        }
        Err(error) => win_error_response(error),
    }
}

/// 快捷方式用的目标（可执行文件 + 参数）。
///
/// 桌面快捷方式只在 Windows 上有意义（`autostart_target` 仅在 Windows 编译）；
/// 其它平台返回「不支持」，避免 Android / Linux 端编译失败。
fn shortcut_target(state: &AppState) -> Result<(std::path::PathBuf, String)> {
    #[cfg(windows)]
    {
        crate::win::autostart_target(&state.config_path)
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Err(Error::unsupported(
            "desktop shortcut is only available on Windows",
        ))
    }
}

fn autostart_enable_response(state: &AppState, wants_text: bool) -> Response {
    match crate::win::autostart_command_line(&state.config_path) {
        Ok(command) => match crate::win::enable_autostart(&command) {
            Ok(_) => autostart_response(wants_text),
            Err(error) => win_error_response(error),
        },
        Err(error) => win_error_response(error),
    }
}

fn autostart_disable_response(wants_text: bool) -> Response {
    match crate::win::disable_autostart() {
        Ok(_) => autostart_response(wants_text),
        Err(error) => win_error_response(error),
    }
}

fn shortcut_response(state: &AppState, wants_text: bool) -> Response {
    let desktop = match desktop_directory() {
        Ok(path) => path,
        Err(error) => return win_error_response(error),
    };
    let link_path = desktop.join("BOOMRouter.lnk");
    // 快捷方式同样指向桌面端 GUI（双击不再弹黑窗口命令行）。
    let (exe, arguments) = match shortcut_target(state) {
        Ok(target) => target,
        Err(error) => return win_error_response(error),
    };
    match crate::win::create_desktop_shortcut(
        &link_path,
        &exe,
        &arguments,
        "BOOMRouter 代理客户端",
    ) {
        Ok(()) => {
            if wants_text {
                let text = format!("created: {}\n", link_path.display());
                return Response::text(200, "OK", text);
            }
            Response::json(
                200,
                "OK",
                format!("{{\"created\":{}}}", json::string(&link_path.to_string_lossy())),
            )
        }
        Err(error) => win_error_response(error),
    }
}

/// 桌面目录（当前用户）。
fn desktop_directory() -> Result<std::path::PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
        .ok_or_else(|| Error::config("USERPROFILE/HOME is not set, cannot locate desktop"))?;
    Ok(home.join("Desktop"))
}

fn opt_f64(value: Option<f64>) -> String {
    match value {
        Some(number) if number.is_finite() => format!("{number:.2}"),
        _ => "null".to_string(),
    }
}

/// 当前运行平台（面板据此隐藏不适用的设置项，如 Windows 专属的系统代理）。
fn platform_name() -> &'static str {
    if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(unix) {
        "linux"
    } else {
        "other"
    }
}

fn status_response(state: &AppState, wants_text: bool) -> Response {
    let runtime = state.runtime();
    let config = &runtime.config;
    let selected = config.selected.as_deref();
    let effective = state.effective_selected_name(&runtime);
    let uptime = state.started_at.elapsed().as_secs();
    let db_path = state.db.as_ref().map(|db| db.path().to_string_lossy().to_string());
    let db_bytes = state.db.as_ref().and_then(|db| db.file_bytes().ok());
    let token_enabled = config.api_token.is_some();
    let pool_enabled = config.pool_enabled;
    let pool_url = config.pool_url.as_deref();
    let pool_name = config.pool_name.as_deref();
    if wants_text {
        let text = format!(
            "version: {}\nplatform: {}\nmode: {}\nconfig: {}\nlisten: {}\napi: {}\nselected: {}\neffective: {}\nstrategy: {}\nnodes: {}\nrules: {}\ndefault: {}\ngeneration: {}\nuptime_secs: {}\ndb: {}\ndb_bytes: {}\nhistory_days: {}\nlog_retention_minutes: {}\nmax_db_mb: {}\nprobe_target: {}\nprobe_interval: {}\nsub_interval: {}\napi_token: {}\npool_enabled: {}\npool_url: {}\npool_name: {}\n",
            env!("CARGO_PKG_VERSION"),
            platform_name(),
            config.mode.as_str(),
            state.config_path.display(),
            config.listen,
            config.api,
            selected.unwrap_or("(none)"),
            effective.as_deref().unwrap_or("(none)"),
            config.strategy.as_str(),
            config.nodes.len(),
            config.rules.len(),
            config.default_action,
            runtime.generation,
            uptime,
            db_path.as_deref().unwrap_or("(disabled)"),
            db_bytes.map(|bytes| bytes.to_string()).unwrap_or_else(|| "-".to_string()),
            config.history_days,
            config.log_retention_minutes,
            config.max_db_mb,
            config.probe_target,
            config.probe_interval,
            config.sub_interval,
            if token_enabled { "enabled" } else { "disabled" },
            pool_enabled,
            pool_url.unwrap_or("(none)"),
            pool_name.unwrap_or("(none)")
        );
        return Response::text(200, "OK", text);
    }
    let body = format!(
        "{{\"version\":{},\"platform\":{},\"mode\":{},\"config\":{},\"listen\":{},\"api\":{},\"selected\":{},\"effective\":{},\"strategy\":{},\"nodes\":{},\"rules\":{},\"default\":{},\"generation\":{},\"uptime_secs\":{},\"db\":{},\"db_bytes\":{},\"history_days\":{},\"log_retention_minutes\":{},\"max_db_mb\":{},\"probe_target\":{},\"probe_interval\":{},\"probe_timeout\":{},\"sub_interval\":{},\"subscription\":{},\"api_token\":{},\"pool_enabled\":{},\"pool_url\":{},\"pool_name\":{}}}",
        json::string(env!("CARGO_PKG_VERSION")),
        json::string(platform_name()),
        json::string(config.mode.as_str()),
        json::string(&state.config_path.to_string_lossy()),
        json::string(&config.listen),
        json::string(&config.api),
        json::opt_string(selected),
        json::opt_string(effective.as_deref()),
        json::string(config.strategy.as_str()),
        config.nodes.len(),
        config.rules.len(),
        json::string(config.default_action.as_str()),
        runtime.generation,
        uptime,
        json::opt_string(db_path.as_deref()),
        json::opt_number(db_bytes),
        config.history_days,
        config.log_retention_minutes,
        config.max_db_mb,
        json::string(&config.probe_target),
        config.probe_interval,
        config.probe_timeout,
        config.sub_interval,
        json::opt_string(config.subscription.as_deref()),
        token_enabled,
        pool_enabled,
        json::opt_string(pool_url),
        json::opt_string(pool_name)
    );
    Response::json(200, "OK", body)
}

fn stats_response(state: &AppState, wants_text: bool) -> Response {
    let snapshot = state.traffic.snapshot();
    if wants_text {
        let text = format!(
            "up_bytes: {}\ndown_bytes: {}\nup_rate_bps: {}\ndown_rate_bps: {}\nconnections_total: {}\nconnections_active: {}\n",
            snapshot.up,
            snapshot.down,
            snapshot.up_rate,
            snapshot.down_rate,
            snapshot.conns_total,
            snapshot.conns_active
        );
        return Response::text(200, "OK", text);
    }
    let body = format!(
        "{{\"up\":{},\"down\":{},\"up_rate\":{},\"down_rate\":{},\"conns_total\":{},\"conns_active\":{}}}",
        snapshot.up,
        snapshot.down,
        snapshot.up_rate,
        snapshot.down_rate,
        snapshot.conns_total,
        snapshot.conns_active
    );
    Response::json(200, "OK", body)
}

/// 手动添加一个节点（`POST /nodes/add?uri=<URI>`）。
fn node_add_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let uri = match query_param(&request.query, "uri") {
        Some(uri) if !uri.trim().is_empty() => uri.trim().to_string(),
        _ => return Response::error(400, "Bad Request", "missing 'uri' query parameter"),
    };
    let mut added_name: Option<String> = None;
    let mut failure: Option<Error> = None;
    let result = state.update_config(|config| {
        match config.add_manual_node(&uri) {
            Ok(node) => added_name = Some(node.name),
            Err(error) => failure = Some(error),
        }
    });
    if let Some(error) = failure {
        return Response::error(400, "Bad Request", &error.to_string());
    }
    match result {
        Ok(()) => {
            let name = added_name.unwrap_or_default();
            br_core::info!("node added manually via api: {name}");
            if wants_text {
                Response::text(200, "OK", format!("ok name={name}\n"))
            } else {
                Response::json(
                    200,
                    "OK",
                    format!("{{\"ok\":true,\"name\":{}}}", json::string(&name)),
                )
            }
        }
        Err(error @ Error::Config(_)) => Response::error(400, "Bad Request", &error.to_string()),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 批量导入节点（`POST /nodes/import`，body 为文本）。
///
/// 支持明文链接列表（每行一条）、整段 base64 编码的列表、以及 Clash YAML。
/// 导入的节点按「手动节点」落地，订阅刷新不会冲掉。
fn node_import_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    if request.body.is_empty() {
        return Response::error(400, "Bad Request", "empty request body");
    }
    let mut added = 0usize;
    let mut skipped: Vec<br_core::config::SkippedProxy> = Vec::new();
    let mut failure: Option<Error> = None;
    let result = state.update_config(|config| {
        match config.import_manual_nodes(&request.body) {
            Ok((count, skip)) => {
                added = count;
                skipped = skip;
            }
            Err(error) => failure = Some(error),
        }
    });
    if let Some(error) = failure {
        return Response::error(400, "Bad Request", &error.to_string());
    }
    match result {
        Ok(()) => {
            br_core::info!("nodes imported via api: {added} added, {} skipped", skipped.len());
            for item in &skipped {
                br_core::warn!(
                    "import skipped {} ({}): {}",
                    if item.name.is_empty() { "<unnamed>" } else { item.name.as_str() },
                    item.proxy_type,
                    item.reason
                );
            }
            if wants_text {
                Response::text(
                    200,
                    "OK",
                    format!("ok added={added} skipped={}\n", skipped.len()),
                )
            } else {
                Response::json(
                    200,
                    "OK",
                    format!("{{\"ok\":true,\"added\":{added},\"skipped\":{}}}", skipped.len()),
                )
            }
        }
        Err(error @ Error::Config(_)) => Response::error(400, "Bad Request", &error.to_string()),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 删除节点（`POST /nodes/remove?name=<名字>`）。
fn node_remove_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let name = match query_param(&request.query, "name") {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ => return Response::error(400, "Bad Request", "missing 'name' query parameter"),
    };
    let mut removed = false;
    let result = state.update_config(|config| {
        removed = config.remove_node(&name).unwrap_or(false);
    });
    match result {
        Ok(()) => {
            if removed {
                br_core::info!("node removed via api: {name}");
            }
            if wants_text {
                Response::text(200, "OK", format!("ok removed={removed}\n"))
            } else {
                Response::json(
                    200,
                    "OK",
                    format!("{{\"ok\":true,\"removed\":{removed}}}"),
                )
            }
        }
        Err(error @ Error::Config(_)) => Response::error(400, "Bad Request", &error.to_string()),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

fn nodes_response(state: &AppState, wants_text: bool) -> Response {
    let runtime = state.runtime();
    let config = &runtime.config;
    let selected = config.selected.as_deref();
    let effective = state.effective_selected_name(&runtime);
    if wants_text {
        let mut out = String::new();
        out.push_str(&format!(
            "selected: {} (effective: {}) strategy: {}\n",
            selected.unwrap_or("(none)"),
            effective.as_deref().unwrap_or("(none)"),
            config.strategy.as_str()
        ));
        for node in &config.nodes {
            let mark = if Some(node.name.as_str()) == effective.as_deref() {
                "*"
            } else {
                " "
            };
            let health = state.node_health(&node.name);
            let latency = match (health.ok, health.latency_ms) {
                (true, Some(ms)) => format!("{ms:.1}ms"),
                (false, _) if health.last_error.is_some() => "down".to_string(),
                _ => "unknown".to_string(),
            };
            out.push_str(&format!(
                "{mark} {} {}:{} {}/{}/{} flow={} health={} fails={} egress={}\n",
                node.name,
                node.server,
                node.port,
                node.protocol.as_str(),
                node.transport.as_str(),
                node.security.as_str(),
                node.flow().unwrap_or("-"),
                latency,
                health.fail_streak,
                config.effective_egress_family(&node.name).as_str()
            ));
        }
        if config.nodes.is_empty() {
            out.push_str("(no nodes)\n");
        }
        return Response::text(200, "OK", out);
    }
    let nodes: Vec<String> = config
        .nodes
        .iter()
        .map(|node| {
            let health = state.node_health(&node.name);
            format!(
                "{{\"name\":{},\"server\":{},\"port\":{},\"protocol\":{},\"transport\":{},\"security\":{},\"flow\":{},\"source\":{},\"latency_ms\":{},\"ok\":{},\"fail_streak\":{},\"last_error\":{},\"effective\":{},\"egress\":{},\"egress_set\":{}}}",
                json::string(&node.name),
                json::string(&node.server),
                node.port,
                json::string(node.protocol.as_str()),
                json::string(node.transport.as_str()),
                json::string(node.security.as_str()),
                json::opt_string(node.flow()),
                json::opt_string(state.subscription_source_of(&node.name).as_deref()),
                opt_f64(health.latency_ms),
                health.ok,
                health.fail_streak,
                json::opt_string(health.last_error.as_deref()),
                Some(node.name.as_str()) == effective.as_deref(),
                json::string(config.effective_egress_family(&node.name).as_str()),
                json::string(config.node_egress_family(&node.name).as_str())
            )
        })
        .collect();
    let body = format!(
        "{{\"selected\":{},\"effective\":{},\"strategy\":{},\"nodes\":[{}]}}",
        json::opt_string(selected),
        json::opt_string(effective.as_deref()),
        json::string(config.strategy.as_str()),
        nodes.join(",")
    );
    Response::json(200, "OK", body)
}

fn connections_response(state: &AppState, wants_text: bool) -> Response {
    let entries = state.connections_snapshot();
    let now_ms = db::now_ms();
    if wants_text {
        let mut out = String::new();
        for entry in &entries {
            let (up, down) = entry.metrics.snapshot();
            out.push_str(&format!(
                "#{} {} {} via {} proc={} age={}ms up={}B down={}B\n",
                entry.id,
                entry.action,
                entry.target,
                entry.route,
                entry.process.as_deref().unwrap_or("-"),
                now_ms.saturating_sub(entry.started_ms),
                up,
                down
            ));
        }
        if entries.is_empty() {
            out.push_str("(no active connections)\n");
        }
        return Response::text(200, "OK", out);
    }
    let items: Vec<String> = entries
        .iter()
        .map(|entry| {
            let (up, down) = entry.metrics.snapshot();
            format!(
                "{{\"id\":{},\"target\":{},\"action\":{},\"route\":{},\"process\":{},\"started_ms\":{},\"duration_ms\":{},\"up\":{},\"down\":{}}}",
                entry.id,
                json::string(&entry.target),
                json::string(&entry.action),
                json::string(&entry.route),
                json::opt_string(entry.process.as_deref()),
                entry.started_ms,
                now_ms.saturating_sub(entry.started_ms),
                up,
                down
            )
        })
        .collect();
    Response::json(
        200,
        "OK",
        format!("{{\"connections\":[{}]}}", items.join(",")),
    )
}

fn logs_response(request: &Request, wants_text: bool) -> Response {
    let since = query_param(&request.query, "since")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let limit = query_param(&request.query, "limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 1000);
    let records = match log::hub() {
        Some(hub) => hub.ring().snapshot(since, limit),
        None => Vec::new(),
    };
    if wants_text {
        let mut out = String::new();
        for record in &records {
            out.push_str(&format!(
                "{} {} {} {} {}\n",
                record.seq,
                log::format_time_local(record.time_ms),
                record.level.as_str(),
                record.target,
                record.message
            ));
        }
        return Response::text(200, "OK", out);
    }
    let items: Vec<String> = records
        .iter()
        .map(|record| {
            format!(
                "{{\"seq\":{},\"time_ms\":{},\"time\":{},\"time_local\":{},\"level\":{},\"target\":{},\"message\":{}}}",
                record.seq,
                record.time_ms,
                json::string(&log::format_time(record.time_ms)),
                json::string(&log::format_time_local(record.time_ms)),
                json::string(record.level.as_str()),
                json::string(record.target),
                json::string(&record.message)
            )
        })
        .collect();
    Response::json(200, "OK", format!("{{\"records\":[{}]}}", items.join(",")))
}

fn require_db(state: &AppState) -> std::result::Result<Arc<db::Db>, Response> {
    match &state.db {
        Some(db) => Ok(db.clone()),
        None => Err(Response::error(
            503,
            "Service Unavailable",
            "history database is disabled",
        )),
    }
}

fn history_logs_response(state: &AppState, request: &Request, wants_text: bool) -> Response {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(response) => return response,
    };
    let level = query_param(&request.query, "level");
    let since_ms = query_param(&request.query, "since_ms")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(0);
    let limit = query_param(&request.query, "limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 5000);
    match db.query_logs(level.as_deref(), since_ms, limit) {
        Ok(rows) => {
            if wants_text {
                let mut out = String::new();
                for row in &rows {
                    out.push_str(&format!(
                        "{} {} {} {}\n",
                        log::format_time_local(row.ts.max(0) as u64),
                        row.level,
                        row.target,
                        row.message
                    ));
                }
                return Response::text(200, "OK", out);
            }
            let items: Vec<String> = rows
                .iter()
                .map(|row| {
                    format!(
                        "{{\"ts\":{},\"time\":{},\"time_local\":{},\"level\":{},\"target\":{},\"message\":{}}}",
                        row.ts,
                        json::string(&log::format_time(row.ts.max(0) as u64)),
                        json::string(&log::format_time_local(row.ts.max(0) as u64)),
                        json::string(&row.level),
                        json::string(&row.target),
                        json::string(&row.message)
                    )
                })
                .collect();
            Response::json(200, "OK", format!("{{\"records\":[{}]}}", items.join(",")))
        }
        Err(error @ Error::Config(_)) => Response::error(400, "Bad Request", &error.to_string()),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

fn history_traffic_response(state: &AppState, request: &Request, wants_text: bool) -> Response {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(response) => return response,
    };
    let now = db::now_secs();
    let since = query_param(&request.query, "since_secs")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(now - 3600);
    let until = query_param(&request.query, "until_secs")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(now);
    let limit = query_param(&request.query, "limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(600)
        .clamp(1, 100_000);
    match db.query_traffic(since, until, limit) {
        Ok(rows) => {
            if wants_text {
                let mut out = String::new();
                for row in &rows {
                    out.push_str(&format!(
                        "{} up={} down={}\n",
                        log::format_time_local(row.ts.max(0) as u64 * 1000),
                        row.up,
                        row.down
                    ));
                }
                return Response::text(200, "OK", out);
            }
            let items: Vec<String> = rows
                .iter()
                .map(|row| format!("{{\"ts\":{},\"up\":{},\"down\":{}}}", row.ts, row.up, row.down))
                .collect();
            Response::json(200, "OK", format!("{{\"samples\":[{}]}}", items.join(",")))
        }
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

fn history_latency_response(state: &AppState, request: &Request, wants_text: bool) -> Response {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(response) => return response,
    };
    let node = query_param(&request.query, "node").filter(|value| !value.is_empty());
    let since_ms = query_param(&request.query, "since_ms")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or_else(|| db::now_ms() - 86_400_000);
    let limit = query_param(&request.query, "limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(500)
        .clamp(1, 5000);
    match db.query_latency(node.as_deref(), since_ms, limit) {
        Ok(rows) => {
            if wants_text {
                let mut out = String::new();
                for row in &rows {
                    let result = match (row.ok, row.latency_ms) {
                        (true, Some(ms)) => format!("{ms:.1} ms"),
                        _ => format!("failed ({})", row.error.as_deref().unwrap_or("unknown")),
                    };
                    out.push_str(&format!(
                        "{} {} via {}: {}\n",
                        log::format_time_local(row.ts.max(0) as u64),
                        row.node,
                        row.target,
                        result
                    ));
                }
                return Response::text(200, "OK", out);
            }
            let items: Vec<String> = rows
                .iter()
                .map(|row| {
                    format!(
                        "{{\"ts\":{},\"node\":{},\"target\":{},\"latency_ms\":{},\"ok\":{},\"error\":{}}}",
                        row.ts,
                        json::string(&row.node),
                        json::string(&row.target),
                        opt_f64(row.latency_ms),
                        row.ok,
                        json::opt_string(row.error.as_deref())
                    )
                })
                .collect();
            Response::json(200, "OK", format!("{{\"records\":[{}]}}", items.join(",")))
        }
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

fn reload_response(state: &AppState, wants_text: bool) -> Response {
    match state.reload() {
        Ok(info) => {
            br_core::info!("config reloaded via api (generation {})", info.generation);
            if wants_text {
                Response::text(
                    200,
                    "OK",
                    format!(
                        "ok generation={} nodes={} rules={} selected={}\n",
                        info.generation,
                        info.nodes,
                        info.rules,
                        info.selected.as_deref().unwrap_or("(none)")
                    ),
                )
            } else {
                Response::json(
                    200,
                    "OK",
                    format!(
                        "{{\"ok\":true,\"generation\":{},\"nodes\":{},\"rules\":{},\"selected\":{}}}",
                        info.generation,
                        info.nodes,
                        info.rules,
                        json::opt_string(info.selected.as_deref())
                    ),
                )
            }
        }
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

fn select_response(state: &AppState, request: &Request, wants_text: bool) -> Response {
    let name = match query_param(&request.query, "name") {
        Some(name) if !name.is_empty() => name,
        _ => {
            return Response::error(400, "Bad Request", "missing 'name' query parameter");
        }
    };
    match state.select(&name) {
        Ok(()) => {
            br_core::info!("selected node switched to {name:?} via api");
            if wants_text {
                Response::text(200, "OK", format!("selected: {name}\n"))
            } else {
                Response::json(
                    200,
                    "OK",
                    format!("{{\"ok\":true,\"selected\":{}}}", json::string(&name)),
                )
            }
        }
        Err(error @ Error::NotFound(_)) => Response::error(404, "Not Found", &error.to_string()),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

fn strategy_response(state: &AppState, request: &Request, wants_text: bool) -> Response {
    let value = match query_param(&request.query, "value") {
        Some(value) if !value.is_empty() => value,
        _ => {
            return Response::error(400, "Bad Request", "missing 'value' query parameter");
        }
    };
    let strategy = match Strategy::parse(&value) {
        Ok(strategy) => strategy,
        Err(error) => return Response::error(400, "Bad Request", &error.to_string()),
    };
    match state.set_strategy(strategy) {
        Ok(()) => {
            br_core::info!("strategy switched to {} via api", strategy.as_str());
            if wants_text {
                Response::text(200, "OK", format!("strategy: {}\n", strategy.as_str()))
            } else {
                Response::json(
                    200,
                    "OK",
                    format!(
                        "{{\"ok\":true,\"strategy\":{}}}",
                        json::string(strategy.as_str())
                    ),
                )
            }
        }
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 节点池（跳板）状态快照。
fn pool_response(state: &AppState, wants_text: bool) -> Response {
    let snapshot = state.pool_snapshot();
    // 总开关与回填字段统一取自一份配置快照（runtime 返回的是临时守卫）。
    // token 属于敏感凭据，不回传（UI 留空表示不修改）。
    let (enabled, pool_url, pool_name) = {
        let config = &state.runtime().config;
        (
            config.pool_enabled,
            config.pool_url.clone(),
            config.pool_name.clone(),
        )
    };
    let pool_url = pool_url.as_deref();
    let pool_name = pool_name.as_deref();
    if wants_text {
        let text = format!(
            "enabled: {}\npool_url: {}\npool_name: {}\nstate: {}\nwifi: {}\nagent_id: {}\nrelay: {}\ndraining: {}\nheartbeat_interval_secs: {}\nexpires_at: {}\nregistrations: {}\nlast_error: {}\nlast_error_kind: {}\nmax_bandwidth_kbps: {}\nmax_conns: {}\ndaily_quota_mb: {}\nblocked_ports: {}\n",
            enabled,
            pool_url.unwrap_or("(none)"),
            pool_name.unwrap_or("(none)"),
            snapshot.state,
            snapshot.wifi,
            snapshot.agent_id,
            snapshot.relay_url.as_deref().unwrap_or("(none)"),
            snapshot.draining,
            snapshot.heartbeat_interval_secs,
            snapshot.expires_at,
            snapshot.registrations,
            snapshot.last_error.as_deref().unwrap_or("(none)"),
            snapshot.last_error_kind.as_deref().unwrap_or("(none)"),
            snapshot.max_bandwidth_kbps,
            snapshot.max_conns,
            snapshot.daily_quota_mb,
            snapshot
                .blocked_ports
                .iter()
                .map(|port| port.to_string())
                .collect::<Vec<String>>()
                .join(","),
        );
        return Response::text(200, "OK", text);
    }
    let blocked_ports = snapshot
        .blocked_ports
        .iter()
        .map(|port| port.to_string())
        .collect::<Vec<String>>()
        .join(",");
    let body = format!(
        "{{\"enabled\":{},\"pool_url\":{},\"pool_name\":{},\"state\":{},\"wifi\":{},\"agent_id\":{},\"relay_url\":{},\"draining\":{},\"heartbeat_interval_secs\":{},\"expires_at\":{},\"registrations\":{},\"last_error\":{},\"last_error_kind\":{},\"max_bandwidth_kbps\":{},\"max_conns\":{},\"daily_quota_mb\":{},\"blocked_ports\":[{}]}}",
        enabled,
        json::opt_string(pool_url),
        json::opt_string(pool_name),
        json::string(&snapshot.state),
        json::string(&snapshot.wifi),
        json::string(&snapshot.agent_id),
        json::opt_string(snapshot.relay_url.as_deref()),
        snapshot.draining,
        snapshot.heartbeat_interval_secs,
        snapshot.expires_at,
        snapshot.registrations,
        json::opt_string(snapshot.last_error.as_deref()),
        json::opt_string(snapshot.last_error_kind.as_deref()),
        snapshot.max_bandwidth_kbps,
        snapshot.max_conns,
        snapshot.daily_quota_mb,
        blocked_ports,
    );
    Response::json(200, "OK", body)
}

/// 启用节点池：必须显式带上 `ack=1`，表示用户已确认风险。
fn pool_enable_response(state: &AppState, request: &Request, wants_text: bool) -> Response {
    if query_param(&request.query, "ack").as_deref() != Some("1") {
        return Response::error(
            400,
            "Bad Request",
            "enabling the node pool requires 'ack=1': the user must accept the relay risks first",
        );
    }
    match state.update_config(|config| {
        config.pool_enabled = true;
    }) {
        Ok(()) => {
            br_core::info!("node pool enabled via api");
            pool_response(state, wants_text)
        }
        Err(error) => Response::error(400, "Bad Request", &error.to_string()),
    }
}

/// 关闭节点池。
fn pool_disable_response(state: &AppState, wants_text: bool) -> Response {
    match state.update_config(|config| {
        config.pool_enabled = false;
    }) {
        Ok(()) => {
            br_core::info!("node pool disabled via api");
            pool_response(state, wants_text)
        }
        Err(error) => Response::error(400, "Bad Request", &error.to_string()),
    }
}

/// 修改节点池设置：`url` / `token` / `name` 均可选，缺省表示保持不变。
fn pool_settings_response(state: &AppState, request: &Request, wants_text: bool) -> Response {
    let url = query_param(&request.query, "url");
    let token = query_param(&request.query, "token");
    let name = query_param(&request.query, "name");
    if url.is_none() && token.is_none() && name.is_none() {
        return Response::error(
            400,
            "Bad Request",
            "no 'url', 'token' or 'name' query parameter supplied",
        );
    }
    let result = state.update_config(|config| {
        if let Some(value) = url {
            config.pool_url = non_empty(value);
        }
        if let Some(value) = token {
            config.pool_token = non_empty(value);
        }
        if let Some(value) = name {
            config.pool_name = non_empty(value);
        }
    });
    match result {
        Ok(()) => {
            br_core::info!("node pool settings updated via api");
            pool_response(state, wants_text)
        }
        Err(error) => Response::error(400, "Bad Request", &error.to_string()),
    }
}

fn resolve_pool_endpoint(state: &AppState, request: &Request) -> std::result::Result<(String, Option<String>), Response> {
    let runtime = state.runtime();
    let url = query_param(&request.query, "url")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| runtime.config.pool_url.clone())
        .unwrap_or_default();
    let token = query_param(&request.query, "token")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| runtime.config.pool_token.clone());
    if url.is_empty() {
        return Err(Response::error(400, "Bad Request", "pool_url is not configured"));
    }
    Ok((url.trim_end_matches('/').to_string(), token))
}

/// 从云端节点池拉取当前在线的贡献者节点列表（`GET /pool/contributors`）。
async fn pool_contributors_response(state: &AppState, request: &Request) -> Response {
    let (base_url, token) = match resolve_pool_endpoint(state, request) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let endpoint = format!("{base_url}/relay/nodes");
    let auth_header = token.as_deref().map(|t| format!("Bearer {t}"));
    let headers: Vec<(&str, &str)> = match auth_header.as_deref() {
        Some(val) => vec![("Authorization", val)],
        None => Vec::new(),
    };
    let opts = br_core::http_client::RequestOptions {
        method: "GET",
        headers: &headers,
        body: &[],
        max_body: 1024 * 1024,
    };
    match br_core::http_client::request(&endpoint, opts, Duration::from_secs(10)).await {
        Ok(resp) if resp.status == 200 => match resp.body_text() {
            Ok(body) => Response::json(200, "OK", body),
            Err(error) => Response::error(502, "Bad Gateway", &error.to_string()),
        },
        Ok(resp) => Response::error(
            502,
            "Bad Gateway",
            &format!("relay /relay/nodes returned HTTP {}", resp.status),
        ),
        Err(error) => Response::error(502, "Bad Gateway", &error.to_string()),
    }
}

/// 向云端节点池申请票据，将贡献者作为 `relay://` 节点写入配置并选中（`POST /pool/connect`）。
async fn pool_connect_response(state: &AppState, request: &Request) -> Response {
    let (base_url, token) = match resolve_pool_endpoint(state, request) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let agent_id = query_param(&request.query, "agent_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    if agent_id.is_empty() {
        return Response::error(400, "Bad Request", "missing 'agent_id' parameter");
    }
    let display_name = query_param(&request.query, "name")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| agent_id.clone());

    let endpoint = format!("{base_url}/relay/tickets");
    let req_body = format!(
        "{{\"agent_id\":{},\"target\":\"*\"}}",
        json::string(&agent_id)
    );
    let auth_header = token.as_deref().map(|t| format!("Bearer {t}"));
    let mut headers: Vec<(&str, &str)> = vec![("Content-Type", "application/json")];
    if let Some(val) = auth_header.as_deref() {
        headers.push(("Authorization", val));
    }
    let opts = br_core::http_client::RequestOptions {
        method: "POST",
        headers: &headers,
        body: req_body.as_bytes(),
        max_body: 64 * 1024,
    };
    let resp = match br_core::http_client::request(&endpoint, opts, Duration::from_secs(10)).await {
        Ok(resp) => resp,
        Err(error) => return Response::error(502, "Bad Gateway", &error.to_string()),
    };
    if resp.status != 200 {
        return Response::error(
            502,
            "Bad Gateway",
            &format!("relay /relay/tickets returned HTTP {}", resp.status),
        );
    }
    let text = match resp.body_text() {
        Ok(t) => t,
        Err(error) => return Response::error(502, "Bad Gateway", &error.to_string()),
    };
    let parsed = match br_core::json::Value::parse(&text) {
        Ok(v) => v,
        Err(error) => return Response::error(502, "Bad Gateway", &error.to_string()),
    };
    let ticket = match parsed.get("ticket").and_then(|v| v.as_str()) {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => return Response::error(502, "Bad Gateway", "relay response missing ticket"),
    };
    let relay_url = parsed
        .get("relay")
        .and_then(|r| r.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let relay_host_port = relay_url
        .strip_prefix("tcp://")
        .or_else(|| relay_url.strip_prefix("http://"))
        .or_else(|| relay_url.strip_prefix("https://"))
        .unwrap_or(&relay_url)
        .trim_end_matches('/');
    if relay_host_port.is_empty() {
        return Response::error(502, "Bad Gateway", "relay response missing relay.url");
    }

    let node_name = format!("贡献者-{display_name}");
    let uri = format!(
        "relay://{relay_host_port}?ticket={ticket}#{}",
        node_name.replace('#', "%23")
    );
    let node = match br_core::node::relay::parse(&uri) {
        Ok(node) => node,
        Err(error) => return Response::error(500, "Internal Server Error", &error.to_string()),
    };
    let selected_name = node.name.clone();
    let update = state.update_config(|config| {
        config.nodes.retain(|n| n.name != selected_name);
        config.nodes.push(node);
        config.selected = Some(selected_name.clone());
    });
    match update {
        Ok(()) => {
            br_core::info!("connected contributor node {selected_name:?} via {relay_host_port}");
            Response::json(
                200,
                "OK",
                format!(
                    "{{\"ok\":true,\"selected\":{},\"relay\":{}}}",
                    json::string(&selected_name),
                    json::string(relay_host_port)
                ),
            )
        }
        Err(error) => Response::error(400, "Bad Request", &error.to_string()),
    }
}

/// 空字符串视为「清空该字段」。
fn non_empty(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

async fn probe_response(state: &Arc<AppState>, wants_text: bool) -> Response {
    let probed = tasks::run_probe_round(state).await;
    if wants_text {
        Response::text(200, "OK", format!("probed: {probed}\n"))
    } else {
        Response::json(200, "OK", format!("{{\"ok\":true,\"probed\":{probed}}}"))
    }
}

/// POST `/probe/extra?target=<host:port>&label=<tag>`：旁路连通性评估。
///
/// 结果只进旁路表（不影响主健康表与故障切换）；label 缺省时从目标主机推导
/// （gemini.google.com → gemini）。
async fn extra_probe_response(
    state: &Arc<AppState>,
    request: &Request,
    wants_text: bool,
) -> Response {
    let target = match query_param(&request.query, "target") {
        Some(target) if !target.is_empty() => target,
        _ => return Response::error(400, "Bad Request", "missing 'target' query parameter"),
    };
    let label = match query_param(&request.query, "label") {
        Some(label) if !label.is_empty() => label,
        _ => default_extra_label(&target),
    };
    if !is_valid_extra_label(&label) {
        return Response::error(
            400,
            "Bad Request",
            "invalid 'label': use 1-24 ASCII letters, digits, '-' or '_'",
        );
    }
    match tasks::run_extra_probe_round(state, &label, &target).await {
        Ok(total) => {
            let snapshot = state.extra_probe_snapshot(&label);
            if wants_text {
                Response::text(
                    200,
                    "OK",
                    format!(
                        "probed: {total} reachable={} evaluated={}\n",
                        snapshot.ok, snapshot.evaluated
                    ),
                )
            } else {
                Response::json(
                    200,
                    "OK",
                    format!(
                        "{{\"ok\":true,\"label\":{},\"probed\":{},\"evaluated\":{},\"reachable\":{}}}",
                        json::string(&label),
                        total,
                        snapshot.evaluated,
                        snapshot.ok
                    ),
                )
            }
        }
        Err(error) => Response::error(400, "Bad Request", &error.to_string()),
    }
}

/// GET `/probe/extra`：全部旁路探测结果（所有标签）。
fn extra_probe_list_response(state: &Arc<AppState>, wants_text: bool) -> Response {
    let snapshots = state.all_extra_probe_snapshots();
    if wants_text {
        let mut out = String::new();
        for snapshot in &snapshots {
            out.push_str(&format!(
                "{}: {}/{} reachable\n",
                snapshot.label, snapshot.ok, snapshot.evaluated
            ));
            for (name, health) in &snapshot.nodes {
                let status = match (health.ok, health.latency_ms) {
                    (true, Some(ms)) => format!("{ms:.1}ms"),
                    (true, None) => "ok".to_string(),
                    (false, _) => "down".to_string(),
                };
                out.push_str(&format!("  {name} {status}\n"));
            }
        }
        if out.is_empty() {
            out.push_str("(no extra probe results)\n");
        }
        return Response::text(200, "OK", out);
    }
    let labels: Vec<String> = snapshots
        .iter()
        .map(|snapshot| {
            let nodes: Vec<String> = snapshot
                .nodes
                .iter()
                .map(|(name, health)| {
                    format!(
                        "{}:{{\"ok\":{},\"latency_ms\":{}}}",
                        json::string(name),
                        health.ok,
                        opt_f64(health.latency_ms)
                    )
                })
                .collect();
            format!(
                "{}:{{\"evaluated\":{},\"ok\":{},\"nodes\":{{{}}}}}",
                json::string(&snapshot.label),
                snapshot.evaluated,
                snapshot.ok,
                nodes.join(",")
            )
        })
        .collect();
    Response::json(
        200,
        "OK",
        format!("{{\"labels\":{{{}}}}}", labels.join(",")),
    )
}

/// 从目标主机推导默认旁路标签：`gemini.google.com:443` → `gemini`。
fn default_extra_label(target: &str) -> String {
    let host = target.rsplit_once(':').map(|(host, _)| host).unwrap_or(target);
    host.trim_start_matches("www.")
        .split('.')
        .next()
        .unwrap_or("extra")
        .to_ascii_lowercase()
}

/// 旁路标签合法性：1-24 个 ASCII 字母/数字/`-`/`_`。
fn is_valid_extra_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 24
        && label
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
}

/// 订阅来源列表（`GET /subscriptions`）。
fn subscriptions_response(state: &AppState, wants_text: bool) -> Response {
    let runtime = state.runtime();
    let mut urls = runtime.config.subscriptions.clone();
    if urls.is_empty() {
        if let Some(url) = &runtime.config.subscription {
            urls.push(url.clone());
        }
    }
    drop(runtime);
    let sources = state.subscription_sources_snapshot();
    let count_of = |url: &str| -> usize {
        sources
            .iter()
            .find(|(source, _)| source == url)
            .map(|(_, names)| names.len())
            .unwrap_or(0)
    };
    if wants_text {
        let mut out = String::new();
        for url in &urls {
            out.push_str(&format!("{url} ({} nodes)\n", count_of(url)));
        }
        return Response::text(200, "OK", out);
    }
    let items: Vec<String> = urls
        .iter()
        .map(|url| {
            format!(
                "{{\"url\":{},\"nodes\":{}}}",
                json::string(url),
                count_of(url)
            )
        })
        .collect();
    Response::json(
        200,
        "OK",
        format!("{{\"subscriptions\":[{}]}}", items.join(",")),
    )
}

/// 新增订阅来源（`POST /subscriptions/add?url=`）。
fn subscription_add_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let url = match query_param(&request.query, "url") {
        Some(url) if !url.trim().is_empty() => url.trim().to_string(),
        _ => return Response::error(400, "Bad Request", "missing 'url' query parameter"),
    };
    let result = state.update_config(|config| {
        if !config.subscriptions.iter().any(|item| item == &url) {
            config.subscriptions.push(url.clone());
        }
        if config.subscription.is_none() {
            config.subscription = Some(url.clone());
        }
    });
    match result {
        Ok(()) => subscriptions_response(state, wants_text),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

/// 移除订阅来源（`POST /subscriptions/remove?url=`）。
fn subscription_remove_response(state: &Arc<AppState>, request: &Request, wants_text: bool) -> Response {
    let url = match query_param(&request.query, "url") {
        Some(url) if !url.trim().is_empty() => url.trim().to_string(),
        _ => return Response::error(400, "Bad Request", "missing 'url' query parameter"),
    };
    let result = state.update_config(|config| {
        config.subscriptions.retain(|item| item != &url);
        if config.subscription.as_deref() == Some(url.as_str()) {
            config.subscription = config.subscriptions.first().cloned();
        }
    });
    match result {
        Ok(()) => subscriptions_response(state, wants_text),
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

async fn subscription_update_response(
    state: &Arc<AppState>,
    request: &Request,
    wants_text: bool,
) -> Response {
    let use_proxy = query_param(&request.query, "proxy")
        .map(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false);
    let result = match query_param(&request.query, "url") {
        Some(url) if !url.trim().is_empty() => {
            state
                .update_single_subscription_with_proxy(&url, use_proxy)
                .await
        }
        _ => state.update_subscription_with_proxy(use_proxy).await,
    };
    match result {
        Ok(info) => {
            br_core::info!(
                "subscription updated via api ({} nodes, generation {})",
                info.nodes,
                info.generation
            );
            if wants_text {
                Response::text(
                    200,
                    "OK",
                    format!(
                        "ok nodes={} generation={} selected={} from_cache={}\n",
                        info.nodes,
                        info.generation,
                        info.selected.as_deref().unwrap_or("(none)"),
                        info.from_cache
                    ),
                )
            } else {
                Response::json(
                    200,
                    "OK",
                    format!(
                        "{{\"ok\":true,\"nodes\":{},\"generation\":{},\"selected\":{},\"from_cache\":{}}}",
                        info.nodes,
                        info.generation,
                        json::opt_string(info.selected.as_deref()),
                        info.from_cache
                    ),
                )
            }
        }
        Err(error @ Error::Config(_)) => Response::error(400, "Bad Request", &error.to_string()),
        Err(error) => Response::error(502, "Bad Gateway", &error.to_string()),
    }
}

fn prune_response(state: &AppState, wants_text: bool) -> Response {
    if state.db.is_none() {
        return Response::error(
            503,
            "Service Unavailable",
            "history database is disabled",
        );
    }
    let removed = tasks::prune_once(state);
    if wants_text {
        Response::text(200, "OK", format!("pruned: {removed}\n"))
    } else {
        Response::json(200, "OK", format!("{{\"ok\":true,\"pruned\":{removed}}}"))
    }
}

fn clear_history_response(state: &AppState, wants_text: bool) -> Response {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(response) => return response,
    };
    match db.clear_history() {
        Ok(stats) => {
            br_core::info!(
                "history cleared via api: traffic={} latency={} logs={}",
                stats.traffic,
                stats.latency,
                stats.logs
            );
            if wants_text {
                Response::text(
                    200,
                    "OK",
                    format!(
                        "cleared traffic={} latency={} logs={}\n",
                        stats.traffic, stats.latency, stats.logs
                    ),
                )
            } else {
                Response::json(
                    200,
                    "OK",
                    format!(
                        "{{\"ok\":true,\"traffic\":{},\"latency\":{},\"logs\":{}}}",
                        stats.traffic, stats.latency, stats.logs
                    ),
                )
            }
        }
        Err(error) => Response::error(500, "Internal Server Error", &error.to_string()),
    }
}

fn shutdown_response(state: &Arc<AppState>, wants_text: bool) -> Response {
    br_core::info!("shutdown requested via api");
    let state = state.clone();
    // 先把响应写回客户端，再触发退出
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        state.request_shutdown();
    });
    if wants_text {
        Response::text(200, "OK", "shutting down\n".to_string())
    } else {
        Response::json(200, "OK", "{\"ok\":true,\"shutting_down\":true}".to_string())
    }
}

/// 查找与配置文件同目录的 `start.sh`（仅路由器部署存在）。
fn restart_script_path(state: &AppState) -> Option<PathBuf> {
    let directory = match state.config_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let script = directory.join("start.sh");
    if script.is_file() {
        Some(script)
    } else {
        None
    }
}

/// 在独立会话里延时执行 `start.sh restart`：先让 HTTP 响应返回，
/// 再由脚本优雅停止当前进程并拉起新实例。
#[cfg(unix)]
fn spawn_restart_script(script: &Path) -> Result<()> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg("sleep 1; exec /bin/sh \"$0\" restart")
        .arg(script)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
        .spawn()
        .map_err(|error| Error::Io(error).context("spawn start.sh restart"))?;
    Ok(())
}

#[cfg(not(unix))]
fn spawn_restart_script(_script: &Path) -> Result<()> {
    Err(Error::internal(
        "restart via start.sh is only supported on unix router deployments",
    ))
}

fn restart_response(state: &Arc<AppState>, wants_text: bool) -> Response {
    let Some(script) = restart_script_path(state) else {
        return Response::error(
            400,
            "Bad Request",
            "restart script start.sh not found next to the config file; this deployment is not managed by start.sh",
        );
    };
    if let Err(error) = spawn_restart_script(&script) {
        br_core::warn!("restart requested via api failed: {error}");
        return Response::error(500, "Internal Server Error", &error.to_string());
    }
    br_core::info!("restart requested via api: {}", script.display());
    if wants_text {
        Response::text(200, "OK", "restarting\n".to_string())
    } else {
        Response::json(200, "OK", "{\"ok\":true,\"restarting\":true}".to_string())
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, value) = match pair.split_once('=') {
            Some((name, value)) => (name, value),
            None => (pair, ""),
        };
        if name != key {
            continue;
        }
        return match percent_decode(value) {
            Ok(decoded) => Some(decoded),
            Err(error) => {
                br_core::debug!("ignoring malformed query parameter {key:?}: {error}");
                None
            }
        };
    }
    None
}

/// 响应实际写出的字节：二进制资源优先，否则取文本正文。
fn response_payload(response: &Response) -> &[u8] {
    response.binary.unwrap_or(response.body.as_bytes())
}

async fn write_response(stream: &mut TcpStream, response: Response, keep_alive: bool) -> Result<()> {
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let payload: &[u8] = response_payload(&response);
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\nCache-Control: {}\r\n",
        response.status,
        response.reason,
        response.content_type,
        payload.len(),
        connection,
        response.cache_control
    );
    if let Some(etag) = response.etag {
        head.push_str(&format!("ETag: {etag}\r\n"));
    }
    head.push_str("\r\n");
    // 头和体合并成一次写出，避免两次系统调用与小包。
    let mut out = Vec::with_capacity(head.len() + payload.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(payload);
    stream
        .write_all(&out)
        .await
        .map_err(|e| Error::Io(e).context("api response write"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_config_round_trips_and_rejects_broken_files() {
        let dir = std::env::temp_dir().join(format!("br-config-raw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("BOOMRouter.conf");
        std::fs::write(
            &config_path,
            "listen 127.0.0.1:20808\napi 127.0.0.1:20909\ndefault proxy\n",
        )
        .unwrap();
        let state = Arc::new(crate::state::AppState::new(config_path.clone()).unwrap());

        // GET：返回文件原文（保留注释与排版）。
        let response = config_raw_response(&state, true);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("listen 127.0.0.1:20808"));

        // POST：合法内容写盘并热重载。
        let mut request = parse_request("POST /config/raw HTTP/1.1").unwrap();
        request.body = "listen 127.0.0.1:20809\napi 127.0.0.1:20909\ndefault direct\n".to_string();
        let response = config_raw_write_response(&state, &request, true);
        assert_eq!(response.status, 200);
        assert!(std::fs::read_to_string(&config_path)
            .unwrap()
            .contains("listen 127.0.0.1:20809"));

        // POST：非法内容拒绝，并且**不落盘**（不能把守护进程写坏）。
        let mut request = parse_request("POST /config/raw HTTP/1.1").unwrap();
        request.body = "api not-an-address\n".to_string();
        let response = config_raw_write_response(&state, &request, true);
        assert_eq!(response.status, 400);
        assert!(std::fs::read_to_string(&config_path)
            .unwrap()
            .contains("listen 127.0.0.1:20809"));

        // POST：空内容拒绝。
        let mut request = parse_request("POST /config/raw HTTP/1.1").unwrap();
        request.body = String::new();
        let response = config_raw_write_response(&state, &request, true);
        assert_eq!(response.status, 400);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_request_splits_target_query_and_headers() {
        let head = "GET /logs?since=5&limit=10 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret";
        let request = parse_request(head).unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/logs");
        assert_eq!(request.query, "since=5&limit=10");
        assert_eq!(request.header("host"), Some("x"));
        assert_eq!(request.header("authorization"), Some("Bearer secret"));
        assert!(request.header("missing").is_none());

        let request = parse_request("post /select?name=a HTTP/1.1").unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/select");

        assert!(parse_request("GET /x HTTP/2.0").is_err());
        assert!(parse_request("GET").is_err());
    }

    #[test]
    fn query_param_decodes_percent_encoding() {
        assert_eq!(
            query_param("format=text&name=%E9%A6%99%E6%B8%AF", "name").unwrap(),
            "香港"
        );
        assert_eq!(query_param("format=text", "format").unwrap(), "text");
        assert_eq!(query_param("flag", "flag").unwrap(), "");
        assert!(query_param("a=1", "b").is_none());
        assert!(query_param("name=%zz", "name").is_none());
    }

    #[test]
    fn pac_version_tracks_script_content() {
        // 例外改了 → 脚本变了 → 版本号变了 → PAC URL 变了 → 客户端重新拉脚本。
        let dir = std::env::temp_dir().join(format!("br-pac-version-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("BOOMRouter.conf");
        std::fs::write(
            &config_path,
            "listen 127.0.0.1:20808\napi 127.0.0.1:20909\ndefault proxy\n",
        )
        .unwrap();
        let state = crate::state::AppState::new(config_path.clone()).unwrap();

        let first_script = pac_script(&state, "pac");
        let first_version = script_version(&first_script);
        // 同一份配置 → 版本稳定（不会白白让客户端重拉 PAC）。
        assert_eq!(first_version, script_version(&pac_script(&state, "pac")));

        state
            .update_config(|config| {
                config.bypass = vec!["example.com".to_string()];
            })
            .unwrap();
        let second_script = pac_script(&state, "pac");
        assert_ne!(first_version, script_version(&second_script));
        // 例外条目确实进了脚本。
        assert!(second_script.contains("example.com"));

        // GEO 脚本同样带版本号，且与规则脚本互不相同。
        let geo_script = pac_script(&state, "geo");
        assert_ne!(script_version(&geo_script), script_version(&second_script));

        std::fs::remove_dir_all(&dir).ok();
    }

    /// 规则接口：`GET /rules` 返回内置 AI 规则（默认关闭，只作默认规则库）；
    /// `POST /rules/add` / `remove` 热生效。
    #[test]
    fn rules_endpoints_list_add_and_remove_hot() {
        let state = temp_state("rules-api");
        // GET /rules：默认关闭（只是默认规则库），内置规则仍然列出。
        let response = rules_response(&state, false);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"ai_rules\":false"));
        assert!(response.body.contains("\"builtin_ai_rules\":["));
        assert!(response.body.contains("domain:claude.ai proxy node:auto"));
        // 默认不参与路由：生效规则里没有任何 node: 规则。
        assert!(state
            .runtime()
            .config
            .effective_rules()
            .iter()
            .all(|rule| rule.node.is_none()));

        // POST /rules/add：热生效，规则进运行期配置。
        let text = "domain:claude.ai proxy node:auto";
        let encoded = br_core::config::percent_encode(text);
        let response = rule_add_response(
            &state,
            &request(&format!("/rules/add?text={encoded}")),
            false,
        );
        assert_eq!(response.status, 200, "body: {}", response.body);
        assert_eq!(state.runtime().config.rules.len(), 1);
        // 用户规则立即进入生效规则（带 node:auto）。
        assert!(state
            .runtime()
            .config
            .effective_rules()
            .iter()
            .any(|rule| rule.node == Some(br_core::router::NodeSelector::Auto)));

        // 重复添加被拒。
        let response = rule_add_response(
            &state,
            &request(&format!("/rules/add?text={encoded}")),
            false,
        );
        assert_eq!(response.status, 400);

        // POST /rules/remove：按 1 起序号删除。
        let response = rule_remove_response(&state, &request("/rules/remove?index=1"), false);
        assert_eq!(response.status, 200);
        assert!(state.runtime().config.rules.is_empty());
        // 越界序号报 404。
        let response = rule_remove_response(&state, &request("/rules/remove?index=9"), false);
        assert_eq!(response.status, 404);
    }

    /// 规则修改 / 内置 AI 规则增删改：全部热生效。
    #[test]
    fn rules_and_builtin_ai_rules_can_be_edited_hot() {
        let state = temp_state("rules-edit-api");
        // 用户规则：加一条 → 改 → 删。
        let add = br_core::config::percent_encode("domain:claude.ai proxy node:auto");
        let response = rule_add_response(
            &state,
            &request(&format!("/rules/add?text={add}")),
            false,
        );
        assert_eq!(response.status, 200);
        let update = br_core::config::percent_encode("domain:claude.ai direct");
        let response = rule_update_response(
            &state,
            &request(&format!("/rules/update?index=1&text={update}")),
            false,
        );
        assert_eq!(response.status, 200, "body: {}", response.body);
        assert_eq!(
            state.runtime().config.rules[0].to_string(),
            "domain:claude.ai direct"
        );
        // 越界序号报 404，非法规则文本报 400。
        let response = rule_update_response(
            &state,
            &request(&format!("/rules/update?index=9&text={update}")),
            false,
        );
        assert_eq!(response.status, 404);
        let bad = br_core::config::percent_encode("domain:claude.ai bounce");
        let response = rule_update_response(
            &state,
            &request(&format!("/rules/update?index=1&text={bad}")),
            false,
        );
        assert_eq!(response.status, 400);
        let response = rule_remove_response(&state, &request("/rules/remove?index=1"), false);
        assert_eq!(response.status, 200);

        // 内置 AI 规则：默认 63 条 → 改第 1 条 → 删第 1 条 → 增一条。
        let initial = state.runtime().config.ai_rule_entries.len();
        assert_eq!(initial, br_core::router::default_ai_rules().len());
        let ai_update = br_core::config::percent_encode("domain:gemini.google.com direct");
        let response = ai_rule_update_response(
            &state,
            &request(&format!("/rules/ai/update?index=1&text={ai_update}")),
            false,
        );
        assert_eq!(response.status, 200, "body: {}", response.body);
        assert_eq!(
            state.runtime().config.ai_rule_entries[0].to_string(),
            "domain:gemini.google.com direct"
        );
        let response = ai_rule_remove_response(&state, &request("/rules/ai/remove?index=1"), false);
        assert_eq!(response.status, 200);
        assert_eq!(state.runtime().config.ai_rule_entries.len(), initial - 1);
        let ai_add = br_core::config::percent_encode("domain:example.com proxy node:auto");
        let response = ai_rule_add_response(
            &state,
            &request(&format!("/rules/ai/add?text={ai_add}")),
            false,
        );
        assert_eq!(response.status, 200, "body: {}", response.body);
        assert_eq!(state.runtime().config.ai_rule_entries.len(), initial);
        // 越界删除报 404。
        let response =
            ai_rule_remove_response(&state, &request("/rules/ai/remove?index=999"), false);
        assert_eq!(response.status, 404);
    }

    #[test]
    fn pac_maps_wildcard_listen_to_loopback() {
        let dir = std::env::temp_dir().join(format!("br-pac-wildcard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("BOOMRouter.conf");
        std::fs::write(
            &config_path,
            "listen 0.0.0.0:10808\napi 127.0.0.1:20909\ndefault proxy\n",
        )
        .unwrap();
        let state = crate::state::AppState::new(config_path).unwrap();

        let geo_script = pac_script(&state, "geo");
        assert!(geo_script.contains("PROXY 127.0.0.1:10808"));
        assert!(!geo_script.contains("0.0.0.0:10808"));

        let pac = pac_script(&state, "pac");
        assert!(pac.contains("PROXY 127.0.0.1:10808"));
        assert!(!pac.contains("0.0.0.0:10808"));

        std::fs::remove_dir_all(&dir).ok();
    }


    #[test]
    fn constant_time_eq_compares_full_content() {
        assert!(constant_time_eq("secret", "secret"));
        assert!(!constant_time_eq("secret", "secrex"));
        assert!(!constant_time_eq("secret", "secret2"));
        assert!(constant_time_eq("", ""));
    }

    /// 构造一个使用临时配置文件的守护状态。
    fn temp_state(name: &str) -> Arc<AppState> {
        use std::fs;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("br-api-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path: PathBuf = dir.join(format!("{name}-{unique}.conf"));
        let _ = fs::remove_file(&path);
        AppState::new(path).unwrap()
    }

    fn request(target: &str) -> Request {
        parse_request(&format!("POST {target} HTTP/1.1\r\nHost: x")).unwrap()
    }

    #[test]
    fn pool_enable_requires_acknowledgement_and_settings() {
        let state = temp_state("pool-enable");

        // 未确认风险：拒绝。
        let response = pool_enable_response(&state, &request("/pool/enable"), false);
        assert_eq!(response.status, 400);
        assert!(response.body.contains("ack=1"));

        // 已确认但缺少地址与令牌：配置校验失败。
        let response = pool_enable_response(&state, &request("/pool/enable?ack=1"), false);
        assert_eq!(response.status, 400);
        assert!(response.body.contains("pool_url"));

        // 写入地址与令牌后再启用：成功。
        let response = pool_settings_response(
            &state,
            &request("/pool/settings?url=https%3A%2F%2Fpool.example.com&token=dev-token&name=%E6%B5%8B%E8%AF%95"),
            false,
        );
        assert_eq!(response.status, 200);
        let response = pool_enable_response(&state, &request("/pool/enable?ack=1"), false);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"enabled\":true"));

        let runtime = state.runtime();
        assert!(runtime.config.pool_enabled);
        assert_eq!(
            runtime.config.pool_url.as_deref(),
            Some("https://pool.example.com")
        );
        assert_eq!(runtime.config.pool_token.as_deref(), Some("dev-token"));
        assert_eq!(runtime.config.pool_name.as_deref(), Some("测试"));

        // 停用：开关回到关闭。
        let response = pool_disable_response(&state, false);
        assert_eq!(response.status, 200);
        assert!(!state.runtime().config.pool_enabled);
    }

    #[test]
    fn pool_settings_rejects_missing_parameters_and_bad_urls() {
        let state = temp_state("pool-settings");
        let response = pool_settings_response(&state, &request("/pool/settings"), false);
        assert_eq!(response.status, 400);

        let response = pool_settings_response(
            &state,
            &request("/pool/settings?url=ftp%3A%2F%2Fpool.example.com"),
            false,
        );
        assert_eq!(response.status, 400);
        assert!(response.body.contains("http://"));
    }

    #[test]
    fn pool_response_reports_snapshot() {
        let state = temp_state("pool-status");
        state.set_pool_snapshot(crate::pool::PoolSnapshot {
            enabled: true,
            state: "active".to_string(),
            wifi: "connected".to_string(),
            agent_id: "br-abc".to_string(),
            relay_url: Some("wss://relay.example/pool".to_string()),
            draining: false,
            heartbeat_interval_secs: 30,
            expires_at: 1_700_000_000,
            registrations: 2,
            last_error: None,
            last_error_kind: None,
            max_bandwidth_kbps: 2000,
            max_conns: 8,
            daily_quota_mb: 512,
            blocked_ports: vec![25, 110],
        });
        let response = pool_response(&state, false);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"state\":\"active\""));
        assert!(response.body.contains("\"wifi\":\"connected\""));
        assert!(response.body.contains("\"agent_id\":\"br-abc\""));
        assert!(response.body.contains("\"relay_url\":\"wss://relay.example/pool\""));
        assert!(response.body.contains("\"blocked_ports\":[25,110]"));
        assert!(response.body.contains("\"max_conns\":8"));

        let text = pool_response(&state, true);
        assert_eq!(text.content_type, "text/plain; charset=utf-8");
        assert!(text.body.contains("agent_id: br-abc"));
        assert!(text.body.contains("blocked_ports: 25,110"));
    }

    #[test]
    fn donate_qr_asset_serves_png_bytes_with_etag_reuse() {
        // 赞赏码只以密文内嵌，运行期解密后才拿到 PNG（魔数 89 50 4E 47）。
        let png = ui_qr_png().expect("赞赏码应能解密");
        assert!(png.len() > 1024);
        assert_eq!(&png[..4], b"\x89PNG");

        let request = parse_request("GET /ui/wechat-pay.png HTTP/1.1").unwrap();
        let response = binary_asset_response(&request, "image/png", png, &QR_ETAG);
        assert_eq!(response.status, 200);
        assert_eq!(response.content_type, "image/png");
        assert_eq!(response_payload(&response), png);
        let etag = response.etag.expect("etag should be set");

        // 带 If-None-Match 再请求：返回 304 且不带响应体。
        let mut cached = parse_request("GET /ui/wechat-pay.png HTTP/1.1").unwrap();
        cached
            .headers
            .push(("if-none-match".to_string(), etag.to_string()));
        let not_modified = binary_asset_response(&cached, "image/png", png, &QR_ETAG);
        assert_eq!(not_modified.status, 304);
        assert!(response_payload(&not_modified).is_empty());

        // 文本响应（含二进制字段为 None）仍走原文本正文。
        let text = Response::text(200, "OK", "hello".to_string());
        assert_eq!(response_payload(&text), b"hello");
    }

    #[test]
    fn donate_qr_endpoint_requires_token() {
        // 赞赏码不在公开名单里：没有令牌时必须 401，避免被人直接拷走收款码。
        for path in ["/", "/ui", "/ui.css", "/ui.js", "/pac"] {
            assert!(is_public_path(path), "{path} 应属于公开路径");
        }
        assert!(!is_public_path("/ui/wechat-pay.png"));
        assert!(!is_public_path("/status"));
    }
}
