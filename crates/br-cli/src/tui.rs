//! 终端管理界面（TUI）。
//!
//! 直接读取控制接口的纯文本输出，绘制节点、流量、规则与日志面板；
//! 支持上下键切换节点、回车切换、测速、开关系统代理 / 开机自启、重载与退出。

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use br_core::config::Config;
use br_core::error::{Error, Result};
use br_core::http_client;

/// 界面刷新间隔。
const REFRESH: Duration = Duration::from_secs(1);
/// 标题分隔线长度。
const WIDTH: usize = 96;

/// 启动终端管理界面。
pub fn run(config_path: &Path) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    let mut terminal = Terminal::new()?;
    let mut state = ViewState::default();
    let mut last_refresh = std::time::Instant::now() - REFRESH;

    if !terminal.interactive() {
        // 没有可交互的终端（例如在脚本里运行）：打印一次快照后退出。
        refresh(&config, &mut state);
        terminal.draw(&state)?;
        println!("（当前环境没有可交互终端，仅输出一次快照）");
        return Ok(());
    }

    let result = (|| -> Result<()> {
        loop {
            if last_refresh.elapsed() >= REFRESH {
                refresh(&config, &mut state);
                last_refresh = std::time::Instant::now();
            }
            terminal.draw(&state)?;

            match terminal.read_key(Duration::from_millis(200))? {
                Some(Key::Quit) => break,
                Some(Key::Up) => state.move_selection(-1),
                Some(Key::Down) => state.move_selection(1),
                Some(Key::Enter) => {
                    if let Some(name) = state.selected_node() {
                        let path = format!("/select?name={}", encode(&name));
                        match post(&config, &path) {
                            Ok(text) => {
                                state.notice = format!("已切换到 {name}: {}", first_line(&text))
                            }
                            Err(error) => state.notice = format!("切换失败: {error}"),
                        }
                    }
                }
                Some(Key::Char('p')) => match post(&config, "/probe") {
                    Ok(text) => state.notice = format!("测速完成: {}", first_line(&text)),
                    Err(error) => state.notice = format!("测速失败: {error}"),
                },
                Some(Key::Char('g')) => match post_long(&config, "/probe/region") {
                    Ok(text) => state.notice = format!("AI 评估完成: {}", first_line(&text)),
                    Err(error) => state.notice = format!("AI 评估失败: {error}"),
                },
                Some(Key::Char('s')) => {
                    let enable = !state.system_proxy_enabled;
                    let path = if enable {
                        "/system-proxy/enable"
                    } else {
                        "/system-proxy/disable"
                    };
                    match post(&config, path) {
                        Ok(text) => {
                            state.system_proxy_enabled = enable;
                            state.notice = format!("系统代理: {}", first_line(&text));
                        }
                        Err(error) => state.notice = format!("系统代理操作失败: {error}"),
                    }
                }
                Some(Key::Char('a')) => {
                    let enable = !state.autostart_enabled;
                    let path = if enable {
                        "/autostart/enable"
                    } else {
                        "/autostart/disable"
                    };
                    match post(&config, path) {
                        Ok(text) => {
                            state.autostart_enabled = enable;
                            state.notice = format!("开机自启: {}", first_line(&text));
                        }
                        Err(error) => state.notice = format!("开机自启操作失败: {error}"),
                    }
                }
                Some(Key::Char('r')) => match post(&config, "/reload") {
                    Ok(text) => state.notice = format!("已重载配置: {}", first_line(&text)),
                    Err(error) => state.notice = format!("重载失败: {error}"),
                },
                Some(Key::Char(other)) => {
                    state.notice = format!("未知按键: {other}");
                }
                None => {}
            }
        }
        Ok(())
    })();

    terminal.restore();
    result
}

/// 界面状态。
#[derive(Default)]
struct ViewState {
    header: Vec<(String, String)>,
    stats: Vec<(String, String)>,
    nodes: Vec<NodeRow>,
    rules: Vec<String>,
    logs: Vec<String>,
    /// AI 可用性判定结果（`/probe/region` 的纯文本，每个节点一行）。
    region: Vec<String>,
    notice: String,
    selected: usize,
    system_proxy_enabled: bool,
    autostart_enabled: bool,
}

/// 节点行。
struct NodeRow {
    name: String,
    detail: String,
}

impl ViewState {
    fn move_selection(&mut self, delta: isize) {
        if self.nodes.is_empty() {
            return;
        }
        let len = self.nodes.len() as isize;
        let mut index = self.selected as isize + delta;
        if index < 0 {
            index = 0;
        }
        if index >= len {
            index = len - 1;
        }
        self.selected = index as usize;
    }

    fn selected_node(&self) -> Option<String> {
        self.nodes
            .get(self.selected)
            .map(|node| node.name.clone())
    }
}

/// 拉取控制接口数据并刷新视图。
fn refresh(config: &Config, state: &mut ViewState) {
    state.header.clear();
    state.stats.clear();
    state.nodes.clear();
    state.rules.clear();
    state.logs.clear();
    state.region.clear();

    if let Ok(text) = get(config, "/status") {
        for line in text.lines() {
            if let Some((key, value)) = line.split_once(':') {
                let key = key.trim().to_string();
                let value = value.trim().to_string();
                if matches!(
                    key.as_str(),
                    "version"
                        | "listen"
                        | "api"
                        | "selected"
                        | "strategy"
                        | "nodes"
                        | "rules"
                        | "uptime_secs"
                        | "generation"
                ) {
                    state.header.push((key, value));
                }
            }
        }
    }
    if let Ok(text) = get(config, "/stats") {
        for line in text.lines() {
            if let Some((key, value)) = line.split_once(':') {
                state.stats.push((key.trim().to_string(), value.trim().to_string()));
            }
        }
    }
    if let Ok(text) = get(config, "/nodes") {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("selected:") {
                continue;
            }
            let cleaned = trimmed.trim_start_matches('*').trim();
            let mut parts = cleaned.split_whitespace();
            let Some(name) = parts.next() else { continue };
            let detail: Vec<&str> = parts.collect();
            state.nodes.push(NodeRow {
                name: name.to_string(),
                detail: detail.join(" "),
            });
        }
    }
    if let Ok(text) = get(config, "/rules") {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("default:") {
                continue;
            }
            state.rules.push(trimmed.to_string());
        }
    }
    if let Ok(text) = get(config, "/logs?limit=12") {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            state.logs.push(trimmed.to_string());
        }
    }
    if let Ok(text) = get(config, "/system-proxy") {
        state.system_proxy_enabled = text
            .lines()
            .find(|line| line.starts_with("enabled:"))
            .map(|line| line.contains("true"))
            .unwrap_or(false);
    }
    if let Ok(text) = get(config, "/autostart") {
        state.autostart_enabled = text
            .lines()
            .find(|line| line.starts_with("enabled:"))
            .map(|line| line.contains("true"))
            .unwrap_or(false);
    }
    if let Ok(text) = get(config, "/probe/region") {
        for line in text.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                state.region.push(trimmed.to_string());
            }
        }
    }
}

fn get(config: &Config, path: &str) -> Result<String> {
    let url = api_url(config, path);
    let response = block_on(async { http_client::get(&url, Duration::from_secs(5)).await })??;
    if response.status != 200 {
        return Err(Error::protocol(format!(
            "daemon returned HTTP {}",
            response.status
        )));
    }
    response.body_text()
}

fn post(config: &Config, path: &str) -> Result<String> {
    post_with_timeout(config, path, Duration::from_secs(30))
}

/// 长耗时 POST（AI 可用性评估逐节点做真实 HTTPS 请求，147 个节点可能几分钟）。
fn post_long(config: &Config, path: &str) -> Result<String> {
    post_with_timeout(config, path, Duration::from_secs(360))
}

fn post_with_timeout(config: &Config, path: &str, timeout: Duration) -> Result<String> {
    let url = api_url(config, path);
    let response = block_on(async { http_client::post(&url, timeout).await })??;
    let text = response.body_text()?;
    if response.status != 200 {
        return Err(Error::protocol(format!(
            "daemon returned HTTP {}: {}",
            response.status,
            text.trim()
        )));
    }
    Ok(text)
}

fn api_url(config: &Config, path: &str) -> String {
    let mut url = format!("http://{}{}", config.api, path);
    let mut parts: Vec<String> = Vec::new();
    if let Some(token) = &config.api_token {
        parts.push(format!("token={}", encode(token)));
    }
    parts.push("format=text".to_string());
    let separator = if url.contains('?') { '&' } else { '?' };
    url.push(separator);
    url.push_str(&parts.join("&"));
    url
}

fn encode(text: &str) -> String {
    br_core::config::percent_encode(text)
}

fn first_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("ok")
        .to_string()
}

fn block_on<F: std::future::Future>(future: F) -> Result<F::Output> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Error::Io(error).context("create async runtime"))?;
    Ok(runtime.block_on(future))
}

/// 按显示宽度补齐（中文按两列计算）。
fn pad(text: &str, width: usize) -> String {
    let mut out = String::from(text);
    let mut used = display_width(text);
    while used < width {
        out.push(' ');
        used += 1;
    }
    out
}

/// 字符串的终端显示宽度。
fn display_width(text: &str) -> usize {
    text.chars()
        .map(|ch| {
            let code = ch as u32;
            if (0x1100..=0x115F).contains(&code)
                || (0x2E80..=0xA4CF).contains(&code)
                || (0xAC00..=0xD7A3).contains(&code)
                || (0xF900..=0xFAFF).contains(&code)
                || (0xFE30..=0xFE4F).contains(&code)
                || (0xFF00..=0xFF60).contains(&code)
                || (0xFFE0..=0xFFE6).contains(&code)
            {
                2
            } else {
                1
            }
        })
        .sum()
}

/// 按键。
#[cfg_attr(not(windows), allow(dead_code))]
enum Key {
    Up,
    Down,
    Enter,
    Char(char),
    Quit,
}

/// 终端（原始模式 + 绘制）。
struct Terminal {
    #[cfg(windows)]
    input: windows::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    original_mode: windows::Win32::System::Console::CONSOLE_MODE,
    #[cfg(windows)]
    raw_mode: bool,
}

impl Terminal {
    fn new() -> Result<Self> {
        #[cfg(windows)]
        {
            use windows::Win32::System::Console::{
                GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT,
                ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, STD_INPUT_HANDLE,
            };
            let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) }
                .map_err(|error| Error::internal(format!("get console handle failed: {error}")))?;
            let mut mode = windows::Win32::System::Console::CONSOLE_MODE(0);
            let known = unsafe { GetConsoleMode(handle, &mut mode) }.is_ok();
            let mut raw_mode = false;
            if known {
                let raw = mode & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
                raw_mode = unsafe { SetConsoleMode(handle, raw) }.is_ok();
            }
            print!("\x1b[?1049h\x1b[?25l");
            let _ = std::io::stdout().flush();
            Ok(Self {
                input: handle,
                original_mode: mode,
                raw_mode,
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {})
        }
    }

    fn restore(&mut self) {
        #[cfg(windows)]
        {
            use windows::Win32::System::Console::SetConsoleMode;
            if self.raw_mode {
                unsafe {
                    let _ = SetConsoleMode(self.input, self.original_mode);
                }
            }
            print!("\x1b[?25h\x1b[?1049l");
            let _ = std::io::stdout().flush();
        }
    }

    /// 是否处于可交互的终端环境。
    fn interactive(&self) -> bool {
        #[cfg(windows)]
        {
            self.raw_mode
        }
        #[cfg(not(windows))]
        {
            true
        }
    }

    /// 读取一个按键（超时返回 `None`）。
    fn read_key(&mut self, timeout: Duration) -> Result<Option<Key>> {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::WAIT_OBJECT_0;
            use windows::Win32::System::Console::{ReadConsoleInputW, INPUT_RECORD, KEY_EVENT};
            use windows::Win32::System::Threading::WaitForSingleObject;
            if !self.raw_mode {
                return Ok(None);
            }
            let wait = unsafe {
                WaitForSingleObject(
                    self.input,
                    timeout.as_millis().min(u32::MAX as u128) as u32,
                )
            };
            if wait != WAIT_OBJECT_0 {
                return Ok(None);
            }
            let mut buffer = [INPUT_RECORD::default(); 1];
            let mut read: u32 = 0;
            unsafe {
                ReadConsoleInputW(self.input, &mut buffer, &mut read).map_err(|error| {
                    Error::internal(format!("read console input failed: {error}"))
                })?;
            }
            if read == 0 {
                return Ok(None);
            }
            let record = &buffer[0];
            if record.EventType as u32 != KEY_EVENT {
                return Ok(None);
            }
            let key = unsafe { record.Event.KeyEvent };
            if !key.bKeyDown.as_bool() {
                return Ok(None);
            }
            let unicode = unsafe { key.uChar.AsciiChar } as u8;
            let scan = key.wVirtualScanCode;
            Ok(match scan {
                0x26 => Some(Key::Up),
                0x28 => Some(Key::Down),
                0x0D => Some(Key::Enter),
                0x1B => Some(Key::Quit),
                _ => {
                    if unicode.is_ascii_graphic() || unicode == b' ' {
                        Some(Key::Char(unicode as char))
                    } else {
                        None
                    }
                }
            })
        }
        #[cfg(not(windows))]
        {
            let _ = timeout;
            Ok(None)
        }
    }

    /// 绘制界面。
    fn draw(&self, state: &ViewState) -> Result<()> {
        let mut out = String::with_capacity(4096);
        out.push_str("\x1b[H\x1b[2J");
        let title = format!(
            " BOOMRouter {} ",
            env!("CARGO_PKG_VERSION")
        );
        out.push_str(&title);
        out.push_str(&"-".repeat(WIDTH.saturating_sub(title.chars().count())));
        out.push('\n');
        out.push('\n');

        for (key, value) in &state.header {
            out.push_str(&format!("  {:<14}{value}\n", pad(key, 14)));
        }
        for (key, value) in &state.stats {
            out.push_str(&format!("  {:<14}{value}\n", pad(key, 14)));
        }
        out.push_str(&format!(
            "  {:<14}{}\n",
            pad("系统代理", 14),
            if state.system_proxy_enabled {
                "已开启"
            } else {
                "已关闭"
            }
        ));
        out.push_str(&format!(
            "  {:<14}{}\n",
            pad("开机自启", 14),
            if state.autostart_enabled {
                "已开启"
            } else {
                "已关闭"
            }
        ));

        out.push_str("\n  节点\n");
        if state.nodes.is_empty() {
            out.push_str("    (无)\n");
        }
        for (index, node) in state.nodes.iter().enumerate() {
            let mark = if index == state.selected { ">" } else { " " };
            out.push_str(&format!("  {mark} {:<22}{}\n", pad(&node.name, 22), node.detail));
        }

        if !state.rules.is_empty() {
            out.push_str("\n  规则\n");
            for rule in state.rules.iter().take(8) {
                out.push_str(&format!("    {rule}\n"));
            }
        }

        if !state.region.is_empty() {
            out.push_str("\n  AI 可用性（Gemini / Antigravity / ChatGPT / Claude / Grok）\n");
            for line in state.region.iter().take(8) {
                out.push_str(&format!("    {line}\n"));
            }
        }

        out.push_str("\n  日志\n");
        for line in state.logs.iter().take(8) {
            out.push_str(&format!("    {line}\n"));
        }

        out.push('\n');
        if !state.notice.is_empty() {
            out.push_str(&format!("  {}\n", state.notice));
        }
        out.push_str("  ↑↓ 选择  Enter 切换  p 测速  g AI 评估  s 系统代理  a 自启  r 重载  q 退出\n");

        print!("{out}");
        let _ = std::io::stdout().flush();
        Ok(())
    }
}
