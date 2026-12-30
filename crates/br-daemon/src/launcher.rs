//! 程序代理启动器：以代理环境变量启动指定程序。
//!
//! 目标场景：只让某个程序（如 PowerShell、yt-dlp）走 BOOMRouter，
//! 而不接管系统代理。实现方式是给目标进程注入 `HTTP_PROXY` /
//! `HTTPS_PROXY` / `ALL_PROXY` 环境变量——环境变量是进程级的，
//! 天然只影响被启动的程序本身（PowerShell 的 `Invoke-WebRequest`、
//! yt-dlp、curl、git、pip 等都遵循这三个变量）。
//!
//! 启动方式：`CREATE_NEW_CONSOLE`。daemon 以无窗口方式运行，子进程
//! 默认会继承（不可见的）父控制台；显式新建控制台保证 PowerShell 这类
//! 控制台程序有可见窗口，GUI 程序则忽略该标志不受影响。
//!
//! 常用预设（名称 → 程序 + 参数）持久化在配置文件同级的
//! `launcher.conf`，一行一个预设，字段以制表符分隔并做转义。

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Child;

use br_core::error::{Error, Result};

use crate::state::AppState;

/// 代理环境变量注入给目标进程的 NO_PROXY 取值。
pub const NO_PROXY_VALUE: &str = "localhost,127.0.0.1,::1";

/// 启动器常用预设的持久化文件名（与配置文件同级）。
pub const LAUNCHER_FILE: &str = "launcher.conf";

/// 一个常用预设。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LauncherPreset {
    /// 预设名称（如 `PowerShell`）。
    pub name: String,
    /// 程序路径或 PATH 中的可执行名（如 `powershell`）。
    pub program: String,
    /// 启动参数（原样传递给子进程，可为空）。
    pub args: String,
}

/// 一个正在运行的被启动进程。
pub struct LauncherChild {
    /// 来源预设名（自定义启动时为空）。
    pub preset: String,
    /// 程序（解析后的完整路径或原始输入）。
    pub program: String,
    /// 启动参数。
    pub args: String,
    /// 子进程句柄（用于停止与存活检查）。
    pub child: Child,
}

/// 运行中的被启动进程表（pid → 条目）。
pub struct LauncherRegistry {
    running: std::sync::Mutex<HashMap<u32, LauncherChild>>,
}

impl Default for LauncherRegistry {
    fn default() -> Self {
        Self {
            running: std::sync::Mutex::new(HashMap::new()),
        }
    }
}

/// 进程快照（供控制接口与 UI 展示）。
#[derive(Debug, Clone)]
pub struct LauncherProcessView {
    pub pid: u32,
    pub preset: String,
    pub program: String,
    pub args: String,
}

impl LauncherRegistry {
    /// 启动一个程序并注入代理环境变量，返回 pid。
    ///
    /// `preset` 非空表示按预设启动（program/args 为空时自动取预设）。
    pub fn start(
        &self,
        state: &AppState,
        preset: &str,
        program: &str,
        args: &str,
    ) -> Result<LauncherProcessView> {
        // 参数来源：显式指定优先，其次按名字取预设。
        let (mut program_text, args_text, preset_name) = if !program.trim().is_empty() {
            (program.trim().to_string(), args.to_string(), String::new())
        } else if !preset.trim().is_empty() {
            let found = load_presets(state)?
                .into_iter()
                .find(|item| item.name == preset.trim());
            match found {
                Some(item) => (item.program, item.args, preset.trim().to_string()),
                None => return Err(Error::not_found(format!("preset {:?} does not exist", preset))),
            }
        } else {
            return Err(Error::config("launcher start requires name or program"));
        };
        if program_text.is_empty() {
            return Err(Error::config("launcher program must not be empty"));
        }
        // 解析程序路径：相对/纯可执行名到 PATH 上查找。
        let resolved = resolve_program(&program_text)?;
        program_text = resolved.display().to_string();

        let listen = crate::local_proxy_addr(&state.runtime().config.listen);
        let proxy_url = format!("http://{listen}");
        let socks_url = format!("socks5://{listen}");
        let mut command = std::process::Command::new(&program_text);
        if !args_text.trim().is_empty() {
            command.args(shell_split(&args_text)?);
        }
        command
            .env("HTTP_PROXY", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env("SOCKS_PROXY", &socks_url)
            .env("http_proxy", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("all_proxy", &proxy_url)
            .env("socks_proxy", &socks_url)
            .env("NO_PROXY", NO_PROXY_VALUE)
            .env("no_proxy", NO_PROXY_VALUE);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NEW_CONSOLE：控制台程序获得自己的可见窗口。
            const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
            command.creation_flags(CREATE_NEW_CONSOLE);
        }
        let child = command
            .spawn()
            .map_err(|error| {
                Error::Io(std::io::Error::new(
                    error.kind(),
                    format!("spawn {program_text}: {error}"),
                ))
            })?;
        let pid = child.id();
        let view = LauncherProcessView {
            pid,
            preset: preset_name,
            program: program_text,
            args: args_text.clone(),
        };
        self.reap();
        let mut guard = match self.running.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(
            pid,
            LauncherChild {
                preset: view.preset.clone(),
                program: view.program.clone(),
                args: args_text,
                child,
            },
        );
        Ok(view)
    }

    /// 停止一个被启动的进程；返回被停止的程序描述。
    pub fn stop(&self, pid: u32) -> Result<String> {
        // 先回收已退出的进程，避免列表积累死条目。
        self.reap();
        let child = match self.running.lock() {
            Ok(mut guard) => guard.remove(&pid),
            Err(poisoned) => poisoned.into_inner().remove(&pid),
        };
        let Some(mut child) = child else {
            return Err(Error::not_found(format!(
                "launcher process {pid} is not running (or was not started here)"
            )));
        };
        let program = child.program.clone();
        kill_process_tree(&mut child.child);
        Ok(program)
    }

    /// 存活进程快照（顺带回收已退出的条目）。
    pub fn list(&self) -> Vec<LauncherProcessView> {
        self.reap();
        let guard = match self.running.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut views: Vec<LauncherProcessView> = guard
            .iter()
            .map(|(pid, child)| LauncherProcessView {
                pid: *pid,
                preset: child.preset.clone(),
                program: child.program.clone(),
                args: child.args.clone(),
            })
            .collect();
        views.sort_by_key(|view| view.pid);
        views
    }

    /// 回收已退出的子进程条目。
    fn reap(&self) {
        let mut guard = match self.running.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.retain(|_pid, child| matches!(child.child.try_wait(), Ok(None)));
    }
}

/// 结束被启动进程及其子进程树（Windows 用 `taskkill /T`，其余平台直接 kill）。
///
/// 只在子进程仍存活时调用 taskkill（避免 pid 复用误杀其它进程），
/// 最后再对 `Child` 句柄做 kill/wait 兜底。
fn kill_process_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        if matches!(child.try_wait(), Ok(None)) {
            let pid = child.id().to_string();
            let _ = std::process::Command::new("taskkill")
                .args(["/PID", &pid, "/T", "/F"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
    // kill 失败多半是进程已退出，此时同样视为已停止。
    let _ = child.kill();
    let _ = child.wait();
}

/// 在 PATH 上解析可执行名；路径形式的输入要求真实存在。
fn resolve_program(program: &str) -> Result<PathBuf> {
    let candidate = PathBuf::from(program);
    let has_separators = program.contains('\\') || program.contains('/');
    if candidate.is_absolute() || has_separators {
        if candidate.is_file() {
            return Ok(candidate);
        }
        // 相对路径补上工作目录再试一次。
        if let Ok(current) = std::env::current_dir() {
            let joined = current.join(&candidate);
            if joined.is_file() {
                return Ok(joined);
            }
        }
        return Err(Error::not_found(format!(
            "program {program:?} does not exist"
        )));
    }
    // 纯可执行名：在工作目录与各 PATH 目录下尝试原名与 `.exe`。
    let mut roots = Vec::new();
    if let Ok(current) = std::env::current_dir() {
        roots.push(current);
    }
    if let Ok(path) = std::env::var("PATH") {
        roots.extend(std::env::split_paths(&path));
    }
    for root in roots {
        for name in [program, &format!("{program}.exe")] {
            let full = root.join(name);
            if full.is_file() {
                return Ok(full);
            }
        }
    }
    Err(Error::not_found(format!(
        "program {program:?} not found on PATH"
    )))
}

/// 把参数文本按 Windows 命令行规则切成参数列表。
///
/// 支持：空白分隔、双引号包裹（引号内允许空格）、反斜杠转义
/// （`\"` 表示字面引号，紧邻引号前的连续反斜杠按 MSVC 规则成对转义）。
pub fn shell_split(text: &str) -> Result<Vec<String>> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut backslashes = 0usize;
    let mut has_token = false;
    for ch in text.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        if ch == '"' {
            // 引号前的 2n 个反斜杠 = n 个字面反斜杠；2n+1 个 = n 个 + 转义引号。
            let literal = backslashes / 2;
            for _ in 0..literal {
                current.push('\\');
            }
            if backslashes % 2 == 1 {
                current.push('"');
            } else {
                in_quotes = !in_quotes;
            }
            backslashes = 0;
            has_token = true;
            continue;
        }
        for _ in 0..backslashes {
            current.push('\\');
        }
        backslashes = 0;
        if ch.is_whitespace() && !in_quotes {
            if has_token {
                items.push(std::mem::take(&mut current));
                has_token = false;
            }
            continue;
        }
        current.push(ch);
        has_token = true;
    }
    for _ in 0..backslashes {
        current.push('\\');
    }
    if in_quotes {
        return Err(Error::config("launcher args have an unterminated quote"));
    }
    if has_token {
        items.push(current);
    }
    Ok(items)
}

/// 预设持久化文件路径（与配置文件同级）。
fn launcher_path(state: &AppState) -> PathBuf {
    state
        .config_path
        .parent()
        .map(|dir| dir.join(LAUNCHER_FILE))
        .unwrap_or_else(|| PathBuf::from(LAUNCHER_FILE))
}

/// 转义单字段（反斜杠 / 制表符 / 换行）。
fn escape_field(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// 还原单字段。
fn unescape_field(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// 读取全部预设（文件不存在视为空列表）。
pub fn load_presets(state: &AppState) -> Result<Vec<LauncherPreset>> {
    let path = launcher_path(state);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(&path).map_err(|error| {
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("read {}: {error}", path.display()),
        ))
    })?;
    let mut presets = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 3 {
            return Err(Error::config(format!(
                "{} line {}: expected 3 fields (name, program, args)",
                path.display(),
                index + 1
            )));
        }
        presets.push(LauncherPreset {
            name: unescape_field(fields[0]),
            program: unescape_field(fields[1]),
            args: unescape_field(fields[2]),
        });
    }
    Ok(presets)
}

/// 保存全部预设（原子写：临时文件 + 改名）。
pub fn save_presets(state: &AppState, items: &[LauncherPreset]) -> Result<()> {
    for item in items {
        validate_preset(item)?;
    }
    let mut text = String::from("# BOOMRouter launcher presets: name<TAB>program<TAB>args\n");
    for item in items {
        text.push_str(&format!(
            "{}\t{}\t{}\n",
            escape_field(&item.name),
            escape_field(&item.program),
            escape_field(&item.args)
        ));
    }
    let path = launcher_path(state);
    let temp = path.with_extension("tmp");
    std::fs::write(&temp, text.as_bytes()).map_err(|error| {
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("write {}: {error}", temp.display()),
        ))
    })?;
    std::fs::rename(&temp, &path).map_err(|error| {
        let _ = std::fs::remove_file(&temp);
        Error::Io(std::io::Error::new(
            error.kind(),
            format!("rename {} -> {}: {error}", temp.display(), path.display()),
        ))
    })
}

/// 新增或覆盖一个预设。
pub fn upsert_preset(state: &AppState, item: &LauncherPreset) -> Result<()> {
    validate_preset(item)?;
    let mut items = load_presets(state)?;
    match items.iter_mut().find(|existing| existing.name == item.name) {
        Some(existing) => *existing = item.clone(),
        None => items.push(item.clone()),
    }
    save_presets(state, &items)
}

/// 删除一个预设；返回被删的名字。
pub fn delete_preset(state: &AppState, name: &str) -> Result<String> {
    let name = name.trim();
    let mut items = load_presets(state)?;
    let before = items.len();
    items.retain(|item| item.name != name);
    if items.len() == before {
        return Err(Error::not_found(format!("preset {name:?} does not exist")));
    }
    save_presets(state, &items)?;
    Ok(name.to_string())
}

/// 校验预设字段。
fn validate_preset(item: &LauncherPreset) -> Result<()> {
    let name = item.name.trim();
    if name.is_empty() {
        return Err(Error::config("preset name must not be empty"));
    }
    if item.program.trim().is_empty() {
        return Err(Error::config("preset program must not be empty"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_split_handles_quotes_and_escapes() {
        assert_eq!(shell_split("a b c").unwrap(), vec!["a", "b", "c"]);
        assert_eq!(
            shell_split(r#"powershell -Command "Get-Process | Select -First 5""#).unwrap(),
            vec!["powershell", "-Command", "Get-Process | Select -First 5"]
        );
        assert_eq!(shell_split(r#""C:\Program Files\app.exe" -v"#).unwrap(), vec![
            "C:\\Program Files\\app.exe",
            "-v"
        ]);
        assert_eq!(shell_split(r#"a\"b"#).unwrap(), vec!["a\"b"]);
        assert_eq!(shell_split("  ").unwrap(), Vec::<String>::new());
        assert!(shell_split(r#""unterminated"#).is_err());
    }

    #[test]
    fn fields_round_trip_through_escaping() {
        for text in [
            "plain",
            r"C:\Program Files\App.exe",
            "multi\tline",
            "line\nbreak",
            "back\\slash",
        ] {
            assert_eq!(unescape_field(&escape_field(text)), text);
        }
    }

    #[test]
    fn preset_line_format_round_trips() {
        let item = LauncherPreset {
            name: "PowerShell".to_string(),
            program: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
            args: r#"-NoProfile -Command "iwr google.com""#.to_string(),
        };
        let line = format!(
            "{}\t{}\t{}\n",
            escape_field(&item.name),
            escape_field(&item.program),
            escape_field(&item.args)
        );
        let fields: Vec<&str> = line.trim_end().split('\t').collect();
        assert_eq!(fields.len(), 3);
        assert_eq!(unescape_field(fields[0]), item.name);
        assert_eq!(unescape_field(fields[1]), item.program);
        assert_eq!(unescape_field(fields[2]), item.args);
    }

    #[test]
    fn validation_rejects_empty_fields() {
        assert!(validate_preset(&LauncherPreset {
            name: "  ".to_string(),
            program: "a".to_string(),
            args: String::new(),
        })
        .is_err());
        assert!(validate_preset(&LauncherPreset {
            name: "x".to_string(),
            program: String::new(),
            args: String::new(),
        })
        .is_err());
    }
}
