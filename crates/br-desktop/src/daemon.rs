//! 守护进程生命周期管理：定位或初始化 `BOOMRouter.conf`，按需拉起与停止同目录 `BOOMRouter-daemon.exe`。

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

const FALLBACK_CONFIG: &str = "\
# BOOMRouter 配置（由桌面端首次启动生成）
listen 127.0.0.1:10808
api 127.0.0.1:49090
default proxy
strategy manual
history_days 7
probe_target www.gstatic.com:80
probe_interval 60
probe_timeout 8
# tray on
# tun on
# node vless://uuid@host:443?encryption=none&security=tls&sni=example.com&type=tcp#示例节点
# rule domain:example.com direct
";

/// 解析配置路径：`--config <路径>` 优先；否则采用绿色便携模式，优先在可执行文件同目录
/// 读取或初始化 `BOOMRouter.conf`（仅当程序目录不可写时回退到 `%APPDATA%\BOOMRouter\BOOMRouter.conf`）。
pub fn ensure_config_path() -> Result<PathBuf, String> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(position) = args.iter().position(|arg| arg == "--config") {
        let path = args
            .get(position + 1)
            .ok_or_else(|| "--config 参数缺少路径".to_string())?;
        let explicit = PathBuf::from(path);
        br_core::config::Config::migrate_legacy_files(&explicit);
        return Ok(explicit);
    }

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));

    if let Some(dir) = &exe_dir {
        let local = dir.join("BOOMRouter.conf");
        br_core::config::Config::migrate_legacy_files(&local);
        if local.is_file() {
            return Ok(local);
        }
        // 绿色便携优先：尝试在可执行文件同目录初始化 BOOMRouter.conf（BOOMRouter.db / desktop.json 也会随之落在该目录）。
        let sample = dir.join("BOOMRouter.conf.sample");
        let init_ok = if sample.is_file() {
            std::fs::copy(&sample, &local).is_ok()
        } else {
            std::fs::write(&local, FALLBACK_CONFIG).is_ok()
        };
        if init_ok {
            return Ok(local);
        }
    }

    let appdata_dir = std::env::var("APPDATA")
        .ok()
        .map(|appdata| PathBuf::from(appdata).join("BOOMRouter"));
    if let Some(dir) = &appdata_dir {
        let target = dir.join("BOOMRouter.conf");
        br_core::config::Config::migrate_legacy_files(&target);
        if target.is_file() {
            return Ok(target);
        }
        std::fs::create_dir_all(dir)
            .map_err(|error| format!("创建配置目录 {} 失败: {error}", dir.display()))?;
        if let Some(exe_dir) = &exe_dir {
            let sample = exe_dir.join("BOOMRouter.conf.sample");
            if sample.is_file() {
                std::fs::copy(&sample, &target)
                    .map_err(|error| format!("复制示例配置失败: {error}"))?;
                return Ok(target);
            }
        }
        std::fs::write(&target, FALLBACK_CONFIG)
            .map_err(|error| format!("写入默认配置 {} 失败: {error}", target.display()))?;
        return Ok(target);
    }

    Err("无法初始化 BOOMRouter.conf（程序目录不可写且无法确定 %APPDATA% 目录）".to_string())
}

/// `.env` 模板：端口的唯一来源（与 BOOMRouter.conf 同目录，优先级高于 BOOMRouter.conf）。
pub const ENV_TEMPLATE: &str = r#"# BOOMRouter 端口配置（与 BOOMRouter.conf 同目录；本文件优先级高于 BOOMRouter.conf）
# 改这里即可让守护进程与桌面端一起换端口（改完需重启客户端）。
# BR_API=127.0.0.1:19091        # 控制接口完整地址
# BR_API_PORT=19091             # 只改控制接口端口（host 沿用 BOOMRouter.conf）
# BR_LISTEN=127.0.0.1:10810     # 代理入站完整地址
# BR_LISTEN_PORT=10810          # 只改代理入站端口
# BR_API_TOKEN=                  # 控制接口令牌（覆盖 BOOMRouter.conf 的 api_token）
"#;

/// 确保 `.env` 存在（写入带注释的模板；用户改端口后守护进程与前端一起生效）。
pub fn ensure_env_file(config_path: &std::path::Path) -> Option<PathBuf> {
    let env_path = br_core::dotenv::env_path(config_path);
    if env_path.exists() {
        return Some(env_path);
    }
    let dir = env_path.parent()?;
    if std::fs::create_dir_all(dir).is_err() {
        return None;
    }
    std::fs::write(&env_path, ENV_TEMPLATE).ok().map(|_| env_path)
}

/// 是否以「仅托盘」方式启动（`--hidden` / `--tray` / `--minimized`）。
///
/// 开机自启用这个：登录后不弹窗口，只有托盘图标（用户点图标才打开界面）。
pub fn start_hidden() -> bool {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .any(|arg| arg == "--hidden" || arg == "--tray" || arg == "--minimized")
}

/// 定位 `BOOMRouter-daemon.exe`（优先与当前可执行文件同目录）。
pub fn find_daemon_binary() -> PathBuf {
    let name = if cfg!(windows) {
        "BOOMRouter-daemon.exe"
    } else {
        "BOOMRouter-daemon"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from(name)
}

/// 托管由桌面端拉起的 `BOOMRouter-daemon` 子进程。
pub struct DaemonManager {
    daemon_path: PathBuf,
    config_path: PathBuf,
    child: Option<Child>,
}

impl DaemonManager {
    pub fn new(config_path: PathBuf) -> Self {
        Self {
            daemon_path: find_daemon_binary(),
            config_path,
            child: None,
        }
    }

    /// 当前是否由本实例托管着仍在运行的子进程。
    pub fn is_child_alive(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => true,
            _ => {
                self.child = None;
                false
            }
        }
    }

    /// 拉起 `BOOMRouter-daemon`（若已在运行则直接返回）。
    pub fn start(&mut self) -> Result<(), String> {
        if self.is_child_alive() {
            return Ok(());
        }
        if !self.daemon_path.is_file() {
            return Err(format!(
                "找不到核心服务程序 {}",
                self.daemon_path.display()
            ));
        }

        let stderr_log = self.stderr_log_path();
        let stderr_stdio = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&stderr_log)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut cmd = Command::new(&self.daemon_path);
        cmd.arg("--config")
            .arg(&self.config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr_stdio);
        if let Some(dir) = self.daemon_path.parent() {
            if !dir.as_os_str().is_empty() {
                cmd.current_dir(dir);
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = cmd.spawn().map_err(|error| {
            format!("启动 {} 失败: {error}", self.daemon_path.display())
        })?;
        self.child = Some(child);
        Ok(())
    }

    /// 核心服务 stderr 日志路径（与配置文件同目录，用于诊断启动失败）。
    pub fn stderr_log_path(&self) -> PathBuf {
        self.config_path
            .parent()
            .map(|dir| dir.join("BOOMRouter-daemon.stderr.log"))
            .unwrap_or_else(|| PathBuf::from("BOOMRouter-daemon.stderr.log"))
    }

    /// 读取最近一次核心服务 stderr 的最后一条非空行。
    pub fn last_stderr_line(&self) -> Option<String> {
        let text = std::fs::read_to_string(self.stderr_log_path()).ok()?;
        text.lines()
            .rev()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(str::to_string)
    }

    /// 强行结束并回收由本实例拉起的子进程。
    pub fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

impl Drop for DaemonManager {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}
