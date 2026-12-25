//! BoomingRouter 桌面客户端（egui + Win32 托盘）。
//!
//! 启动流程：
//! 1. 从 `%APPDATA%\BoomingRouter\br.conf`（或 `--config` 指定路径）读取
//!    `api` 与 `api_token`，绝不硬编码控制接口端口；
//! 2. 启动后台桥接线程（轮询 daemon 快照 + 执行 UI 命令）；
//! 3. 启动 Win32 托盘线程（显示主窗口 / 退出）；
//! 4. 进入 egui 事件循环；关闭窗口 = 最小化到托盘。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use br_core::config::Config;

mod api;
mod app;
mod backend;
mod config_view;
mod fonts;
mod icon;
mod json;
mod settings_view;
mod theme;
mod tray;

fn main() -> Result<(), String> {
    let config_path = match config_path()? {
        Some(path) => path,
        None => {
            return Err(
                "找不到 br.conf：请用 --config <路径> 指定，或先运行 daemon 生成配置"
                    .to_string(),
            );
        }
    };
    let config = Config::load(&config_path)
        .map_err(|error| format!("读取配置 {}: {error}", config_path.display()))?;

    let client = api::DaemonClient::new(config.api.clone(), config.api_token.clone());
    // 托盘右键菜单「打开网页面板」用的地址，端口来自 br.conf 的 api 配置。
    let web_url = format!("http://{}/ui", config.api);
    let tray_rx = tray::spawn(&web_url);

    // 主题偏好与 br.conf 同目录持久化（desktop.json）。
    let prefs_path = config_path
        .parent()
        .map(|dir| dir.join("desktop.json"))
        .unwrap_or_else(|| PathBuf::from("desktop.json"));
    let theme_mode = match theme::load_mode(&prefs_path) {
        Ok(mode) => mode,
        Err(_) => theme::ThemeMode::Dark,
    };

    // 主窗口/任务栏图标：解析内嵌 ico（托盘图标走 exe 内嵌资源，见 tray.rs）。
    let window_icon = icon::egui_icon(32)
        .map_err(|error| format!("解析内嵌图标失败: {error}"))?;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("BoomingRouter")
            .with_icon(window_icon)
            .with_inner_size([860.0, 580.0])
            .with_min_inner_size([680.0, 440.0]),
        ..Default::default()
    };
    eframe::run_native(
        "BoomingRouter",
        options,
        Box::new(move |creator| {
            fonts::install(&creator.egui_ctx)?;
            // 全局视觉主题（深/浅色，圆角控件，统一配色）。
            theme::apply(&creator.egui_ctx, theme_mode);
            // 后台桥接需要 egui 上下文来在推送事件后唤醒界面重绘。
            let (command_tx, event_rx) = backend::spawn(client, creator.egui_ctx.clone());
            let app = app::DesktopApp::new(command_tx, event_rx, tray_rx, prefs_path, theme_mode);
            Ok(Box::new(app))
        }),
    )
    .map_err(|error| format!("GUI 启动失败: {error}"))
}

/// 解析配置路径：`--config <路径>` 优先，否则用 `%APPDATA%\BoomingRouter\br.conf`。
fn config_path() -> Result<Option<PathBuf>, String> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(position) = args.iter().position(|arg| arg == "--config") {
        let path = args
            .get(position + 1)
            .ok_or_else(|| "--config 参数缺少路径".to_string())?;
        return Ok(Some(PathBuf::from(path)));
    }
    // 依次尝试可执行文件目录与 %APPDATA%（与 WPF 客户端一致）。
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("br.conf"));
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        candidates.push(PathBuf::from(&appdata).join("BoomingRouter").join("br.conf"));
    }
    Ok(candidates.into_iter().find(|path| path.is_file()))
}
