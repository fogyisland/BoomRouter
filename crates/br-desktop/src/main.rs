//! BOOMRouter 桌面客户端（egui + Win32 托盘）。
//!
//! 启动流程：
//! 1. 从 `%APPDATA%\BOOMRouter\BOOMRouter.conf`（或 `--config` 指定路径）读取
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
mod daemon;
mod file_picker;
mod firewall;
mod fonts;
mod icon;
mod json;
mod settings_view;
mod theme;
mod tray;

fn main() -> Result<(), String> {
    // 开机自启走 --hidden：只留托盘图标，不弹主窗口。
    let hidden = daemon::start_hidden();
    let config_path = daemon::ensure_config_path()?;
    daemon::ensure_env_file(&config_path);
    let mut config = Config::load(&config_path)
        .map_err(|error| format!("读取配置 {}: {error}", config_path.display()))?;
    // `.env` 里的端口覆盖（与守护进程同一份来源：%APPDATA%\BOOMRouter\.env）。
    let env = br_core::dotenv::EnvOverrides::from_env(
        &br_core::dotenv::load(&br_core::dotenv::env_path(&config_path)),
        &config,
    );
    env.apply(&mut config);

    let client = api::DaemonClient::new(config.api.clone(), config.api_token.clone());
    // 托盘右键菜单「打开网页面板」用的地址，端口来自 BOOMRouter.conf 的 api 配置。
    let web_url = format!("http://{}/ui", config.api);
    let tray_rx = tray::spawn(&web_url);

    // 主题偏好与 BOOMRouter.conf 同目录持久化（desktop.json）。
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
            .with_title("BOOMRouter")
            .with_icon(window_icon)
            .with_inner_size([1040.0, 700.0])
            .with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "BOOMRouter",
        options,
        Box::new(move |creator| {
            fonts::install(&creator.egui_ctx)?;
            // 全局视觉主题（深/浅色，圆角控件，统一配色）。
            theme::apply(&creator.egui_ctx, theme_mode);
            // 后台桥接需要 egui 上下文来在推送事件后唤醒界面重绘。
            let (command_tx, event_rx) =
                backend::spawn(client, config_path, creator.egui_ctx.clone());
            let app = app::DesktopApp::new(
                command_tx,
                event_rx,
                tray_rx,
                prefs_path,
                theme_mode,
                hidden,
            );
            Ok(Box::new(app))
        }),
    )
    .map_err(|error| format!("GUI 启动失败: {error}"))
}
