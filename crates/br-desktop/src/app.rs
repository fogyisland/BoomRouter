//! egui 主界面：页面制布局。
//!
//! 左侧导航（节点 / 系统代理 / 例外规则 + 主题切换）+ 各页面独立内容。
//! 节点页只保留一个主操作按钮（全部测速）；Gemini 评估收敛到统计芯片，
//! 点击芯片即发起评估。

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use egui::{Color32, Context, Label, RichText, Sense, TextEdit, ViewportCommand};

use crate::api::{
    ExtraProbeSnapshot, LauncherSnapshot, NodesSnapshot, NodeSnapshot, PoolSnapshot,
    ProxyBypassSnapshot, RegionSnapshot, StatsSnapshot, StatusSnapshot, SysProxySnapshot,
};
use crate::backend::{UiCommand, UiEvent};
use crate::config_view::ConfigViewState;
use crate::settings_view::SettingsState;
use crate::theme::{self, Palette, ThemeMode};
use crate::tray::TrayEvent;

/// 提示信息显示时长。
const NOTICE_TTL: Duration = Duration::from_secs(12);
/// Gemini 旁路探测标签（与 daemon `/probe/extra` 的 label 对应）。
const GEMINI_LABEL: &str = "gemini";

/// 地区探测覆盖的服务（Gemini 网页版 / Google Antigravity）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegionService {
    Gemini,
    Antigravity,
}

/// 主界面页面。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    /// 节点列表与测速。
    Nodes,
    /// 系统代理模式。
    Proxy,
    /// 节点池共享（把本机节点共享给其他设备访问）。
    Pool,
    /// 代理例外规则。
    Bypass,
    /// 设置（基础设置 / 应用规则 / 多配置）。
    Settings,
    /// 配置（订阅来源 / 节点协议明细）。
    Config,
    /// 程序代理（按进程注入代理环境变量启动程序）。
    Launcher,
}

impl Page {
    /// 侧栏导航文字。
    fn label(self) -> &'static str {
        match self {
            Page::Nodes => "节点",
            Page::Proxy => "系统代理",
            Page::Pool => "节点池",
            Page::Bypass => "例外规则",
            Page::Settings => "设置",
            Page::Config => "配置",
            Page::Launcher => "程序代理",
        }
    }
}

/// 桌面应用。
pub struct DesktopApp {
    command_tx: mpsc::Sender<UiCommand>,
    event_rx: mpsc::Receiver<UiEvent>,
    tray_rx: mpsc::Receiver<TrayEvent>,
    /// 主题偏好文件（desktop.json）。
    prefs_path: PathBuf,
    /// 当前主题模式。
    theme_mode: ThemeMode,
    /// 当前页面。
    page: Page,
    status: Option<StatusSnapshot>,
    nodes: Option<NodesSnapshot>,
    stats: Option<StatsSnapshot>,
    sysproxy: Option<SysProxySnapshot>,
    bypass: Option<ProxyBypassSnapshot>,
    extra: Option<ExtraProbeSnapshot>,
    /// 地区可用性判定结果（Gemini / Antigravity）。
    region: Option<RegionSnapshot>,
    notice: Option<(String, Instant)>,
    filter: String,
    /// 节点列表是否按连接速度（延迟）排序。
    sort_by_speed: bool,
    probing: bool,
    probing_extra: bool,
    /// 例外规则草稿（编辑区）。
    bypass_draft: Vec<String>,
    /// 草稿是否有未保存修改。
    bypass_dirty: bool,
    /// 例外页新增输入框。
    bypass_input: String,
    /// 设置页状态（基础设置 / 应用规则 / 多配置）。
    settings: SettingsState,
    /// 配置页状态（订阅来源 / 协议明细）。
    config_view: ConfigViewState,
    /// 订阅来源列表（URL → 节点数）。
    subscriptions: Vec<(String, u32)>,
    /// 程序代理启动器快照。
    launcher: Option<LauncherSnapshot>,
    /// 节点池快照。
    pool: Option<PoolSnapshot>,
    /// 节点池表单：pool_url。
    pool_url_input: String,
    /// 节点池表单：pool_token（留空 = 不修改已有值）。
    pool_token_input: String,
    /// 节点池表单：展示名。
    pool_name_input: String,
    /// 表单是否已用 daemon 回传值初始化（避免轮询覆盖用户输入）。
    pool_form_loaded: bool,
    /// 启动器预设表单：名称。
    launcher_name: String,
    /// 启动器预设表单：程序。
    launcher_program: String,
    /// 启动器预设表单：参数。
    launcher_args: String,
    /// 启动器快速运行：程序。
    launcher_run_program: String,
    /// 启动器快速运行：参数。
    launcher_run_args: String,
    /// 待生效的代理模式（总开关关闭时仅记忆，不下发）。
    pending_mode: &'static str,
    /// 最近一次生效的非直连模式（总开关重新打开时使用）。
    last_active_mode: &'static str,
}

impl DesktopApp {
    pub fn new(
        command_tx: mpsc::Sender<UiCommand>,
        event_rx: mpsc::Receiver<UiEvent>,
        tray_rx: mpsc::Receiver<TrayEvent>,
        prefs_path: PathBuf,
        theme_mode: ThemeMode,
    ) -> Self {
        Self {
            command_tx,
            event_rx,
            tray_rx,
            prefs_path,
            theme_mode,
            page: Page::Nodes,
            status: None,
            nodes: None,
            stats: None,
            sysproxy: None,
            bypass: None,
            extra: None,
            region: None,
            notice: None,
            filter: String::new(),
            sort_by_speed: false,
            probing: false,
            probing_extra: false,
            bypass_draft: Vec::new(),
            bypass_dirty: false,
            bypass_input: String::new(),
            settings: SettingsState::default(),
            config_view: ConfigViewState::default(),
            subscriptions: Vec::new(),
            launcher: None,
            pool: None,
            pool_url_input: String::new(),
            pool_token_input: String::new(),
            pool_name_input: String::new(),
            pool_form_loaded: false,
            launcher_name: String::new(),
            launcher_program: String::new(),
            launcher_args: String::new(),
            launcher_run_program: String::new(),
            launcher_run_args: String::new(),
            pending_mode: "geo",
            last_active_mode: "geo",
        }
    }

    /// 消费后台事件。
    fn drain_events(&mut self, ctx: &Context) {
        while let Ok(event) = self.event_rx.try_recv() {
            match event {
                UiEvent::Status(status) => self.status = Some(status),
                UiEvent::Nodes(nodes) => self.nodes = Some(nodes),
                UiEvent::Stats(stats) => self.stats = Some(stats),
                UiEvent::SysProxy(sysproxy) => {
                    // 记录最近生效的模式：总开关重新打开时沿用。
                    let mode = static_mode(&sysproxy.mode);
                    if mode != "off" {
                        self.last_active_mode = mode;
                        self.pending_mode = mode;
                    }
                    self.sysproxy = Some(sysproxy);
                }
                UiEvent::ExtraProbe(extra) => self.extra = Some(extra),
                UiEvent::Region(region) => self.region = Some(region),
                UiEvent::Subscriptions(subscriptions) => {
                    self.subscriptions = subscriptions.subscriptions.clone();
                }
                UiEvent::Launcher(launcher) => self.launcher = Some(launcher),
                UiEvent::Pool(pool) => {
                    // 表单只在首次拿到 daemon 值时回填，之后不覆盖用户输入。
                    if !self.pool_form_loaded {
                        self.pool_url_input = pool.pool_url.clone().unwrap_or_default();
                        self.pool_name_input = pool.pool_name.clone().unwrap_or_default();
                        self.pool_form_loaded = true;
                    }
                    self.pool = Some(pool);
                }
                UiEvent::Bypass(bypass) => {
                    // 用户正在编辑时不要覆盖草稿。
                    if !self.bypass_dirty {
                        self.bypass_draft = bypass.items.clone();
                    }
                    self.bypass = Some(bypass);
                }
                UiEvent::Config(config) => self.settings.sync_from(&config),
                UiEvent::Profiles(profiles) => {
                    if let Some(config) = self.settings.config.as_mut() {
                        config.profiles = profiles.profiles.clone();
                        config.current_profile = profiles.current.clone();
                    }
                }
                UiEvent::Notice(text) => {
                    if text == "测速完成" {
                        self.probing = false;
                    }
                    if text == "Gemini 连通性评估完成" {
                        self.probing_extra = false;
                    }
                    self.notice = Some((text, Instant::now()));
                }
            }
        }
        // 提示过期清理（有提示时保持低频重绘）。
        if let Some((_, shown_at)) = &self.notice {
            if shown_at.elapsed() > NOTICE_TTL {
                self.notice = None;
            } else {
                ctx.request_repaint_after(NOTICE_TTL.saturating_sub(shown_at.elapsed()));
            }
        }
    }

    /// 处理托盘事件。
    fn handle_tray(&mut self, ctx: &Context) {
        while let Ok(event) = self.tray_rx.try_recv() {
            match event {
                TrayEvent::Show => {
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
                TrayEvent::Exit => ctx.send_viewport_cmd(ViewportCommand::Close),
            }
        }
    }

    /// 关闭窗口时隐藏到托盘。
    fn intercept_close(&mut self, ctx: &Context) {
        let close_requested = ctx.input(|input| input.viewport().close_requested());
        if close_requested {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }
    }

    /// 切换主题并持久化。
    fn toggle_theme(&mut self, ctx: &Context) {
        self.theme_mode = self.theme_mode.toggled();
        theme::apply(ctx, self.theme_mode);
        if let Err(error) = theme::save_mode(&self.prefs_path, self.theme_mode) {
            eprintln!("[theme] {error}");
        }
    }

    /// 左侧导航栏：品牌 + 页面导航 + 主题切换 + 运行信息。
    fn sidebar(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        // 品牌区：自绘 "BR" 徽标（对齐 Web 控制台 logo）。
        // 不用文本图标：egui 默认字体缺 ◈ 等字形，会渲染成缺字形方块。
        ui.horizontal(|ui| {
            let (badge, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
            ui.painter()
                .rect_filled(badge, egui::Rounding::same(7.0), palette.accent);
            ui.painter().text(
                badge.center(),
                egui::Align2::CENTER_CENTER,
                "BR",
                egui::FontId::proportional(13.0),
                Color32::WHITE,
            );
            ui.label(RichText::new("BoomingRouter").strong().size(15.0));
        });
        ui.add_space(4.0);
        match &self.status {
            Some(_) => theme::status_pill(ui, palette, true, "运行中"),
            None => theme::status_pill(ui, palette, false, "离线"),
        }
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);

        // 页面导航：自绘按钮，文字左对齐 + 悬停底色 + 选中指示条。
        // 不用 egui::Button + add_sized：add_sized 居中布局会把文字挤到中间，
        // 且显式透明 fill 会吞掉悬停态背景。
        ui.label(RichText::new("页面").small().color(palette.text_weak));
        for page in [
            Page::Nodes,
            Page::Proxy,
            Page::Pool,
            Page::Bypass,
            Page::Launcher,
            Page::Settings,
            Page::Config,
        ] {
            let is_current = self.page == page;
            let (rect, response) = ui
                .allocate_exact_size(egui::vec2(ui.available_width(), 28.0), egui::Sense::click());
            let background = if is_current {
                palette.accent_soft
            } else if response.hovered() {
                palette.widget_hover
            } else {
                Color32::TRANSPARENT
            };
            let foreground = if is_current {
                palette.accent
            } else {
                palette.text
            };
            ui.painter()
                .rect_filled(rect, egui::Rounding::same(6.0), background);
            ui.painter().text(
                egui::pos2(rect.left() + 12.0, rect.center().y),
                egui::Align2::LEFT_CENTER,
                page.label(),
                egui::TextStyle::Body.resolve(ui.style()),
                foreground,
            );
            if is_current {
                let bar = egui::Rect::from_min_max(
                    egui::pos2(rect.left() + 4.0, rect.center().y - 7.0),
                    egui::pos2(rect.left() + 7.0, rect.center().y + 7.0),
                );
                ui.painter()
                    .rect_filled(bar, egui::Rounding::same(2.0), palette.accent);
            }
            if response.clicked() {
                self.page = page;
            }
        }
        ui.add_space(12.0);

        // 页面专属快捷信息（系统代理当前模式）。
        if self.page == Page::Proxy {
            if let Some(proxy) = &self.sysproxy {
                ui.label(RichText::new("当前模式").small().color(palette.text_weak));
                ui.label(RichText::new(proxy_mode_label(&proxy.mode)).strong());
            }
        }
        if self.page == Page::Bypass {
            let count = self.bypass_draft.len();
            ui.label(RichText::new(format!("例外条目 {count} 条")).small().color(palette.text_weak));
        }

        // 底部：主题切换 + 运行信息。
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            if let Some(status) = &self.status {
                ui.weak(RichText::new(format!("运行 {}", fmt_uptime(status.uptime_secs)))
                    .small()
                    .color(palette.text_weak));
            }
            ui.weak(RichText::new("关闭窗口 = 最小化到托盘").small().color(palette.text_weak));
            let toggle = egui::Button::new(RichText::new(self.theme_mode.toggle_label()).color(palette.text))
                .fill(palette.widget_bg)
                .rounding(egui::Rounding::same(6.0));
            if ui.add_sized([ui.available_width(), 26.0], toggle).clicked() {
                self.toggle_theme(ui.ctx());
            }
        });
    }

    /// 节点页顶栏：当前节点 + 统计芯片 + 唯一主操作按钮。
    fn nodes_topbar(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        // 先取出状态字段，避免在闭包里同时持有 &self.status 与 &mut self。
        let snapshot = self.status.as_ref().map(|status| {
            (
                status
                    .effective
                    .clone()
                    .or_else(|| status.selected.clone())
                    .unwrap_or_else(|| "(未选择)".to_string()),
                status.strategy.clone(),
                status.nodes,
                status.listen.clone(),
            )
        });
        ui.horizontal(|ui| {
            match snapshot {
                Some((effective, strategy, nodes, listen)) => {
                    ui.label("当前节点");
                    ui.label(RichText::new(effective).strong().color(palette.accent));
                    theme::chip(ui, palette, &format!("策略 {strategy}"), palette.text_weak, palette.chip_bg);
                    theme::chip(ui, palette, &format!("节点 {nodes}"), palette.accent, palette.chip_bg);
                    // Gemini 芯片可点击：即评估按钮。
                    self.gemini_chip_button(ui, palette);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.weak(RichText::new(format!("监听 {listen}")).color(palette.text_weak));
                    });
                }
                None => {
                    ui.weak(RichText::new("等待 daemon 连接，界面稍后自动填充").color(palette.text_weak));
                }
            }
        });
        ui.add_space(4.0);
        // 主操作行：唯一按钮。
        ui.horizontal(|ui| {
            let label = if self.probing { "测速中…" } else { "全部测速" };
            let text = RichText::new(label).strong().color(if self.probing {
                palette.text_weak
            } else {
                palette.accent
            });
            let button = egui::Button::new(text)
                .fill(palette.widget_bg)
                .rounding(egui::Rounding::same(6.0));
            let response = ui.add_sized([110.0, 30.0], button);
            if response.clicked() && !self.probing {
                self.probing = true;
                let _ = self.command_tx.send(UiCommand::ProbeAll);
            }
            ui.weak(RichText::new("测速后延迟与 Gemini 评估结果会更新到列表")
                .small()
                .color(palette.text_weak));
        });
        ui.add_space(2.0);
    }

    /// Gemini / Antigravity 地区可用性芯片（可点击发起探测）。
    ///
    /// 统计优先取地区判定结果（真实 HTTP 判定，含国家码）；没有地区数据时
    /// 回退到连通性评估统计。
    fn gemini_chip_button(&mut self, ui: &mut egui::Ui, palette: &Palette) {
        self.region_chip(ui, palette, RegionService::Gemini);
        self.region_chip(ui, palette, RegionService::Antigravity);
    }

    /// 单个服务的地区可用性芯片。
    fn region_chip(&mut self, ui: &mut egui::Ui, palette: &Palette, service: RegionService) {
        let (name, hint_detail) = match service {
            RegionService::Gemini => ("Gemini", "gemini.google.com"),
            RegionService::Antigravity => ("AG", "aicode.googleapis.com（Antigravity 后端）"),
        };
        let region_stats = self.region.as_ref().map(|region| {
            let total = region.nodes.len();
            let usable = region
                .nodes
                .iter()
                .filter(|(_, info)| match service {
                    RegionService::Gemini => info.gemini,
                    RegionService::Antigravity => info.antigravity,
                })
                .count();
            (usable, total)
        });
        let (text, fg, bg, hint) = match region_stats {
            Some((usable, total)) if total > 0 => {
                let (fg, bg) = if usable > 0 {
                    (palette.ok, palette.ok_soft)
                } else {
                    (palette.bad, palette.bad_soft)
                };
                (
                    format!("{name} {usable}/{total}"),
                    fg,
                    bg,
                    format!("地区可用节点数 / 已判定节点数（真实请求 {hint_detail} 判定）"),
                )
            }
            _ => {
                let evaluated = if service == RegionService::Gemini {
                    self.extra
                        .as_ref()
                        .and_then(|extra| extra.label(GEMINI_LABEL))
                        .map(|gemini| (gemini.ok, gemini.evaluated))
                } else {
                    None
                };
                match evaluated {
                    Some((ok, total)) if total > 0 => (
                        format!("{name} {ok}/{total}"),
                        palette.text_weak,
                        palette.chip_bg,
                        format!("连通节点数 / 已评估节点数（仅 TCP 可达，未做 {hint_detail} 地区判定）"),
                    ),
                    _ => (
                        format!("{name} 未评估"),
                        palette.text_weak,
                        palette.chip_bg,
                        format!("点击开始地区可用性探测（{hint_detail} 真实请求）"),
                    ),
                }
            }
        };
        let label = if self.probing_extra {
            "评估中…".to_string()
        } else {
            text
        };
        let button = egui::Button::new(RichText::new(label).color(fg))
            .fill(bg)
            .rounding(egui::Rounding::same(9.0));
        let response = ui.add(button);
        if response.clicked() && !self.probing_extra {
            self.probing_extra = true;
            let _ = self.command_tx.send(UiCommand::ProbeRegion);
        }
        response.on_hover_text(hint);
    }

    /// 系统代理页：总开关 + 模式单选。
    /// 程序代理页：以代理环境变量启动指定程序。
    ///
    /// 面向「只让某个程序走 BoomingRouter」的场景：环境变量是进程级的，
    /// 被启动的程序走代理，系统其余流量不受影响。
    fn launcher_page(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.heading("程序代理");
        ui.add_space(2.0);
        ui.label(
            RichText::new(
                "被启动的程序自动带上代理环境变量（HTTP_PROXY / HTTPS_PROXY / ALL_PROXY），\
只有该程序走 BoomingRouter，系统其余流量不受影响。PowerShell、yt-dlp、curl、git 等均支持。",
            )
            .small()
            .color(palette.text_weak),
        );
        ui.add_space(8.0);

        // 快速运行（不保存预设）。
        ui.horizontal(|ui| {
            ui.label("程序");
            let program_box = TextEdit::singleline(&mut self.launcher_run_program)
                .desired_width(ui.available_width() - 320.0)
                .hint_text("如 powershell 或 C:\\path\\to\\app.exe");
            ui.add_sized([ui.available_width() - 320.0, 20.0], program_box);
            ui.label("参数");
            let args_box =
                TextEdit::singleline(&mut self.launcher_run_args).desired_width(240.0);
            ui.add(args_box);
            let run_enabled = !self.launcher_run_program.trim().is_empty();
            if ui
                .add_enabled(run_enabled, egui::Button::new("运行"))
                .clicked()
            {
                let program = self.launcher_run_program.trim().to_string();
                let args = self.launcher_run_args.clone();
                let _ = self
                    .command_tx
                    .send(UiCommand::LauncherStartCustom(program, args));
            }
            ui.label(RichText::new("(启动后该窗口即为本程序的代理通道)").small().color(palette.text_weak));
        });
        ui.add_space(10.0);

        // 预设管理：新增 / 覆盖。
        ui.separator();
        ui.label(RichText::new("常用预设").strong());
        ui.add_space(2.0);
        egui::Grid::new("launcher_preset_form")
            .num_columns(2)
            .spacing([10.0, 4.0])
            .show(ui, |ui| {
                ui.label("名称");
                ui.add(TextEdit::singleline(&mut self.launcher_name).desired_width(200.0));
                ui.end_row();
                ui.label("程序");
                ui.add(TextEdit::singleline(&mut self.launcher_program).desired_width(400.0));
                ui.end_row();
                ui.label("参数");
                ui.add(TextEdit::singleline(&mut self.launcher_args).desired_width(400.0));
                ui.end_row();
            });
        ui.horizontal(|ui| {
            let can_save = !self.launcher_name.trim().is_empty()
                && !self.launcher_program.trim().is_empty();
            if ui
                .add_enabled(can_save, egui::Button::new("保存预设"))
                .clicked()
            {
                let name = self.launcher_name.trim().to_string();
                let program = self.launcher_program.trim().to_string();
                let args = self.launcher_args.clone();
                let _ = self
                    .command_tx
                    .send(UiCommand::LauncherSavePreset(name, program, args));
            }
            if !self.launcher_name.trim().is_empty()
                && ui.button("删除该预设").clicked()
            {
                let name = self.launcher_name.trim().to_string();
                let _ = self.command_tx.send(UiCommand::LauncherDeletePreset(name));
            }
        });
        ui.add_space(10.0);

        // 预设列表。
        if let Some(launcher) = self.launcher.clone() {
            if !launcher.presets.is_empty() {
                ui.separator();
                egui::Grid::new("launcher_presets")
                    .num_columns(4)
                    .spacing([10.0, 4.0])
                    .show(ui, |ui| {
                        for preset in &launcher.presets {
                            ui.label(RichText::new(&preset.name).strong());
                            ui.label(
                                RichText::new(format!("{} {}", preset.program, preset.args))
                                    .color(palette.text_weak),
                            );
                            if ui.button("启动").clicked() {
                                let _ = self
                                    .command_tx
                                    .send(UiCommand::LauncherStartPreset(preset.name.clone()));
                            }
                            if ui.button("填入表单").clicked() {
                                self.launcher_name = preset.name.clone();
                                self.launcher_program = preset.program.clone();
                                self.launcher_args = preset.args.clone();
                            }
                            ui.end_row();
                        }
                    });
            }
            // 运行中列表。
            if !launcher.running.is_empty() {
                ui.separator();
                ui.label(RichText::new("运行中").strong());
                egui::Grid::new("launcher_running")
                    .num_columns(2)
                    .spacing([10.0, 4.0])
                    .show(ui, |ui| {
                        for view in &launcher.running {
                            ui.label(RichText::new(format!(
                                "pid={} {} {}",
                                view.pid, view.program, view.args
                            )));
                            if ui.button("停止").clicked() {
                                let _ = self.command_tx.send(UiCommand::LauncherStop(view.pid));
                            }
                            ui.end_row();
                        }
                    });
            }
        } else {
            ui.label(RichText::new("等待 daemon 快照…").small().color(palette.text_weak));
        }
    }

    /// 系统代理页：总开关 + 模式单选。
    fn proxy_page(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.heading("系统代理");
        ui.add_space(4.0);

        // 当前生效模式（daemon 回读）。
        let current = self
            .sysproxy
            .as_ref()
            .map(|proxy| static_mode(&proxy.mode))
            .unwrap_or("off");
        let is_on = current != "off";

        // 总开关：打开=接管系统代理（沿用上次选择的模式），关闭=恢复直连。
        ui.horizontal(|ui| {
            let mut switch_on = is_on;
            let checkbox = egui::Checkbox::new(
                &mut switch_on,
                RichText::new("启用系统代理").strong().color(palette.text),
            );
            let response = ui.add(checkbox);
            if response.changed() {
                let target = if switch_on {
                    self.last_active_mode
                } else {
                    "off"
                };
                let _ = self.command_tx.send(UiCommand::SetProxyMode(target));
            }
            ui.weak(
                RichText::new(match is_on {
                    true => format!("已启用 · {}", proxy_mode_label(current)),
                    false => "已停用 · 所有流量不走 BoomingRouter".to_string(),
                })
                .color(palette.text_weak),
            );
        });
        ui.add_space(8.0);

        // 模式单选（总开关关闭时置灰，仅记忆选择）。
        ui.label(RichText::new("代理模式").strong());
        ui.weak(
            RichText::new("开启总开关后立即生效；关闭时选择会被记住，下次开启沿用。")
                .small()
                .color(palette.text_weak),
        );
        ui.add_space(2.0);
        for (mode, title, description) in [
            ("pac", "PAC 模式", "按 br.conf 里的 rule 分流规则决定直连或代理"),
            ("geo", "非国内", "中国域名与 IP 段直连，其余流量走代理（推荐日常使用）"),
            ("global", "全局", "所有 HTTP(S) 流量都走代理（例外规则仍然生效）"),
        ] {
            let selected = self.pending_mode == mode;
            let label = RichText::new(title)
                .strong()
                .color(if is_on { palette.text } else { palette.text_weak });
            let response = ui.add_enabled(
                is_on,
                egui::RadioButton::new(selected, label),
            );
            if response.clicked() && is_on {
                self.pending_mode = mode;
                let _ = self.command_tx.send(UiCommand::SetProxyMode(mode));
            }
            ui.weak(
                RichText::new(description)
                    .small()
                    .color(palette.text_weak),
            );
        }
        ui.add_space(6.0);

        // 运行信息：代理监听地址与 PAC 脚本地址。
        if let Some(status) = &self.status {
            ui.label(
                RichText::new(format!("代理监听：{}", status.listen))
                    .small()
                    .color(palette.text_weak),
            );
        }
        if let Some(proxy) = &self.sysproxy {
            if proxy.mode == "pac" || proxy.mode == "geo" {
                if let Some(url) = &proxy.pac_url {
                    ui.label(
                        RichText::new(format!("PAC 脚本：{url}"))
                            .small()
                            .color(palette.text_weak),
                    );
                }
            }
        }
        ui.label(
            RichText::new("需要不走代理的站点，请到「例外规则」页面单独设置。")
                .small()
                .color(palette.text_weak),
        );
    }

    /// 节点池页：把本机节点共享给池内其他设备（经云端 br-relay 中转）。
    fn pool_page(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.heading("节点池");
        ui.add_space(4.0);
        ui.weak(
            RichText::new(
                "启用后本机作为节点池成员，在 WiFi 已连接时把当前节点共享给其他设备使用；\
                 数据经云端中继（br-relay）转发，其他设备需配置同一个节点池地址。",
            )
            .small()
            .color(palette.text_weak),
        );
        ui.add_space(8.0);

        // 快照缺失（daemon 不可达或老版本）时只显示提示。
        let Some(pool) = self.pool.clone() else {
            ui.weak(
                RichText::new("尚未获取到节点池状态，请确认 daemon 正在运行。")
                    .color(palette.text_weak),
            );
            return;
        };

        // 总开关（以 daemon 配置为准）。
        ui.horizontal(|ui| {
            let mut switch_on = pool.enabled;
            let checkbox = egui::Checkbox::new(
                &mut switch_on,
                RichText::new("启用节点池共享").strong().color(palette.text),
            );
            let response = ui.add(checkbox);
            if response.changed() {
                let command = if switch_on {
                    UiCommand::PoolEnable
                } else {
                    UiCommand::PoolDisable
                };
                let _ = self.command_tx.send(command);
            }
            ui.weak(
                RichText::new(match pool.enabled {
                    true => format!("已启用 · {}", pool.state_label()),
                    false => "已停用".to_string(),
                })
                .color(palette.text_weak),
            );
        });
        ui.add_space(8.0);

        // 运行状态。
        ui.label(RichText::new("运行状态").strong());
        let wifi_label = match pool.wifi.as_str() {
            "connected" => "WiFi 已连接",
            "disconnected" => "WiFi 未连接（共享暂停）",
            _ => "WiFi 状态未知",
        };
        let mut lines: Vec<String> = vec![
            format!("注册状态：{}", pool.state_label()),
            format!("网络：{wifi_label}"),
        ];
        if !pool.agent_id.is_empty() {
            lines.push(format!("成员标识：{}", pool.agent_id));
        }
        if let Some(relay) = &pool.relay_url {
            lines.push(format!("中继隧道：{relay}"));
        }
        if pool.draining {
            lines.push("正在等待存量会话结束…".to_string());
        }
        if pool.registrations > 0 {
            lines.push(format!("累计注册 {} 次", pool.registrations));
        }
        if pool.heartbeat_interval_secs > 0 {
            lines.push(format!("心跳间隔 {} 秒", pool.heartbeat_interval_secs));
        }
        if pool.expires_at > 0 {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs() as i64)
                .unwrap_or(0);
            let remaining = (pool.expires_at - now).max(0);
            lines.push(format!("注册有效期剩余 {} 分钟", remaining / 60));
        }
        if pool.max_conns > 0 || pool.daily_quota_mb > 0 {
            let mut limits = String::from("限额：");
            if pool.max_conns > 0 {
                limits.push_str(&format!("并发 {} · ", pool.max_conns));
            }
            if pool.max_bandwidth_kbps > 0 {
                limits.push_str(&format!("带宽 {} kbps · ", pool.max_bandwidth_kbps));
            }
            if pool.daily_quota_mb > 0 {
                limits.push_str(&format!("日流量 {} MB · ", pool.daily_quota_mb));
            }
            if !pool.blocked_ports.is_empty() {
                let ports = pool
                    .blocked_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                limits.push_str(&format!("禁用端口 {ports} · "));
            }
            lines.push(limits.trim_end_matches(" · ").to_string());
        }
        if let Some(error) = &pool.last_error {
            lines.push(format!("最近错误：{error}"));
        }
        for line in lines {
            ui.weak(RichText::new(line).small().color(palette.text_weak));
        }
        ui.add_space(8.0);

        // 连接设置表单（token 不回显，留空表示不修改）。
        ui.label(RichText::new("节点池连接").strong());
        ui.weak(
            RichText::new("填写云端 br-relay 的控制面地址与访问令牌（与 agent_token 一致）。")
                .small()
                .color(palette.text_weak),
        );
        ui.add_space(2.0);
        egui::Grid::new("pool_settings_grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("池地址");
                ui.add_sized(
                    [360.0, 20.0],
                    TextEdit::singleline(&mut self.pool_url_input)
                        .hint_text("如 http://pool.example.com:9090"),
                );
                ui.end_row();
                ui.label("访问令牌");
                ui.add_sized(
                    [360.0, 20.0],
                    TextEdit::singleline(&mut self.pool_token_input)
                        .password(true)
                        .hint_text(if pool.enabled { "留空表示不修改" } else { "agent_token" }),
                );
                ui.end_row();
                ui.label("展示名称");
                ui.add_sized(
                    [360.0, 20.0],
                    TextEdit::singleline(&mut self.pool_name_input)
                        .hint_text("其他设备看到的名字，如 书房台式机"),
                );
                ui.end_row();
            });
        ui.add_space(6.0);
        if ui.add(egui::Button::new("保存设置")).clicked() {
            let url = self.pool_url_input.trim().to_string();
            let token = self.pool_token_input.trim().to_string();
            let name = self.pool_name_input.trim().to_string();
            let _ = self
                .command_tx
                .send(UiCommand::PoolSetSettings(url, token, name));
        }
        ui.add_space(8.0);

        ui.label(
            RichText::new(
                "提示：云端需部署 br-relay（参考 Up\\relay\\br-relay.conf.sample）；\
                 共享仅在 WiFi 连接时进行，蜂窝网络不会注册。",
            )
            .small()
            .color(palette.text_weak),
        );
    }

    /// 例外规则页：不走代理的目标列表（独立设置页）。
    fn bypass_page(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.heading("例外规则");
        ui.weak(
            RichText::new(
                "命中的目标始终直连、不经过代理（三种代理模式都生效）。\
                 域名如 example.com（含子域名），网段如 ip:192.168.0.0/16。",
            )
            .color(palette.text_weak),
        );
        ui.add_space(4.0);
        if self.bypass_dirty {
            ui.label(RichText::new("有未保存的修改").color(palette.warn).small());
        }
        // 新增输入行。
        ui.horizontal(|ui| {
            let response = ui.add(
                TextEdit::singleline(&mut self.bypass_input)
                    .desired_width(280.0)
                    .hint_text("example.com 或 ip:10.0.0.0/8"),
            );
            let add_clicked = ui.button("添加").clicked();
            if (response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)))
                || add_clicked
            {
                let entry = self.bypass_input.trim().to_string();
                if !entry.is_empty() {
                    self.bypass_draft.push(entry);
                    self.bypass_dirty = true;
                    self.bypass_input.clear();
                }
            }
        });
        ui.add_space(2.0);
        // 条目列表。
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if self.bypass_draft.is_empty() {
                    ui.weak(RichText::new("暂无例外条目（例如公司内网、网银等需直连的站点加到这里）")
                        .color(palette.text_weak));
                }
                let mut remove_index: Option<usize> = None;
                for (index, entry) in self.bypass_draft.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(entry).monospace());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("删除").clicked() {
                                remove_index = Some(index);
                            }
                        });
                    });
                }
                if let Some(index) = remove_index {
                    self.bypass_draft.remove(index);
                    self.bypass_dirty = true;
                }
            });
        ui.add_space(4.0);
        // 保存 / 放弃。
        ui.horizontal(|ui| {
            let save_text = RichText::new("保存例外规则").strong().color(if self.bypass_dirty {
                palette.accent
            } else {
                palette.text_weak
            });
            let save = egui::Button::new(save_text)
                .fill(palette.widget_bg)
                .rounding(egui::Rounding::same(6.0))
                .sense(if self.bypass_dirty {
                    egui::Sense::click()
                } else {
                    egui::Sense::hover()
                });
            if ui.add(save).clicked() && self.bypass_dirty {
                self.bypass_dirty = false;
                let _ = self.command_tx.send(UiCommand::SetBypass(self.bypass_draft.clone()));
            }
            if self.bypass_dirty && ui.button("放弃修改").clicked() {
                self.bypass_draft = self
                    .bypass
                    .as_ref()
                    .map(|snapshot| snapshot.items.clone())
                    .unwrap_or_default();
                self.bypass_dirty = false;
            }
        });
    }

    /// 过滤输入框（节点页）。
    fn filter_box(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.horizontal(|ui| {
            let total = self.nodes.as_ref().map(|snapshot| snapshot.nodes.len()).unwrap_or(0);
            ui.label(RichText::new("节点").strong());
            ui.weak(RichText::new(format!("{total} 个")).color(palette.text_weak));
            ui.add(
                TextEdit::singleline(&mut self.filter)
                    .desired_width(220.0)
                    .hint_text("筛选名称 / 地址 / 协议…"),
            );
            if !self.filter.is_empty() && ui.small_button("清除").clicked() {
                self.filter.clear();
            }
            // 按连接速度排序开关：延迟升序，未测/失败节点排到最后。
            let speed_button = egui::Button::new(if self.sort_by_speed {
                RichText::new("速度排序").strong().color(palette.accent)
            } else {
                RichText::new("速度排序")
            });
            if ui.add(speed_button).clicked() {
                self.sort_by_speed = !self.sort_by_speed;
            }
            let shown = self
                .nodes
                .as_ref()
                .map(|snapshot| filtered_nodes(snapshot, &self.filter).len())
                .unwrap_or(0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.weak(
                    RichText::new(format!("显示 {shown}/{total}"))
                        .small()
                        .color(palette.text_weak),
                );
            });
        });
    }

    /// 节点列表（卡片行）。
    fn node_table(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        let Some(snapshot) = self.nodes.clone() else {
            ui.centered_and_justified(|ui| {
                ui.weak(RichText::new("正在读取节点列表…").color(palette.text_weak));
            });
            return;
        };
        if snapshot.nodes.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.weak(RichText::new("节点列表为空（检查配置或更新订阅）").color(palette.text_weak));
            });
            return;
        }
        // 不用 show_rows 虚拟化：各行实际高度随 DPI 缩放变化，硬编码行高
        // 会导致行内容重叠、点击落到别行控件上。egui 会自动裁剪屏外控件。
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut row_index = 0usize;
                // 顺序：默认按配置顺序；开启速度排序后按延迟升序，
                // 未测/失败节点排到最后（同序保持稳定）。
                let mut visible: Vec<&NodeSnapshot> = snapshot
                    .nodes
                    .iter()
                    .filter(|node| matches_filter(node, &self.filter))
                    .collect();
                if self.sort_by_speed {
                    visible.sort_by(|a, b| speed_cmp(a, b));
                }
                for node in visible {
                    let background = if node.effective {
                        palette.accent_soft
                    } else {
                        let color = if row_index % 2 == 0 { palette.row_a } else { palette.row_b };
                        row_index += 1;
                        color
                    };
                    egui::Frame::none()
                        .fill(background)
                        .rounding(egui::Rounding::same(6.0))
                        .inner_margin(egui::Margin::symmetric(8.0f32, 5.0f32))
                        .show(ui, |ui| {
                            self.node_row(ui, node);
                        });
                    ui.add_space(2.0);
                }
            });
    }

    /// 单个节点行。
    fn node_row(&mut self, ui: &mut egui::Ui, node: &NodeSnapshot) {
        let palette = theme::palette(self.theme_mode);
        ui.horizontal(|ui| {
            let is_current = node.effective;
            let row_height = ui.text_style_height(&egui::TextStyle::Body);
            let button = if is_current {
                egui::Button::new(RichText::new("使用中").strong())
            } else {
                egui::Button::new("切换")
            };
            let response = ui.add_sized([64.0, row_height], button);
            if response.clicked() && !is_current {
                let _ = self.command_tx.send(UiCommand::Select(node.name.clone()));
            }
            let name_text = if is_current {
                RichText::new(&node.name).strong().color(palette.accent)
            } else {
                RichText::new(&node.name)
            };
            let response = ui
                .add(
                    Label::new(name_text)
                        .selectable(false)
                        .sense(Sense::hover()),
                )
                .on_hover_text(format!(
                    "{}:{}  flow: {}",
                    node.server,
                    node.port,
                    node.flow.as_deref().unwrap_or("-")
                ));
            if response.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::Help);
            }
            ui.weak(
                RichText::new(format!("{} / {}", node.protocol, node.security))
                    .small()
                    .color(palette.text_weak),
            );
            if node.transport != "none" {
                ui.weak(RichText::new(&node.transport).small().color(palette.text_weak));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                self.row_latency(ui, node);
                self.row_gemini(ui, &node.name);
                if node.fail_streak > 0 {
                    ui.label(
                        RichText::new(format!("连续失败 {}", node.fail_streak))
                            .color(palette.bad)
                            .small(),
                    );
                }
            });
        });
    }

    /// 行尾延迟芯片（配色随健康度）。
    fn row_latency(&self, ui: &mut egui::Ui, node: &NodeSnapshot) {
        let palette = theme::palette(self.theme_mode);
        let text = match (node.ok, node.latency_ms) {
            (true, Some(ms)) => format!("{ms:.0}ms"),
            (true, None) => "ok".to_string(),
            (false, _) => "down".to_string(),
        };
        let color = theme::latency_color(palette, node.ok, node.latency_ms);
        theme::chip(ui, palette, &text, color, theme::soft_bg(palette, color));
    }

    /// 行尾 Gemini 评估芯片（未评估的节点不显示）。
    fn row_gemini(&self, ui: &mut egui::Ui, node_name: &str) {
        let palette = theme::palette(self.theme_mode);
        // 优先展示地区判定结果（国家码 + Gemini/Antigravity 双状态），
        // 无结果时回退到连通性评估。
        if let Some(info) = self
            .region
            .as_ref()
            .and_then(|region| region.node_result(node_name))
        {
            let code = info.region.clone().unwrap_or_else(|| "?".to_string());
            let (text, fg, bg) = match (info.gemini, info.antigravity) {
                (true, true) => (code, palette.ok, palette.ok_soft),
                (false, false) => (code, palette.bad, palette.bad_soft),
                // 两项结论不一致：中性色，鼠标悬停看明细。
                _ => (format!("{code} ?"), palette.text_weak, palette.chip_bg),
            };
            let hint = format!(
                "地区判定：Gemini {}，Antigravity {}（{}）",
                if info.gemini { "✓" } else { "✗" },
                if info.antigravity { "✓" } else { "✗" },
                info.detail
            );
            theme::chip(ui, palette, &format!("R {text}"), fg, bg).on_hover_text(hint);
            return;
        }
        let Some(result) = self
            .extra
            .as_ref()
            .and_then(|extra| extra.node_result(GEMINI_LABEL, node_name))
        else {
            return;
        };
        let (text, fg, bg) = if result.ok {
            let ms = result
                .latency_ms
                .map(|ms| format!("{ms:.0}ms"))
                .unwrap_or_else(|| "ok".to_string());
            (ms, palette.ok, palette.ok_soft)
        } else {
            ("×".to_string(), palette.bad, palette.bad_soft)
        };
        let hint = if result.ok {
            "可连 Gemini（gemini.google.com 探测通过；尚未做地区判定）"
        } else {
            "Gemini 探测失败（该节点无法连上 gemini.google.com）"
        };
        theme::chip(ui, palette, &format!("G {text}"), fg, bg).on_hover_text(hint);
    }

    /// 底部状态栏：流量与连接数（所有页面可见）。
    fn footer(&self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.horizontal(|ui| {
            if let Some(stats) = &self.stats {
                ui.label(
                    RichText::new(format!("↑ {}/s", fmt_bytes(stats.up_rate)))
                        .color(palette.accent)
                        .monospace(),
                );
                ui.label(
                    RichText::new(format!("↓ {}/s", fmt_bytes(stats.down_rate)))
                        .color(palette.ok)
                        .monospace(),
                );
                ui.weak(
                    RichText::new(format!(
                        "累计 ↑ {} ↓ {}",
                        fmt_bytes(stats.up),
                        fmt_bytes(stats.down)
                    ))
                    .color(palette.text_weak),
                );
                ui.separator();
                ui.weak(
                    RichText::new(format!(
                        "连接 {} (历史 {})",
                        stats.conns_active, stats.conns_total
                    ))
                    .color(palette.text_weak),
                );
            } else {
                ui.weak(RichText::new("等待流量数据…").color(palette.text_weak));
            }
        });
    }
}

impl eframe::App for DesktopApp {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.drain_events(ctx);
        self.handle_tray(ctx);
        self.intercept_close(ctx);

        let palette = theme::palette(self.theme_mode);

        // 左侧导航栏。
        egui::SidePanel::left("sidebar")
            .exact_width(196.0)
            .frame(
                egui::Frame::none()
                    .fill(palette.sidebar_bg)
                    .inner_margin(egui::Margin::same(12.0f32)),
            )
            .show(ctx, |ui| {
                self.sidebar(ui);
            });

        // 底部状态栏。
        egui::TopBottomPanel::bottom("footer")
            .frame(
                egui::Frame::none()
                    .fill(palette.sidebar_bg)
                    .inner_margin(egui::Margin::symmetric(16.0f32, 6.0f32)),
            )
            .show(ctx, |ui| {
                self.footer(ui);
            });

        // 中央内容区：按当前页面渲染。
        egui::CentralPanel::default().show(ctx, |ui| {
            // 操作提示条（有通知时才占位）。
            if let Some((text, _)) = &self.notice {
                egui::Frame::none()
                    .fill(palette.warn_soft)
                    .rounding(egui::Rounding::same(6.0))
                    .inner_margin(egui::Margin::symmetric(8.0f32, 4.0f32))
                    .show(ui, |ui| {
                        ui.label(RichText::new(text.clone()).color(palette.warn));
                    });
                ui.add_space(4.0);
            }
            match self.page {
                Page::Nodes => {
                    self.nodes_topbar(ui);
                    self.filter_box(ui);
                    ui.add_space(4.0);
                    self.node_table(ui);
                }
                Page::Proxy => self.proxy_page(ui),
                Page::Pool => self.pool_page(ui),
                Page::Bypass => self.bypass_page(ui),
                Page::Launcher => self.launcher_page(ui),
                Page::Settings => self.settings.view(ui, &self.command_tx, palette),
                Page::Config => {
                    let nodes = self
                        .nodes
                        .as_ref()
                        .map(|snapshot| snapshot.nodes.clone())
                        .unwrap_or_default();
                    let subscriptions = self.subscriptions.clone();
                    self.config_view
                        .view(ui, &self.command_tx, palette, &subscriptions, &nodes);
                }
            }
        });
    }
}

/// 系统代理模式显示名。
fn proxy_mode_label(mode: &str) -> String {
    match mode {
        "off" => "直连".to_string(),
        "pac" => "PAC 模式".to_string(),
        "geo" => "非国内".to_string(),
        "global" => "全局".to_string(),
        other => other.to_string(),
    }
}

/// 把 daemon 回读的模式字符串映射为内部静态标识（未知值按直连处理）。
fn static_mode(mode: &str) -> &'static str {
    match mode {
        "pac" => "pac",
        "geo" => "geo",
        "global" => "global",
        _ => "off",
    }
}

/// 按名称过滤节点（大小写不敏感的子串匹配；空串匹配全部）。
fn matches_filter(node: &NodeSnapshot, filter: &str) -> bool {
    let filter = filter.trim().to_ascii_lowercase();
    filter.is_empty() || node.name.to_ascii_lowercase().contains(&filter)
}

/// 速度排序：已测延迟升序 → 未测 → 失败；同序按名称保持稳定。
fn speed_cmp(a: &NodeSnapshot, b: &NodeSnapshot) -> std::cmp::Ordering {
    let rank = |node: &NodeSnapshot| match (node.ok, node.latency_ms) {
        (true, Some(ms)) => (0u8, ms),
        (true, None) => (1u8, f64::INFINITY),
        (false, _) => (2u8, f64::INFINITY),
    };
    let (rank_a, latency_a) = rank(a);
    let (rank_b, latency_b) = rank(b);
    rank_a
        .cmp(&rank_b)
        .then_with(|| latency_a.total_cmp(&latency_b))
        .then_with(|| a.name.cmp(&b.name))
}

/// 过滤后的节点列表（用于计数显示）。
fn filtered_nodes<'a>(snapshot: &'a NodesSnapshot, filter: &str) -> Vec<&'a NodeSnapshot> {
    snapshot
        .nodes
        .iter()
        .filter(|node| matches_filter(node, filter))
        .collect()
}

/// 字节数格式化。
fn fmt_bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut scaled = value as f64;
    let mut unit = 0usize;
    while scaled >= 1024.0 && unit < UNITS.len() - 1 {
        scaled /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} B")
    } else {
        format!("{scaled:.1} {}", UNITS[unit])
    }
}

/// 运行时长格式化（`1h 23m` / `45s`）。
fn fmt_uptime(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else if minutes > 0 {
        format!("{minutes}m {seconds}s")
    } else {
        format!("{seconds}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_formatting() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(1023), "1023 B");
        assert_eq!(fmt_bytes(1024), "1.0 KB");
        assert_eq!(fmt_bytes(1536), "1.5 KB");
        assert_eq!(fmt_bytes(1024 * 1024 * 1024), "1.0 GB");
    }

    #[test]
    fn uptime_formatting() {
        assert_eq!(fmt_uptime(45), "45s");
        assert_eq!(fmt_uptime(90), "1m 30s");
        assert_eq!(fmt_uptime(3661), "1h 1m");
        assert_eq!(fmt_uptime(90000), "1d 1h");
    }

    #[test]
    fn proxy_mode_labels() {
        assert_eq!(proxy_mode_label("off"), "直连");
        assert_eq!(proxy_mode_label("geo"), "非国内");
        assert_eq!(proxy_mode_label("unknown"), "unknown");
    }

    #[test]
    fn static_mode_normalizes_unknown_values() {
        assert_eq!(static_mode("pac"), "pac");
        assert_eq!(static_mode("geo"), "geo");
        assert_eq!(static_mode("global"), "global");
        assert_eq!(static_mode("off"), "off");
        assert_eq!(static_mode("weird"), "off");
    }
    #[test]
    fn filter_matches_case_insensitive_substring() {
        let node = NodeSnapshot {
            name: "IPv6 日本 B01 移动宽带优化".to_string(),
            server: "203.0.113.10".to_string(),
            port: 443,
            protocol: "vless".to_string(),
            transport: "ws".to_string(),
            security: "tls".to_string(),
            flow: None,
            source: None,
            latency_ms: None,
            ok: false,
            fail_streak: 0,
            effective: false,
        };
        assert!(matches_filter(&node, ""));
        assert!(matches_filter(&node, "日本"));
        assert!(matches_filter(&node, "ipv6"));
        assert!(!matches_filter(&node, "美国"));
    }
}
