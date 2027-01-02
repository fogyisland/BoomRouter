//! egui 主界面：页面制布局。
//!
//! 左侧导航（节点 / 系统代理 / 例外规则 + 主题切换）+ 各页面独立内容。
//! 节点页只保留一个主操作按钮（全部测速）；Gemini 评估收敛到统计芯片，
//! 点击芯片即发起评估。

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use egui::{Color32, Context, Label, RichText, Sense, TextEdit, ViewportCommand};

use crate::api::ListenSnapshot;
use crate::api::{
    ConnectionSnapshot, ContributorNode, ExtraProbeSnapshot, LauncherSnapshot, LogEntrySnapshot,
    NodeSnapshot, NodesSnapshot, PoolSnapshot, ProxyBypassSnapshot, RegionSnapshot,
    StatsSnapshot, StatusSnapshot, SysProxySnapshot,
};
use crate::backend::{UiCommand, UiEvent};
use crate::config_view::ConfigViewState;
use crate::icon;
use crate::settings_view::SettingsState;
use crate::theme::{self, Palette, ThemeMode};
use crate::tray::TrayEvent;

/// 提示信息显示时长。
const NOTICE_TTL: Duration = Duration::from_secs(12);
/// Gemini 旁路探测标签（与 daemon `/probe/extra` 的 label 对应）。
const GEMINI_LABEL: &str = "gemini";
/// 项目仓库地址。
const PROJECT_REPO: &str = "https://github.com/fogyisland/BoomRouter";
/// 项目作者。
const PROJECT_AUTHOR: &str = "fogyisland";
/// 作者联系邮箱。
const PROJECT_EMAIL: &str = "10853913@qq.com";

/// 地区探测覆盖的服务（Gemini / Antigravity / ChatGPT / Claude / Grok）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegionService {
    Gemini,
    Antigravity,
    ChatGpt,
    Claude,
    Grok,
}

/// 主界面页面。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    /// 节点管理（测速 / 策略 / 订阅 / 协议明细）。
    Nodes,
    /// 系统代理（模式切换与例外规则）。
    Proxy,
    /// 程序代理（按进程启动与进程分流规则）。
    Launcher,
    /// 节点共享（接入云端贡献者 + 共享本机节点）。
    Pool,
    /// 连接监控（60s 流量图 + 活跃连接 + 实时日志）。
    Monitor,
    /// 系统设置（运行参数 / 集成维护 / 多配置档案）。
    Settings,
    /// 使用帮助（连接原理图解 / 导入教程 / 全协议示例）。
    Help,
    /// 关于项目（仓库地址 / 作者信息 / 微信赞赏）。
    About,
}

impl Page {
    /// 侧栏导航文字（统一四字）。
    fn label(self) -> &'static str {
        match self {
            Page::Nodes => "节点管理",
            Page::Proxy => "系统代理",
            Page::Launcher => "程序代理",
            Page::Pool => "节点共享",
            Page::Monitor => "连接监控",
            Page::Settings => "系统设置",
            Page::Help => "使用帮助",
            Page::About => "关于项目",
        }
    }
}

/// 桌面应用。
pub struct DesktopApp {
    command_tx: mpsc::Sender<UiCommand>,
    event_rx: mpsc::Receiver<UiEvent>,
    tray_rx: mpsc::Receiver<TrayEvent>,
    /// 是否由托盘「退出」触发的真实退出（避免被关闭拦截隐藏到托盘）。
    exiting: bool,
    /// 首次隐藏到托盘时是否已弹过气泡提示（只弹一次）。
    tray_balloon_shown: bool,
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
    /// 入站监听信息（局域网共享状态）。
    listen: Option<ListenSnapshot>,
    bypass: Option<ProxyBypassSnapshot>,
    extra: Option<ExtraProbeSnapshot>,
    /// 地区可用性判定结果（Gemini / Antigravity / ChatGPT / Claude / Grok）。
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
    /// 节点页「添加节点」：单条链接输入。
    node_uri_input: String,
    /// 节点页「添加节点」：批量粘贴内容（链接列表 / base64 / Clash YAML）。
    node_import_input: String,
    /// TUN 绕过网段输入框（逗号分隔的 CIDR）。
    tun_bypass_input: String,
    /// TUN 绕过网段草稿是否有未保存修改。
    tun_bypass_dirty: bool,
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
    /// 核心服务是否在线。
    daemon_online: bool,
    /// 启停操作进行中。
    daemon_busy: bool,
    /// 云端贡献者列表。
    contributors: Vec<ContributorNode>,
    contributors_loading: bool,
    contrib_url_input: String,
    contrib_token_input: String,
    /// 连接监控页数据。
    connections: Vec<ConnectionSnapshot>,
    logs: Vec<LogEntrySnapshot>,
    traffic_samples: Vec<(u64, u64)>,
    conn_filter: String,
    log_filter: String,
    log_level: String,
    autostart_enabled: bool,
    /// 启动时隐藏主窗口（开机自启 `--hidden`：只留托盘图标）。
    start_hidden: bool,
    /// 已经渲染的帧数（用来在第二帧藏窗口）。
    hidden_frames: u32,
    /// 是否显示微信捐助弹出框。
    show_donate_modal: bool,
    /// 微信收款码纹理缓存。
    donate_qr_texture: Option<egui::TextureHandle>,
    /// 是否已尝试加载过本地收款码图片。
    donate_qr_checked: bool,
    /// 侧栏品牌 Logo 纹理（来自内嵌应用图标，见 `scripts/logo.py`）。
    logo_texture: Option<egui::TextureHandle>,
}

impl DesktopApp {
    pub fn new(
        command_tx: mpsc::Sender<UiCommand>,
        event_rx: mpsc::Receiver<UiEvent>,
        tray_rx: mpsc::Receiver<TrayEvent>,
        prefs_path: PathBuf,
        theme_mode: ThemeMode,
        start_hidden: bool,
    ) -> Self {
        Self {
            command_tx,
            event_rx,
            tray_rx,
            exiting: false,
            tray_balloon_shown: false,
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
            listen: None,
            notice: None,
            filter: String::new(),
            sort_by_speed: false,
            probing: false,
            probing_extra: false,
            bypass_draft: Vec::new(),
            bypass_dirty: false,
            bypass_input: String::new(),
            node_uri_input: String::new(),
            node_import_input: String::new(),
            tun_bypass_input: String::new(),
            tun_bypass_dirty: false,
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
            daemon_online: false,
            daemon_busy: false,
            contributors: Vec::new(),
            contributors_loading: false,
            contrib_url_input: String::new(),
            contrib_token_input: String::new(),
            connections: Vec::new(),
            logs: Vec::new(),
            traffic_samples: Vec::new(),
            conn_filter: String::new(),
            log_filter: String::new(),
            log_level: "ALL".to_string(),
            autostart_enabled: false,
            start_hidden,
            hidden_frames: 0,
            show_donate_modal: false,
            donate_qr_texture: None,
            donate_qr_checked: false,
            logo_texture: None,
        }
    }

    /// 消费后台事件。
    fn drain_events(&mut self, ctx: &Context) {
        while let Ok(event) = self.event_rx.try_recv() {
            match event {
                UiEvent::DaemonState(online) => {
                    self.daemon_online = online;
                    self.daemon_busy = false;
                    if !online {
                        self.status = None;
                        self.nodes = None;
                        self.stats = None;
                        self.sysproxy = None;
                        self.connections.clear();
                        self.logs.clear();
                    }
                }
                UiEvent::Status(status) => {
                    self.daemon_online = true;
                    self.status = Some(status);
                }
                UiEvent::Nodes(nodes) => self.nodes = Some(nodes),
                UiEvent::Stats(stats) => {
                    self.traffic_samples.push((stats.up_rate, stats.down_rate));
                    if self.traffic_samples.len() > 60 {
                        let excess = self.traffic_samples.len() - 60;
                        self.traffic_samples.drain(..excess);
                    }
                    self.stats = Some(stats);
                }
                UiEvent::SysProxy(sysproxy) => {
                    // 记录最近生效的模式：总开关重新打开时沿用。
                    let mode = static_mode(&sysproxy.mode);
                    if mode != "off" {
                        self.last_active_mode = mode;
                        self.pending_mode = mode;
                    }
                    self.sysproxy = Some(sysproxy);
                }
                UiEvent::Listen(listen) => self.listen = Some(listen),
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
                        if self.contrib_url_input.is_empty() {
                            self.contrib_url_input = self.pool_url_input.clone();
                        }
                        self.pool_form_loaded = true;
                    }
                    self.pool = Some(pool);
                }
                UiEvent::Contributors(list) => {
                    self.contributors = list;
                    self.contributors_loading = false;
                }
                UiEvent::Connections(conns) => self.connections = conns,
                UiEvent::Logs(logs) => self.logs = logs,
                UiEvent::Autostart(enabled) => self.autostart_enabled = enabled,
                UiEvent::Bypass(bypass) => {
                    // 用户正在编辑时不要覆盖草稿。
                    if !self.bypass_dirty {
                        self.bypass_draft = bypass.items.clone();
                    }
                    self.bypass = Some(bypass);
                }
                UiEvent::Config(config) => {
                    // 用户正在编辑时不要覆盖草稿。
                    if !self.tun_bypass_dirty {
                        self.tun_bypass_input = config.tun_bypass.join(", ");
                    }
                    self.settings.sync_from(&config);
                }
                UiEvent::Profiles(profiles) => {
                    if let Some(config) = self.settings.config.as_mut() {
                        config.profiles = profiles.profiles.clone();
                        config.current_profile = profiles.current.clone();
                    }
                }
                UiEvent::Notice(text) => {
                    if text == "测速完成" || text.starts_with("测速失败") {
                        self.probing = false;
                    }
                    if text == "Gemini 连通性评估完成" || text.starts_with("Gemini 评估失败") {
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
                    // 托盘唤出：先解除最小化再显示，避免窗口停在最小化状态。
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
                TrayEvent::Exit => {
                    self.exiting = true;
                    let _ = self.command_tx.send(UiCommand::StopDaemon);
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                    ctx.request_repaint();
                }
            }
        }
    }

    /// 关闭窗口时隐藏到托盘（除非已通过托盘菜单触发退出）。
    ///
    /// 托盘图标不可用时**绝不隐藏窗口**（否则进程会变成无法恢复的隐形进程），
    /// 改为最小化到任务栏并在界面提示；托盘可用时首次隐藏弹一次气泡，
    /// 避免图标被系统折叠在溢出区、用户以为程序退出了。
    fn intercept_close(&mut self, ctx: &Context) {
        if self.exiting {
            return;
        }
        let close_requested = ctx.input(|input| input.viewport().close_requested());
        if !close_requested {
            return;
        }
        ctx.send_viewport_cmd(ViewportCommand::CancelClose);
        if crate::tray::is_ready() {
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            if !self.tray_balloon_shown {
                self.tray_balloon_shown = true;
                crate::tray::show_balloon("BOOMRouter", "已最小化到托盘，代理继续在后台运行。");
            }
        } else {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
            self.notice = Some((
                "系统托盘不可用，已改为最小化到任务栏（代理仍在后台运行）".to_string(),
                Instant::now(),
            ));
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
        // 品牌区：应用 Logo（与 exe 图标 / Android 图标同一套设计，见 scripts/logo.py）。
        let ctx = ui.ctx().clone();
        self.ensure_logo_texture(&ctx);
        ui.horizontal(|ui| {
            match &self.logo_texture {
                Some(texture) => {
                    ui.add(egui::Image::new((texture.id(), egui::vec2(30.0, 30.0))));
                }
                None => {
                    // 纹理加载失败时的兜底：自绘 "BR" 徽标。
                    let (badge, _) =
                        ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(badge, egui::Rounding::same(7.0), palette.accent);
                    ui.painter().text(
                        badge.center(),
                        egui::Align2::CENTER_CENTER,
                        "BR",
                        egui::FontId::proportional(13.0),
                        Color32::WHITE,
                    );
                }
            }
            ui.label(RichText::new("BOOMRouter").strong().size(15.0));
        });
        ui.add_space(4.0);
        let proxy_active = self
            .sysproxy
            .as_ref()
            .is_some_and(|sp| static_mode(&sp.mode) != "off");
        if !self.daemon_online {
            theme::status_pill(ui, palette, false, "服务离线");
        } else if proxy_active {
            theme::status_pill(ui, palette, true, "代理已启用");
        } else {
            theme::status_pill(ui, palette, false, "未启用代理");
        }
        ui.add_space(6.0);
        let btn_label = if self.daemon_busy {
            "处理中…"
        } else if !self.daemon_online {
            "启动服务"
        } else if proxy_active {
            "停用代理"
        } else {
            "启用代理"
        };
        let btn_fill = if self.daemon_online && proxy_active {
            palette.widget_bg
        } else {
            palette.accent
        };
        let btn_text_color = if self.daemon_online && proxy_active {
            palette.text
        } else {
            Color32::WHITE
        };
        let toggle_btn = egui::Button::new(RichText::new(btn_label).strong().color(btn_text_color))
            .fill(btn_fill)
            .rounding(egui::Rounding::same(6.0))
            .min_size(egui::vec2(ui.available_width(), 28.0));
        if ui
            .add_enabled(!self.daemon_busy, toggle_btn)
            .clicked()
        {
            if !self.daemon_online {
                self.daemon_busy = true;
                let _ = self.command_tx.send(UiCommand::StartDaemon);
            } else if proxy_active {
                let _ = self.command_tx.send(UiCommand::SetProxyMode("off"));
            } else {
                let _ = self
                    .command_tx
                    .send(UiCommand::SetProxyMode(self.last_active_mode));
            }
        }
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);

        // 分组页面导航：自绘圆角胶囊按钮，文字左对齐 + 悬停底色 + 选中指示条。
        self.sidebar_nav_group(
            ui,
            palette,
            "核心功能",
            &[Page::Nodes, Page::Proxy, Page::Launcher, Page::Pool],
        );
        ui.add_space(6.0);
        self.sidebar_nav_group(ui, palette, "监控与配置", &[Page::Monitor, Page::Settings]);
        ui.add_space(6.0);
        self.sidebar_nav_group(ui, palette, "支持", &[Page::Help, Page::About]);
        ui.add_space(10.0);

        if self.page == Page::Proxy {
            if let Some(proxy) = &self.sysproxy {
                ui.label(RichText::new("当前模式").small().color(palette.text_weak));
                ui.label(RichText::new(proxy_mode_label(&proxy.mode)).strong());
            }
            let count = self.bypass_draft.len();
            ui.label(RichText::new(format!("例外条目 {count} 条")).small().color(palette.text_weak));
            ui.add_space(8.0);
        }

        if let Some(status) = &self.status {
            let current_node = status
                .effective
                .as_deref()
                .or(status.selected.as_deref())
                .unwrap_or("(未选择)");
            let listen = status.listen.clone();
            ui.label(RichText::new("当前节点").small().color(palette.text_weak));
            ui.add(egui::Label::new(RichText::new(current_node).strong().color(palette.accent)).truncate());
            let copy_resp = ui
                .add(
                    egui::Button::new(RichText::new(format!("📋 {listen}")).small().color(palette.text_weak))
                        .fill(Color32::TRANSPARENT)
                        .frame(false),
                )
                .on_hover_text("点击复制代理地址");
            if copy_resp.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if copy_resp.clicked() {
                ui.ctx().copy_text(listen.clone());
                self.notice = Some((format!("已复制代理地址：{listen}"), Instant::now()));
            }
            ui.add_space(6.0);
        }

        // 1 分钟实时流量迷你趋势图（卡片容器，每 2 秒采样一次）。
        theme::card(ui, palette, |ui| {
            self.sidebar_traffic_sparkline(ui, palette);
        });
        ui.add_space(6.0);

        // 底部：运行信息（主题切换已移至右上角快捷栏）。
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            if let Some(status) = &self.status {
                ui.weak(RichText::new(format!("运行 {}", fmt_uptime(status.uptime_secs)))
                    .small()
                    .color(palette.text_weak));
            }
            ui.weak(RichText::new("关闭窗口 = 最小化到托盘").small().color(palette.text_weak));
        });
    }

    /// 侧边栏分组导航项渲染。
    fn sidebar_nav_group(&mut self, ui: &mut egui::Ui, palette: &Palette, title: &str, pages: &[Page]) {
        ui.label(RichText::new(title).small().color(palette.text_weak));
        ui.add_space(2.0);
        for &page in pages {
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
                .rect_filled(rect, egui::Rounding::same(7.0), background);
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
            if response.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if response.clicked() {
                self.page = page;
            }
        }
    }

    /// 侧边栏 1 分钟流量迷你趋势图。
    fn sidebar_traffic_sparkline(&self, ui: &mut egui::Ui, palette: &Palette) {
        let len = self.traffic_samples.len();
        let window = &self.traffic_samples[len.saturating_sub(30)..];
        let (up_now, down_now) = self
            .stats
            .as_ref()
            .map(|s| (s.up_rate, s.down_rate))
            .unwrap_or((0, 0));
        ui.horizontal(|ui| {
            ui.label(RichText::new("1 分钟流量").small().color(palette.text_weak));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("↓{}/s", fmt_bytes(down_now)))
                        .small()
                        .color(palette.ok),
                );
            });
        });
        let max_rate = draw_traffic_sparkline(ui, palette, window, 52.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("↑{}/s", fmt_bytes(up_now)))
                    .small()
                    .color(palette.accent),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.weak(
                    RichText::new(format!("峰值 {}/s", fmt_bytes(max_rate as u64)))
                        .small()
                        .color(palette.text_weak),
                );
            });
        });
        ui.add_space(6.0);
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
                    let next_strategy = if strategy == "auto" { "manual" } else { "auto" };
                    let strat_label = if strategy == "auto" { "策略: 自动" } else { "策略: 手动" };
                    if ui
                        .small_button(strat_label)
                        .on_hover_text("点击切换自动选优 / 手动指定")
                        .clicked()
                    {
                        let _ = self
                            .command_tx
                            .send(UiCommand::SetStrategy(next_strategy.to_string()));
                    }
                    theme::chip(ui, palette, &format!("节点 {nodes}"), palette.accent, palette.chip_bg);
                    // Gemini 芯片可点击：即评估按钮。
                    self.gemini_chip_button(ui, palette);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.weak(RichText::new(format!("监听 {listen}")).color(palette.text_weak));
                    });
                }
                None => {
                    ui.weak(RichText::new("核心服务未连接，点击「启动服务」恢复").color(palette.text_weak));
                    if ui
                        .add_enabled(
                            !self.daemon_busy,
                            egui::Button::new(
                                RichText::new(if self.daemon_busy { "启动中…" } else { "启动服务" })
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(palette.accent),
                        )
                        .clicked()
                    {
                        self.daemon_busy = true;
                        let _ = self.command_tx.send(UiCommand::StartDaemon);
                    }
                }
            }
        });
        ui.add_space(4.0);
        // 主操作行：唯一按钮。
        ui.horizontal(|ui| {
            let label = if self.probing { "测速中…" } else { "全部测速" };
            let text = RichText::new(label).strong().color(if self.probing || !self.daemon_online {
                palette.text_weak
            } else {
                palette.accent
            });
            let button = egui::Button::new(text)
                .fill(palette.widget_bg)
                .rounding(egui::Rounding::same(6.0))
                .min_size(egui::vec2(110.0, 30.0));
            let response = ui.add_enabled(self.daemon_online && !self.probing, button);
            if response.clicked() {
                self.probing = true;
                let _ = self.command_tx.send(UiCommand::ProbeAll);
            }
            ui.weak(RichText::new("测速后延迟与 Gemini 评估结果会更新到列表")
                .small()
                .color(palette.text_weak));
        });
        // TUN 透明代理：全局接管所有流量（游戏 / 命令行 / 更新器等不认系统代理的程序）。
        // 与「系统代理」共用同一套节点与分流规则，区别只在流量怎么进到代理。
        let tun_on = self
            .settings
            .config
            .as_ref()
            .map(|config| config.tun)
            .unwrap_or(false);
        ui.horizontal(|ui| {
            let mut tun_next = tun_on;
            if ui
                .add_enabled(
                    self.daemon_online,
                    egui::Checkbox::new(&mut tun_next, "启用 TUN 透明代理（全局接管流量）"),
                )
                .changed()
            {
                let _ = self.command_tx.send(UiCommand::SetConfigField(
                    "tun".to_string(),
                    if tun_next { "on" } else { "off" }.to_string(),
                ));
                // tun 属于「重启生效」字段：立刻重启守护进程让新模式真正起作用。
                let _ = self.command_tx.send(UiCommand::StopDaemon);
                let _ = self.command_tx.send(UiCommand::StartDaemon);
            }
            ui.weak(
                RichText::new("需管理员权限 + wintun.dll；进程规则仅 Windows TCP 生效")
                    .small()
                    .color(palette.text_weak),
            );
        });
        ui.add_space(2.0);
    }

    /// AI 服务地区可用性芯片（可点击发起探测）。
    ///
    /// 统计优先取地区判定结果（真实 HTTP 判定，含国家码）；没有地区数据时
    /// 回退到连通性评估统计。
    fn gemini_chip_button(&mut self, ui: &mut egui::Ui, palette: &Palette) {
        self.region_chip(ui, palette, RegionService::Gemini);
        self.region_chip(ui, palette, RegionService::Antigravity);
        self.region_chip(ui, palette, RegionService::ChatGpt);
        self.region_chip(ui, palette, RegionService::Claude);
        self.region_chip(ui, palette, RegionService::Grok);
    }

    /// 单个服务的地区可用性芯片。
    fn region_chip(&mut self, ui: &mut egui::Ui, palette: &Palette, service: RegionService) {
        let (name, hint_detail) = match service {
            RegionService::Gemini => ("Gemini", "gemini.google.com"),
            RegionService::Antigravity => ("AG", "aicode.googleapis.com（Antigravity 后端）"),
            RegionService::ChatGpt => ("ChatGPT", "chatgpt.com trace + api.openai.com"),
            RegionService::Claude => ("Claude", "claude.ai trace + api.anthropic.com"),
            RegionService::Grok => ("Grok", "grok.com trace + api.x.ai"),
        };
        let region_stats = self.region.as_ref().map(|region| {
            let total = region.nodes.len();
            let usable = region
                .nodes
                .iter()
                .filter(|(_, info)| match service {
                    RegionService::Gemini => info.gemini,
                    RegionService::Antigravity => info.antigravity,
                    RegionService::ChatGpt => info.chatgpt,
                    RegionService::Claude => info.claude,
                    RegionService::Grok => info.grok,
                })
                .count();
            // IPv6 出口单独统计（存在 IPv6 出口的节点里，该服务可用的数量）。
            let v6_nodes: Vec<_> = region
                .nodes
                .iter()
                .filter_map(|(_, info)| info.v6.as_ref())
                .collect();
            let v6_total = v6_nodes.len();
            let v6_usable = v6_nodes
                .iter()
                .filter(|v6| match service {
                    RegionService::Gemini => v6.gemini,
                    RegionService::Antigravity => v6.antigravity,
                    RegionService::ChatGpt => v6.chatgpt,
                    RegionService::Claude => v6.claude,
                    RegionService::Grok => v6.grok,
                })
                .count();
            (usable, total, v6_usable, v6_total)
        });
        let (text, fg, bg, hint) = match region_stats {
            Some((usable, total, v6_usable, v6_total)) if total > 0 => {
                let (fg, bg) = if usable > 0 {
                    (palette.ok, palette.ok_soft)
                } else {
                    (palette.bad, palette.bad_soft)
                };
                let label = if v6_total > 0 {
                    format!("{name} {usable}/{total} · v6 {v6_usable}/{v6_total}")
                } else {
                    format!("{name} {usable}/{total}")
                };
                let detail = if v6_total > 0 {
                    format!(
                        "IPv4 可用 {usable}/{total}，IPv6 可用 {v6_usable}/{v6_total}（真实请求 {hint_detail} 判定；两族出口地区不同结论也会不同）"
                    )
                } else {
                    format!("IPv4 可用 {usable}/{total}；无 IPv6 出口（真实请求 {hint_detail} 判定）")
                };
                (label, fg, bg, detail)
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
    /// 面向「只让某个程序走 BOOMRouter」的场景：环境变量是进程级的，
    /// 被启动的程序走代理，系统其余流量不受影响。
    fn launcher_page(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        let listen = self
            .status
            .as_ref()
            .map(|s| s.listen.clone())
            .unwrap_or_else(|| "127.0.0.1:10808".to_string());

        ui.horizontal(|ui| {
            ui.heading("程序代理");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.daemon_online {
                    let rule_count = self.settings.process_rules.len();
                    let label = if rule_count > 0 {
                        format!("环境变量 http://{listen} · 进程分流 {rule_count} 条")
                    } else {
                        format!("环境变量 http://{listen}")
                    };
                    theme::chip(ui, palette, &label, palette.accent, palette.chip_bg);
                } else {
                    theme::chip(ui, palette, "核心服务未启用", palette.text_weak, palette.chip_bg);
                }
            });
        });
        ui.add_space(2.0);
        ui.label(
            RichText::new(
                "被启动的程序自动带上代理环境变量（HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / SOCKS_PROXY），\
只有该程序走 BOOMRouter，系统其余流量不受影响。",
            )
            .small()
            .color(palette.text_weak),
        );
        ui.add_space(6.0);

        // 快捷填充常见终端 / 浏览器。
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("快捷填入:").small().color(palette.text_weak));
            for (label, prog, args) in [
                ("PowerShell", "powershell", ""),
                ("CMD", "cmd", ""),
                ("Git Bash", "bash", "--login -i"),
            ] {
                if ui.small_button(label).clicked() {
                    self.launcher_run_program = prog.to_string();
                    self.launcher_run_args = args.to_string();
                }
            }
            if ui
                .small_button("Chrome (独立代理)")
                .on_hover_text("Chromium 默认不读取环境变量，需通过启动参数指定代理与独立数据目录")
                .clicked()
            {
                self.launcher_run_program = "chrome".to_string();
                self.launcher_run_args = format!(
                    "--proxy-server=http://{listen} --user-data-dir=%TEMP%\\br-chrome"
                );
            }
        });
        ui.add_space(6.0);

        // 快速运行（两行响应式布局，避免窄窗口裁切）。
        let run_enabled = self.daemon_online && !self.launcher_run_program.trim().is_empty();
        let mut submit_run = false;
        ui.horizontal(|ui| {
            ui.label("程序");
            let w = (ui.available_width() - 150.0).clamp(160.0, 560.0);
            let resp = ui.add(
                TextEdit::singleline(&mut self.launcher_run_program)
                    .desired_width(w)
                    .hint_text("点击右侧「浏览…」选择程序，或输入 powershell 等命令"),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && run_enabled {
                submit_run = true;
            }
            if ui.button("浏览…").clicked() {
                if let Some(path) = pick_executable_file() {
                    if self.launcher_run_args.trim().is_empty() {
                        if let Some(suggested) = suggest_browser_args(&path, &listen) {
                            self.launcher_run_args = suggested;
                        }
                    }
                    self.launcher_run_program = path;
                }
            }
            let run_btn = egui::Button::new(
                RichText::new("运行")
                    .strong()
                    .color(if run_enabled { Color32::WHITE } else { palette.text_weak }),
            )
            .fill(if run_enabled { palette.accent } else { palette.widget_bg });
            if ui.add_enabled(run_enabled, run_btn).clicked() {
                submit_run = true;
            }
        });
        ui.horizontal(|ui| {
            ui.label("参数");
            let w = (ui.available_width() - 80.0).clamp(160.0, 560.0);
            let resp = ui.add(
                TextEdit::singleline(&mut self.launcher_run_args)
                    .desired_width(w)
                    .hint_text("可选启动参数（回车直接运行）"),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && run_enabled {
                submit_run = true;
            }
        });
        if submit_run {
            let program = self.launcher_run_program.trim().to_string();
            let args = self.launcher_run_args.clone();
            let _ = self
                .command_tx
                .send(UiCommand::LauncherStartCustom(program, args));
        }
        ui.add_space(10.0);

        // 预设管理：新增 / 修改保存。
        ui.separator();
        ui.label(RichText::new("添加 / 修改预设（保存后列在下方）").strong());
        ui.add_space(2.0);
        let form_w = (ui.available_width() - 140.0).clamp(160.0, 480.0);
        egui::Grid::new("launcher_preset_form")
            .num_columns(2)
            .spacing([10.0, 4.0])
            .show(ui, |ui| {
                ui.label("名称");
                ui.add(
                    TextEdit::singleline(&mut self.launcher_name)
                        .desired_width(form_w.min(240.0))
                        .hint_text("留空则在选文件后自动填入"),
                );
                ui.end_row();
                ui.label("程序");
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.launcher_program)
                            .desired_width(form_w)
                            .hint_text("点击「浏览…」选择 .exe 程序"),
                    );
                    if ui.button("浏览…").clicked() {
                        if let Some(path) = pick_executable_file() {
                            if self.launcher_name.trim().is_empty() {
                                if let Some(stem) = std::path::Path::new(&path)
                                    .file_stem()
                                    .and_then(|s| s.to_str())
                                {
                                    self.launcher_name = stem.to_string();
                                }
                            }
                            if self.launcher_args.trim().is_empty() {
                                if let Some(suggested) = suggest_browser_args(&path, &listen) {
                                    self.launcher_args = suggested;
                                }
                            }
                            self.launcher_program = path;
                        }
                    }
                });
                ui.end_row();
                ui.label("参数");
                ui.add(TextEdit::singleline(&mut self.launcher_args).desired_width(form_w));
                ui.end_row();
            });
        ui.horizontal(|ui| {
            let can_save = self.daemon_online
                && !self.launcher_name.trim().is_empty()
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
            if (!self.launcher_name.trim().is_empty()
                || !self.launcher_program.trim().is_empty()
                || !self.launcher_args.trim().is_empty())
                && ui.button("清空表单").clicked()
            {
                self.launcher_name.clear();
                self.launcher_program.clear();
                self.launcher_args.clear();
            }
        });
        ui.add_space(10.0);

        // 预设列表：直接启动 / 修改 / 打开目录 / 删除。
        if let Some(launcher) = self.launcher.clone() {
            if !launcher.presets.is_empty() {
                ui.separator();
                ui.label(RichText::new(format!("已保存的程序 ({})", launcher.presets.len())).strong());
                egui::Grid::new("launcher_presets")
                    .num_columns(7)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        for preset in &launcher.presets {
                            ui.label(RichText::new(&preset.name).strong());
                            let cmdline = format!("{} {}", preset.program, preset.args);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&cmdline).color(palette.text_weak),
                                )
                                .truncate(),
                            )
                            .on_hover_text(&cmdline);
                            if ui
                                .add_enabled(self.daemon_online, egui::Button::new("启动"))
                                .clicked()
                            {
                                let _ = self
                                    .command_tx
                                    .send(UiCommand::LauncherStartPreset(preset.name.clone()));
                            }
                            let exe_name = executable_filename(&preset.program);
                            let in_process_rules = exe_name.as_ref().is_some_and(|exe| {
                                self.settings
                                    .process_rules
                                    .iter()
                                    .any(|(p, a)| p.eq_ignore_ascii_case(exe) && a == "proxy")
                            });
                            if let Some(exe) = exe_name {
                                let rule_label = if in_process_rules {
                                    "✓ 已加进程分流"
                                } else {
                                    "加进程分流"
                                };
                                if ui
                                    .add_enabled(
                                        self.daemon_online,
                                        egui::Button::new(RichText::new(rule_label).color(
                                            if in_process_rules {
                                                palette.ok
                                            } else {
                                                palette.text
                                            },
                                        )),
                                    )
                                    .on_hover_text(format!(
                                        "切换 rule process:{exe} proxy（配合 TUN 对任意 GUI/游戏生效）"
                                    ))
                                    .clicked()
                                {
                                    let mut rules = self.settings.process_rules.clone();
                                    if in_process_rules {
                                        rules.retain(|(p, _)| !p.eq_ignore_ascii_case(&exe));
                                    } else {
                                        rules.retain(|(p, _)| !p.eq_ignore_ascii_case(&exe));
                                        rules.push((exe, "proxy".to_string()));
                                    }
                                    let _ = self.command_tx.send(UiCommand::SetProcessRules(rules));
                                }
                            } else {
                                ui.label("");
                            }
                            if ui.button("修改").clicked() {
                                self.launcher_name = preset.name.clone();
                                self.launcher_program = preset.program.clone();
                                self.launcher_args = preset.args.clone();
                            }
                            if ui
                                .button("目录")
                                .on_hover_text("在资源管理器中定位该程序")
                                .clicked()
                            {
                                open_program_location(&preset.program);
                            }
                            if ui
                                .add_enabled(self.daemon_online, egui::Button::new("删除"))
                                .clicked()
                            {
                                let _ = self
                                    .command_tx
                                    .send(UiCommand::LauncherDeletePreset(preset.name.clone()));
                            }
                            ui.end_row();
                        }
                    });
            }
            // 运行中列表。
            if !launcher.running.is_empty() {
                ui.separator();
                ui.label(RichText::new(format!("运行中 ({})", launcher.running.len())).strong());
                egui::Grid::new("launcher_running")
                    .num_columns(2)
                    .spacing([10.0, 4.0])
                    .show(ui, |ui| {
                        for view in &launcher.running {
                            let desc = format!("pid={} {} {}", view.pid, view.program, view.args);
                            ui.add(egui::Label::new(RichText::new(&desc)).truncate())
                                .on_hover_text(&desc);
                            if ui
                                .add_enabled(self.daemon_online, egui::Button::new("停止"))
                                .clicked()
                            {
                                let _ = self.command_tx.send(UiCommand::LauncherStop(view.pid));
                            }
                            ui.end_row();
                        }
                    });
            }
        } else if self.daemon_online {
            ui.label(RichText::new("等待 daemon 快照…").small().color(palette.text_weak));
        } else {
            ui.label(
                RichText::new("提示：请先在左侧点击「启用代理」，再运行需要代理的程序。")
                    .small()
                    .color(palette.text_weak),
            );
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
                    false => "已停用 · 所有流量不走 BOOMRouter".to_string(),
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
            ("pac", "PAC 模式", "按 BOOMRouter.conf 里的 rule 分流规则决定直连或代理"),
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
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);
        self.lan_share_section(ui, palette);
    }

    /// 局域网共享区块：让**同网络的其它设备**用本机当代理（显式代理，非透明网关）。
    ///
    /// 开启方式：监听地址改成 `0.0.0.0:端口`（热生效，无需重启），
    /// 并放行 Windows 防火墙入站端口（需要管理员权限）。
    fn lan_share_section(&mut self, ui: &mut egui::Ui, palette: &theme::Palette) {
        ui.label(RichText::new("局域网共享").strong());
        ui.weak(
            RichText::new(
                "开启后，同一局域网里的其它设备可以把本机当成代理服务器：\
                 在设备的代理设置里填下面的地址（支持 SOCKS5 与 HTTP）。\
                 注意：代理入口没有密码，能连上本机的设备都能借用你的节点，\
                 建议只在可信的家庭/办公网络里开启。",
            )
            .small()
            .color(palette.text_weak),
        );
        ui.add_space(4.0);

        let snapshot = self.listen.clone();
        let port = snapshot.as_ref().map(|item| item.port).unwrap_or(0);
        let lan_open = snapshot.as_ref().map(|item| item.lan_open).unwrap_or(false);
        let mut switch_on = lan_open;
        let response = ui.add(
            egui::Checkbox::new(
                &mut switch_on,
                RichText::new("允许局域网设备使用本机代理").strong().color(palette.text),
            ),
        );
        if response.changed() && port > 0 {
            let address = if switch_on {
                format!("0.0.0.0:{port}")
            } else {
                format!("127.0.0.1:{port}")
            };
            let _ = self.command_tx.send(UiCommand::SetListen {
                address,
                firewall: switch_on,
            });
        }

        // 当前状态与别的设备该填的地址。
        if let Some(snapshot) = &snapshot {
            ui.weak(
                RichText::new(match (snapshot.lan_open, snapshot.firewall) {
                    (true, true) => format!(
                        "已开放 · 监听 {} · 防火墙已放行",
                        snapshot.listen
                    ),
                    (true, false) => format!(
                        "已开放 · 监听 {} · **防火墙未放行**，其它设备可能连不上",
                        snapshot.listen
                    ),
                    (false, _) => format!("未开放 · 监听 {}（仅本机可用）", snapshot.listen),
                })
                .small()
                .color(palette.text_weak),
            );
            if snapshot.lan_open && !snapshot.addresses.is_empty() {
                ui.label(
                    RichText::new("其它设备请填写：")
                        .small()
                        .color(palette.text_weak),
                );
                for address in &snapshot.addresses {
                    ui.monospace(format!("{address}:{}", snapshot.port));
                }
            }
            if snapshot.lan_open
                && !snapshot.firewall
                && ui.button("放行防火墙（需要管理员权限）").clicked()
                && port > 0
            {
                // 提权执行（弹 UAC）；daemon 侧会回读规则状态确认是否生效。
                match crate::firewall::allow_lan_port_elevated(port) {
                    Ok(()) => {
                        self.notice = Some((
                            "已请求管理员权限放行防火墙，请在弹窗里点「是」".to_string(),
                            Instant::now(),
                        ));
                    }
                    Err(error) => {
                        self.notice = Some((format!("放行防火墙失败: {error}"), Instant::now()));
                    }
                }
            }
        }
    }

    /// 节点池页：把本机节点共享给池内其他设备（经云端 BOOMRouter-relay 中转）。
    fn pool_page(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.heading("节点池");
        ui.add_space(4.0);
        ui.weak(
            RichText::new(
                "启用后本机作为节点池成员，在 WiFi 已连接时把当前节点共享给其他设备使用；\
                 数据经云端中继（BOOMRouter-relay）转发，其他设备需配置同一个节点池地址。",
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
        if let Some(hint) = pool.action_hint() {
            ui.weak(RichText::new(hint).small().color(palette.warn));
        }
        if let Some(error) = &pool.last_error {
            lines.push(format!("最近错误：{error}"));
        }
        for line in lines {
            ui.weak(RichText::new(line).small().color(palette.text_weak));
        }
        ui.add_space(8.0);

        // 连接设置表单（token 不回显，留空表示不修改）。
        ui.label(RichText::new("云端平台接入").strong());
        ui.weak(
            RichText::new("填写云端控制台地址（如 https://pool.example.com）与后台审批通过的设备专属令牌（br_ag_...）。")
                .small()
                .color(palette.text_weak),
        );
        ui.add_space(2.0);
        egui::Grid::new("pool_settings_grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("平台地址");
                ui.add_sized(
                    [360.0, 20.0],
                    TextEdit::singleline(&mut self.pool_url_input)
                        .hint_text("如 https://pool.example.com 或 http://127.0.0.1:18089"),
                );
                ui.end_row();
                ui.label("设备令牌");
                ui.add_sized(
                    [360.0, 20.0],
                    TextEdit::singleline(&mut self.pool_token_input)
                        .password(true)
                        .hint_text(if pool.enabled { "留空表示不修改" } else { "br_ag_...（控制台申请并审批后获得）" }),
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
            self.pool_token_input.clear();
            let _ = self
                .command_tx
                .send(UiCommand::PoolSetSettings(url, token, name));
        }
        ui.add_space(8.0);

        ui.label(
            RichText::new(
                "提示：云端需部署 BOOMRouter-relay（参考 Up\\relay\\BOOMRouter-relay.conf.sample）；\
                 共享仅在 WiFi 连接时进行，蜂窝网络不会注册。",
            )
            .small()
            .color(palette.text_weak),
        );
    }

    /// 贡献者连接页：从云端拉取在线贡献者并一键接入为当前代理节点。
    fn contributors_page(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.horizontal(|ui| {
            ui.heading("贡献者连接");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let Some(selected) = self.status.as_ref().and_then(|s| s.selected.as_deref()) {
                    if selected.starts_with("贡献者-") {
                        theme::chip(
                            ui,
                            palette,
                            &format!("当前使用: {selected}"),
                            palette.ok,
                            palette.ok_soft,
                        );
                    }
                }
            });
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "从云端节点池（BOOMRouter-relay）拉取当前在线的贡献者节点并一键接入；\
接入并选中后，系统代理及「程序代理」中启动的应用都会通过该贡献者访问外网。",
            )
            .small()
            .color(palette.text_weak),
        );
        ui.add_space(8.0);

        let form_w = (ui.available_width() - 120.0).clamp(180.0, 380.0);
        egui::Grid::new("contrib_conn_form")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("云端地址");
                ui.add(
                    TextEdit::singleline(&mut self.contrib_url_input)
                        .desired_width(form_w)
                        .hint_text("留空则沿用节点池 pool_url，如 https://relay.example.com"),
                );
                ui.end_row();
                ui.label("访问令牌");
                ui.add(
                    TextEdit::singleline(&mut self.contrib_token_input)
                        .desired_width(form_w)
                        .password(true)
                        .hint_text("可选：BOOMRouter-relay api_token（留空复用 pool_token）"),
                );
                ui.end_row();
            });
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            let can_fetch = self.daemon_online && !self.contributors_loading;
            let btn_text = if self.contributors_loading {
                "拉取中…"
            } else {
                "从云端拉取贡献者"
            };
            let fetch_btn = egui::Button::new(
                RichText::new(btn_text)
                    .strong()
                    .color(if can_fetch { Color32::WHITE } else { palette.text_weak }),
            )
            .fill(if can_fetch { palette.accent } else { palette.widget_bg });
            if ui.add_enabled(can_fetch, fetch_btn).clicked() {
                self.contributors_loading = true;
                let _ = self.command_tx.send(UiCommand::FetchContributors(
                    self.contrib_url_input.trim().to_string(),
                    self.contrib_token_input.trim().to_string(),
                ));
            }
            if ui.button("前往程序代理").clicked() {
                self.page = Page::Launcher;
            }
        });
        ui.add_space(8.0);
        ui.separator();

        if !self.daemon_online {
            ui.label(
                RichText::new("提示：请先在左侧点击「启用代理」，再从云端拉取贡献者节点。")
                    .small()
                    .color(palette.text_weak),
            );
            return;
        }
        if self.contributors.is_empty() {
            ui.label(
                RichText::new("暂无拉取到的在线贡献者，请点击上方「从云端拉取贡献者」。")
                    .small()
                    .color(palette.text_weak),
            );
            return;
        }

        let current_selected = self
            .status
            .as_ref()
            .and_then(|s| s.selected.as_deref())
            .unwrap_or("")
            .to_string();

        egui::ScrollArea::both()
            .max_height(ui.available_height().max(260.0))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("contributors_list")
                    .num_columns(5)
                    .striped(true)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        for c in self.contributors.clone() {
                            ui.label(RichText::new(&c.name).strong());
                            ui.label(
                                RichText::new(&c.agent_id)
                                    .small()
                                    .monospace()
                                    .color(palette.text_weak),
                            );
                            theme::chip(
                                ui,
                                palette,
                                &c.platform,
                                palette.text_weak,
                                palette.chip_bg,
                            );
                            let tunnel_label = if c.tunnel_connected {
                                format!("隧道就绪 · {} 连接", c.active_conns)
                            } else {
                                "隧道未连".to_string()
                            };
                            theme::chip(
                                ui,
                                palette,
                                &tunnel_label,
                                if c.tunnel_connected {
                                    palette.ok
                                } else {
                                    palette.text_weak
                                },
                                if c.tunnel_connected {
                                    palette.ok_soft
                                } else {
                                    palette.chip_bg
                                },
                            );

                            let expected_name = format!("贡献者-{}", c.name);
                            let is_active = current_selected == expected_name;
                            let action_label = if is_active { "使用中" } else { "接入并使用" };
                            if ui
                                .add_enabled(
                                    c.tunnel_connected && !is_active,
                                    egui::Button::new(action_label),
                                )
                                .clicked()
                            {
                                let _ = self.command_tx.send(UiCommand::ConnectContributor {
                                    agent_id: c.agent_id,
                                    name: c.name,
                                    url: self.contrib_url_input.trim().to_string(),
                                    token: self.contrib_token_input.trim().to_string(),
                                });
                            }
                            ui.end_row();
                        }
                    });
            });
    }

    /// 连接监控页：60 秒流量图 + 活跃连接 + 实时日志。
    fn monitor_page(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.heading("连接监控");
        ui.add_space(6.0);

        if !self.daemon_online {
            ui.label(
                RichText::new("核心服务未启用，点击左侧「启用代理」后可查看实时流量、连接与日志。")
                    .small()
                    .color(palette.text_weak),
            );
            return;
        }

        // 1. 实时流量曲线（最近 60 个采样点）
        egui::CollapsingHeader::new(RichText::new("实时流量趋势（最近 60 次采样）").strong())
            .default_open(true)
            .show(ui, |ui| {
                let max_rate = draw_traffic_sparkline(ui, palette, &self.traffic_samples, 90.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("● 上传").small().color(palette.accent));
                    ui.label(RichText::new("● 下载").small().color(palette.ok));
                    ui.weak(
                        RichText::new(format!("峰值刻度: {}/s", fmt_bytes(max_rate as u64)))
                            .small()
                            .color(palette.text_weak),
                    );
                });
            });
        ui.add_space(6.0);

        // 2. 活跃连接列表
        egui::CollapsingHeader::new(
            RichText::new(format!("活跃连接 ({})", self.connections.len())).strong(),
        )
        .default_open(true)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("筛选");
                ui.add(
                    TextEdit::singleline(&mut self.conn_filter)
                        .desired_width(240.0)
                        .hint_text("目标 / 进程 / 路由"),
                );
            });
            let needle = self.conn_filter.trim().to_ascii_lowercase();
            let filtered: Vec<&ConnectionSnapshot> = self
                .connections
                .iter()
                .filter(|c| {
                    needle.is_empty()
                        || c.target.to_ascii_lowercase().contains(&needle)
                        || c.route.to_ascii_lowercase().contains(&needle)
                        || c.process
                            .as_deref()
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(&needle)
                })
                .collect();
            egui::ScrollArea::both()
                .id_salt("monitor_conns")
                .max_height(180.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if filtered.is_empty() {
                        ui.weak(RichText::new("当前无匹配活跃连接").small().color(palette.text_weak));
                    } else {
                        egui::Grid::new("monitor_conns_grid")
                            .num_columns(6)
                            .striped(true)
                            .spacing([12.0, 4.0])
                            .show(ui, |ui| {
                                for header in ["#", "目标", "动作", "路由", "进程", "流量"] {
                                    ui.label(RichText::new(header).small().strong().color(palette.text_weak));
                                }
                                ui.end_row();
                                for c in filtered {
                                    ui.label(
                                        RichText::new(format!("#{}", c.id))
                                            .small()
                                            .color(palette.text_weak),
                                    );
                                    ui.add(egui::Label::new(RichText::new(&c.target)).truncate())
                                        .on_hover_text(&c.target);
                                    theme::chip(
                                        ui,
                                        palette,
                                        &c.action,
                                        palette.accent,
                                        palette.chip_bg,
                                    );
                                    ui.label(RichText::new(&c.route).small());
                                    ui.label(
                                        RichText::new(c.process.as_deref().unwrap_or("-"))
                                            .small()
                                            .color(palette.text_weak),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "↑{} ↓{}",
                                            fmt_bytes(c.up),
                                            fmt_bytes(c.down)
                                        ))
                                        .small()
                                        .monospace(),
                                    );
                                    ui.end_row();
                                }
                            });
                    }
                });
        });
        ui.add_space(6.0);

        // 3. 实时日志查看
        egui::CollapsingHeader::new(RichText::new(format!("实时日志 ({})", self.logs.len())).strong())
            .default_open(true)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    for lvl in ["ALL", "ERROR", "WARN", "INFO", "DEBUG"] {
                        let active = self.log_level == lvl;
                        if ui.selectable_label(active, lvl).clicked() {
                            self.log_level = lvl.to_string();
                        }
                    }
                    ui.add(
                        TextEdit::singleline(&mut self.log_filter)
                            .desired_width(200.0)
                            .hint_text("搜索日志…"),
                    );
                    if ui.small_button("清空").on_hover_text("清空当前面板日志显示").clicked() {
                        self.logs.clear();
                    }
                });
                let needle = self.log_filter.trim().to_ascii_lowercase();
                egui::ScrollArea::vertical()
                    .id_salt("monitor_logs")
                    .max_height(220.0)
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for rec in self.logs.iter().filter(|r| {
                            (self.log_level == "ALL" || r.level == self.log_level)
                                && (needle.is_empty()
                                    || r.message.to_ascii_lowercase().contains(&needle)
                                    || r.target.to_ascii_lowercase().contains(&needle))
                        }) {
                            let color = match rec.level.as_str() {
                                "ERROR" => palette.bad,
                                "WARN" => palette.warn,
                                "DEBUG" | "TRACE" => palette.text_weak,
                                _ => palette.text,
                            };
                            ui.label(
                                RichText::new(format!(
                                    "{} [{}] {}: {}",
                                    rec.time_local, rec.level, rec.target, rec.message
                                ))
                                .small()
                                .monospace()
                                .color(color),
                            );
                        }
                    });
            });
    }

    /// 例外规则页：不走代理的目标列表（独立设置页）。
    fn bypass_page(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.heading("例外规则");
        ui.weak(
            RichText::new(
                "命中的目标始终直连、不经过代理（三种代理模式都生效）。\
                 域名如 example.com（含子域名），IP 如 45.197.12.253（单机），\
                 网段如 ip:192.168.0.0/16。",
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
                    .hint_text("example.com / 45.197.12.253 / ip:10.0.0.0/8"),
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

        // ── TUN 绕过网段 ─────────────────────────────────────────────
        ui.add_space(12.0);
        ui.separator();
        ui.add_space(4.0);
        ui.heading("TUN 绕过网段");
        ui.weak(
            RichText::new(
                "仅在启用 TUN 透明代理时生效：命中的网段用路由直连物理网卡，流量根本不进 TUN 设备。\
                 多个网段用英文逗号分隔，例如 192.168.10.0/24, 10.0.0.0/8。",
            )
            .color(palette.text_weak),
        );
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let response = ui.add(
                TextEdit::singleline(&mut self.tun_bypass_input)
                    .desired_width(360.0)
                    .hint_text("192.168.10.0/24, 10.0.0.0/8"),
            );
            if response.changed() {
                self.tun_bypass_dirty = true;
            }
            let save = egui::Button::new(
                RichText::new("保存绕过网段")
                    .strong()
                    .color(if self.tun_bypass_dirty {
                        palette.accent
                    } else {
                        palette.text_weak
                    }),
            )
            .fill(palette.widget_bg)
            .rounding(egui::Rounding::same(6.0))
            .sense(if self.tun_bypass_dirty {
                egui::Sense::click()
            } else {
                egui::Sense::hover()
            });
            if ui.add(save).clicked() && self.tun_bypass_dirty {
                self.tun_bypass_dirty = false;
                let value = self.tun_bypass_input.trim().to_string();
                let _ = self.command_tx.send(UiCommand::SetConfigField(
                    "tun_bypass".to_string(),
                    value,
                ));
            }
        });
    }

    /// 过滤输入框（节点页）。
    fn filter_box(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.horizontal(|ui| {
            let (total, online, shown) = self
                .nodes
                .as_ref()
                .map(|snapshot| {
                    let total = snapshot.nodes.len();
                    let online = snapshot.nodes.iter().filter(|n| n.ok).count();
                    let shown = snapshot
                        .nodes
                        .iter()
                        .filter(|n| matches_filter(n, &self.filter))
                        .count();
                    (total, online, shown)
                })
                .unwrap_or((0, 0, 0));
            ui.label(RichText::new("节点").strong());
            ui.weak(RichText::new(format!("{total} 个（在线 {online}）")).color(palette.text_weak));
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
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.weak(
                    RichText::new(format!("显示 {shown}/{total}"))
                        .small()
                        .color(palette.text_weak),
                );
            });
        });
    }

    /// 节点页的「添加节点」区块：单条粘贴 / 批量粘贴 / 从文件导入。
    ///
    /// 手动添加的节点在配置文件里记为 `manual_node`，**订阅刷新不会把它们冲掉**。
    fn add_node_section(&mut self, ui: &mut egui::Ui, palette: &theme::Palette) {
        let no_nodes = self
            .nodes
            .as_ref()
            .is_none_or(|snapshot| snapshot.nodes.is_empty());
        egui::CollapsingHeader::new(RichText::new("添加节点（单条 / 批量 / 文件）").strong())
            .id_salt("nodes_add_section")
            .default_open(no_nodes)
            .show(ui, |ui| {
                ui.weak(
                    RichText::new(
                        "除在线订阅外，也可以手动添加、粘贴或从本地文件导入。支持 vless / vmess / trojan / ss / hysteria2 / tuic / anytls 等链接，也支持整段 base64 订阅内容与 Clash YAML。手动添加的节点不会被订阅刷新覆盖。",
                    )
                    .small()
                    .color(palette.text_weak),
                );
                ui.add_space(4.0);

                // 单条链接。
                ui.horizontal(|ui| {
                    ui.label(RichText::new("链接").color(palette.text_weak));
                    ui.add(
                        TextEdit::singleline(&mut self.node_uri_input)
                            .desired_width(420.0)
                            .hint_text("vless://… / trojan://… / ss://…"),
                    );
                    let add = egui::Button::new(RichText::new("添加").strong().color(palette.text));
                    if ui.add(add).clicked() {
                        let uri = self.node_uri_input.trim().to_string();
                        if !uri.is_empty() {
                            let _ = self.command_tx.send(UiCommand::AddNode(uri));
                            self.node_uri_input.clear();
                        }
                    }
                });
                ui.add_space(4.0);

                // 批量粘贴 / 从文件导入。
                ui.horizontal(|ui| {
                    ui.label(RichText::new("批量").color(palette.text_weak));
                    ui.add(
                        TextEdit::multiline(&mut self.node_import_input)
                            .desired_width(420.0)
                            .desired_rows(4)
                            .hint_text("每行一条链接；也可直接粘贴 base64 订阅内容或 Clash YAML"),
                    );
                    ui.vertical(|ui| {
                        if ui.button("导入粘贴内容").clicked() {
                            let body = self.node_import_input.trim().to_string();
                            if !body.is_empty() {
                                let _ = self.command_tx.send(UiCommand::ImportNodes(body));
                                self.node_import_input.clear();
                            }
                        }
                        if ui.button("从文件导入…").clicked() {
                            if let Some(path) = crate::file_picker::pick_open_file("选择节点文件") {
                                match std::fs::read_to_string(&path) {
                                    Ok(body) => {
                                        let _ = self.command_tx.send(UiCommand::ImportNodes(body));
                                    }
                                    Err(error) => {
                                        self.notice = Some((format!("读取文件失败: {error}"), Instant::now()));
                                    }
                                }
                            }
                        }
                    });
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
                        .sense(Sense::click()),
                )
                .on_hover_text(format!(
                    "{}:{}  flow: {}{}",
                    node.server,
                    node.port,
                    node.flow.as_deref().unwrap_or("-"),
                    if is_current { "" } else { "\n点击切换到该节点" }
                ));
            if response.hovered() {
                ui.ctx().set_cursor_icon(if is_current {
                    egui::CursorIcon::Default
                } else {
                    egui::CursorIcon::PointingHand
                });
            }
            if response.clicked() && !is_current {
                let _ = self.command_tx.send(UiCommand::Select(node.name.clone()));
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
                let remove = egui::Button::new(
                    RichText::new("删除").small().color(palette.bad),
                )
                .fill(theme::soft_bg(palette, palette.bad));
                if ui.add(remove).on_hover_text("删除该节点（手动节点会彻底移除）").clicked() {
                    let _ = self.command_tx.send(UiCommand::RemoveNode(node.name.clone()));
                }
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

    /// 行尾 AI 服务评估芯片（未评估的节点不显示）。
    fn row_gemini(&self, ui: &mut egui::Ui, node_name: &str) {
        let palette = theme::palette(self.theme_mode);
        // 优先展示地区判定结果（国家码 + 五项服务状态），
        // 无结果时回退到连通性评估。
        if let Some(info) = self
            .region
            .as_ref()
            .and_then(|region| region.node_result(node_name))
        {
            let code = info.region.clone().unwrap_or_else(|| "?".to_string());
            let mark = |ok: bool| if ok { "✓" } else { "✗" };
            let results = [
                info.gemini,
                info.antigravity,
                info.chatgpt,
                info.claude,
                info.grok,
            ];
            let (fg, bg) = if results.iter().all(|ok| *ok) {
                (palette.ok, palette.ok_soft)
            } else if results.iter().all(|ok| !*ok) {
                (palette.bad, palette.bad_soft)
            } else {
                // 结论不一致：中性色，鼠标悬停看明细。
                (palette.text_weak, palette.chip_bg)
            };
            let text = format!(
                "R {code} G{} A{} GPT{} C{} X{}",
                mark(info.gemini),
                mark(info.antigravity),
                mark(info.chatgpt),
                mark(info.claude),
                mark(info.grok)
            );
            let mut hint = format!(
                "IPv4 出口：Gemini {}，Antigravity {}，ChatGPT {}，Claude {}，Grok {}（{}）",
                mark(info.gemini),
                mark(info.antigravity),
                mark(info.chatgpt),
                mark(info.claude),
                mark(info.grok),
                info.detail
            );
            // IPv6 出口结论（存在且与 IPv4 不同时在芯片上也标出来）。
            let mut text = text;
            match &info.v6 {
                Some(v6) => {
                    let v6code = v6.region.clone().unwrap_or_else(|| "?".to_string());
                    hint.push_str(&format!(
                        "\nIPv6 出口 {v6code}：Gemini {}，Antigravity {}，ChatGPT {}，Claude {}，Grok {}（{}）",
                        mark(v6.gemini),
                        mark(v6.antigravity),
                        mark(v6.chatgpt),
                        mark(v6.claude),
                        mark(v6.grok),
                        v6.detail
                    ));
                    if info.family_diff {
                        text.push_str(&format!(
                            " | v6 {v6code} G{} A{} GPT{} C{} X{}",
                            mark(v6.gemini),
                            mark(v6.antigravity),
                            mark(v6.chatgpt),
                            mark(v6.claude),
                            mark(v6.grok)
                        ));
                    }
                }
                None => hint.push_str("\n无 IPv6 出口"),
            }
            theme::chip(ui, palette, &text, fg, bg).on_hover_text(hint);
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

    /// 顶部状态与快捷操作栏：左侧展示品牌、连接状态与当前节点；右侧固定赞赏、帮助与关于入口。
    fn top_menu_bar(&mut self, ui: &mut egui::Ui, palette: &Palette) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("BOOMRouter").strong().size(15.0));
            ui.add_space(4.0);
            if !self.daemon_online {
                theme::chip(ui, palette, "○ 未连接", palette.bad, palette.bad_soft);
            } else if let Some(proxy) = &self.sysproxy {
                if static_mode(&proxy.mode) != "off" {
                    let label = format!("● {}", proxy_mode_label(&proxy.mode));
                    theme::chip(ui, palette, &label, palette.ok, palette.ok_soft);
                } else {
                    theme::chip(ui, palette, "● 直连", palette.text_weak, palette.chip_bg);
                }
            }
            if let Some(status) = &self.status {
                if let Some(node) = status.effective.as_deref().or(status.selected.as_deref()) {
                    ui.label(RichText::new(node).small().color(palette.accent));
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let theme_icon = match self.theme_mode {
                    ThemeMode::Dark => "☀ 浅色",
                    ThemeMode::Light => "🌙 深色",
                };
                let theme_btn = egui::Button::new(RichText::new(theme_icon).small().color(palette.text))
                    .fill(palette.widget_bg)
                    .stroke(egui::Stroke::new(1.0_f32, palette.border))
                    .rounding(egui::Rounding::same(6.0));
                if ui
                    .add(theme_btn)
                    .on_hover_text(self.theme_mode.toggle_label())
                    .clicked()
                {
                    self.toggle_theme(ui.ctx());
                }

                let about_active = self.page == Page::About;
                let about_btn = egui::Button::new(
                    RichText::new("关于")
                        .strong()
                        .color(if about_active {
                            Color32::WHITE
                        } else {
                            palette.text
                        }),
                )
                .fill(if about_active {
                    palette.accent
                } else {
                    palette.widget_bg
                })
                .stroke(egui::Stroke::new(1.0_f32, palette.border))
                .rounding(egui::Rounding::same(6.0));
                if ui
                    .add(about_btn)
                    .on_hover_text("查看仓库、作者与微信捐助")
                    .clicked()
                {
                    self.page = Page::About;
                }

                let help_active = self.page == Page::Help;
                let help_btn = egui::Button::new(
                    RichText::new("? 使用帮助")
                        .strong()
                        .color(if help_active {
                            Color32::WHITE
                        } else {
                            palette.accent
                        }),
                )
                .fill(if help_active {
                    palette.accent
                } else {
                    palette.accent_soft
                })
                .rounding(egui::Rounding::same(6.0));
                if ui.add(help_btn).on_hover_text("查看连接原理图解、导入教程与协议示例").clicked() {
                    self.page = Page::Help;
                }

                let wechat_green = Color32::from_rgb(7, 193, 96);
                let donate_pill = egui::Button::new(
                    RichText::new("微信赞赏")
                        .small()
                        .strong()
                        .color(wechat_green),
                )
                .fill(palette.widget_bg)
                .stroke(egui::Stroke::new(1.0_f32, wechat_green))
                .rounding(egui::Rounding::same(6.0));
                if ui.add(donate_pill).on_hover_text("小额微信赞赏支持作者").clicked() {
                    self.show_donate_modal = true;
                }
            });
        });
    }

    /// 使用帮助页：连接与分流原理图解、导入/粘贴教程与全协议示例。
    fn help_page(&mut self, ui: &mut egui::Ui) {
        let palette = theme::palette(self.theme_mode);
        ui.horizontal(|ui| {
            ui.heading("使用帮助与协议图解");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("前往节点管理 →").clicked() {
                    self.page = Page::Nodes;
                }
            });
        });
        ui.weak(
            RichText::new("集中展示连接原理、导入粘贴方法、系统代理/TUN 区别与最新协议链接示例。")
                .color(palette.text_weak),
        );
        ui.add_space(8.0);

        // 1. 连接与分流流程图
        ui.label(RichText::new("1. 连接与分流原理图解").strong().size(15.0));
        ui.add_space(4.0);
        draw_architecture_diagram(ui, palette);
        ui.add_space(6.0);

        egui::Frame::none()
            .fill(palette.row_a)
            .rounding(egui::Rounding::same(8.0))
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                ui.label(RichText::new("快速上手（3 步）").strong().color(palette.accent));
                ui.label("① 在「节点管理」展开「添加节点」粘贴链接/YAML，或添加在线订阅并更新。");
                ui.label("② 点击「全部测速」确认节点可用（可点「速度排序」或开启「自动」策略）。");
                ui.label("③ 在左侧点击「启用代理」（推荐「非国内」模式）；游戏/终端等全局流量可勾选「启用 TUN 透明代理」。");
            });
        ui.add_space(10.0);

        // 2. 怎么导入、怎么粘贴
        ui.label(RichText::new("2. 怎么导入、怎么粘贴节点").strong().size(15.0));
        ui.add_space(4.0);
        draw_import_diagram(ui, palette);
        ui.add_space(6.0);

        egui::Frame::none()
            .fill(palette.row_a)
            .rounding(egui::Rounding::same(8.0))
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                ui.label(RichText::new("支持的粘贴与导入方式").strong().color(palette.accent));
                ui.label("• 单条粘贴：直接粘贴 vless:// / hy2:// / naive+https:// / wireguard:// / trojan:// / ss:// / vmess:// / tuic:// 链接。");
                ui.label("• 批量混排：一次粘贴多行链接、整段 Base64 订阅内容或 Clash / Clash Meta YAML（含 proxies: 段），坏行自动跳过。");
                ui.label("• 文件导入：点击「从文件导入…」选择本地 .txt / .yaml 配置文件；手动添加的节点记为 manual_node，订阅刷新不会覆盖。");
            });
        ui.add_space(10.0);

        // 3. 常用协议链接示例（可一键复制）
        ui.label(RichText::new("3. 全协议链接示例（点击可复制）").strong().size(15.0));
        ui.add_space(4.0);
        let examples = [
            (
                "VLESS (REALITY + Vision)",
                "vless://uuid@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=公钥&sid=shortId&type=tcp#VLESS-REALITY",
            ),
            (
                "Hysteria2 (Salamander 混淆 + mport 端口跳跃)",
                "hy2://你的密码@example.com:443?obfs=salamander&obfs-password=混淆密码&mport=20000-30000&sni=example.com#Hy2-Salamander",
            ),
            (
                "NaïveProxy (HTTP/2 CONNECT over TLS)",
                "naive+https://用户名:密码@example.com:443?sni=example.com&fp=chrome#Naive节点",
            ),
            (
                "WireGuard / AmneziaWG (抗 DPI 混淆参数)",
                "wireguard://私钥Base64@example.com:51820?public_key=公钥Base64&address=10.0.0.2/32&jc=4&jmin=50&jmax=1000&s1=64&s2=32&h1=1001&h2=1002&h3=1003&h4=1004#AmneziaWG",
            ),
            (
                "Clash YAML 批量导入片段",
                "proxies:\n- { name: Naive节点, type: naive, server: example.com, port: 443, username: user, password: pass }\n- { name: Hy2节点, type: hysteria2, server: example.com, port: 443, password: secret, obfs: salamander, obfs-password: obfs }",
            ),
        ];
        for (title, sample) in examples {
            if let Some(copied) = help_example_card(ui, palette, title, sample) {
                ui.ctx().copy_text(copied);
                self.notice = Some((format!("已复制示例：{title}"), Instant::now()));
            }
            ui.add_space(4.0);
        }
        ui.add_space(6.0);

        // 4. 进阶功能速查
        ui.label(RichText::new("4. 进阶功能说明").strong().size(15.0));
        ui.add_space(4.0);
        egui::Frame::none()
            .fill(palette.row_a)
            .rounding(egui::Rounding::same(8.0))
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                ui.label("• 局域网共享：在「系统代理 → 局域网共享」开启后，同 Wi-Fi 的手机或其它设备将代理设为「本机局域网 IP:10808」即可共享使用。");
                ui.label("• 按应用分流：在「程序代理」页面可指定程序启动或配置 process:chrome.exe direct 等规则（Windows TCP/UDP 均生效）。");
                ui.label("• 地区可用性评估：点击节点页顶部的 Gemini / AG / ChatGPT / Claude / Grok 芯片，内核会并发探测真实出口地区，防止仅测 TCP 延迟导致的地区拦截。");
            });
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
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.hyperlink_to(
                    RichText::new("★ 请帮我们去 GitHub Star 下项目")
                        .small()
                        .color(palette.accent),
                    PROJECT_REPO,
                );
            });
        });
    }
}

impl eframe::App for DesktopApp {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        // 开机自启（--hidden）：只留托盘图标。
        // eframe 会在**首帧渲染后**强制显示窗口（避免启动白闪），所以要等到第二帧再藏。
        if self.start_hidden {
            self.hidden_frames += 1;
            match self.hidden_frames {
                1 => ctx.request_repaint(), // 立刻跑第二帧，别让窗口露出来
                2 => {
                    // eframe 会在**首帧渲染后**强制 set_visible(true)（避免启动白闪），
                    // 首帧里藏会被它顶回来；所以延后一点再藏（此时它已经显示过了）。
                    std::thread::spawn(|| {
                        std::thread::sleep(std::time::Duration::from_millis(400));
                        let found = crate::tray::hide_main_window();
                        eprintln!("[desktop] hide main window: found={found}");
                    });
                }
                _ => {}
            }
        }
        crate::tray::register_ctx(ctx);
        self.drain_events(ctx);
        self.handle_tray(ctx);
        self.intercept_close(ctx);

        let palette = theme::palette(self.theme_mode);

        // 顶部快捷菜单栏（含「使用帮助」入口）。
        egui::TopBottomPanel::top("top_menu")
            .frame(
                egui::Frame::none()
                    .fill(palette.sidebar_bg)
                    .inner_margin(egui::Margin::symmetric(14.0f32, 6.0f32)),
            )
            .show(ctx, |ui| {
                self.top_menu_bar(ui, palette);
            });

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
            // 操作提示条（有通知时才占位，按语义区分成功/警告/错误）。
            let mut dismiss_notice = false;
            if let Some((text, _)) = &self.notice {
                let (fg, bg) = if text.contains("失败")
                    || text.contains("错误")
                    || text.contains("异常")
                    || text.contains("超时")
                {
                    (palette.bad, palette.bad_soft)
                } else if text.contains("警告") || text.contains("风险") || text.contains("需") {
                    (palette.warn, palette.warn_soft)
                } else {
                    (palette.ok, palette.ok_soft)
                };
                egui::Frame::none()
                    .fill(bg)
                    .rounding(egui::Rounding::same(6.0))
                    .inner_margin(egui::Margin::symmetric(8.0f32, 4.0f32))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(text.as_str()).color(fg));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button(RichText::new("×").color(fg)).clicked() {
                                    dismiss_notice = true;
                                }
                            });
                        });
                    });
                ui.add_space(4.0);
            }
            if dismiss_notice {
                self.notice = None;
            }
            match self.page {
                Page::Nodes => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.nodes_topbar(ui);
                            ui.add_space(4.0);
                            self.add_node_section(ui, palette);
                            ui.add_space(8.0);
                            let subscriptions = self.subscriptions.clone();
                            self.config_view.subscriptions_block(
                                ui,
                                &self.command_tx,
                                palette,
                                &subscriptions,
                            );
                            ui.add_space(6.0);
                            self.filter_box(ui);
                            ui.add_space(4.0);
                            self.node_table(ui);
                            ui.add_space(10.0);
                            ui.separator();
                            let nodes = self
                                .nodes
                                .as_ref()
                                .map(|snapshot| snapshot.nodes.clone())
                                .unwrap_or_default();
                            self.config_view.details_view(ui, palette, &nodes);
                        });
                }
                Page::Proxy => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.proxy_page(ui);
                            ui.add_space(12.0);
                            ui.separator();
                            self.bypass_page(ui);
                        });
                }
                Page::Launcher => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.launcher_page(ui);
                            ui.add_space(10.0);
                            self.settings
                                .process_rules_section(ui, &self.command_tx, palette);
                        });
                }
                Page::Pool => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.contributors_page(ui);
                            ui.add_space(12.0);
                            ui.separator();
                            self.pool_page(ui);
                        });
                }
                Page::Monitor => self.monitor_page(ui),
                Page::Settings => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.settings.view(
                                ui,
                                &self.command_tx,
                                palette,
                                self.daemon_online,
                                self.autostart_enabled,
                            );
                        });
                }
                Page::Help => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.help_page(ui);
                        });
                }
                Page::About => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.about_page(ui, ctx);
                        });
                }
            }
        });
        if self.show_donate_modal {
            self.donate_modal(ctx);
        }
    }
}

impl DesktopApp {
    /// 关于页面：展示项目仓库、作者信息与赞助收款码。
    ///
    /// 收款码**直接内嵌在页面上**（和 Web 面板 / 手机端一致），不需要点开弹窗才能扫码。
    fn about_page(&mut self, ui: &mut egui::Ui, ctx: &Context) {
        let palette = theme::palette(self.theme_mode);
        // 收款码纹理懒加载一次：进程内解密，磁盘上没有明文图片。
        self.ensure_donate_qr_texture(ctx);
        let donate_texture = self.donate_qr_texture.clone();
        ui.heading("关于 BOOMRouter");
        ui.weak(
            RichText::new("轻量级全自研 Rust 代理客户端（Windows 桌面 / Linux 路由器 / Android）。")
                .color(palette.text_weak),
        );
        ui.add_space(10.0);

        theme::card(ui, palette, |ui| {
            egui::Grid::new("about_info_grid")
                .num_columns(2)
                .spacing([16.0, 8.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("项目名称").color(palette.text_weak));
                    ui.label(RichText::new("BOOMRouter").strong());
                    ui.end_row();

                    ui.label(RichText::new("当前版本").color(palette.text_weak));
                    ui.label(format!("v{}", env!("CARGO_PKG_VERSION")));
                    ui.end_row();

                    ui.label(RichText::new("作者").color(palette.text_weak));
                    ui.label(format!("{PROJECT_AUTHOR} ({PROJECT_EMAIL})"));
                    ui.end_row();

                    ui.label(RichText::new("项目仓库").color(palette.text_weak));
                    ui.horizontal(|ui| {
                        ui.hyperlink_to(PROJECT_REPO, PROJECT_REPO);
                        if ui.small_button("复制地址").clicked() {
                            ui.ctx().copy_text(PROJECT_REPO.to_string());
                            self.notice = Some((
                                "已复制项目仓库地址".to_string(),
                                Instant::now(),
                            ));
                        }
                    });
                    ui.end_row();
                });
        });

        ui.add_space(12.0);
        theme::card(ui, palette, |ui| {
            ui.label(RichText::new("支持与赞赏").strong().size(15.0));
            ui.add_space(4.0);
            ui.label("如果 BOOMRouter 对你有帮助，欢迎到 GitHub 点亮 Star 或通过微信小额赞赏支持作者持续维护。");
            ui.add_space(6.0);
            ui.hyperlink_to(
                RichText::new(format!("★ 请帮我们去 GitHub Star 下项目 ({PROJECT_REPO})"))
                    .strong()
                    .color(palette.accent),
                PROJECT_REPO,
            );
            ui.add_space(10.0);
            // 收款码直接铺在页面上（与 Web 面板 / 手机原生界面一致）：不用点开弹窗。
            let wechat_green = Color32::from_rgb(7, 193, 96);
            match donate_texture {
                Some(texture) => {
                    ui.horizontal_top(|ui| {
                        let tex_size = texture.size_vec2();
                        let width = 220.0_f32;
                        let height = if tex_size.x > 0.0 {
                            width * (tex_size.y / tex_size.x)
                        } else {
                            width
                        };
                        ui.image((texture.id(), egui::vec2(width, height)));
                        ui.add_space(10.0);
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("微信赞赏 · 小额收款")
                                    .strong()
                                    .size(15.0)
                                    .color(wechat_green),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new("感谢支持开源维护，金额随意，心意最重要。")
                                    .small()
                                    .color(palette.text_weak),
                            );
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new("微信扫一扫左侧收款码")
                                    .small()
                                    .color(palette.text_weak),
                            );
                        });
                    });
                }
                None => {
                    ui.label(
                        RichText::new("微信收款码加载失败（内置资源损坏）")
                            .small()
                            .color(palette.text_weak),
                    );
                }
            }
        });
    }

    /// 加载侧栏品牌 Logo 纹理（内嵌应用图标，64px 帧，懒加载一次）。
    fn ensure_logo_texture(&mut self, ctx: &Context) {
        if self.logo_texture.is_some() {
            return;
        }
        let Ok((width, height, rgba)) = icon::rgba_nearest(64) else {
            return;
        };
        let image = egui::ColorImage::from_rgba_unmultiplied(
            [width as usize, height as usize],
            &rgba,
        );
        self.logo_texture = Some(ctx.load_texture(
            "boomrouter-logo",
            image,
            egui::TextureOptions::LINEAR,
        ));
    }

    /// 加载微信收款码纹理。
    ///
    /// 收款码只以**密文**形式内嵌在二进制里（`br_core::donate`），运行时在进程内解密：
    /// * 不再读取程序同目录的 `wechat-pay.png`——那会让别人替换收款码；
    /// * 磁盘上不存在明文图片，也不会被随手拷走。
    fn ensure_donate_qr_texture(&mut self, ctx: &Context) {
        if self.donate_qr_checked {
            return;
        }
        self.donate_qr_checked = true;
        let Ok(bytes) = br_core::donate::qr_png() else {
            // 解密失败（资源被篡改或损坏）：不显示任何图片，避免展示错误内容。
            return;
        };
        if let Ok(img) = image::load_from_memory(bytes) {
            let rgba = img.to_rgba8();
            let size = [rgba.width() as usize, rgba.height() as usize];
            let color_image = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
            self.donate_qr_texture = Some(ctx.load_texture(
                "wechat-pay-qr",
                color_image,
                egui::TextureOptions::LINEAR,
            ));
        }
    }

    /// 微信小额捐助弹出框。
    fn donate_modal(&mut self, ctx: &Context) {
        self.ensure_donate_qr_texture(ctx);
        let palette = theme::palette(self.theme_mode);
        let wechat_green = Color32::from_rgb(7, 193, 96);
        let mut open = self.show_donate_modal;
        egui::Window::new("微信赞赏 · 支持作者")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.set_min_width(280.0);
                ui.vertical_centered(|ui| {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("微信支付 · 小额收款")
                            .strong()
                            .size(15.0)
                            .color(wechat_green),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("感谢支持开源维护，金额随意，心意最重要。")
                            .small()
                            .color(palette.text_weak),
                    );
                    ui.add_space(8.0);

                    if let Some(texture) = &self.donate_qr_texture {
                        let tex_size = texture.size_vec2();
                        let width = 230.0_f32;
                        let height = if tex_size.x > 0.0 {
                            width * (tex_size.y / tex_size.x)
                        } else {
                            width
                        };
                        ui.image((texture.id(), egui::vec2(width, height)));
                    } else {
                        let (rect, _) = ui.allocate_exact_size(
                            egui::vec2(210.0, 210.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().rect(
                            rect,
                            egui::Rounding::same(10.0),
                            palette.row_a,
                            egui::Stroke::new(1.5_f32, wechat_green),
                        );
                        ui.painter().text(
                            rect.center(),
                            egui::Align2::CENTER_CENTER,
                            "微信收款码加载失败",
                            egui::TextStyle::Body.resolve(ui.style()),
                            palette.text_weak,
                        );
                    }

                    ui.add_space(10.0);
                    ui.label(
                        RichText::new(format!("作者：{PROJECT_AUTHOR} ({PROJECT_EMAIL})"))
                            .small()
                            .color(palette.text_weak),
                    );
                    ui.hyperlink_to(RichText::new("GitHub 仓库").small(), PROJECT_REPO);
                    ui.add_space(8.0);
                    if ui.button("关闭").clicked() {
                        self.show_donate_modal = false;
                    }
                });
            });
        if !open {
            self.show_donate_modal = false;
        }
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

/// 弹出原生文件选择框挑选可执行程序。
#[cfg(windows)]
fn pick_executable_file() -> Option<String> {
    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: usize,
        h_instance: usize,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_custom_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: usize,
        lp_template_name: *const u16,
        pv_reserved: *mut core::ffi::c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    #[link(name = "comdlg32")]
    unsafe extern "system" {
        fn GetOpenFileNameW(ofn: *mut OpenFileNameW) -> i32;
    }

    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;

    let mut buffer = vec![0u16; 4096];
    let filter: Vec<u16> = "可执行程序 (*.exe;*.bat;*.cmd)\0*.exe;*.bat;*.cmd\0所有文件 (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "选择要代理启动的程序\0".encode_utf16().collect();

    let mut ofn = OpenFileNameW {
        l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
        hwnd_owner: 0,
        h_instance: 0,
        lpstr_filter: filter.as_ptr(),
        lpstr_custom_filter: std::ptr::null_mut(),
        n_max_custom_filter: 0,
        n_filter_index: 1,
        lpstr_file: buffer.as_mut_ptr(),
        n_max_file: buffer.len() as u32,
        lpstr_file_title: std::ptr::null_mut(),
        n_max_file_title: 0,
        lpstr_initial_dir: std::ptr::null(),
        lpstr_title: title.as_ptr(),
        flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        n_file_offset: 0,
        n_file_extension: 0,
        lpstr_def_ext: std::ptr::null(),
        l_cust_data: 0,
        lpfn_hook: 0,
        lp_template_name: std::ptr::null(),
        pv_reserved: std::ptr::null_mut(),
        dw_reserved: 0,
        flags_ex: 0,
    };

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    let path = String::from_utf16_lossy(&buffer[..end]).trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

#[cfg(not(windows))]
fn pick_executable_file() -> Option<String> {
    None
}

/// 在系统文件管理器中定位该程序或所在目录。
fn open_program_location(program: &str) {
    let trimmed = program.trim();
    if trimmed.is_empty() {
        return;
    }
    #[cfg(windows)]
    {
        let path = std::path::Path::new(trimmed);
        if path.exists() {
            let _ = std::process::Command::new("explorer.exe")
                .arg(format!("/select,{}", path.display()))
                .spawn();
        } else {
            let _ = std::process::Command::new("cmd")
                .args(["/C", "where", trimmed])
                .spawn();
        }
    }
    #[cfg(not(windows))]
    {
        let _ = trimmed;
    }
}

fn executable_filename(program: &str) -> Option<String> {
    let name = std::path::Path::new(program.trim())
        .file_name()
        .and_then(|s| s.to_str())?
        .trim()
        .to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    if name.ends_with(".exe") {
        Some(name)
    } else {
        Some(format!("{name}.exe"))
    }
}

fn suggest_browser_args(program: &str, listen: &str) -> Option<String> {
    let exe = executable_filename(program)?;
    if matches!(
        exe.as_str(),
        "chrome.exe" | "msedge.exe" | "brave.exe" | "vivaldi.exe" | "opera.exe"
    ) {
        Some(format!(
            "--proxy-server=http://{listen} --user-data-dir=%TEMP%\\br-browser"
        ))
    } else {
        None
    }
}

fn draw_traffic_sparkline(
    ui: &mut egui::Ui,
    palette: &Palette,
    samples: &[(u64, u64)],
    height: f32,
) -> f32 {
    let desired = egui::vec2(ui.available_width(), height);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, egui::Rounding::same(6.0), palette.chip_bg);
    painter.rect_stroke(
        rect,
        egui::Rounding::same(6.0),
        egui::Stroke::new(1.0_f32, palette.text_weak.gamma_multiply(0.3)),
    );
    let max_rate = samples
        .iter()
        .flat_map(|(u, d)| [*u, *d])
        .max()
        .unwrap_or(1024)
        .max(1024) as f32;
    let n = samples.len();
    if n >= 2 {
        let pad = 5.0;
        let w = (rect.width() - pad * 2.0).max(1.0);
        let h = (rect.height() - pad * 2.0).max(1.0);
        let mut up_pts = Vec::with_capacity(n);
        let mut down_pts = Vec::with_capacity(n);
        for (i, (up, down)) in samples.iter().enumerate() {
            let x = rect.left() + pad + w * (i as f32 / (n - 1) as f32);
            let uy = rect.bottom() - pad - h * (*up as f32 / max_rate);
            let dy = rect.bottom() - pad - h * (*down as f32 / max_rate);
            up_pts.push(egui::pos2(x, uy));
            down_pts.push(egui::pos2(x, dy));
        }
        painter.add(egui::Shape::line(
            down_pts,
            egui::Stroke::new(1.8_f32, palette.ok),
        ));
        painter.add(egui::Shape::line(
            up_pts,
            egui::Stroke::new(1.8_f32, palette.accent),
        ));
    } else {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "等待采样…",
            egui::TextStyle::Small.resolve(ui.style()),
            palette.text_weak,
        );
    }
    max_rate
}

/// 帮助页协议示例卡片，点击「复制示例」时返回示例文本。
fn help_example_card(
    ui: &mut egui::Ui,
    palette: &Palette,
    title: &str,
    sample: &str,
) -> Option<String> {
    let mut copied = None;
    egui::Frame::none()
        .fill(palette.row_a)
        .rounding(egui::Rounding::same(8.0))
        .inner_margin(egui::Margin::same(10.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("复制示例").clicked() {
                        copied = Some(sample.to_string());
                    }
                });
            });
            ui.add(
                egui::Label::new(
                    RichText::new(sample)
                        .small()
                        .monospace()
                        .color(palette.text_weak),
                )
                .wrap(),
            );
        });
    copied
}

/// 绘制「连接与分流原理」矢量示意图。
fn draw_architecture_diagram(ui: &mut egui::Ui, palette: &Palette) {
    let width = ui.available_width().max(520.0);
    let height = 128.0_f32;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, egui::Rounding::same(8.0), palette.row_a);

    let pad = 12.0_f32;
    let gap = 18.0_f32;
    let box_w = ((width - pad * 2.0 - gap * 3.0) / 4.0).max(95.0);
    let box_h = 74.0_f32;
    let cy = rect.center().y;

    let draw_box = |x: f32, y: f32, w: f32, h: f32, title: &str, sub: &str, fg: Color32, bg: Color32| {
        let r = egui::Rect::from_min_size(egui::pos2(x, y), egui::vec2(w, h));
        painter.rect(r, egui::Rounding::same(8.0), bg, egui::Stroke::new(1.2_f32, fg));
        painter.text(
            egui::pos2(r.center().x, r.center().y - 10.0),
            egui::Align2::CENTER_CENTER,
            title,
            egui::FontId::proportional(13.0),
            palette.text,
        );
        painter.text(
            egui::pos2(r.center().x, r.center().y + 11.0),
            egui::Align2::CENTER_CENTER,
            sub,
            egui::FontId::proportional(11.0),
            palette.text_weak,
        );
    };
    let draw_arrow = |x1: f32, y1: f32, x2: f32, y2: f32, color: Color32| {
        painter.line_segment([egui::pos2(x1, y1), egui::pos2(x2, y2)], egui::Stroke::new(1.6_f32, color));
        painter.line_segment(
            [egui::pos2(x2 - 5.0, y2 - 4.0), egui::pos2(x2, y2)],
            egui::Stroke::new(1.6_f32, color),
        );
        painter.line_segment(
            [egui::pos2(x2 - 5.0, y2 + 4.0), egui::pos2(x2, y2)],
            egui::Stroke::new(1.6_f32, color),
        );
    };

    let x0 = rect.left() + pad;
    let x1 = x0 + box_w + gap;
    let x2 = x1 + box_w + gap;
    let x3 = x2 + box_w + gap;

    draw_box(
        x0,
        cy - box_h * 0.5,
        box_w,
        box_h,
        "本机 / 局域网设备",
        "浏览器 · 终端 · App",
        palette.text_weak,
        palette.widget_bg,
    );
    draw_arrow(x0 + box_w, cy, x1 - 2.0, cy, palette.text_weak);

    draw_box(
        x1,
        cy - box_h * 0.5,
        box_w,
        box_h,
        "入站接管",
        "系统代理 / TUN / 10808",
        palette.accent,
        palette.accent_soft,
    );
    draw_arrow(x1 + box_w, cy, x2 - 2.0, cy, palette.accent);

    draw_box(
        x2,
        cy - box_h * 0.5,
        box_w,
        box_h,
        "分流引擎",
        "例外 · GeoIP · 进程规则",
        palette.text_weak,
        palette.widget_bg,
    );

    let top_y = rect.top() + 12.0;
    let bot_y = rect.bottom() - 56.0;
    draw_arrow(x2 + box_w, cy - 12.0, x3 - 2.0, top_y + 22.0, palette.ok);
    draw_arrow(x2 + box_w, cy + 12.0, x3 - 2.0, bot_y + 22.0, palette.accent);

    draw_box(
        x3,
        top_y,
        box_w,
        44.0,
        "直接连接 (DIRECT)",
        "国内 · 内网 · 例外",
        palette.ok,
        palette.ok_soft,
    );
    draw_box(
        x3,
        bot_y,
        box_w,
        44.0,
        "加密节点出站",
        "VLESS / Hy2 / Naive / AWG",
        palette.accent,
        palette.accent_soft,
    );
}

/// 绘制「节点导入三步流程」矢量示意图。
fn draw_import_diagram(ui: &mut egui::Ui, palette: &Palette) {
    let width = ui.available_width().max(520.0);
    let height = 88.0_f32;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, egui::Rounding::same(8.0), palette.row_a);

    let pad = 12.0_f32;
    let gap = 22.0_f32;
    let box_w = ((width - pad * 2.0 - gap * 2.0) / 3.0).max(120.0);
    let box_h = 62.0_f32;
    let top = rect.center().y - box_h * 0.5;
    let steps = [
        ("① 复制节点内容", "单链接 · 多行 · Base64 · YAML", palette.text_weak, palette.widget_bg),
        ("② 节点管理 → 添加节点", "粘贴导入或从本地文件读取", palette.accent, palette.accent_soft),
        ("③ 测速并切换使用", "记入 manual_node，订阅不覆盖", palette.ok, palette.ok_soft),
    ];
    for (idx, (title, sub, fg, bg)) in steps.iter().enumerate() {
        let x = rect.left() + pad + idx as f32 * (box_w + gap);
        let r = egui::Rect::from_min_size(egui::pos2(x, top), egui::vec2(box_w, box_h));
        painter.rect(r, egui::Rounding::same(8.0), *bg, egui::Stroke::new(1.2_f32, *fg));
        painter.text(
            egui::pos2(r.center().x, r.center().y - 9.0),
            egui::Align2::CENTER_CENTER,
            title,
            egui::FontId::proportional(13.0),
            palette.text,
        );
        painter.text(
            egui::pos2(r.center().x, r.center().y + 10.0),
            egui::Align2::CENTER_CENTER,
            sub,
            egui::FontId::proportional(11.0),
            palette.text_weak,
        );
        if idx < 2 {
            let ax1 = x + box_w;
            let ax2 = ax1 + gap - 2.0;
            let ay = rect.center().y;
            painter.line_segment([egui::pos2(ax1, ay), egui::pos2(ax2, ay)], egui::Stroke::new(1.6_f32, palette.text_weak));
            painter.line_segment([egui::pos2(ax2 - 5.0, ay - 4.0), egui::pos2(ax2, ay)], egui::Stroke::new(1.6_f32, palette.text_weak));
            painter.line_segment([egui::pos2(ax2 - 5.0, ay + 4.0), egui::pos2(ax2, ay)], egui::Stroke::new(1.6_f32, palette.text_weak));
        }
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

    #[test]
    fn embedded_wechat_pay_qr_decodes_as_png() {
        // 收款码以密文内嵌，运行期解密后应能解出可用的 PNG。
        let bytes = br_core::donate::qr_png().expect("赞赏码应能解密");
        let img = image::load_from_memory(bytes).expect("赞赏码应能解码为图片");
        assert!(img.width() >= 200 && img.height() >= 200);
    }
}
