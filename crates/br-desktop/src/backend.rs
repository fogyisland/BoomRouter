//! UI 与 daemon 之间的后台桥接线程。
//!
//! 持有一个专用 tokio runtime，循环做两件事：
//! 1. 周期性拉取 daemon 快照（status / nodes / stats / system-proxy）推给 UI；
//! 2. 接收 UI 命令（切换节点、测速、改系统代理模式……）并异步执行。
//!
//! 每次向 UI 推送事件后调用 `ctx.request_repaint()` 唤醒界面线程立即重绘，
//! 否则 egui 空闲时会错过事件，操作反馈要等下一次鼠标移动才出现。
//!
//! daemon 不可达时以低频重试（避免每 2s 刷一屏错误），恢复后自动回到正常轮询。

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use egui::Context;

use crate::api::{
    ConfigSnapshot, ConnectionSnapshot, ContributorNode, DaemonClient, ExtraProbeSnapshot,
    LauncherSnapshot, ListenSnapshot, LogEntrySnapshot, NodeSnapshot, NodesSnapshot, PoolSnapshot,
    ProfilesSnapshot, ProxyBypassSnapshot, RegionSnapshot, StatsSnapshot, StatusSnapshot,
    SubscriptionsSnapshot, SysProxySnapshot,
};
use crate::daemon::DaemonManager;

/// 正常轮询间隔。
const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// daemon 不可达时的重试间隔。
const RETRY_INTERVAL: Duration = Duration::from_secs(6);

/// UI → 后台命令。
#[derive(Debug, Clone)]
pub enum UiCommand {
    /// 切换当前节点。
    Select(String),
    /// 全部节点测速。
    ProbeAll,
    /// 设置系统代理模式：off / global / pac / geo。
    SetProxyMode(&'static str),
    /// 对所有节点做一轮 Gemini 连通性评估（旁路探测）。
    /// 切换入站监听地址（局域网共享）：address + 是否尝试放行防火墙。
    SetListen { address: String, firewall: bool },
    /// 覆盖代理例外列表（总是直连的目标）。
    SetBypass(Vec<String>),
    /// 更新单个配置字段（key/value）。
    SetConfigField(String, String),
    /// 覆盖按进程分流的规则表（进程名 → 动作）。
    SetProcessRules(Vec<(String, String)>),
    /// 切换配置档案。
    SwitchProfile(String),
    /// 把当前配置另存为档案。
    SaveProfile(String),
    /// 新建配置档案。
    CreateProfile(String),
    /// 删除配置档案。
    DeleteProfile(String),
    /// 地区可用性探测（Gemini / Antigravity 真实 HTTP 判定）。
    ProbeRegion,
    /// 新增订阅来源。
    AddSubscription(String),
    /// 移除订阅来源。
    RemoveSubscription(String),
    /// 立即更新全部订阅。
    UpdateSubscriptions { use_proxy: bool },
    /// 更新单个订阅来源。
    UpdateSingleSubscription { url: String, use_proxy: bool },
    /// 手动添加一个节点（链接）。
    AddNode(String),
    /// 批量导入节点（链接列表 / base64 / Clash YAML 文本）。
    ImportNodes(String),
    /// 删除节点。
    RemoveNode(String),
    /// 程序代理启动器：按预设启动。
    LauncherStartPreset(String),
    /// 程序代理启动器：直接启动（程序 + 参数）。
    LauncherStartCustom(String, String),
    /// 程序代理启动器：停止被启动的进程。
    LauncherStop(u32),
    /// 程序代理启动器：保存预设（名称 / 程序 / 参数）。
    LauncherSavePreset(String, String, String),
    /// 程序代理启动器：删除预设。
    LauncherDeletePreset(String),
    /// 节点池：保存 pool_url / pool_token / pool_name（空字段不下发）。
    PoolSetSettings(String, String, String),
    /// 节点池：启用共享（UI 已展示风险提示，视为用户确认）。
    PoolEnable,
    /// 节点池：停用共享。
    PoolDisable,
    /// 拉取云端在线贡献者列表。
    FetchContributors(String, String),
    /// 接入并选中某个云端贡献者节点。
    ConnectContributor {
        agent_id: String,
        name: String,
        url: String,
        token: String,
    },
    /// 切换选路策略（auto / manual）。
    SetStrategy(String),
    /// 开关开机自启。
    SetAutostart(bool),
    /// 创建桌面快捷方式。
    CreateShortcut,
    /// 热重载配置文件。
    ReloadConfig,
    /// 清理过期历史。
    PruneHistory,
    /// 清空全部历史记录。
    ClearHistory,
    /// 拉起本地 `BOOMRouter-daemon` 核心服务。
    StartDaemon,
    /// 停止本地 `BOOMRouter-daemon` 核心服务。
    StopDaemon,
}

/// 后台 → UI 事件。
#[derive(Debug, Clone)]
pub enum UiEvent {
    DaemonState(bool),
    Status(StatusSnapshot),
    Nodes(NodesSnapshot),
    Stats(StatsSnapshot),
    SysProxy(SysProxySnapshot),
    /// 入站监听信息（局域网共享状态）。
    Listen(ListenSnapshot),
    ExtraProbe(ExtraProbeSnapshot),
    Bypass(ProxyBypassSnapshot),
    Config(ConfigSnapshot),
    Profiles(ProfilesSnapshot),
    Region(RegionSnapshot),
    Subscriptions(SubscriptionsSnapshot),
    /// 程序代理启动器快照。
    Launcher(LauncherSnapshot),
    /// 节点池快照。
    Pool(PoolSnapshot),
    /// 云端贡献者列表。
    Contributors(Vec<ContributorNode>),
    /// 活跃连接列表。
    Connections(Vec<ConnectionSnapshot>),
    /// 最近日志列表。
    Logs(Vec<LogEntrySnapshot>),
    /// 开机自启状态。
    Autostart(bool),
    /// 操作结果提示（成功或错误）。
    Notice(String),
}

/// 启动后台线程；返回命令发送端与事件接收端。
///
/// `ctx` 用于推送事件后唤醒 egui 重绘，避免界面反馈延迟。
pub fn spawn(
    client: DaemonClient,
    config_path: PathBuf,
    ctx: Context,
) -> (mpsc::Sender<UiCommand>, mpsc::Receiver<UiEvent>) {
    let (command_tx, command_rx) = mpsc::channel::<UiCommand>();
    let (event_tx, event_rx) = mpsc::channel::<UiEvent>();
    std::thread::Builder::new()
        .name("BOOMRouter-desktop-backend".to_string())
        .spawn(move || run(client, config_path, command_rx, event_tx, ctx))
        .expect("spawn backend thread");
    (command_tx, event_rx)
}

/// 推送事件给 UI 并请求立即重绘。
fn push_event(event_tx: &mpsc::Sender<UiEvent>, ctx: &Context, event: UiEvent) {
    let _ = event_tx.send(event);
    ctx.request_repaint();
}

/// 后台主循环。
fn run(
    client: DaemonClient,
    config_path: PathBuf,
    command_rx: mpsc::Receiver<UiCommand>,
    event_tx: mpsc::Sender<UiEvent>,
    ctx: Context,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            push_event(&event_tx, &ctx, UiEvent::Notice(format!("后台线程启动失败: {error}")));
            return;
        }
    };
    runtime.block_on(loop_body(client, config_path, command_rx, event_tx, ctx));
}

/// block_on 的主体：轮询 + 命令处理，直到 UI 退出。
async fn loop_body(
    mut client: DaemonClient,
    config_path: PathBuf,
    command_rx: mpsc::Receiver<UiCommand>,
    event_tx: mpsc::Sender<UiEvent>,
    ctx: Context,
) {
    let mut daemon = DaemonManager::new(config_path.clone());
    // 程序启动时自动拉起核心与网页服务（系统代理仍保持默认关闭，由用户按需开启）。
    let mut offline = !start_daemon_and_wait(&client, &mut daemon, &event_tx, &ctx).await;
    if offline {
        if let Ok(cfg) = br_core::config::Config::load(&config_path) {
            push_event(
                &event_tx,
                &ctx,
                UiEvent::Subscriptions(offline_subscriptions_snapshot(&cfg)),
            );
            push_event(
                &event_tx,
                &ctx,
                UiEvent::Nodes(offline_nodes_snapshot(&cfg)),
            );
        }
    }
    loop {
        // UI 已退出（发送端全部释放）时结束线程并回收托管的 daemon。
        if matches!(
            command_rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ) {
            if daemon.is_child_alive() {
                shutdown_daemon(&client, &mut daemon).await;
            }
            return;
        }

        // 处理 UI 命令（drain 全部积压）。
        let mut commands: Vec<UiCommand> = Vec::new();
        while let Ok(command) = command_rx.try_recv() {
            commands.push(command);
        }
        for command in commands {
            match command {
                UiCommand::StartDaemon => {
                    if let Ok(cfg) = br_core::config::Config::load(&config_path) {
                        client = DaemonClient::new(cfg.api.clone(), cfg.api_token.clone());
                        crate::tray::set_web_url(&format!("http://{}/ui", cfg.api));
                    }
                    offline = !start_daemon_and_wait(&client, &mut daemon, &event_tx, &ctx).await;
                }
                UiCommand::StopDaemon => {
                    stop_daemon_and_wait(&client, &mut daemon, &event_tx, &ctx).await;
                    offline = true;
                }
                other => handle_command(&client, &config_path, &event_tx, &ctx, other).await,
            }
        }

        // 拉一轮快照；命令处理期间收到 Disconnected 则退出。
        let now_online = poll_once(&client, &event_tx, &ctx, offline).await;
        if now_online == offline {
            push_event(&event_tx, &ctx, UiEvent::DaemonState(now_online));
        }
        offline = !now_online;
        if matches!(
            command_rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ) {
            if daemon.is_child_alive() {
                shutdown_daemon(&client, &mut daemon).await;
            }
            return;
        }

        // 等待下一条命令或轮询间隔；收到命令立即处理，超时进入下一轮轮询。
        let interval = if offline { RETRY_INTERVAL } else { POLL_INTERVAL };
        match command_rx.recv_timeout(interval) {
            Ok(UiCommand::StartDaemon) => {
                if let Ok(cfg) = br_core::config::Config::load(&config_path) {
                    client = DaemonClient::new(cfg.api.clone(), cfg.api_token.clone());
                    crate::tray::set_web_url(&format!("http://{}/ui", cfg.api));
                }
                offline = !start_daemon_and_wait(&client, &mut daemon, &event_tx, &ctx).await;
            }
            Ok(UiCommand::StopDaemon) => {
                stop_daemon_and_wait(&client, &mut daemon, &event_tx, &ctx).await;
                offline = true;
            }
            Ok(command) => handle_command(&client, &config_path, &event_tx, &ctx, command).await,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if daemon.is_child_alive() {
                    let _ = client.shutdown().await;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    daemon.kill_and_wait();
                }
                return;
            }
        }
    }
}

async fn start_daemon_and_wait(
    client: &DaemonClient,
    daemon: &mut DaemonManager,
    event_tx: &mpsc::Sender<UiEvent>,
    ctx: &Context,
) -> bool {
    if let Ok(Ok(status)) =
        tokio::time::timeout(Duration::from_millis(500), client.status()).await
    {
        push_event(event_tx, ctx, UiEvent::Status(status));
        push_event(event_tx, ctx, UiEvent::DaemonState(true));
        push_event(event_tx, ctx, UiEvent::Notice("核心服务已运行".to_string()));
        return true;
    }
    if let Err(error) = daemon.start() {
        push_event(event_tx, ctx, UiEvent::DaemonState(false));
        push_event(event_tx, ctx, UiEvent::Notice(format!("启用代理失败: {error}")));
        return false;
    }
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        if let Ok(Ok(status)) =
            tokio::time::timeout(Duration::from_millis(400), client.status()).await
        {
            push_event(event_tx, ctx, UiEvent::Status(status));
            push_event(event_tx, ctx, UiEvent::DaemonState(true));
            push_event(event_tx, ctx, UiEvent::Notice("代理已启用".to_string()));
            return true;
        }
        if !daemon.is_child_alive() {
            push_event(event_tx, ctx, UiEvent::DaemonState(false));
            let detail = daemon
                .last_stderr_line()
                .map(|line| format!("（{line}）"))
                .unwrap_or_default();
            push_event(
                event_tx,
                ctx,
                UiEvent::Notice(format!(
                    "核心服务启动后立即退出{detail}，请检查 BOOMRouter.conf 配置或端口占用"
                )),
            );
            return false;
        }
    }
    push_event(event_tx, ctx, UiEvent::DaemonState(false));
    push_event(
        event_tx,
        ctx,
        UiEvent::Notice("启用代理超时，请检查配置文件或端口占用".to_string()),
    );
    false
}

/// 停止守护进程：先取消系统代理「代理」那一行的勾选，再请求优雅退出，
/// 留出时间让守护进程自己清理注册表，最后才强杀。
async fn shutdown_daemon(client: &DaemonClient, daemon: &mut DaemonManager) {
    // 显式关系统代理：不依赖守护进程能否及时退出，Windows 的代理设置必须清干净
    // （否则 PAC 脚本地址失效会回落到「自动代理」）。
    let _ = client.set_proxy_mode("off").await;
    let _ = client.shutdown().await;
    // 守护进程退出时会再清一次（幂等）；留足时间让它写完注册表，避免中途被强杀留下脏状态。
    tokio::time::sleep(Duration::from_millis(800)).await;
    daemon.kill_and_wait();
}

async fn stop_daemon_and_wait(
    client: &DaemonClient,
    daemon: &mut DaemonManager,
    event_tx: &mpsc::Sender<UiEvent>,
    ctx: &Context,
) {
    shutdown_daemon(client, daemon).await;
    push_event(event_tx, ctx, UiEvent::DaemonState(false));
    push_event(event_tx, ctx, UiEvent::Notice("代理已停止".to_string()));
}

/// 拉一轮全部快照；返回 daemon 是否可达。
async fn poll_once(
    client: &DaemonClient,
    event_tx: &mpsc::Sender<UiEvent>,
    ctx: &Context,
    was_offline: bool,
) -> bool {
    let status = client.status().await;
    let nodes = client.nodes().await;
    let stats = client.stats().await;
    let sysproxy = client.sysproxy().await;
    match (&status, &nodes, &stats, &sysproxy) {
        (Ok(status), Ok(nodes), Ok(stats), Ok(sysproxy)) => {
            if was_offline {
                push_event(event_tx, ctx, UiEvent::Notice("已连接 daemon".to_string()));
            }
            push_event(event_tx, ctx, UiEvent::Status(status.clone()));
            push_event(event_tx, ctx, UiEvent::Nodes(nodes.clone()));
            push_event(event_tx, ctx, UiEvent::Stats(*stats));
            push_event(event_tx, ctx, UiEvent::SysProxy(sysproxy.clone()));
            // 监听信息（局域网共享状态）。
            if let Ok(listen) = client.listen().await {
                push_event(event_tx, ctx, UiEvent::Listen(listen));
            }
            // 托盘悬浮提示：当前代理地址与端口。
            crate::tray::set_tooltip(&tray_tooltip(status, sysproxy));
            // 旁路探测结果一并带上；老版本 daemon 没有该端点时静默忽略。
            if let Ok(extra) = client.extra_probe().await {
                push_event(event_tx, ctx, UiEvent::ExtraProbe(extra));
            }
            // 代理例外列表同理（老版本 daemon 静默忽略）。
            if let Ok(bypass) = client.proxy_bypass().await {
                push_event(event_tx, ctx, UiEvent::Bypass(bypass));
            }
            // 配置与档案列表（设置页用）。
            if let Ok(config) = client.config().await {
                push_event(event_tx, ctx, UiEvent::Config(config));
            }
            if let Ok(profiles) = client.profiles().await {
                push_event(event_tx, ctx, UiEvent::Profiles(profiles));
            }
            // 地区判定结果（老版本 daemon 无此端点时静默忽略）。
            if let Ok(region) = client.region_probe().await {
                push_event(event_tx, ctx, UiEvent::Region(region));
            }
            // 订阅来源列表（配置页用）。
            if let Ok(subscriptions) = client.subscriptions().await {
                push_event(event_tx, ctx, UiEvent::Subscriptions(subscriptions));
            }
            // 启动器快照（程序代理页用；老版本 daemon 静默忽略）。
            if let Ok(launcher) = client.launcher().await {
                push_event(event_tx, ctx, UiEvent::Launcher(launcher));
            }
            // 节点池快照（老版本 daemon 无此端点时静默忽略）。
            if let Ok(pool) = client.pool().await {
                push_event(event_tx, ctx, UiEvent::Pool(pool));
            }
            if let Ok(conns) = client.connections().await {
                push_event(event_tx, ctx, UiEvent::Connections(conns));
            }
            if let Ok(logs) = client.logs().await {
                push_event(event_tx, ctx, UiEvent::Logs(logs));
            }
            if let Ok(enabled) = client.autostart().await {
                push_event(event_tx, ctx, UiEvent::Autostart(enabled));
            }
            true
        }
        _ => {
            // daemon 不可达时，悬浮提示改成「未连接」。
            crate::tray::set_tooltip("BOOMRouter · 未连接守护进程");
            if !was_offline {
                let reason = first_error(&status, &nodes, &stats, &sysproxy);
                eprintln!("[backend] poll failed: {reason}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("daemon 不可达: {reason}")),
                );
            }
            false
        }
    }
}

/// 托盘悬浮提示文本：当前代理地址与端口 + 模式 + 选中节点。
fn tray_tooltip(status: &StatusSnapshot, sysproxy: &SysProxySnapshot) -> String {
    let mode = match sysproxy.mode.as_str() {
        "global" => "全局",
        "pac" => "规则",
        "geo" => "非国内",
        _ => "已关闭",
    };
    let listen = if status.listen.is_empty() {
        "(未知)".to_string()
    } else {
        status.listen.clone()
    };
    let node = status.effective.as_deref().unwrap_or("-");
    format!("代理 {listen}\r\n{mode} · 节点 {node}")
}

/// 取第一个错误信息用于提示。
fn first_error(
    status: &Result<StatusSnapshot, String>,
    nodes: &Result<NodesSnapshot, String>,
    stats: &Result<StatsSnapshot, String>,
    sysproxy: &Result<SysProxySnapshot, String>,
) -> String {
    if let Err(error) = status {
        return error.clone();
    }
    if let Err(error) = nodes {
        return error.clone();
    }
    if let Err(error) = stats {
        return error.clone();
    }
    if let Err(error) = sysproxy {
        return error.clone();
    }
    "unknown error".to_string()
}

/// 处理一条 UI 命令。
async fn handle_command(
    client: &DaemonClient,
    config_path: &Path,
    event_tx: &mpsc::Sender<UiEvent>,
    ctx: &Context,
    command: UiCommand,
) {
    match command {
        UiCommand::Select(name) => match client.select(&name).await {
            Ok(()) => {
                push_event(event_tx, ctx, UiEvent::Notice(format!("已切换节点: {name}")));
                let _ = poll_once(client, event_tx, ctx, false).await;
            }
            Err(error) => {
                eprintln!("[backend] select FAILED {name:?}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("切换节点失败: {error}")),
                );
            }
        },
        UiCommand::ProbeAll => {
            push_event(event_tx, ctx, UiEvent::Notice("开始全部测速…".to_string()));
            match client.probe().await {
                Ok(()) => {
                    push_event(event_tx, ctx, UiEvent::Notice("测速完成".to_string()));
                    let _ = poll_once(client, event_tx, ctx, false).await;
                }
                Err(error) => {
                    eprintln!("[backend] probe FAILED: {error}");
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("测速失败: {error}")),
                    );
                }
            }
        }
        UiCommand::SetProxyMode(mode) => match client.set_proxy_mode(mode).await {
            Ok(sysproxy) => {
                let label = match mode {
                    "off" => "直连（已关闭系统代理）",
                    "global" => "全局代理",
                    "pac" => "PAC 模式",
                    "geo" => "非国内直连（GEO：国内直连，其余走代理）",
                    _ => "未知模式",
                };
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("系统代理已切换: {label}")),
                );
                push_event(event_tx, ctx, UiEvent::SysProxy(sysproxy));
            }
            Err(error) => {
                eprintln!("[backend] proxy mode FAILED {mode}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("切换系统代理失败: {error}")),
                );
            }
        },
        UiCommand::SetListen { address, firewall } => {
            match client.set_listen(&address, firewall).await {
                Ok(status) => {
                    let text = match status.as_str() {
                        "added" => format!("已开放局域网访问（{address}），防火墙已放行"),
                        "present" => format!("已开放局域网访问（{address}）"),
                        "elevated_required" => format!(
                            "已开放局域网访问（{address}），但防火墙需要管理员权限放行"
                        ),
                        _ => format!("监听地址已改为 {address}"),
                    };
                    push_event(event_tx, ctx, UiEvent::Notice(text));
                    // 权限不足时提权重试一次（弹 UAC）。
                    if status == "elevated_required" {
                        let port = address
                            .rsplit_once(':')
                            .and_then(|(_, port)| port.parse::<u16>().ok())
                            .unwrap_or(0);
                        if port > 0 {
                            if let Err(error) = crate::firewall::allow_lan_port_elevated(port) {
                                eprintln!("[backend] elevated firewall failed: {error}");
                            }
                        }
                    }
                    // 刷新监听信息（回读防火墙规则状态）。
                    if let Ok(listen) = client.listen().await {
                        push_event(event_tx, ctx, UiEvent::Listen(listen));
                    }
                }
                Err(error) => {
                    eprintln!("[backend] set listen FAILED: {error}");
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("切换监听地址失败: {error}")),
                    );
                }
            }
        }
        UiCommand::SetBypass(items) => match client.set_proxy_bypass(&items).await {
            Ok(bypass) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("例外规则已保存（{} 条）", bypass.items.len())),
                );
                push_event(event_tx, ctx, UiEvent::Bypass(bypass));
            }
            Err(error) => {
                eprintln!("[backend] set bypass FAILED: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("保存例外规则失败: {error}")),
                );
            }
        },
        UiCommand::AddNode(uri) => match client.add_node(&uri).await {
            Ok(name) => {
                let text = if name.is_empty() {
                    "节点已添加".to_string()
                } else {
                    format!("节点已添加：{name}")
                };
                push_event(event_tx, ctx, UiEvent::Notice(text));
                // 立刻刷新节点列表。
                if let Ok(nodes) = client.nodes().await {
                    push_event(event_tx, ctx, UiEvent::Nodes(nodes));
                }
            }
            Err(error) => {
                eprintln!("[backend] add node FAILED: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("添加节点失败: {error}")),
                );
            }
        },
        UiCommand::ImportNodes(body) => match client.import_nodes(&body).await {
            Ok((added, skipped)) => {
                let text = if skipped > 0 {
                    format!("已导入 {added} 个节点（{skipped} 条被跳过）")
                } else {
                    format!("已导入 {added} 个节点")
                };
                push_event(event_tx, ctx, UiEvent::Notice(text));
                if let Ok(nodes) = client.nodes().await {
                    push_event(event_tx, ctx, UiEvent::Nodes(nodes));
                }
            }
            Err(error) => {
                eprintln!("[backend] import nodes FAILED: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("导入节点失败: {error}")),
                );
            }
        },
        UiCommand::RemoveNode(name) => match client.remove_node(&name).await {
            Ok(()) => {
                push_event(event_tx, ctx, UiEvent::Notice("节点已删除".to_string()));
                if let Ok(nodes) = client.nodes().await {
                    push_event(event_tx, ctx, UiEvent::Nodes(nodes));
                }
            }
            Err(error) => {
                eprintln!("[backend] remove node FAILED: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("删除节点失败: {error}")),
                );
            }
        },
        UiCommand::SetConfigField(key, value) => match client.set_config_field(&key, &value).await {
            Ok(config) => {
                push_event(event_tx, ctx, UiEvent::Config(config));
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("设置已保存: {key}")),
                );
            }
            Err(error) => {
                eprintln!("[backend] set config field FAILED {key}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("保存设置失败: {error}")),
                );
            }
        },
        UiCommand::SetProcessRules(items) => match client.set_process_rules(&items).await {
            Ok(config) => {
                push_event(event_tx, ctx, UiEvent::Config(config));
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("应用规则已保存（{} 条）", items.len())),
                );
            }
            Err(error) => {
                eprintln!("[backend] set process rules FAILED: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("保存应用规则失败: {error}")),
                );
            }
        },
        UiCommand::SwitchProfile(name) => match client.switch_profile(&name).await {
            Ok(()) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("已切换到配置: {name}")),
                );
                let _ = poll_once(client, event_tx, ctx, false).await;
            }
            Err(error) => {
                eprintln!("[backend] switch profile FAILED {name}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("切换配置失败: {error}")),
                );
            }
        },
        UiCommand::SaveProfile(name) => match client.save_profile(&name).await {
            Ok(()) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("已保存配置档案: {name}")),
                );
                if let Ok(profiles) = client.profiles().await {
                    push_event(event_tx, ctx, UiEvent::Profiles(profiles));
                }
            }
            Err(error) => {
                eprintln!("[backend] save profile FAILED {name}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("保存配置档案失败: {error}")),
                );
            }
        },
        UiCommand::CreateProfile(name) => match client.create_profile(&name).await {
            Ok(()) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("已新建配置档案: {name}")),
                );
                if let Ok(profiles) = client.profiles().await {
                    push_event(event_tx, ctx, UiEvent::Profiles(profiles));
                }
            }
            Err(error) => {
                eprintln!("[backend] create profile FAILED {name}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("新建配置档案失败: {error}")),
                );
            }
        },
        UiCommand::DeleteProfile(name) => match client.delete_profile(&name).await {
            Ok(()) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("已删除配置档案: {name}")),
                );
                if let Ok(profiles) = client.profiles().await {
                    push_event(event_tx, ctx, UiEvent::Profiles(profiles));
                }
            }
            Err(error) => {
                eprintln!("[backend] delete profile FAILED {name}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("删除配置档案失败: {error}")),
                );
            }
        },
        UiCommand::AddSubscription(url) => match client.add_subscription(&url).await {
            Ok(()) => {
                push_event(event_tx, ctx, UiEvent::Notice(format!("已添加订阅来源: {url}")));
                if let Ok(subscriptions) = client.subscriptions().await {
                    push_event(event_tx, ctx, UiEvent::Subscriptions(subscriptions));
                }
            }
            Err(_) if client.status().await.is_err() => {
                match offline_add_subscription(config_path, &url) {
                    Ok(subscriptions) => {
                        push_event(event_tx, ctx, UiEvent::Subscriptions(subscriptions));
                        push_event(
                            event_tx,
                            ctx,
                            UiEvent::Notice(format!("已添加订阅来源（已保存至配置）: {url}")),
                        );
                    }
                    Err(error) => {
                        push_event(
                            event_tx,
                            ctx,
                            UiEvent::Notice(format!("添加订阅来源失败: {error}")),
                        );
                    }
                }
            }
            Err(error) => {
                eprintln!("[backend] add subscription FAILED {url}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("添加订阅来源失败: {error}")),
                );
            }
        },
        UiCommand::RemoveSubscription(url) => match client.remove_subscription(&url).await {
            Ok(()) => {
                push_event(event_tx, ctx, UiEvent::Notice("已移除订阅来源".to_string()));
                if let Ok(subscriptions) = client.subscriptions().await {
                    push_event(event_tx, ctx, UiEvent::Subscriptions(subscriptions));
                }
            }
            Err(_) if client.status().await.is_err() => {
                match offline_remove_subscription(config_path, &url) {
                    Ok(subscriptions) => {
                        push_event(event_tx, ctx, UiEvent::Subscriptions(subscriptions));
                        push_event(
                            event_tx,
                            ctx,
                            UiEvent::Notice("已移除订阅来源（已保存至配置）".to_string()),
                        );
                    }
                    Err(error) => {
                        push_event(
                            event_tx,
                            ctx,
                            UiEvent::Notice(format!("移除订阅来源失败: {error}")),
                        );
                    }
                }
            }
            Err(error) => {
                eprintln!("[backend] remove subscription FAILED {url}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("移除订阅来源失败: {error}")),
                );
            }
        },
        UiCommand::UpdateSubscriptions { use_proxy } => {
            let mode = if use_proxy { "走代理" } else { "直连" };
            push_event(
                event_tx,
                ctx,
                UiEvent::Notice(format!("正在更新全部订阅（{mode}）…")),
            );
            match client.update_subscriptions(use_proxy).await {
                Ok(()) => {
                    push_event(event_tx, ctx, UiEvent::Notice("订阅更新完成".to_string()));
                    let _ = poll_once(client, event_tx, ctx, false).await;
                }
                Err(_) if client.status().await.is_err() => {
                    if use_proxy {
                        push_event(
                            event_tx,
                            ctx,
                            UiEvent::Notice(
                                "核心服务未启动，无法走代理更新；请先点击「启用代理」或取消勾选「更新时走代理」直连更新".to_string(),
                            ),
                        );
                    } else {
                        match offline_update_subscriptions(config_path, None).await {
                            Ok((nodes, subscriptions, count)) => {
                                push_event(event_tx, ctx, UiEvent::Nodes(nodes));
                                push_event(event_tx, ctx, UiEvent::Subscriptions(subscriptions));
                                push_event(
                                    event_tx,
                                    ctx,
                                    UiEvent::Notice(format!(
                                        "订阅直连更新完成（共 {count} 个节点，已保存至配置）"
                                    )),
                                );
                            }
                            Err(error) => {
                                push_event(
                                    event_tx,
                                    ctx,
                                    UiEvent::Notice(format!("订阅更新失败: {error}")),
                                );
                            }
                        }
                    }
                }
                Err(error) => {
                    eprintln!("[backend] update subscriptions FAILED: {error}");
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("订阅更新失败: {error}")),
                    );
                }
            }
        }
        UiCommand::UpdateSingleSubscription { url, use_proxy } => {
            let mode = if use_proxy { "走代理" } else { "直连" };
            push_event(
                event_tx,
                ctx,
                UiEvent::Notice(format!("正在更新该订阅（{mode}）…")),
            );
            match client.update_single_subscription(&url, use_proxy).await {
                Ok(()) => {
                    push_event(event_tx, ctx, UiEvent::Notice("单个订阅更新完成".to_string()));
                    let _ = poll_once(client, event_tx, ctx, false).await;
                }
                Err(_) if client.status().await.is_err() => {
                    if use_proxy {
                        push_event(
                            event_tx,
                            ctx,
                            UiEvent::Notice(
                                "核心服务未启动，无法走代理更新；请先点击「启用代理」或取消勾选「更新时走代理」直连更新".to_string(),
                            ),
                        );
                    } else {
                        match offline_update_subscriptions(config_path, Some(&url)).await {
                            Ok((nodes, subscriptions, count)) => {
                                push_event(event_tx, ctx, UiEvent::Nodes(nodes));
                                push_event(event_tx, ctx, UiEvent::Subscriptions(subscriptions));
                                push_event(
                                    event_tx,
                                    ctx,
                                    UiEvent::Notice(format!(
                                        "单个订阅直连更新完成（当前共 {count} 个节点，已保存至配置）"
                                    )),
                                );
                            }
                            Err(error) => {
                                push_event(
                                    event_tx,
                                    ctx,
                                    UiEvent::Notice(format!("单个订阅更新失败: {error}")),
                                );
                            }
                        }
                    }
                }
                Err(error) => {
                    eprintln!("[backend] update single subscription FAILED {url}: {error}");
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("单个订阅更新失败: {error}")),
                    );
                }
            }
        }
        UiCommand::LauncherStartPreset(name) => match client.launcher_start_preset(&name).await {
            Ok(()) => {
                push_event(event_tx, ctx, UiEvent::Notice(format!("已按预设启动: {name}")));
                if let Ok(launcher) = client.launcher().await {
                    push_event(event_tx, ctx, UiEvent::Launcher(launcher));
                }
            }
            Err(error) => {
                eprintln!("[backend] launcher start preset FAILED {name}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("启动预设失败: {error}")),
                );
            }
        },
        UiCommand::LauncherStartCustom(program, args) => {
            match client.launcher_start_custom(&program, &args).await {
                Ok(()) => {
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("已启动: {program} {args}")),
                    );
                    if let Ok(launcher) = client.launcher().await {
                        push_event(event_tx, ctx, UiEvent::Launcher(launcher));
                    }
                }
                Err(error) => {
                    eprintln!("[backend] launcher start custom FAILED {program}: {error}");
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("启动程序失败: {error}")),
                    );
                }
            }
        }
        UiCommand::LauncherStop(pid) => match client.launcher_stop(pid).await {
            Ok(()) => {
                push_event(event_tx, ctx, UiEvent::Notice(format!("已停止进程 {pid}")));
                if let Ok(launcher) = client.launcher().await {
                    push_event(event_tx, ctx, UiEvent::Launcher(launcher));
                }
            }
            Err(error) => {
                eprintln!("[backend] launcher stop FAILED {pid}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("停止进程失败: {error}")),
                );
            }
        },
        UiCommand::LauncherSavePreset(name, program, args) => {
            match client.launcher_save_preset(&name, &program, &args).await {
                Ok(()) => {
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("已保存预设: {name}")),
                    );
                    if let Ok(launcher) = client.launcher().await {
                        push_event(event_tx, ctx, UiEvent::Launcher(launcher));
                    }
                }
                Err(error) => {
                    eprintln!("[backend] launcher save preset FAILED {name}: {error}");
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("保存预设失败: {error}")),
                    );
                }
            }
        }
        UiCommand::LauncherDeletePreset(name) => {
            match client.launcher_delete_preset(&name).await {
                Ok(()) => {
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("已删除预设: {name}")),
                    );
                    if let Ok(launcher) = client.launcher().await {
                        push_event(event_tx, ctx, UiEvent::Launcher(launcher));
                    }
                }
                Err(error) => {
                    eprintln!("[backend] launcher delete preset FAILED {name}: {error}");
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("删除预设失败: {error}")),
                    );
                }
            }
        }
        UiCommand::ProbeRegion => {
            push_event(
                event_tx,
                ctx,
                UiEvent::Notice(
                    "开始 AI 服务地区可用性探测（Gemini / Antigravity / ChatGPT / Claude / Grok）…"
                        .to_string(),
                ),
            );
            match client.probe_region().await {
                Ok(()) => {
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice("地区可用性探测完成".to_string()),
                    );
                    if let Ok(region) = client.region_probe().await {
                        push_event(event_tx, ctx, UiEvent::Region(region));
                    }
                }
                Err(error) => {
                    eprintln!("[backend] region probe FAILED: {error}");
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("地区探测失败: {error}")),
                    );
                }
            }
        }
        UiCommand::PoolSetSettings(url, token, name) => {
            match client.set_pool_settings(&url, &token, &name).await {
                Ok(pool) => {
                    push_event(event_tx, ctx, UiEvent::Pool(pool));
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice("节点池设置已保存".to_string()),
                    );
                }
                Err(error) => {
                    eprintln!("[backend] pool settings FAILED: {error}");
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("保存节点池设置失败: {error}")),
                    );
                }
            }
        }
        UiCommand::PoolEnable => match client.pool_enable().await {
            Ok(pool) => {
                push_event(event_tx, ctx, UiEvent::Pool(pool));
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice("节点池共享已启用".to_string()),
                );
            }
            Err(error) => {
                eprintln!("[backend] pool enable FAILED: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("启用节点池失败: {error}")),
                );
            }
        },
        UiCommand::PoolDisable => match client.pool_disable().await {
            Ok(pool) => {
                push_event(event_tx, ctx, UiEvent::Pool(pool));
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice("节点池共享已停用".to_string()),
                );
            }
            Err(error) => {
                eprintln!("[backend] pool disable FAILED: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("停用节点池失败: {error}")),
                );
            }
        },
        UiCommand::FetchContributors(url, token) => {
            match client.contributors(&url, &token).await {
                Ok(list) => {
                    let count = list.len();
                    push_event(event_tx, ctx, UiEvent::Contributors(list));
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("已从云端拉取 {count} 个在线贡献者")),
                    );
                }
                Err(error) => {
                    push_event(event_tx, ctx, UiEvent::Contributors(Vec::new()));
                    push_event(
                        event_tx,
                        ctx,
                        UiEvent::Notice(format!("拉取贡献者失败: {error}")),
                    );
                }
            }
        }
        UiCommand::ConnectContributor {
            agent_id,
            name,
            url,
            token,
        } => match client.connect_contributor(&agent_id, &name, &url, &token).await {
            Ok(selected) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("已接入并切换至贡献者节点: {selected}")),
                );
                let _ = poll_once(client, event_tx, ctx, false).await;
            }
            Err(error) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("接入贡献者失败: {error}")),
                );
            }
        },
        UiCommand::SetStrategy(strategy) => match client.set_strategy(&strategy).await {
            Ok(()) => {
                let label = if strategy == "auto" { "自动" } else { "手动" };
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("策略已切换为{label}")),
                );
                let _ = poll_once(client, event_tx, ctx, false).await;
            }
            Err(error) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("切换策略失败: {error}")),
                );
            }
        },
        UiCommand::SetAutostart(enable) => match client.set_autostart(enable).await {
            Ok(enabled) => {
                push_event(event_tx, ctx, UiEvent::Autostart(enabled));
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(if enabled {
                        "已开启开机自启".to_string()
                    } else {
                        "已关闭开机自启".to_string()
                    }),
                );
            }
            Err(error) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("设置开机自启失败: {error}")),
                );
            }
        },
        UiCommand::CreateShortcut => match client.create_shortcut().await {
            Ok(()) => {
                push_event(event_tx, ctx, UiEvent::Notice("已创建桌面快捷方式".to_string()));
            }
            Err(error) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("创建快捷方式失败: {error}")),
                );
            }
        },
        UiCommand::ReloadConfig => match client.reload().await {
            Ok(()) => {
                push_event(event_tx, ctx, UiEvent::Notice("配置已热重载".to_string()));
                let _ = poll_once(client, event_tx, ctx, false).await;
            }
            Err(error) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("重载配置失败: {error}")),
                );
            }
        },
        UiCommand::PruneHistory => match client.prune().await {
            Ok(count) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("已清理过期历史 {count} 条")),
                );
            }
            Err(error) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("清理历史失败: {error}")),
                );
            }
        },
        UiCommand::ClearHistory => match client.clear_history().await {
            Ok(()) => {
                push_event(event_tx, ctx, UiEvent::Notice("已清空全部历史记录".to_string()));
            }
            Err(error) => {
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("清空历史失败: {error}")),
                );
            }
        },
        UiCommand::StartDaemon | UiCommand::StopDaemon => {}
    }
}

fn config_subscription_urls(config: &br_core::config::Config) -> Vec<String> {
    let mut urls = config.subscriptions.clone();
    if urls.is_empty() {
        if let Some(url) = &config.subscription {
            urls.push(url.clone());
        }
    }
    urls
}

fn offline_subscriptions_snapshot(config: &br_core::config::Config) -> SubscriptionsSnapshot {
    let urls = config_subscription_urls(config);
    SubscriptionsSnapshot {
        subscriptions: urls.into_iter().map(|url| (url, 0)).collect(),
    }
}

fn offline_nodes_snapshot(config: &br_core::config::Config) -> NodesSnapshot {
    let selected = config.selected.as_deref();
    NodesSnapshot {
        nodes: config
            .nodes
            .iter()
            .map(|node| NodeSnapshot {
                name: node.name.clone(),
                server: node.server.clone(),
                port: node.port,
                protocol: node.protocol.as_str().to_string(),
                transport: node.transport.as_str().to_string(),
                security: node.security.as_str().to_string(),
                flow: node.flow().map(str::to_string),
                source: None,
                latency_ms: None,
                ok: false,
                fail_streak: 0,
                effective: selected == Some(node.name.as_str()),
            })
            .collect(),
    }
}

fn offline_add_subscription(
    config_path: &Path,
    url: &str,
) -> Result<SubscriptionsSnapshot, String> {
    let url = url.trim();
    if url.is_empty() {
        return Err("订阅地址不能为空".to_string());
    }
    let mut config = br_core::config::Config::load(config_path)
        .map_err(|error| format!("读取配置失败: {error}"))?;
    if !config.subscriptions.iter().any(|item| item == url) {
        config.subscriptions.push(url.to_string());
    }
    if config.subscription.is_none() {
        config.subscription = Some(url.to_string());
    }
    config
        .save(config_path)
        .map_err(|error| format!("保存配置失败: {error}"))?;
    Ok(offline_subscriptions_snapshot(&config))
}

fn offline_remove_subscription(
    config_path: &Path,
    url: &str,
) -> Result<SubscriptionsSnapshot, String> {
    let url = url.trim();
    let mut config = br_core::config::Config::load(config_path)
        .map_err(|error| format!("读取配置失败: {error}"))?;
    config.subscriptions.retain(|item| item != url);
    if config.subscription.as_deref() == Some(url) {
        config.subscription = config.subscriptions.first().cloned();
    }
    config
        .save(config_path)
        .map_err(|error| format!("保存配置失败: {error}"))?;
    Ok(offline_subscriptions_snapshot(&config))
}

async fn offline_update_subscriptions(
    config_path: &Path,
    target_url: Option<&str>,
) -> Result<(NodesSnapshot, SubscriptionsSnapshot, usize), String> {
    let mut config = br_core::config::Config::load(config_path)
        .map_err(|error| format!("读取配置失败: {error}"))?;
    let urls = match target_url {
        Some(url) => vec![url.trim().to_string()],
        None => config_subscription_urls(&config),
    };
    if urls.is_empty() {
        return Err("尚未配置任何订阅来源".to_string());
    }
    let mut all_nodes = Vec::new();
    let mut counts = std::collections::HashMap::<String, u32>::new();
    for url in &urls {
        let resp = br_core::http_client::get(url, Duration::from_secs(20))
            .await
            .map_err(|error| format!("拉取 {url} 失败: {error}"))?;
        if resp.status != 200 {
            return Err(format!("订阅返回 HTTP {}", resp.status));
        }
        let body = String::from_utf8(resp.body)
            .map_err(|_| "订阅内容不是有效的 UTF-8".to_string())?;
        let parsed = br_core::config::parse_subscription_detailed(&body)
            .map_err(|error| format!("解析订阅失败: {error}"))?;
        let mut added = 0u32;
        for mut node in parsed.nodes {
            let base = node.name.clone();
            let mut name = base.clone();
            let mut index = 1usize;
            while all_nodes
                .iter()
                .any(|item: &br_core::node::NodeConfig| item.name == name)
            {
                name = format!("{base} #{index}");
                index += 1;
            }
            node.name = name;
            all_nodes.push(node);
            added += 1;
        }
        counts.insert(url.clone(), added);
    }
    if all_nodes.is_empty() {
        return Err("订阅未解析出任何可用节点".to_string());
    }
    if target_url.is_none() || urls.len() == config_subscription_urls(&config).len() {
        config.nodes = all_nodes;
    } else {
        // 离线单源更新且存在多个来源时，追加并去重命名以保留既有节点。
        let mut merged = config.nodes.clone();
        for mut node in all_nodes {
            let base = node.name.clone();
            let mut name = base.clone();
            let mut index = 1usize;
            while merged.iter().any(|item| item.name == name) {
                name = format!("{base} #{index}");
                index += 1;
            }
            node.name = name;
            merged.push(node);
        }
        config.nodes = merged;
    }
    if let Some(selected) = &config.selected {
        if !config.nodes.iter().any(|n| &n.name == selected) {
            config.selected = None;
        }
    }
    config
        .validate()
        .map_err(|error| format!("校验配置失败: {error}"))?;
    config
        .save(config_path)
        .map_err(|error| format!("保存配置失败: {error}"))?;
    let total = config.nodes.len();
    let subs = SubscriptionsSnapshot {
        subscriptions: config_subscription_urls(&config)
            .into_iter()
            .map(|url| (url.clone(), *counts.get(&url).unwrap_or(&0)))
            .collect(),
    };
    Ok((offline_nodes_snapshot(&config), subs, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_tooltip_shows_proxy_address_and_port() {
        let status = StatusSnapshot {
            listen: "127.0.0.1:10808".to_string(),
            effective: Some("香港 B04".to_string()),
            ..StatusSnapshot::default()
        };
        let sysproxy = SysProxySnapshot {
            mode: "global".to_string(),
            pac_url: None,
        };
        let text = tray_tooltip(&status, &sysproxy);
        // 悬浮提示必须带上代理地址与端口。
        assert!(text.contains("127.0.0.1:10808"), "{text}");
        assert!(text.contains("全局"), "{text}");
        assert!(text.contains("香港 B04"), "{text}");

        // 非国内模式的名字也要对。
        let geo = SysProxySnapshot {
            mode: "geo".to_string(),
            pac_url: None,
        };
        assert!(tray_tooltip(&status, &geo).contains("非国内"));

        // 监听地址缺失时给出占位，不能空着。
        let empty = StatusSnapshot::default();
        assert!(tray_tooltip(&empty, &sysproxy).contains("(未知)"));
    }
}
