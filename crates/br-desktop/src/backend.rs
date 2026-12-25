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

use std::sync::mpsc;
use std::time::Duration;

use egui::Context;

use crate::api::{
    ConfigSnapshot, DaemonClient, ExtraProbeSnapshot, NodesSnapshot, PoolSnapshot,
    ProfilesSnapshot, ProxyBypassSnapshot, RegionSnapshot, StatsSnapshot, StatusSnapshot,
    SubscriptionsSnapshot, LauncherSnapshot, SysProxySnapshot,
};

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
    UpdateSubscriptions,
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
}

/// 后台 → UI 事件。
#[derive(Debug, Clone)]
pub enum UiEvent {
    Status(StatusSnapshot),
    Nodes(NodesSnapshot),
    Stats(StatsSnapshot),
    SysProxy(SysProxySnapshot),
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
    /// 操作结果提示（成功或错误）。
    Notice(String),
}

/// 启动后台线程；返回命令发送端与事件接收端。
///
/// `ctx` 用于推送事件后唤醒 egui 重绘，避免界面反馈延迟。
pub fn spawn(
    client: DaemonClient,
    ctx: Context,
) -> (mpsc::Sender<UiCommand>, mpsc::Receiver<UiEvent>) {
    let (command_tx, command_rx) = mpsc::channel::<UiCommand>();
    let (event_tx, event_rx) = mpsc::channel::<UiEvent>();
    std::thread::Builder::new()
        .name("br-desktop-backend".to_string())
        .spawn(move || run(client, command_rx, event_tx, ctx))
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
    runtime.block_on(loop_body(client, command_rx, event_tx, ctx));
}

/// block_on 的主体：轮询 + 命令处理，直到 UI 退出。
async fn loop_body(
    client: DaemonClient,
    command_rx: mpsc::Receiver<UiCommand>,
    event_tx: mpsc::Sender<UiEvent>,
    ctx: Context,
) {
    let mut offline = true;
    loop {
        // UI 已退出（发送端全部释放）时结束线程。
        if matches!(
            command_rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ) {
            return;
        }

        // 处理 UI 命令（drain 全部积压）。
        let mut commands: Vec<UiCommand> = Vec::new();
        while let Ok(command) = command_rx.try_recv() {
            commands.push(command);
        }
        for command in commands {
            handle_command(&client, &event_tx, &ctx, command).await;
        }

        // 拉一轮快照；命令处理期间收到 Disconnected 则退出。
        offline = !poll_once(&client, &event_tx, &ctx, offline).await;
        if matches!(
            command_rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ) {
            return;
        }

        // 等待下一条命令或轮询间隔；收到命令立即处理，超时进入下一轮轮询。
        let interval = if offline { RETRY_INTERVAL } else { POLL_INTERVAL };
        match command_rx.recv_timeout(interval) {
            Ok(command) => handle_command(&client, &event_tx, &ctx, command).await,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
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
            true
        }
        _ => {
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
            Err(error) => {
                eprintln!("[backend] remove subscription FAILED {url}: {error}");
                push_event(
                    event_tx,
                    ctx,
                    UiEvent::Notice(format!("移除订阅来源失败: {error}")),
                );
            }
        },
        UiCommand::UpdateSubscriptions => {
            push_event(event_tx, ctx, UiEvent::Notice("正在更新全部订阅…".to_string()));
            match client.update_subscriptions().await {
                Ok(()) => {
                    push_event(event_tx, ctx, UiEvent::Notice("订阅更新完成".to_string()));
                    let _ = poll_once(client, event_tx, ctx, false).await;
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
                UiEvent::Notice("开始地区可用性探测（Gemini / Antigravity）…".to_string()),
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
    }
}
