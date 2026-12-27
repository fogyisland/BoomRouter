//! 设置页：基础设置、应用规则（按进程分流）与多配置切换。
//!
//! 设置页与主界面分离，避免 app.rs 膨胀。所有写操作都通过
//! `UiCommand` 交给后台线程执行，页面只维护编辑草稿。

use std::sync::mpsc;

use egui::{RichText, TextEdit};

use crate::api::ConfigSnapshot;
use crate::backend::UiCommand;
use crate::theme::Palette;

/// 应用规则可选动作。
const ACTIONS: [&str; 3] = ["proxy", "direct", "block"];

/// 动作中文名。
fn action_label(action: &str) -> &'static str {
    match action {
        "proxy" => "走代理",
        "direct" => "直连",
        "block" => "拦截",
        _ => "走代理",
    }
}

/// 设置页状态（编辑草稿 + daemon 回填的数据）。
pub struct SettingsState {
    /// daemon 回填的配置快照。
    pub config: Option<ConfigSnapshot>,
    /// 探测目标草稿。
    pub probe_target: String,
    /// 测速间隔草稿（秒）。
    pub probe_interval: String,
    /// 测速超时草稿（秒）。
    pub probe_timeout: String,
    /// TUN 透明代理开关（需重启生效）。
    pub tun: bool,
    /// 监听地址草稿（需重启生效）。
    pub listen: String,
    /// 控制接口地址草稿（需重启生效）。
    pub api: String,
    /// 进程规则草稿（进程名 → 动作）。
    pub process_rules: Vec<(String, String)>,
    /// 新增进程规则的进程名输入。
    pub process_name: String,
    /// 新增进程规则的动作。
    pub process_action: String,
    /// 档案名输入。
    pub profile_name: String,
    /// 草稿是否有未保存修改（为真时不回填 daemon 数据）。
    pub dirty: bool,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            config: None,
            probe_target: String::new(),
            probe_interval: String::new(),
            probe_timeout: String::new(),
            tun: false,
            listen: String::new(),
            api: String::new(),
            process_rules: Vec::new(),
            process_name: String::new(),
            process_action: "proxy".to_string(),
            profile_name: String::new(),
            dirty: false,
        }
    }
}

impl SettingsState {
    /// 收到 daemon 配置快照时同步草稿（用户正在编辑时不覆盖）。
    pub fn sync_from(&mut self, config: &ConfigSnapshot) {
        self.config = Some(config.clone());
        if self.dirty {
            return;
        }
        self.probe_target = config.probe_target.clone();
        self.probe_interval = config.probe_interval.to_string();
        self.probe_timeout = config.probe_timeout.to_string();
        self.tun = config.tun;
        self.listen = config.listen.clone();
        self.api = config.api.clone();
        self.process_rules = config.process_rules.clone();
    }

    /// 渲染系统设置页。
    pub fn view(
        &mut self,
        ui: &mut egui::Ui,
        command_tx: &mpsc::Sender<UiCommand>,
        palette: &Palette,
        daemon_online: bool,
        autostart_enabled: bool,
    ) {
        self.basic_section(ui, command_tx, palette, daemon_online);
        ui.add_space(8.0);
        self.system_section(ui, command_tx, palette, daemon_online, autostart_enabled);
        ui.add_space(8.0);
        self.profiles_section(ui, command_tx, palette);
    }

    /// 基础设置：探测参数、TUN 与监听地址。
    fn basic_section(
        &mut self,
        ui: &mut egui::Ui,
        command_tx: &mpsc::Sender<UiCommand>,
        palette: &Palette,
        daemon_online: bool,
    ) {
        egui::CollapsingHeader::new(RichText::new("基础设置").strong())
            .default_open(true)
            .show(ui, |ui| {
                ui.weak(
                    RichText::new("除监听地址外，保存后立即生效并写回配置文件。")
                        .small()
                        .color(palette.text_weak),
                );
                ui.add_space(4.0);
                // 当前选中节点（只读展示，切换节点在节点页）。
                if let Some(config) = &self.config {
                    ui.horizontal(|ui| {
                        ui.label("当前节点");
                        ui.label(
                            RichText::new(config.selected.as_deref().unwrap_or("(未选择)"))
                                .color(palette.text_weak),
                        );
                    });
                }
                // 探测目标。
                ui.horizontal(|ui| {
                    ui.label("探测目标");
                    if ui
                        .add(
                            TextEdit::singleline(&mut self.probe_target)
                                .desired_width(200.0)
                                .hint_text("host:port"),
                        )
                        .changed()
                    {
                        self.dirty = true;
                    }
                    if ui.small_button("保存").clicked() {
                        let value = self.probe_target.trim().to_string();
                        if !value.is_empty() {
                            let _ = command_tx.send(UiCommand::SetConfigField(
                                "probe_target".to_string(),
                                value,
                            ));
                            self.dirty = false;
                        }
                    }
                });
                // 测速间隔与超时。
                ui.horizontal(|ui| {
                    ui.label("测速间隔");
                    if ui
                        .add(
                            TextEdit::singleline(&mut self.probe_interval)
                                .desired_width(80.0)
                                .hint_text("秒"),
                        )
                        .changed()
                    {
                        self.dirty = true;
                    }
                    ui.label("秒");
                    if ui.small_button("保存").clicked() {
                        let value = self.probe_interval.trim().to_string();
                        if !value.is_empty() {
                            let _ = command_tx.send(UiCommand::SetConfigField(
                                "probe_interval".to_string(),
                                value,
                            ));
                            self.dirty = false;
                        }
                    }
                    ui.label("测速超时");
                    if ui
                        .add(
                            TextEdit::singleline(&mut self.probe_timeout)
                                .desired_width(80.0)
                                .hint_text("秒"),
                        )
                        .changed()
                    {
                        self.dirty = true;
                    }
                    ui.label("秒");
                    if ui.small_button("保存").clicked() {
                        let value = self.probe_timeout.trim().to_string();
                        if !value.is_empty() {
                            let _ = command_tx.send(UiCommand::SetConfigField(
                                "probe_timeout".to_string(),
                                value,
                            ));
                            self.dirty = false;
                        }
                    }
                });
                // TUN 透明代理开关（需管理员权限与 wintun.dll，重启 daemon 生效）。
                ui.horizontal(|ui| {
                    let mut tun_next = self.tun;
                    if ui
                        .add_enabled(
                            daemon_online,
                            egui::Checkbox::new(&mut tun_next, "启用 TUN 透明代理（重启后生效）"),
                        )
                        .changed()
                    {
                        self.tun = tun_next;
                        let _ = command_tx.send(UiCommand::SetConfigField(
                            "tun".to_string(),
                            if tun_next { "on" } else { "off" }.to_string(),
                        ));
                    }
                    ui.weak(
                        RichText::new("需管理员权限与 wintun.dll")
                            .small()
                            .color(palette.text_weak),
                    );
                });
                // 监听地址（需重启 daemon 生效）。
                ui.horizontal(|ui| {
                    ui.label("代理监听");
                    if ui
                        .add(
                            TextEdit::singleline(&mut self.listen)
                                .desired_width(160.0)
                                .hint_text("127.0.0.1:10810"),
                        )
                        .changed()
                    {
                        self.dirty = true;
                    }
                    ui.label("控制接口");
                    if ui
                        .add(
                            TextEdit::singleline(&mut self.api)
                                .desired_width(160.0)
                                .hint_text("127.0.0.1:49090"),
                        )
                        .changed()
                    {
                        self.dirty = true;
                    }
                });
                ui.horizontal(|ui| {
                    if ui.small_button("保存监听地址（重启后生效）").clicked() {
                        let listen = self.listen.trim().to_string();
                        let api = self.api.trim().to_string();
                        if !listen.is_empty() {
                            let _ = command_tx.send(UiCommand::SetConfigField(
                                "listen".to_string(),
                                listen,
                            ));
                        }
                        if !api.is_empty() {
                            let _ = command_tx.send(UiCommand::SetConfigField(
                                "api".to_string(),
                                api,
                            ));
                        }
                        self.dirty = false;
                    }
                    ui.weak(
                        RichText::new("改监听地址需重启 daemon 生效")
                            .small()
                            .color(palette.text_weak),
                    );
                });
            });
    }

    /// 系统集成与维护：开机自启、快捷方式、热重载、历史清理。
    fn system_section(
        &mut self,
        ui: &mut egui::Ui,
        command_tx: &mpsc::Sender<UiCommand>,
        palette: &Palette,
        daemon_online: bool,
        autostart_enabled: bool,
    ) {
        egui::CollapsingHeader::new(RichText::new("系统集成与维护").strong())
            .default_open(true)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let mut next_auto = autostart_enabled;
                    if ui
                        .add_enabled(daemon_online, egui::Checkbox::new(&mut next_auto, "开机自启"))
                        .changed()
                    {
                        let _ = command_tx.send(UiCommand::SetAutostart(next_auto));
                    }
                    if ui
                        .add_enabled(daemon_online, egui::Button::new("创建桌面快捷方式"))
                        .clicked()
                    {
                        let _ = command_tx.send(UiCommand::CreateShortcut);
                    }
                    if ui
                        .add_enabled(daemon_online, egui::Button::new("热重载配置"))
                        .clicked()
                    {
                        let _ = command_tx.send(UiCommand::ReloadConfig);
                    }
                    if ui
                        .add_enabled(daemon_online, egui::Button::new("清理过期历史"))
                        .clicked()
                    {
                        let _ = command_tx.send(UiCommand::PruneHistory);
                    }
                    if ui
                        .add_enabled(daemon_online, egui::Button::new("清空全部历史"))
                        .clicked()
                    {
                        let _ = command_tx.send(UiCommand::ClearHistory);
                    }
                });
                if !daemon_online {
                    ui.weak(
                        RichText::new("提示：启用代理后可操作以上系统集成与维护项。")
                            .small()
                            .color(palette.text_weak),
                    );
                }
            });
    }

    /// 应用规则：按进程分流（进程名 → 动作）。
    pub fn process_rules_section(
        &mut self,
        ui: &mut egui::Ui,
        command_tx: &mpsc::Sender<UiCommand>,
        palette: &Palette,
    ) {
        egui::CollapsingHeader::new(RichText::new("应用规则（按进程分流）").strong())
            .default_open(true)
            .show(ui, |ui| {
                ui.weak(
                    RichText::new(
                        "指定某个程序的所有流量走哪条路，例如 youtube-dl.exe 必须走代理。\
                         进程名需与任务管理器里一致（小写文件名）。",
                    )
                    .small()
                    .color(palette.text_weak),
                );
                ui.add_space(4.0);
                // 现有规则。
                let mut remove_index: Option<usize> = None;
                for (index, (process, action)) in self.process_rules.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(process).monospace());
                        theme_chip(ui, palette, action_label(action));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("删除").clicked() {
                                remove_index = Some(index);
                            }
                        });
                    });
                }
                if let Some(index) = remove_index {
                    self.process_rules.remove(index);
                    self.dirty = true;
                }
                if self.process_rules.is_empty() {
                    ui.weak(
                        RichText::new("暂无进程规则（未命中时按全局规则处理）")
                            .small()
                            .color(palette.text_weak),
                    );
                }
                ui.add_space(4.0);
                // 新增规则。
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.process_name)
                            .desired_width(180.0)
                            .hint_text("youtube-dl.exe"),
                    );
                    for action in ACTIONS {
                        let selected = self.process_action == action;
                        if ui
                            .add_enabled(
                                true,
                                egui::RadioButton::new(
                                    selected,
                                    RichText::new(action_label(action)).color(if selected {
                                        palette.accent
                                    } else {
                                        palette.text
                                    }),
                                ),
                            )
                            .clicked()
                            && !selected
                        {
                            self.process_action = action.to_string();
                        }
                    }
                    if ui.small_button("添加").clicked() {
                        let name = self.process_name.trim().to_ascii_lowercase();
                        if !name.is_empty() {
                            self.process_rules
                                .push((name, self.process_action.clone()));
                            self.process_name.clear();
                            self.dirty = true;
                        }
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let text = RichText::new("保存应用规则")
                        .strong()
                        .color(if self.dirty { palette.accent } else { palette.text_weak });
                    let button = egui::Button::new(text)
                        .fill(palette.widget_bg)
                        .rounding(egui::Rounding::same(6.0))
                        .sense(if self.dirty {
                            egui::Sense::click()
                        } else {
                            egui::Sense::hover()
                        });
                    if ui.add(button).clicked() && self.dirty {
                        let rules = self.process_rules.clone();
                        let _ = command_tx.send(UiCommand::SetProcessRules(rules));
                        self.dirty = false;
                    }
                    if self.dirty && ui.small_button("放弃修改").clicked() {
                        if let Some(config) = &self.config {
                            self.process_rules = config.process_rules.clone();
                        }
                        self.dirty = false;
                    }
                });
            });
    }

    /// 多配置切换：档案列表 + 新建/另存。
    fn profiles_section(
        &mut self,
        ui: &mut egui::Ui,
        command_tx: &mpsc::Sender<UiCommand>,
        palette: &Palette,
    ) {
        egui::CollapsingHeader::new(RichText::new("多配置切换").strong())
            .default_open(true)
            .show(ui, |ui| {
                ui.weak(
                    RichText::new(
                        "每个档案是一份完整配置（节点、订阅、规则）。切换会用该档案替换当前配置并热重载。",
                    )
                    .small()
                    .color(palette.text_weak),
                );
                ui.add_space(4.0);
                let current = self
                    .config
                    .as_ref()
                    .map(|config| config.current_profile.clone())
                    .unwrap_or_default();
                let profiles = self
                    .config
                    .as_ref()
                    .map(|config| config.profiles.clone())
                    .unwrap_or_default();
                if current.is_empty() {
                    ui.weak(
                        RichText::new("当前使用默认配置")
                            .small()
                            .color(palette.text_weak),
                    );
                } else {
                    ui.weak(
                        RichText::new(format!("当前配置: {current}"))
                            .small()
                            .color(palette.text_weak),
                    );
                }
                if profiles.is_empty() {
                    ui.weak(
                        RichText::new("尚无档案，先「另存为」当前配置吧")
                            .small()
                            .color(palette.text_weak),
                    );
                }
                for name in &profiles {
                    ui.horizontal(|ui| {
                        let is_current = *name == current;
                        ui.label(
                            RichText::new(if is_current {
                                format!("● {name}")
                            } else {
                                format!("○ {name}")
                            })
                            .color(if is_current {
                                palette.accent
                            } else {
                                palette.text
                            }),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !is_current && ui.small_button("删除").clicked() {
                                let _ = command_tx.send(UiCommand::DeleteProfile(name.clone()));
                            }
                            if ui.small_button("切换").clicked() && !is_current {
                                let _ = command_tx.send(UiCommand::SwitchProfile(name.clone()));
                            }
                        });
                    });
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.profile_name)
                            .desired_width(160.0)
                            .hint_text("档案名（如 work）"),
                    );
                    if ui.small_button("另存为").clicked() {
                        let name = self.profile_name.trim().to_string();
                        if !name.is_empty() {
                            let _ = command_tx.send(UiCommand::SaveProfile(name));
                            self.profile_name.clear();
                        }
                    }
                    if ui.small_button("新建").clicked() {
                        let name = self.profile_name.trim().to_string();
                        if !name.is_empty() {
                            let _ = command_tx.send(UiCommand::CreateProfile(name));
                            self.profile_name.clear();
                        }
                    }
                });
            });
    }
}

/// 小圆角标签（动作名）。
fn theme_chip(ui: &mut egui::Ui, palette: &Palette, text: &str) {
    egui::Frame::none()
        .fill(palette.chip_bg)
        .rounding(egui::Rounding::same(8.0))
        .inner_margin(egui::Margin::symmetric(8.0f32, 2.0f32))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().color(palette.text_weak));
        });
}
