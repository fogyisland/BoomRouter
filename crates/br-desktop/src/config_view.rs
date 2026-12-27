//! 配置页：多订阅来源管理 + 节点协议解析视图。
//!
//! 与「设置」页的分工：设置页改运行时行为（测速、策略、监听地址），
//! 配置页管「从哪来、是什么」——订阅来源、节点协议/传输/安全层明细。

use std::collections::BTreeMap;
use std::sync::mpsc;

use egui::RichText;

use crate::api::NodeSnapshot;
use crate::backend::UiCommand;
use crate::theme::Palette;

/// 配置页状态。
#[derive(Default)]
pub struct ConfigViewState {
    /// 新增订阅的 URL 输入。
    pub subscription_input: String,
    /// 更新订阅时是否经由当前本地代理（默认直连，不走代理）。
    pub sub_use_proxy: bool,
    /// 协议筛选（空表示全部）。
    pub protocol_filter: String,
    /// 来源筛选（空表示全部）。
    pub source_filter: String,
}

impl ConfigViewState {
    /// 渲染节点协议解析明细（协议分布 + 节点明细表）。
    pub fn details_view(
        &mut self,
        ui: &mut egui::Ui,
        palette: &Palette,
        nodes: &[NodeSnapshot],
    ) {
        self.protocol_summary(ui, palette, nodes);
        ui.add_space(8.0);
        self.nodes_block(ui, palette, nodes);
    }

    /// 订阅来源管理（支持放在节点页顶部）。
    pub fn subscriptions_block(
        &mut self,
        ui: &mut egui::Ui,
        command_tx: &mpsc::Sender<UiCommand>,
        palette: &Palette,
        subscriptions: &[(String, u32)],
    ) {
        egui::CollapsingHeader::new(RichText::new("订阅来源").strong())
            .default_open(true)
            .show(ui, |ui| {
                ui.weak(
                    RichText::new("可添加多个订阅来源，更新时按顺序合并节点（同名自动加序号）。")
                        .small()
                        .color(palette.text_weak),
                );
                ui.add_space(4.0);
                if subscriptions.is_empty() {
                    ui.weak(
                        RichText::new("尚未配置订阅来源")
                            .small()
                            .color(palette.text_weak),
                    );
                }
                for (url, count) in subscriptions {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(url).monospace());
                        ui.weak(
                            RichText::new(format!("{count} 个节点"))
                                .small()
                                .color(palette.text_weak),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("移除").clicked() {
                                let _ = command_tx.send(UiCommand::RemoveSubscription(url.clone()));
                            }
                            if ui.small_button("更新").clicked() {
                                let _ = command_tx.send(UiCommand::UpdateSingleSubscription {
                                    url: url.clone(),
                                    use_proxy: self.sub_use_proxy,
                                });
                            }
                        });
                    });
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.subscription_input)
                            .desired_width(360.0)
                            .hint_text("订阅地址（https://...）"),
                    );
                    if ui.button("添加来源").clicked() {
                        let url = self.subscription_input.trim().to_string();
                        if !url.is_empty() {
                            let _ = command_tx.send(UiCommand::AddSubscription(url));
                            self.subscription_input.clear();
                        }
                    }
                    if ui.button("更新全部订阅").clicked() {
                        let _ = command_tx.send(UiCommand::UpdateSubscriptions {
                            use_proxy: self.sub_use_proxy,
                        });
                    }
                    ui.checkbox(&mut self.sub_use_proxy, "更新时走代理")
                        .on_hover_text(
                            "默认直连拉取订阅；若订阅地址需要通过当前代理访问，请先启用代理并勾选此项",
                        );
                });
            });
    }

    /// 协议分布统计（按协议 / 传输 / 安全层）。
    fn protocol_summary(&self, ui: &mut egui::Ui, palette: &Palette, nodes: &[NodeSnapshot]) {
        egui::CollapsingHeader::new(RichText::new("协议分布").strong())
            .default_open(true)
            .show(ui, |ui| {
                let mut protocols: BTreeMap<&str, usize> = BTreeMap::new();
                let mut transports: BTreeMap<&str, usize> = BTreeMap::new();
                let mut securities: BTreeMap<&str, usize> = BTreeMap::new();
                let mut sources: BTreeMap<String, usize> = BTreeMap::new();
                for node in nodes {
                    *protocols.entry(node.protocol.as_str()).or_default() += 1;
                    *transports.entry(node.transport.as_str()).or_default() += 1;
                    *securities.entry(node.security.as_str()).or_default() += 1;
                    let source = node.source.clone().unwrap_or_else(|| "(手动)".to_string());
                    *sources.entry(source).or_default() += 1;
                }
                ui.horizontal(|ui| {
                    ui.label(RichText::new("协议").strong());
                    for (name, count) in &protocols {
                        theme_chip(ui, palette, &format!("{name} × {count}"));
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("传输").strong());
                    for (name, count) in &transports {
                        theme_chip(ui, palette, &format!("{name} × {count}"));
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("安全层").strong());
                    for (name, count) in &securities {
                        theme_chip(ui, palette, &format!("{name} × {count}"));
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("来源").strong());
                    for (name, count) in &sources {
                        let short = if name.starts_with("http") {
                            name.rsplit('/').next().unwrap_or(name.as_str()).to_string()
                        } else {
                            name.clone()
                        };
                        theme_chip(ui, palette, &format!("{short} × {count}"));
                    }
                });
            });
    }

    /// 节点协议明细（可按协议/来源筛选）。
    fn nodes_block(
        &mut self,
        ui: &mut egui::Ui,
        palette: &Palette,
        nodes: &[NodeSnapshot],
    ) {
        egui::CollapsingHeader::new(RichText::new("节点协议明细").strong())
            .default_open(true)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("协议筛选");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.protocol_filter)
                            .desired_width(120.0)
                            .hint_text("如 vless"),
                    );
                    ui.label("来源筛选");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.source_filter)
                            .desired_width(200.0)
                            .hint_text("URL 片段"),
                    );
                    let shown = self.filtered(nodes).len();
                    ui.weak(
                        RichText::new(format!("{shown}/{}", nodes.len()))
                            .small()
                            .color(palette.text_weak),
                    );
                });
                ui.add_space(4.0);
                let list_height = ui.available_height().max(320.0);
                egui::ScrollArea::both()
                    .max_height(list_height)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Grid::new("config_node_details")
                            .num_columns(4)
                            .striped(true)
                            .spacing([14.0, 6.0])
                            .show(ui, |ui| {
                                for node in self.filtered(nodes) {
                                    ui.add(
                                        egui::Label::new(RichText::new(&node.name).strong())
                                            .truncate(),
                                    )
                                    .on_hover_text(&node.name);

                                    ui.horizontal(|ui| {
                                        theme_chip(ui, palette, &node.protocol);
                                        theme_chip(ui, palette, &node.transport);
                                        theme_chip(ui, palette, &node.security);
                                        if let Some(flow) = &node.flow {
                                            theme_chip(ui, palette, flow);
                                        }
                                    });

                                    ui.label(
                                        RichText::new(format!("{}:{}", node.server, node.port))
                                            .small()
                                            .monospace()
                                            .color(palette.text_weak),
                                    );

                                    if let Some(source) = &node.source {
                                        let short =
                                            source.rsplit('/').next().unwrap_or(source.as_str());
                                        ui.label(
                                            RichText::new(short)
                                                .small()
                                                .color(palette.text_weak),
                                        )
                                        .on_hover_text(source);
                                    } else {
                                        ui.label(
                                            RichText::new("(手动)")
                                                .small()
                                                .color(palette.text_weak),
                                        );
                                    }
                                    ui.end_row();
                                }
                            });
                    });
            });
    }

    /// 按协议/来源筛选节点。
    fn filtered<'a>(&self, nodes: &'a [NodeSnapshot]) -> Vec<&'a NodeSnapshot> {
        let protocol = self.protocol_filter.trim().to_ascii_lowercase();
        let source = self.source_filter.trim().to_ascii_lowercase();
        nodes
            .iter()
            .filter(|node| {
                protocol.is_empty() || node.protocol.to_ascii_lowercase().contains(&protocol)
            })
            .filter(|node| {
                if source.is_empty() {
                    return true;
                }
                node.source
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&source)
            })
            .collect()
    }
}

/// 小圆角标签。
fn theme_chip(ui: &mut egui::Ui, palette: &Palette, text: &str) {
    egui::Frame::none()
        .fill(palette.chip_bg)
        .rounding(egui::Rounding::same(8.0))
        .inner_margin(egui::Margin::symmetric(6.0f32, 2.0f32))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().color(palette.text_weak));
        });
}
