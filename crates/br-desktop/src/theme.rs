//! 视觉主题：明暗两套调色板与可复用小组件。
//!
//! 主色取自应用图标（青色 #29B6F6），状态色沿用语义绿/橙/红；
//! 深浅色切换由 UI 持久化到 desktop.json，启动时恢复。

use egui::{Color32, Context, Frame, Margin, RichText, Rounding, Ui};

/// 主题模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    /// 深色（默认）。
    Dark,
    /// 浅色。
    Light,
}

impl ThemeMode {
    /// 切换到另一套主题。
    pub fn toggled(self) -> Self {
        match self {
            ThemeMode::Dark => ThemeMode::Light,
            ThemeMode::Light => ThemeMode::Dark,
        }
    }

    /// 侧栏切换按钮文字。
    pub fn toggle_label(self) -> &'static str {
        match self {
            ThemeMode::Dark => "☀ 切换浅色",
            ThemeMode::Light => "🌙 切换深色",
        }
    }

    /// 序列化到 desktop.json 的取值。
    fn as_str(self) -> &'static str {
        match self {
            ThemeMode::Dark => "dark",
            ThemeMode::Light => "light",
        }
    }
}

/// 取模式对应的调色板。
pub fn palette(mode: ThemeMode) -> &'static Palette {
    match mode {
        ThemeMode::Dark => &DARK,
        ThemeMode::Light => &LIGHT,
    }
}

/// 从 desktop.json 恢复主题（缺省深色；文件损坏时也回退深色）。
pub fn load_mode(path: &std::path::Path) -> Result<ThemeMode, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("读取 {} 失败: {error}", path.display()))?;
    if text.contains("\"theme\":\"light\"") || text.contains("\"theme\": \"light\"") {
        Ok(ThemeMode::Light)
    } else if text.contains("dark") {
        Ok(ThemeMode::Dark)
    } else {
        Err(format!("{} 中没有可识别的 theme 字段", path.display()))
    }
}

/// 把主题写入 desktop.json（原子性无要求，覆盖写即可）。
pub fn save_mode(path: &std::path::Path, mode: ThemeMode) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("创建 {} 失败: {error}", parent.display()))?;
        }
    }
    let text = format!("{{\"theme\":\"{}\"}}\n", mode.as_str());
    std::fs::write(path, text)
        .map_err(|error| format!("写入 {} 失败: {error}", path.display()))
}

/// 一套完整的界面配色。
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    /// 主色（与应用图标同源的青色）。
    pub accent: Color32,
    /// 主色的选中态底色。
    pub accent_soft: Color32,
    /// 正常 / 健康。
    pub ok: Color32,
    pub ok_soft: Color32,
    /// 警告 / 提示条。
    pub warn: Color32,
    pub warn_soft: Color32,
    /// 失败 / 异常。
    pub bad: Color32,
    pub bad_soft: Color32,
    /// 节点行交替底色。
    pub row_a: Color32,
    pub row_b: Color32,
    /// 次要文字。
    pub text_weak: Color32,
    /// 主文字。
    pub text: Color32,
    /// 芯片中性底色。
    pub chip_bg: Color32,
    /// 主内容区背景。
    pub panel_bg: Color32,
    /// 左侧导航栏背景（与内容区拉开层级）。
    pub sidebar_bg: Color32,
    /// 常规控件底色（按钮等）。
    pub widget_bg: Color32,
    /// 控件悬停底色。
    pub widget_hover: Color32,
    /// 输入框底色。
    pub input_bg: Color32,
    /// 卡片底色。
    pub card_bg: Color32,
    /// 卡片与分割线细边框。
    pub border: Color32,
}

/// 深色调色板。
pub const DARK: Palette = Palette {
    accent: Color32::from_rgb(0x29, 0xB6, 0xF6),
    accent_soft: Color32::from_rgb(0x12, 0x35, 0x47),
    ok: Color32::from_rgb(0x5A, 0xC8, 0x66),
    ok_soft: Color32::from_rgb(0x15, 0x33, 0x1B),
    warn: Color32::from_rgb(0xFB, 0x8C, 0x00),
    warn_soft: Color32::from_rgb(0x3A, 0x27, 0x0E),
    bad: Color32::from_rgb(0xEF, 0x53, 0x50),
    bad_soft: Color32::from_rgb(0x3D, 0x18, 0x17),
    row_a: Color32::from_rgb(0x1B, 0x1F, 0x26),
    row_b: Color32::from_rgb(0x21, 0x26, 0x2E),
    text_weak: Color32::from_rgb(0x9E, 0xA7, 0xB3),
    text: Color32::from_rgb(0xE8, 0xEC, 0xF1),
    chip_bg: Color32::from_rgb(0x24, 0x2A, 0x33),
    panel_bg: Color32::from_rgb(0x17, 0x1A, 0x20),
    sidebar_bg: Color32::from_rgb(0x10, 0x13, 0x18),
    widget_bg: Color32::from_rgb(0x22, 0x28, 0x31),
    widget_hover: Color32::from_rgb(0x2A, 0x32, 0x3D),
    input_bg: Color32::from_rgb(0x1D, 0x23, 0x2B),
    card_bg: Color32::from_rgb(0x1D, 0x22, 0x2A),
    border: Color32::from_rgb(0x2D, 0x35, 0x42),
};

/// 浅色调色板。
pub const LIGHT: Palette = Palette {
    accent: Color32::from_rgb(0x02, 0x77, 0xC2),
    accent_soft: Color32::from_rgb(0xDD, 0xEE, 0xFA),
    ok: Color32::from_rgb(0x2E, 0x7D, 0x32),
    ok_soft: Color32::from_rgb(0xDD, 0xF2, 0xDD),
    warn: Color32::from_rgb(0xE6, 0x5C, 0x00),
    warn_soft: Color32::from_rgb(0xFF, 0xF0, 0xDC),
    bad: Color32::from_rgb(0xC6, 0x28, 0x28),
    bad_soft: Color32::from_rgb(0xFD, 0xDE, 0xDC),
    row_a: Color32::from_rgb(0xF4, 0xF6, 0xF8),
    row_b: Color32::from_rgb(0xEC, 0xEF, 0xF2),
    text_weak: Color32::from_rgb(0x64, 0x6E, 0x7A),
    text: Color32::from_rgb(0x1C, 0x22, 0x2A),
    chip_bg: Color32::from_rgb(0xE3, 0xE8, 0xED),
    panel_bg: Color32::from_rgb(0xFA, 0xFB, 0xFC),
    sidebar_bg: Color32::from_rgb(0xF0, 0xF3, 0xF6),
    widget_bg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    widget_hover: Color32::from_rgb(0xE9, 0xEE, 0xF3),
    input_bg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    card_bg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    border: Color32::from_rgb(0xDF, 0xE5, 0xEC),
};

/// 把全局样式注入 egui：按主题模式设置视觉基调、圆角控件、统一间距与选中色。
/// 在窗口创建时与主题切换时调用。
#[allow(clippy::field_reassign_with_default)] // 逐项覆盖默认样式，比整结构体构造更易读
pub fn apply(ctx: &Context, mode: ThemeMode) {
    let theme = match mode {
        ThemeMode::Dark => egui::Theme::Dark,
        ThemeMode::Light => egui::Theme::Light,
    };
    // egui 0.29 内部维护 dark/light 两套样式槽，并按 theme_preference 选用。
    // 默认偏好是 System（跟随系统主题）：系统浅色时会选中 light_style 槽，
    // 而 set_style 只写入当时选中的槽，结果整套自定义暗色样式失效、
    // 界面混用「egui 默认浅色 + 显式 palette 暗色」。
    // 这里固定偏好为指定主题，并把自定义样式写入对应槽位，系统主题变化不再影响界面。
    ctx.set_theme(theme);
    let palette = palette(mode);
    let mut style = egui::Style::default();
    style.visuals = match mode {
        ThemeMode::Dark => egui::Visuals::dark(),
        ThemeMode::Light => egui::Visuals::light(),
    };
    style.visuals.panel_fill = palette.panel_bg;
    style.visuals.window_fill = palette.panel_bg;
    style.visuals.extreme_bg_color = palette.input_bg;
    style.visuals.faint_bg_color = palette.row_a;
    style.visuals.override_text_color = Some(palette.text);
    style.visuals.selection.bg_fill = palette.accent_soft;
    style.visuals.selection.stroke = egui::Stroke::new(1.0f32, palette.accent);
    style.visuals.widgets.noninteractive.bg_fill = palette.panel_bg;
    style.visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0f32, palette.text);
    style.visuals.widgets.noninteractive.rounding = Rounding::same(6.0);
    style.visuals.widgets.inactive.weak_bg_fill = palette.widget_bg;
    style.visuals.widgets.inactive.bg_fill = palette.widget_bg;
    style.visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0f32, palette.text_weak);
    style.visuals.widgets.hovered.weak_bg_fill = palette.widget_hover;
    style.visuals.widgets.hovered.bg_fill = palette.widget_hover;
    style.visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0f32, palette.text);
    style.visuals.widgets.active.weak_bg_fill = palette.accent_soft;
    style.visuals.widgets.active.bg_fill = palette.accent_soft;
    style.visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0f32, palette.accent);
    for widget in [
        &mut style.visuals.widgets.inactive,
        &mut style.visuals.widgets.hovered,
        &mut style.visuals.widgets.active,
    ] {
        widget.rounding = Rounding::same(6.0);
    }
    style.spacing.item_spacing = egui::vec2(8.0f32, 6.0f32);
    style.spacing.button_padding = egui::vec2(12.0f32, 6.0f32);
    style.spacing.window_margin = Margin::same(14.0f32);
    ctx.set_style_of(theme, style);
    // OS 窗口标题栏跟随应用主题（Windows 深浅色标题栏）。
    let system_theme = match mode {
        ThemeMode::Dark => egui::SystemTheme::Dark,
        ThemeMode::Light => egui::SystemTheme::Light,
    };
    ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(system_theme));
}

/// 延迟健康度配色。
pub fn latency_color(palette: &Palette, ok: bool, latency_ms: Option<f64>) -> Color32 {
    match (ok, latency_ms) {
        (false, _) => palette.bad,
        (true, Some(ms)) if ms <= 200.0 => palette.ok,
        (true, Some(ms)) if ms <= 500.0 => palette.warn,
        (true, Some(_)) => palette.bad,
        (true, None) => palette.text_weak,
    }
}

/// 状态色对应的柔和底色（芯片配色配对使用）。
pub fn soft_bg(palette: &Palette, color: Color32) -> Color32 {
    if color == palette.ok {
        palette.ok_soft
    } else if color == palette.warn {
        palette.warn_soft
    } else if color == palette.bad {
        palette.bad_soft
    } else {
        palette.chip_bg
    }
}

/// 统一卡片容器（1px 细边框 + 圆角 + 内边距）。
pub fn card(ui: &mut Ui, palette: &Palette, add_contents: impl FnOnce(&mut Ui)) {
    Frame::none()
        .fill(palette.card_bg)
        .stroke(egui::Stroke::new(1.0_f32, palette.border))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::same(12.0))
        .show(ui, add_contents);
}

/// 圆角信息芯片（非交互）：如「节点 75」「Gemini 10/75」。返回响应以便挂提示。
pub fn chip(ui: &mut Ui, _p: &Palette, text: &str, fg: Color32, bg: Color32) -> egui::Response {
    Frame::none()
        .fill(bg)
        .rounding(Rounding::same(9.0))
        .inner_margin(Margin::symmetric(8.0f32, 3.0f32))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg));
        })
        .response
}

/// 状态胶囊：● + 文字（在线绿 / 离线红）。
pub fn status_pill(ui: &mut Ui, p: &Palette, ok: bool, text: &str) {
    let (dot, bg) = if ok {
        (p.ok, p.ok_soft)
    } else {
        (p.bad, p.bad_soft)
    };
    Frame::none()
        .fill(bg)
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::symmetric(9.0f32, 3.0f32))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("●").color(dot).small());
                ui.label(RichText::new(text).color(if ok { p.ok } else { p.bad }));
            });
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_mode_persists_round_trip() {
        let path = std::env::temp_dir().join("BOOMRouter-desktop-theme-test.json");
        let _ = std::fs::remove_file(&path);
        // 文件不存在 → 报错而非默认值（调用方决定回退）。
        assert!(load_mode(&path).is_err());
        save_mode(&path, ThemeMode::Light).expect("save light");
        assert_eq!(load_mode(&path).expect("load light"), ThemeMode::Light);
        save_mode(&path, ThemeMode::Dark).expect("save dark");
        assert_eq!(load_mode(&path).expect("load dark"), ThemeMode::Dark);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn latency_colors_follow_thresholds() {
        assert_eq!(latency_color(&DARK, false, None), DARK.bad);
        assert_eq!(latency_color(&DARK, true, Some(50.0)), DARK.ok);
        assert_eq!(latency_color(&DARK, true, Some(300.0)), DARK.warn);
        assert_eq!(latency_color(&DARK, true, Some(900.0)), DARK.bad);
        assert_eq!(latency_color(&DARK, true, None), DARK.text_weak);
        // 浅色主题同样适用。
        assert_eq!(latency_color(&LIGHT, false, None), LIGHT.bad);
    }

    #[test]
    fn soft_bg_pairs_with_status_colors() {
        assert_eq!(soft_bg(&DARK, DARK.ok), DARK.ok_soft);
        assert_eq!(soft_bg(&DARK, DARK.warn), DARK.warn_soft);
        assert_eq!(soft_bg(&DARK, DARK.bad), DARK.bad_soft);
        assert_eq!(soft_bg(&DARK, DARK.text_weak), DARK.chip_bg);
    }

    #[test]
    fn theme_mode_toggles() {
        assert_eq!(ThemeMode::Dark.toggled(), ThemeMode::Light);
        assert_eq!(ThemeMode::Light.toggled(), ThemeMode::Dark);
    }
}
