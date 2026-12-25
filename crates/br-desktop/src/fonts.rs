//! 中文字体加载：egui 内置字体只覆盖拉丁字形，直接用会显示为方框乱码。
//!
//! 从 Windows 系统字体目录按优先级加载 CJK 字体并注入 egui，
//! 全部失败时返回结构化错误（不静默降级为乱码界面）。

use std::fs;
use std::path::{Path, PathBuf};

use egui::{FontData, FontDefinitions, FontFamily};

/// 依次尝试的系统字体（微软雅黑 → 黑体 → 宋体），全部为 Windows 自带。
const CJK_FONT_CANDIDATES: [&str; 3] = ["msyh.ttc", "simhei.ttf", "simsun.ttc"];

/// 把系统 CJK 字体注入 egui 上下文。
///
/// 注入位置放在家族列表末尾：拉丁字形仍由默认字体渲染，
/// 缺失的 CJK 字形按顺序回退到本字体（egui 0.29 按字形覆盖自动回退）。
pub fn install(ctx: &egui::Context) -> Result<(), String> {
    let bytes = load_cjk_font_bytes()?;
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert("cjk".to_owned(), FontData::from_owned(bytes));
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .push("cjk".to_owned());
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .push("cjk".to_owned());
    ctx.set_fonts(fonts);
    Ok(())
}

/// 从系统字体目录读取第一个存在的 CJK 字体文件。
fn load_cjk_font_bytes() -> Result<Vec<u8>, String> {
    let fonts_dir = system_fonts_dir()?;
    for name in CJK_FONT_CANDIDATES {
        let path = fonts_dir.join(name);
        match fs::read(&path) {
            Ok(bytes) if !bytes.is_empty() => return Ok(bytes),
            Ok(_) => continue,
            Err(error) => continue_next(&path, &error),
        }
    }
    Err(format!(
        "系统字体目录 {} 中找不到任何 CJK 字体（{}）",
        fonts_dir.display(),
        CJK_FONT_CANDIDATES.join(", ")
    ))
}

/// 解析系统字体目录：优先 `WINDIR` 环境变量，缺省回退 `C:\Windows`。
fn system_fonts_dir() -> Result<PathBuf, String> {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
    let dir = Path::new(&windir).join("Fonts");
    if dir.is_dir() {
        Ok(dir)
    } else {
        Err(format!("系统字体目录不存在: {}", dir.display()))
    }
}

/// 记录单个候选字体读取失败的原因后继续尝试下一个。
fn continue_next(path: &Path, error: &std::io::Error) {
    eprintln!("[fonts] 跳过字体 {}: {error}", path.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 系统字体目录存在() {
        let dir = system_fonts_dir().expect("Windows 系统必有 Fonts 目录");
        assert!(dir.is_dir());
    }

    #[test]
    fn 能加载至少一个系统中文字体() {
        let bytes = load_cjk_font_bytes().expect("Windows 自带雅黑/黑体/宋体之一");
        // ttf/otf/ttc 文件头四种字节模式之一（ttf: 0001xxxx, otf: OTTO, ttc: ttcf）
        let is_known_font = bytes.len() > 12
            && (bytes[0..4] == [0x74, 0x74, 0x63, 0x66] // "ttcf"
                || bytes[0..4] == *b"OTTO"
                || (bytes[0] == 0x00 && bytes[1] == 0x01));
        assert!(is_known_font, "读到的文件不是合法字体格式");
    }
}
