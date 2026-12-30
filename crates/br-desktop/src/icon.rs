//! 内嵌应用图标解析（`assets/br-icon.ico`，由 `scripts/gen_desktop_icon.py` 生成）。
//!
//! 用途：
//! 1. `egui::IconData`：主窗口/任务栏图标（`ViewportBuilder::with_icon`）；
//! 2. 托盘图标经由 exe 内嵌资源加载（build.rs + windres），不在此处。
//!
//! 只支持本仓库生成的格式：32 位 BMP 帧（BITMAPINFOHEADER + 自底向上 BGRA
//! XOR 数据 + AND 掩码），不解析 PNG 帧——格式受构建脚本控制，保持解析器极小。

use egui::IconData;

/// 内嵌图标文件（构建期嵌入，运行期零 IO）。
const ICON_BYTES: &[u8] = include_bytes!("../assets/br-icon.ico");

/// 一个图标帧的元信息。
struct FrameEntry {
    width: u32,
    height: u32,
    /// 图像数据（BITMAPINFOHEADER 起）在文件中的偏移。
    offset: usize,
    /// 图像数据长度（含 XOR 与 AND 掩码）。
    len: usize,
}

/// 解析 ICO 目录，返回全部帧（不含图像数据校验）。
fn parse_entries(bytes: &[u8]) -> Result<Vec<FrameEntry>, String> {
    if bytes.len() < 6 {
        return Err("ico too small".to_string());
    }
    let reserved = u16::from_le_bytes([bytes[0], bytes[1]]);
    let image_type = u16::from_le_bytes([bytes[2], bytes[3]]);
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    if reserved != 0 || image_type != 1 {
        return Err(format!("not an icon file (type={image_type})"));
    }
    let need = 6 + count * 16;
    if bytes.len() < need {
        return Err("ico directory truncated".to_string());
    }
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let base = 6 + index * 16;
        // 宽/高为 0 表示 256（ICO 规范）。
        let width = if bytes[base] == 0 { 256 } else { bytes[base] as u32 };
        let height = if bytes[base + 1] == 0 { 256 } else { bytes[base + 1] as u32 };
        let len = u32::from_le_bytes([
            bytes[base + 8],
            bytes[base + 9],
            bytes[base + 10],
            bytes[base + 11],
        ]) as usize;
        let offset = u32::from_le_bytes([
            bytes[base + 12],
            bytes[base + 13],
            bytes[base + 14],
            bytes[base + 15],
        ]) as usize;
        if offset + len > bytes.len() {
            return Err(format!("frame {index} out of bounds"));
        }
        entries.push(FrameEntry { width, height, offset, len });
    }
    if entries.is_empty() {
        return Err("ico has no frames".to_string());
    }
    Ok(entries)
}

/// 选一个尺寸最接近 `target` 的帧。
fn pick_frame(entries: &[FrameEntry], target: u32) -> &FrameEntry {
    entries
        .iter()
        .min_by_key(|frame| frame.width.abs_diff(target))
        .expect("entries non-empty")
}

/// 解析指定尺寸（就近取帧）为 top-down RGBA 数据。
///
/// 返回 `(width, height, rgba)`。
pub fn rgba_nearest(target: u32) -> Result<(u32, u32, Vec<u8>), String> {
    let entries = parse_entries(ICON_BYTES)?;
    let frame = pick_frame(&entries, target);
    decode_bgra_frame(ICON_BYTES, frame)
}

/// 解析 BMP 帧（BITMAPINFOHEADER + 自底向上 BGRA + AND 掩码）为 top-down RGBA。
fn decode_bgra_frame(bytes: &[u8], frame: &FrameEntry) -> Result<(u32, u32, Vec<u8>), String> {
    let data = &bytes[frame.offset..frame.offset + frame.len];
    if data.len() < 40 {
        return Err("frame header truncated".to_string());
    }
    let bit_count = u16::from_le_bytes([data[14], data[15]]);
    if bit_count != 32 {
        return Err(format!("unsupported bit count {bit_count} (expect 32)"));
    }
    let width = frame.width;
    let height = frame.height;
    let expected_xor = (width * height * 4) as usize;
    // BITMAPINFOHEADER 后是 XOR 数据；AND 掩码（若有）在 XOR 之后，直接忽略
    // ——生成脚本保证 32 位帧带完整 alpha。
    if data.len() < 40 + expected_xor {
        return Err("frame pixel data truncated".to_string());
    }
    let xor = &data[40..40 + expected_xor];
    let mut rgba = Vec::with_capacity(expected_xor);
    // 自底向上逐行 → 翻转为 top-down；BGRA → RGBA。
    for y in (0..height).rev() {
        let row_start = (y * width * 4) as usize;
        for pixel in xor[row_start..row_start + (width * 4) as usize].chunks_exact(4) {
            rgba.push(pixel[2]); // R
            rgba.push(pixel[1]); // G
            rgba.push(pixel[0]); // B
            rgba.push(pixel[3]); // A
        }
    }
    Ok((width, height, rgba))
}

/// 构造 egui 窗口图标（尺寸就近）。
pub fn egui_icon(target: u32) -> Result<IconData, String> {
    let (width, height, rgba) = rgba_nearest(target)?;
    Ok(IconData {
        width,
        height,
        rgba,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_embedded_frames() {
        let entries = parse_entries(ICON_BYTES).expect("parse ico");
        let sizes: Vec<u32> = entries.iter().map(|frame| frame.width).collect();
        assert_eq!(sizes, vec![256, 128, 64, 48, 32, 24, 16]);
        for frame in &entries {
            assert_eq!(frame.width, frame.height, "frames must be square");
            assert!(frame.offset + frame.len <= ICON_BYTES.len());
        }
    }

    #[test]
    fn decodes_32px_frame_as_rgba() {
        let (width, height, rgba) = rgba_nearest(32).expect("decode 32px");
        assert_eq!((width, height), (32, 32));
        assert_eq!(rgba.len(), (32 * 32 * 4) as usize);
        let pixels: Vec<[u8; 4]> = rgba.chunks_exact(4).map(|p| [p[0], p[1], p[2], p[3]]).collect();
        // 圆角方块图标：应存在不透明的高饱和蓝底像素与透明圆角像素。
        assert!(
            pixels
                .iter()
                .any(|p| p[3] == 255 && p[2] > 200 && p[0] < 140),
            "should contain opaque bright blue gradient pixels"
        );
        assert!(pixels.iter().any(|p| p[3] < 64), "rounded corners should be transparent");
        // 应存在白色路由箭头像素。
        assert!(
            pixels.iter().any(|p| p[3] > 224 && p[0] > 224 && p[1] > 224 && p[2] > 224),
            "icon should contain white route mark pixels"
        );
        // 应存在琥珀色星芒像素（BOOM 焦点）。
        assert!(
            pixels
                .iter()
                .any(|p| p[3] > 200 && p[0] > 0xC0 && p[1] > 0x80 && p[1] < 0xD0 && p[2] < 0x60),
            "icon should contain amber spark pixels"
        );
    }

    #[test]
    fn egui_icon_provides_valid_dimensions() {
        let icon = egui_icon(64).expect("egui icon");
        assert!(icon.width == 64 || icon.width == 48, "nearest frame for 64");
        assert_eq!(icon.rgba.len(), (icon.width * icon.height * 4) as usize);
    }
}
