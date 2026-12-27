//! 原生文件选择框（Win32 `GetOpenFileNameW`）。
//!
//! 桌面端用它做「从文件导入节点」；用户取消返回 `None`。

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

/// 弹出「打开文件」对话框；用户取消或出错返回 `None`。
///
/// `title` 是对话框标题。
pub fn pick_open_file(title: &str) -> Option<String> {
    // 文件名缓冲区（UTF-16）。
    let mut buffer = [0u16; 1024];
    // 过滤器：双 NUL 结尾的 "描述\0模式\0\0"。
    let filter: Vec<u16> = "所有文件\0*\0\0".encode_utf16().collect();
    let title_buffer: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let mut dialog = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: HWND(std::ptr::null_mut()),
        lpstrTitle: PCWSTR(title_buffer.as_ptr()),
        lpstrFilter: PCWSTR(filter.as_ptr()),
        nFilterIndex: 1,
        lpstrFile: PWSTR(buffer.as_mut_ptr()),
        nMaxFile: buffer.len() as u32,
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER,
        ..Default::default()
    };
    let accepted = unsafe { GetOpenFileNameW(&mut dialog) };
    if !accepted.as_bool() {
        return None;
    }
    let path = String::from_utf16_lossy(&buffer);
    let path = path.trim_end_matches('\0').trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}
