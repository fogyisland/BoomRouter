//! 桌面快捷方式（`.lnk`），通过 `IShellLinkW` + `IPersistFile` 创建。

use std::path::Path;

use br_core::error::{Error, Result};
use windows::core::{Interface, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Com::IPersistFile;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 创建一个指向 `target` 的快捷方式。
pub fn create(
    link_path: &Path,
    target: &Path,
    arguments: &str,
    description: &str,
) -> Result<()> {
    if link_path.as_os_str().is_empty() {
        return Err(Error::config("shortcut path must not be empty"));
    }
    let target_text = target.to_string_lossy().to_string();
    let target_wide = wide(&target_text);
    let arguments_wide = wide(arguments);
    let description_wide = wide(description);
    let link_wide = wide(&link_path.to_string_lossy());

    unsafe {
        let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        if init.is_err() {
            return Err(Error::internal(format!(
                "CoInitializeEx failed for shortcut creation: 0x{:08x}",
                init.0
            )));
        }
        let result = (|| -> Result<()> {
            let link: IShellLinkW = CoCreateInstance(
                &ShellLink,
                None,
                CLSCTX_INPROC_SERVER,
            )
            .map_err(|error| {
                Error::internal(format!("create shell link failed: {error}"))
            })?;
            link.SetPath(PCWSTR(target_wide.as_ptr()))
                .map_err(|error| {
                    Error::internal(format!("set shortcut target failed: {error}"))
                })?;
            link.SetArguments(PCWSTR(arguments_wide.as_ptr()))
                .map_err(|error| {
                    Error::internal(format!("set shortcut arguments failed: {error}"))
                })?;
            link.SetDescription(PCWSTR(description_wide.as_ptr()))
                .map_err(|error| {
                    Error::internal(format!("set shortcut description failed: {error}"))
                })?;
            if let Some(parent) = link_path.parent() {
                let parent_wide = wide(&parent.to_string_lossy());
                let _ = link.SetWorkingDirectory(PCWSTR(parent_wide.as_ptr()));
            }
            let persist: IPersistFile = link.cast().map_err(|error| {
                Error::internal(format!("query persist file interface failed: {error}"))
            })?;
            persist
                .Save(PCWSTR(link_wide.as_ptr()), true)
                .map_err(|error| {
                    Error::internal(format!("save shortcut failed: {error}"))
                })?;
            Ok(())
        })();
        CoUninitialize();
        result
    }
}
