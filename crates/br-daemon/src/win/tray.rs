//! Windows 托盘图标。
//!
//! 在独立线程里跑 Win32 消息循环，右键菜单可以：
//!
//! - 打开 Web 管理面板；
//! - 开关系统代理；
//! - 开关开机自启；
//! - 退出守护进程。
//!
//! 菜单动作通过通道回传给守护进程的主循环处理。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use br_core::error::Result;

/// 托盘菜单触发的动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    /// 打开 Web 面板。
    OpenPanel,
    /// 切换系统代理。
    ToggleSystemProxy,
    /// 切换开机自启。
    ToggleAutostart,
    /// 退出守护进程。
    Shutdown,
}

/// 托盘图标共享状态（由守护进程更新）。
#[derive(Debug, Default)]
pub struct TrayState {
    /// 系统代理是否开启。
    pub system_proxy: AtomicBool,
    /// 开机自启是否开启。
    pub autostart: AtomicBool,
}

impl TrayState {
    /// 读取系统代理状态。
    pub fn system_proxy(&self) -> bool {
        self.system_proxy.load(Ordering::Relaxed)
    }

    /// 设置系统代理状态。
    pub fn set_system_proxy(&self, enabled: bool) {
        self.system_proxy.store(enabled, Ordering::Relaxed);
    }

    /// 读取开机自启状态。
    pub fn autostart(&self) -> bool {
        self.autostart.load(Ordering::Relaxed)
    }

    /// 设置开机自启状态。
    pub fn set_autostart(&self, enabled: bool) {
        self.autostart.store(enabled, Ordering::Relaxed);
    }
}

/// 托盘图标配置。
#[derive(Debug, Clone)]
pub struct TrayOptions {
    /// 提示文字。
    pub tip: String,
    /// Web 面板地址（菜单里展示）。
    pub panel_url: String,
}

/// 启动托盘图标（阻塞当前线程，直到收到退出消息）。
pub fn run(
    actions: tokio::sync::mpsc::UnboundedSender<TrayAction>,
    options: TrayOptions,
    state: Arc<TrayState>,
) -> Result<()> {
    #[cfg(windows)]
    {
        windows_tray::run(actions, options, state)
    }
    #[cfg(not(windows))]
    {
        use br_core::error::Error;
        let _ = (actions, options, state);
        Err(Error::unsupported("system tray is only available on Windows"))
    }
}

#[cfg(windows)]
mod windows_tray {
    use std::sync::Arc;

    use br_core::error::{Error, Result};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_SETVERSION,
        NOTIFYICONDATAW, NOTIFYICON_VERSION_4,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
        GetCursorPos, GetMessageW, LoadIconW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
        TrackPopupMenu, TranslateMessage, DispatchMessageW, IDI_APPLICATION, MF_CHECKED,
        MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, TPM_RIGHTBUTTON, WNDCLASSW,
    };

    use super::{TrayAction, TrayOptions, TrayState};

    /// 托盘回调消息。
    const WM_TRAY: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 1;
    /// 菜单项 ID。
    const MENU_PANEL: usize = 1001;
    const MENU_PROXY: usize = 1002;
    const MENU_AUTOSTART: usize = 1003;
    const MENU_QUIT: usize = 1004;

    /// 进程内共享的上下文。
    struct Context {
        actions: tokio::sync::mpsc::UnboundedSender<TrayAction>,
        options: TrayOptions,
        state: Arc<TrayState>,
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY => {
                let event = (lparam.0 & 0xffff) as u32;
                if event == windows::Win32::UI::WindowsAndMessaging::WM_RBUTTONUP
                    || event == windows::Win32::UI::WindowsAndMessaging::WM_CONTEXTMENU
                {
                    show_menu(hwnd);
                } else if event == windows::Win32::UI::WindowsAndMessaging::WM_LBUTTONDBLCLK {
                    if let Ok(context) = fetch_context(hwnd) {
                        let _ = context.actions.send(TrayAction::OpenPanel);
                    }
                }
                LRESULT(0)
            }
            windows::Win32::UI::WindowsAndMessaging::WM_COMMAND => {
                let id = wparam.0 & 0xffff;
                if let Ok(context) = fetch_context(hwnd) {
                    let action = match id {
                        MENU_PANEL => Some(TrayAction::OpenPanel),
                        MENU_PROXY => Some(TrayAction::ToggleSystemProxy),
                        MENU_AUTOSTART => Some(TrayAction::ToggleAutostart),
                        MENU_QUIT => Some(TrayAction::Shutdown),
                        _ => None,
                    };
                    if let Some(action) = action {
                        let _ = context.actions.send(action);
                    }
                }
                LRESULT(0)
            }
            windows::Win32::UI::WindowsAndMessaging::WM_DESTROY => {
                unsafe {
                    PostQuitMessage(0);
                }
                LRESULT(0)
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    unsafe fn fetch_context(hwnd: HWND) -> Result<&'static Context> {
        let pointer = windows::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
            hwnd,
            windows::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
        ) as *const Context;
        if pointer.is_null() {
            return Err(Error::internal("tray window has no context"));
        }
        Ok(&*pointer)
    }

    unsafe fn show_menu(hwnd: HWND) {
        let Ok(context) = fetch_context(hwnd) else {
            return;
        };
        let Ok(menu) = (unsafe { CreatePopupMenu() }) else {
            return;
        };
        let proxy_checked = if context.state.system_proxy() {
            MF_CHECKED
        } else {
            MF_UNCHECKED
        };
        let autostart_checked = if context.state.autostart() {
            MF_CHECKED
        } else {
            MF_UNCHECKED
        };
        let panel = wide(&context.options.panel_url);
        unsafe {
            let _ = AppendMenuW(menu, MF_STRING, MENU_PANEL, PCWSTR(panel.as_ptr()));
            let _ = AppendMenuW(menu, MF_STRING | proxy_checked, MENU_PROXY, PCWSTR(wide("系统代理").as_ptr()));
            let _ = AppendMenuW(
                menu,
                MF_STRING | autostart_checked,
                MENU_AUTOSTART,
                PCWSTR(wide("开机自启").as_ptr()),
            );
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(menu, MF_STRING, MENU_QUIT, PCWSTR(wide("退出").as_ptr()));
        }
        let mut point = POINT::default();
        unsafe {
            let _ = GetCursorPos(&mut point);
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON,
                point.x,
                point.y,
                None,
                hwnd,
                None,
            );
            let _ = DestroyMenu(menu);
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 在当前线程运行托盘消息循环。
    pub(super) fn run(
        actions: tokio::sync::mpsc::UnboundedSender<TrayAction>,
        options: TrayOptions,
        state: Arc<TrayState>,
    ) -> Result<()> {
        unsafe {
            let class_name = wide("BoomingRouterTray");
            let instance = GetModuleHandleW(None)
                .map_err(|error| Error::internal(format!("get module handle failed: {error}")))?;
            let class = WNDCLASSW {
                style: windows::Win32::UI::WindowsAndMessaging::WNDCLASS_STYLES(0),
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: instance.into(),
                hIcon: HICON::default(),
                hCursor: HCURSOR::default(),
                hbrBackground: HBRUSH::default(),
                lpszMenuName: PCWSTR::null(),
                lpszClassName: PCWSTR(class_name.as_ptr()),
            };
            RegisterClassW(&class);
            let title = wide("BoomingRouter");
            let hwnd = CreateWindowExW(
                windows::Win32::UI::WindowsAndMessaging::WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(title.as_ptr()),
                windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                None,
                None,
                Some(instance.into()),
                None,
            )
            .map_err(|error| Error::internal(format!("create tray window failed: {error}")))?;

            let context = Box::new(Context {
                actions,
                options: options.clone(),
                state,
            });
            let context_ptr = Box::into_raw(context);
            windows::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW(
                hwnd,
                windows::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
                context_ptr as isize,
            );

            let icon = LoadIconW(None, IDI_APPLICATION)
                .map_err(|error| Error::internal(format!("load tray icon failed: {error}")))?;
            let mut data = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                uCallbackMessage: WM_TRAY,
                hIcon: icon,
                ..Default::default()
            };
            let tip = wide(&options.tip);
            let tip_len = tip.len().min(data.szTip.len() - 1);
            data.szTip[..tip_len].copy_from_slice(&tip[..tip_len]);
            if !Shell_NotifyIconW(NIM_ADD, &data).as_bool() {
                return Err(Error::internal("failed to add the tray icon"));
            }
            let mut version = data;
            version.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            version.Anonymous = windows::Win32::UI::Shell::NOTIFYICONDATAW_0 {
                uVersion: NOTIFYICON_VERSION_4,
            };
            let _ = Shell_NotifyIconW(NIM_SETVERSION, &version);

            let mut message: MSG = std::mem::zeroed();
            loop {
                let result = GetMessageW(&mut message, None, 0, 0);
                if !result.as_bool() {
                    break;
                }
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }

            let _ = Shell_NotifyIconW(NIM_DELETE, &data);
            let _ = DestroyWindow(hwnd);
            // 释放上下文
            drop(Box::from_raw(context_ptr));
        }
        Ok(())
    }

    use windows::Win32::UI::WindowsAndMessaging::{HCURSOR, HICON};
    use windows::Win32::Graphics::Gdi::HBRUSH;
}
