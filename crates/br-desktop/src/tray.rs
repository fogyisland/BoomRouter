//! Win32 托盘（Shell_NotifyIcon）：右键菜单「显示主窗口 / 退出」。
//!
//! 独立线程运行 Win32 消息循环；事件通过 channel 发回 UI。
//! 非 Windows 平台提供空实现，返回 `None` 保持接口一致。

#[cfg(windows)]
pub use self::windows_impl::{TrayEvent, spawn};

#[cfg(not(windows))]
pub use self::other_impl::{TrayEvent, spawn};

#[cfg(windows)]
mod windows_impl {
    use std::sync::mpsc;
    use std::sync::OnceLock;

    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        ShellExecuteW, Shell_NotifyIconW, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, NIF_ICON,
        NIF_MESSAGE, NIF_TIP,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DispatchMessageW,
        GetMessageW, GetCursorPos, LoadIconW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
        TrackPopupMenu, TranslateMessage, HMENU, MENU_ITEM_FLAGS, MSG, SW_SHOWNORMAL,
        TPM_BOTTOMALIGN, TPM_LEFTALIGN, WINDOW_EX_STYLE, WM_APP, WM_COMMAND, WM_DESTROY,
        WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW, IDI_APPLICATION,
    };

    /// 托盘自定义消息基址。
    const TRAY_CALLBACK: u32 = WM_APP + 1;
    /// 菜单项 ID：显示主窗口。
    const MENU_SHOW: u16 = 1001;
    /// 菜单项 ID：打开网页管理面板。
    const MENU_WEB: u16 = 1002;
    /// 菜单项 ID：退出程序。
    const MENU_EXIT: u16 = 1003;
    /// 托盘事件发送端（消息窗口过程线程访问）。
    static EVENT_TX: OnceLock<mpsc::Sender<TrayEvent>> = OnceLock::new();
    /// 网页管理面板 URL（来自 br.conf 的 api 地址，启动时注入）。
    static WEB_URL: OnceLock<String> = OnceLock::new();

    /// 托盘事件。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TrayEvent {
        /// 用户点了「显示主窗口」。
        Show,
        /// 用户点了「退出」。
        Exit,
    }

    /// 启动托盘线程；返回事件接收端。
    ///
    /// `web_url` 是网页管理面板地址（如 `http://127.0.0.1:19091/ui`），
    /// 右键菜单「打开网页面板」用它调起默认浏览器。
    pub fn spawn(web_url: &str) -> mpsc::Receiver<TrayEvent> {
        let _ = WEB_URL.set(web_url.to_string());
        let (event_tx, event_rx) = mpsc::channel::<TrayEvent>();
        EVENT_TX
            .set(event_tx)
            .expect("tray event channel already initialized");
        std::thread::Builder::new()
            .name("br-desktop-tray".to_string())
            .spawn(tray_thread)
            .expect("spawn tray thread");
        event_rx
    }

    /// 托盘线程入口：注册窗口类、创建消息窗口、加托盘图标、进消息循环。
    fn tray_thread() {
        unsafe {
            let instance = match GetModuleHandleW(None) {
                Ok(instance) => instance,
                Err(error) => {
                    eprintln!("托盘启动失败: GetModuleHandleW: {error}");
                    return;
                }
            };
            let class_name = w!("BoomingRouterTray");
            let class = WNDCLASSW {
                lpfnWndProc: Some(tray_wnd_proc),
                hInstance: instance.into(),
                lpszClassName: class_name,
                ..Default::default()
            };
            if RegisterClassW(&class) == 0 {
                eprintln!("托盘启动失败: RegisterClassW returned 0");
                return;
            }
            let hwnd = match CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                class_name,
                w!("BoomingRouter tray"),
                Default::default(),
                0,
                0,
                0,
                0,
                None,
                None,
                Some(instance.into()),
                None,
            ) {
                Ok(hwnd) => hwnd,
                Err(error) => {
                    eprintln!("托盘启动失败: CreateWindowExW: {error}");
                    return;
                }
            };
            if let Err(error) = add_tray_icon(hwnd) {
                eprintln!("托盘图标注册失败: {error}");
                return;
            }
            let mut message = MSG::default();
            while GetMessageW(&mut message, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            if let Err(error) = remove_tray_icon(hwnd) {
                eprintln!("托盘图标移除失败: {error}");
            }
        }
    }

    /// 注册托盘图标，点击消息走 `WM_APP+1`。
    fn add_tray_icon(hwnd: HWND) -> Result<(), String> {
        unsafe {
            // 内嵌图标资源 ID 1（build.rs 经 windres 写入 exe）。
            // 加载失败时退回系统默认应用图标（构建脚本保证资源存在，此路径仅兜底）。
            let icon = match GetModuleHandleW(None) {
                Ok(instance) => {
                    // MAKEINTRESOURCE(1)：Win32 契约中「整数形式的资源名」，并非真实
                    // 悬垂指针，clippy::manual_dangling_ptr 在此为误报。
                    #[allow(clippy::manual_dangling_ptr)]
                    LoadIconW(Some(instance.into()), PCWSTR(1 as *const u16))
                        .or_else(|_| LoadIconW(None, IDI_APPLICATION))
                }
                Err(_) => LoadIconW(None, IDI_APPLICATION),
            }
            .map_err(|error| format!("LoadIconW: {error}"))?;
            let mut data = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                // NIF_ICON 必须设置，否则 Explorer 忽略 hIcon 显示默认图标。
                uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                uCallbackMessage: TRAY_CALLBACK,
                hIcon: icon,
                ..Default::default()
            };
            set_tip(&mut data.szTip, "BoomingRouter");
            if !Shell_NotifyIconW(NIM_ADD, &data).as_bool() {
                return Err("Shell_NotifyIconW NIM_ADD failed".to_string());
            }
            Ok(())
        }
    }

    /// 移除托盘图标（退出前）。
    fn remove_tray_icon(hwnd: HWND) -> Result<(), String> {
        unsafe {
            let data = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                ..Default::default()
            };
            if !Shell_NotifyIconW(NIM_DELETE, &data).as_bool() {
                return Err("Shell_NotifyIconW NIM_DELETE failed".to_string());
            }
            Ok(())
        }
    }

    /// 写入托盘 tooltip（UTF-16，截断到 127 字符，保证 NUL 结尾）。
    fn set_tip(target: &mut [u16; 128], text: &str) {
        let chars: Vec<u16> = text.encode_utf16().take(127).collect();
        let len = chars.len();
        target[..len].copy_from_slice(&chars);
        target[len] = 0;
    }

    /// 消息窗口过程：托盘右键弹菜单，菜单命令转发事件，销毁时退出循环。
    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match message {
            TRAY_CALLBACK => {
                // 托盘回调：lparam 低位是鼠标消息，wparam 是图标 ID。
                // 左键单击 / 双击唤出主窗口；右键弹菜单。
                let mouse = (lparam.0 as u32) & 0xFFFF;
                if mouse == WM_LBUTTONUP || mouse == WM_LBUTTONDBLCLK {
                    if let Some(event_tx) = EVENT_TX.get() {
                        let _ = event_tx.send(TrayEvent::Show);
                    }
                } else if mouse == WM_RBUTTONUP {
                    show_context_menu(hwnd);
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                let item = (wparam.0 & 0xFFFF) as u16;
                match item {
                    MENU_SHOW => {
                        if let Some(event_tx) = EVENT_TX.get() {
                            let _ = event_tx.send(TrayEvent::Show);
                        }
                    }
                    MENU_WEB => open_web_panel(),
                    MENU_EXIT => {
                        if let Some(event_tx) = EVENT_TX.get() {
                            let _ = event_tx.send(TrayEvent::Exit);
                        }
                    }
                    _ => {}
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, message, wparam, lparam),
        }
    }

    /// 用默认浏览器打开网页管理面板。
    fn open_web_panel() {
        let Some(url) = WEB_URL.get() else {
            eprintln!("打开网页面板失败: URL 未初始化");
            return;
        };
        let wide: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            // ShellExecuteW 返回值 > 32 表示成功（HINSTANCE 伪句柄）。
            let result = ShellExecuteW(
                None,
                w!("open"),
                PCWSTR(wide.as_ptr()),
                None,
                None,
                SW_SHOWNORMAL,
            );
            if result.0 as isize <= 32 {
                eprintln!("打开网页面板失败: ShellExecuteW({url}) 返回 {:#x}", result.0 as isize);
            }
        }
    }

    /// 弹出右键菜单；菜单命令经 WM_COMMAND 回到窗口过程。
    unsafe fn show_context_menu(hwnd: HWND) {
        let menu: HMENU = match CreatePopupMenu() {
            Ok(menu) => menu,
            Err(error) => {
                eprintln!("托盘菜单创建失败: {error}");
                return;
            }
        };
        let append_result = AppendMenuW(menu, MENU_ITEM_FLAGS(0u32), MENU_SHOW as usize, w!("显示主窗口"))
            .and_then(|_| AppendMenuW(menu, MENU_ITEM_FLAGS(0u32), MENU_WEB as usize, w!("打开网页面板")))
            .and_then(|_| AppendMenuW(menu, MENU_ITEM_FLAGS(0u32), MENU_EXIT as usize, w!("退出")));
        if let Err(error) = append_result {
            eprintln!("托盘菜单填充失败: {error}");
            let _ = DestroyMenu(menu);
            return;
        }
        let mut point = POINT::default();
        let _ = GetCursorPos(&mut point);
        // TrackPopupMenu 需要前台窗口才能正确接收点击关闭。
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenu(
            menu,
            TPM_BOTTOMALIGN | TPM_LEFTALIGN,
            point.x,
            point.y,
            Some(0),
            hwnd,
            None,
        );
        let _ = DestroyMenu(menu);
    }
}

#[cfg(not(windows))]
mod other_impl {
    use std::sync::mpsc;

    /// 托盘事件（非 Windows 平台无托盘，仅保留类型）。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TrayEvent {
        Show,
        Exit,
    }

    /// 非 Windows 平台没有 Shell_NotifyIcon，明确不支持。
    pub fn spawn(web_url: &str) -> mpsc::Receiver<TrayEvent> {
        let _ = web_url;
        let (_tx, rx) = mpsc::channel();
        eprintln!("当前平台不支持托盘，仅以主窗口运行");
        rx
    }
}
