//! Win32 托盘（Shell_NotifyIcon）：右键菜单「显示主窗口 / 退出」。
//!
//! 独立线程运行 Win32 消息循环；事件通过 channel 发回 UI。
//! 非 Windows 平台提供空实现，返回 `None` 保持接口一致。

#[cfg(windows)]
pub use self::windows_impl::{
    hide_main_window, is_ready, register_ctx, set_tooltip, set_web_url, show_balloon, spawn,
    TrayEvent,
};

#[cfg(not(windows))]
pub use self::other_impl::{
    hide_main_window, is_ready, register_ctx, set_tooltip, set_web_url, show_balloon, spawn,
    TrayEvent,
};

#[cfg(windows)]
mod windows_impl {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::sync::OnceLock;

    use windows::core::{w, BOOL, PCWSTR};
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        ShellExecuteW, Shell_NotifyIconW, NIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NOTIFYICONDATAW, NIF_ICON, NIF_MESSAGE, NIF_TIP,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DispatchMessageW,
        EnumWindows, FindWindowW, GetMessageW, GetCursorPos, GetWindowTextW,
        GetWindowThreadProcessId, IsIconic, LoadIconW, PostMessageW, PostQuitMessage,
        RegisterClassW, SetForegroundWindow, ShowWindow, TrackPopupMenu, TranslateMessage, HMENU,
        MENU_ITEM_FLAGS, MSG, SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWNORMAL, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        TPM_RETURNCMD, TPM_RIGHTBUTTON, WINDOW_EX_STYLE, WM_APP, WM_COMMAND, WM_CONTEXTMENU,
        WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
        CS_DBLCLKS, IDI_APPLICATION,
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
    /// 网页管理面板 URL（来自 BOOMRouter.conf 的 api 地址，启动时注入）。
    static WEB_URL: OnceLock<std::sync::Mutex<String>> = OnceLock::new();
    /// 托盘悬浮提示（当前代理地址与端口）。
    static TOOLTIP: OnceLock<std::sync::Mutex<String>> = OnceLock::new();
    /// egui 上下文（窗口隐藏到托盘时用于立即唤醒 UI 线程处理 Show/Exit 事件）。
    static UI_CTX: OnceLock<egui::Context> = OnceLock::new();
    /// 托盘图标是否已注册成功：UI 据此决定「关闭 = 隐藏到托盘」还是降级为最小化到任务栏。
    static TRAY_READY: AtomicBool = AtomicBool::new(false);

    /// 注册 egui 上下文，便于托盘事件立即触发重绘。
    pub fn register_ctx(ctx: &egui::Context) {
        let _ = UI_CTX.set(ctx.clone());
    }

    /// 主窗口标题（与 eframe::run_native / ViewportBuilder 保持一致）。
    const MAIN_WINDOW_TITLE: &str = "BOOMRouter";

    /// 在**本进程内**按标题查找主窗口句柄。
    ///
    /// 用 EnumWindows + GetWindowThreadProcessId 过滤当前进程，避免命中同名窗口
    /// （例如 WPF 客户端的主窗口标题也是 BOOMRouter）。
    fn find_main_window() -> Option<HWND> {
        struct Search {
            pid: u32,
            title: Vec<u16>,
            found: Option<HWND>,
        }

        unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let search = &mut *(lparam.0 as *mut Search);
            let mut pid: u32 = 0;
            let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid != search.pid {
                return BOOL(1);
            }
            let mut buffer = [0u16; 256];
            let len = GetWindowTextW(hwnd, &mut buffer);
            if len > 0 {
                let title = String::from_utf16_lossy(&buffer[..len as usize]);
                if title == String::from_utf16_lossy(&search.title) {
                    search.found = Some(hwnd);
                    return BOOL(0);
                }
            }
            BOOL(1)
        }

        let mut search = Search {
            pid: std::process::id(),
            title: MAIN_WINDOW_TITLE.encode_utf16().collect(),
            found: None,
        };
        unsafe {
            let _ = EnumWindows(Some(enum_proc), LPARAM(&mut search as *mut Search as isize));
        }
        search.found
    }

    /// 直接把主窗口显示出来。
    ///
    /// 必须走 Win32 而不是 egui 的 viewport 命令：窗口被隐藏后 paint 事件停止，
    /// eframe 不再执行 App::update()，UI 线程收不到托盘事件，egui 命令永远发不出去。
    fn show_main_window() {
        let Some(hwnd) = find_main_window() else {
            return;
        };
        unsafe {
            let _ = ShowWindow(hwnd, if IsIconic(hwnd).as_bool() { SW_RESTORE } else { SW_SHOW });
            let _ = SetForegroundWindow(hwnd);
        }
    }

    /// 把主窗口藏起来（开机自启 `--hidden`：只留托盘图标）。
    ///
    /// eframe 会在首帧渲染后强制 `set_visible(true)`（避免启动白闪），
    /// 所以 `ViewportBuilder::with_visible(false)` 无效，必须自己用 Win32 隐藏。
    pub fn hide_main_window() -> bool {
        let Some(hwnd) = find_main_window() else {
            return false;
        };
        unsafe {
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
        true
    }

    fn send_tray_event(event: TrayEvent) {
        if let Some(event_tx) = EVENT_TX.get() {
            let _ = event_tx.send(event);
        }
        if let Some(ctx) = UI_CTX.get() {
            ctx.request_repaint();
        }
    }

    /// 动态更新托盘「打开网页面板」目标 URL（例如用户在设置里改了控制接口端口后）。
    pub fn set_web_url(web_url: &str) {
        let lock = WEB_URL.get_or_init(|| std::sync::Mutex::new(String::new()));
        if let Ok(mut guard) = lock.lock() {
            *guard = web_url.to_string();
        }
    }

    /// 更新托盘**悬浮提示**（鼠标停在图标上时显示）。
    ///
    /// 例如「代理 127.0.0.1:10808 / 全局 · 节点 香港 B04」。
    /// 内部走 `Shell_NotifyIconW(NIM_MODIFY)`（只带 `NIF_TIP`，不碰图标本身）。
    pub fn set_tooltip(text: &str) {
        let lock = TOOLTIP.get_or_init(|| std::sync::Mutex::new(String::new()));
        if let Ok(mut guard) = lock.lock() {
            *guard = text.to_string();
        }
        if !is_ready() {
            return;
        }
        unsafe {
            let Ok(hwnd) = FindWindowW(w!("BOOMRouterDesktopTray"), PCWSTR::null()) else {
                return;
            };
            if hwnd.0.is_null() {
                return;
            }
            let mut data = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                // 只带 NIF_TIP：只改悬浮提示，不影响图标与回调消息。
                uFlags: NIF_TIP,
                ..Default::default()
            };
            set_wide(&mut data.szTip, text);
            let _ = Shell_NotifyIconW(NIM_MODIFY, &data);
        }
    }

    /// 托盘图标是否可用（图标注册成功且消息循环在跑）。
    pub fn is_ready() -> bool {
        TRAY_READY.load(Ordering::SeqCst)
    }

    /// 弹出托盘气泡提示（仅在托盘图标可用时生效）。
    ///
    /// 从 UI 线程直接 `Shell_NotifyIconW(NIM_MODIFY)`：图标按 `hWnd + uID` 标识，
    /// shell 自行串行化，不要求调用线程拥有该窗口。
    pub fn show_balloon(title: &str, text: &str) {
        if !is_ready() {
            return;
        }
        unsafe {
            let Ok(hwnd) = FindWindowW(w!("BOOMRouterDesktopTray"), PCWSTR::null()) else {
                return;
            };
            if hwnd.0.is_null() {
                return;
            }
            let mut data = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                uFlags: NIF_INFO,
                ..Default::default()
            };
            set_wide(&mut data.szInfo, text);
            set_wide(&mut data.szInfoTitle, title);
            let _ = Shell_NotifyIconW(NIM_MODIFY, &data);
        }
    }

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
        set_web_url(web_url);
        let (event_tx, event_rx) = mpsc::channel::<TrayEvent>();
        EVENT_TX
            .set(event_tx)
            .expect("tray event channel already initialized");
        std::thread::Builder::new()
            .name("BOOMRouter-desktop-tray".to_string())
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
            // 桌面端专用类名：BOOMRouter-daemon 的托盘类名同为 BOOMRouterTray，
            // 跨进程 FindWindowW 会命中守护进程的窗口（气泡提示会打到错误图标上）。
            let class_name = w!("BOOMRouterDesktopTray");
            let class = WNDCLASSW {
                // CS_DBLCLKS：不注册该类样式，系统永远不会发 WM_LBUTTONDBLCLK（双击只会被当成两次单击）。
                style: CS_DBLCLKS,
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
                w!("BOOMRouter tray"),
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
            TRAY_READY.store(true, Ordering::SeqCst);
            let mut message = MSG::default();
            while GetMessageW(&mut message, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            TRAY_READY.store(false, Ordering::SeqCst);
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
            set_wide(&mut data.szTip, "BOOMRouter 桌面端");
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

    /// 写入定长 UTF-16 缓冲（截断到 len-1，保证 NUL 结尾）：tooltip 与气泡文本共用。
    fn set_wide(target: &mut [u16], text: &str) {
        let max = target.len().saturating_sub(1);
        let chars: Vec<u16> = text.encode_utf16().take(max).collect();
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
                // WM_CONTEXTMENU 必须一并处理：新版 Windows 任务栏在不少环境下只发它、不发 WM_RBUTTONUP。
                let mouse = (lparam.0 as u32) & 0xFFFF;
                if mouse == WM_LBUTTONUP || mouse == WM_LBUTTONDBLCLK {
                    // 直接用 Win32 唤出窗口（egui 隐藏后事件循环已停），再通知 UI 同步状态。
                    show_main_window();
                    send_tray_event(TrayEvent::Show);
                } else if mouse == WM_RBUTTONUP || mouse == WM_CONTEXTMENU {
                    let chosen = show_context_menu(hwnd);
                    if chosen != 0 {
                        handle_menu_command(hwnd, chosen);
                    }
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                // 兜底：未使用 TPM_RETURNCMD 的路径仍会走 WM_COMMAND。
                handle_menu_command(hwnd, (wparam.0 & 0xFFFF) as u16);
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
        let url = WEB_URL
            .get()
            .and_then(|lock| lock.lock().ok().map(|g| g.clone()))
            .filter(|s| !s.is_empty());
        let Some(url) = url else {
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

    /// 处理菜单命令（右键菜单经 TPM_RETURNCMD 直接返回，或经 WM_COMMAND 回调）。
    unsafe fn handle_menu_command(hwnd: HWND, item: u16) {
        match item {
            MENU_SHOW => {
                // 同左键单击：直接 Win32 唤出，egui 事件循环停摆时只有这条路有效。
                show_main_window();
                send_tray_event(TrayEvent::Show);
            }
            MENU_WEB => open_web_panel(),
            MENU_EXIT => {
                let _ = remove_tray_icon(hwnd);
                send_tray_event(TrayEvent::Exit);
                PostQuitMessage(0);
                // 若主窗口处于隐藏状态导致 eframe 未立即退出，1.5s 后兜底结束进程（留足停止 daemon 的时间）。
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                    std::process::exit(0);
                });
            }
            _ => {}
        }
    }

    /// 弹出右键菜单并返回选中的命令 ID（0 = 用户取消或创建失败）。
    ///
    /// - `TPM_RETURNCMD`：直接拿返回值派发，不依赖 WM_COMMAND（隐藏窗口未获前台时命令会丢）。
    /// - `TPM_RIGHTBUTTON`：菜单项响应右键。
    /// - 菜单关闭后补发 `WM_NULL`：不补会出现「菜单残留 / 下次弹不出来」的经典问题。
    unsafe fn show_context_menu(hwnd: HWND) -> u16 {
        let menu: HMENU = match CreatePopupMenu() {
            Ok(menu) => menu,
            Err(error) => {
                eprintln!("托盘菜单创建失败: {error}");
                return 0;
            }
        };
        let append_result = AppendMenuW(menu, MENU_ITEM_FLAGS(0u32), MENU_SHOW as usize, w!("显示主窗口"))
            .and_then(|_| AppendMenuW(menu, MENU_ITEM_FLAGS(0u32), MENU_WEB as usize, w!("打开网页面板")))
            .and_then(|_| AppendMenuW(menu, MENU_ITEM_FLAGS(0u32), MENU_EXIT as usize, w!("退出")));
        if let Err(error) = append_result {
            eprintln!("托盘菜单填充失败: {error}");
            let _ = DestroyMenu(menu);
            return 0;
        }
        let mut point = POINT::default();
        let _ = GetCursorPos(&mut point);
        // TrackPopupMenu 需要前台窗口才能正确接收点击关闭。
        let _ = SetForegroundWindow(hwnd);
        let chosen = TrackPopupMenu(
            menu,
            TPM_BOTTOMALIGN | TPM_LEFTALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
            point.x,
            point.y,
            Some(0),
            hwnd,
            None,
        );
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(menu);
        (chosen.0 as i64 & 0xFFFF) as u16
    }
}

#[cfg(not(windows))]
mod other_impl {
    use std::sync::mpsc;

    /// 非 Windows 平台没有托盘。
    pub fn is_ready() -> bool {
        false
    }

    /// 非 Windows 平台没有托盘，气泡提示为空操作。
    pub fn show_balloon(_title: &str, _text: &str) {}

    /// 托盘事件（非 Windows 平台无托盘，仅保留类型）。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TrayEvent {
        Show,
        Exit,
    }

    pub fn register_ctx(_ctx: &egui::Context) {}

    pub fn set_web_url(_web_url: &str) {}

    /// 非 Windows 平台没有主窗口，隐藏为空操作。
    pub fn hide_main_window() -> bool {
        false
    }

    /// 非 Windows 平台没有托盘，悬浮提示为空操作。
    pub fn set_tooltip(_text: &str) {}

    /// 非 Windows 平台没有 Shell_NotifyIcon，明确不支持。
    pub fn spawn(web_url: &str) -> mpsc::Receiver<TrayEvent> {
        let _ = web_url;
        let (_tx, rx) = mpsc::channel();
        eprintln!("当前平台不支持托盘，仅以主窗口运行");
        rx
    }
}
