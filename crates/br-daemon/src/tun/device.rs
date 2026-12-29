//! TUN 设备抽象：读写 IP 包。
//!
//! 真实实现是 Wintun（`wintun.dll` 动态加载），测试用内存实现。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use br_core::error::Result;

/// TUN 设备的取消令牌：置位后读线程退出。
#[derive(Clone, Debug)]
pub struct TunCancel {
    flag: Arc<AtomicBool>,
}

impl TunCancel {
    /// 新建一个未取消的令牌。
    pub fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
        }
    }

    /// 请求读线程退出。
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    /// 是否已请求退出。
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

impl Default for TunCancel {
    fn default() -> Self {
        Self::new()
    }
}

/// TUN 设备：收发 IP 包。
pub trait TunDevice: Send {
    /// 设备里是否还有待接收的包。
    fn has_pending(&self) -> bool;

    /// 读取一个 IP 包；返回 `None` 表示设备已关闭。
    fn receive(&mut self) -> Option<Vec<u8>>;

    /// 写出一个 IP 包。
    fn send(&mut self, packet: &[u8]) -> Result<()>;

    /// 设备说明（用于日志）。
    fn description(&self) -> String {
        "tun device".to_string()
    }

    /// 是否已被请求关闭（读线程据此退出）。
    ///
    /// Android 上 TUN 的 fd 是字符设备，shutdown() 无效（返回 ENOTSOCK），
    /// 只能靠这个标志让读线程主动退出 —— 它退出后才会关掉 dup 出来的描述符，
    /// 内核才会摘掉 VPN 接口。
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// 内存设备：用于测试与回环验证。
#[derive(Default)]
pub struct MemoryDevice {
    incoming: std::collections::VecDeque<Vec<u8>>,
    outgoing: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>>,
}

impl MemoryDevice {
    /// 新建空设备。
    pub fn new() -> Self {
        Self::default()
    }

    /// 注入一个待读取的 IP 包。
    pub fn push_incoming(&mut self, packet: Vec<u8>) {
        self.incoming.push_back(packet);
    }

    /// 取出已发出的 IP 包（设备线程写入，测试读取）。
    pub fn pop_outgoing(&self) -> Option<Vec<u8>> {
        self.outgoing
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .pop_front()
    }
}

impl TunDevice for MemoryDevice {
    fn has_pending(&self) -> bool {
        !self.incoming.is_empty()
    }

    fn receive(&mut self) -> Option<Vec<u8>> {
        self.incoming.pop_front()
    }

    fn send(&mut self, packet: &[u8]) -> Result<()> {
        self.outgoing
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push_back(packet.to_vec());
        Ok(())
    }

    fn description(&self) -> String {
        "memory tun device".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_device_round_trips_packets() {
        let mut device = MemoryDevice::new();
        assert!(!device.has_pending());
        device.push_incoming(vec![1, 2, 3]);
        assert!(device.has_pending());
        assert_eq!(device.receive(), Some(vec![1, 2, 3]));
        assert!(device.receive().is_none());
        device.send(&[4, 5]).expect("send packet");
        assert_eq!(device.pop_outgoing(), Some(vec![4, 5]));
        assert!(device.pop_outgoing().is_none());
    }
}

/// 打开平台 TUN 设备：Windows 加载 `wintun.dll`，Linux 打开 `/dev/net/tun`。
///
/// Windows 下 `wintun.dll` 需要放在 `BOOMRouter-daemon.exe` 同目录（从
/// <https://www.wintun.net/> 获取）；Linux 下需要 root 或 CAP_NET_ADMIN。
pub fn open_tun(adapter_name: &str) -> Result<Box<dyn TunDevice>> {
    #[cfg(windows)]
    {
        windows::open(adapter_name)
    }
    #[cfg(unix)]
    {
        unix::open(adapter_name)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = adapter_name;
        Err(br_core::error::Error::unsupported(
            "TUN is not supported on this platform",
        ))
    }
}

/// 接管一个已经打开的 TUN 文件描述符（Android VpnService 等场景）。
///
/// 内部会 `dup` 一份描述符，调用方仍保留原 fd 的所有权。
#[cfg(unix)]
pub fn from_raw_fd(
    fd: std::os::unix::io::RawFd,
    description: &str,
    cancel: TunCancel,
) -> Result<Box<dyn TunDevice>> {
    unix::from_raw_fd(fd, description, cancel)
}

/// Unix 实现：直接读写 TUN 字符设备（`/dev/net/tun` 或 Android VpnService fd）。
#[cfg(unix)]
mod unix {
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};

    use br_core::error::{Error, Result};

    use super::{TunCancel, TunDevice};

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    /// 单次读取上限：覆盖常见 MTU 并留出余量。
    const READ_BUFFER: usize = 65_536;

    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        flags: libc::c_short,
        _pad: [u8; 22],
    }

    /// 基于文件描述符的 TUN 设备。
    struct FdTunDevice {
        file: File,
        description: String,
        /// 取消令牌：置位后读线程退出（Android 断开隧道用）。
        cancel: TunCancel,
    }

    impl FdTunDevice {
        fn new(file: File, description: String, cancel: TunCancel) -> Self {
            Self {
                file,
                description,
                cancel,
            }
        }
    }

    impl TunDevice for FdTunDevice {
        fn has_pending(&self) -> bool {
            if self.cancel.is_cancelled() {
                return false;
            }
            let mut poll_fd = libc::pollfd {
                fd: self.file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut poll_fd, 1, 0) };
            ready > 0 && (poll_fd.revents & libc::POLLIN) != 0
        }

        fn receive(&mut self) -> Option<Vec<u8>> {
            if self.cancel.is_cancelled() {
                return None;
            }
            let mut buffer = vec![0u8; READ_BUFFER];
            loop {
                match self.file.read(&mut buffer) {
                    Ok(0) => return None,
                    Ok(read) => {
                        buffer.truncate(read);
                        return Some(buffer);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return None,
                    Err(error) => {
                        br_core::debug!("tun device read failed: {error}");
                        return None;
                    }
                }
            }
        }

        fn send(&mut self, packet: &[u8]) -> Result<()> {
            self.file
                .write_all(packet)
                .map_err(|error| Error::Io(error).context("tun device write"))
        }

        fn description(&self) -> String {
            self.description.clone()
        }

        fn is_cancelled(&self) -> bool {
            self.cancel.is_cancelled()
        }
    }

    /// 打开 `/dev/net/tun` 并创建一个无包信息头的 TUN 接口。
    pub fn open(adapter_name: &str) -> Result<Box<dyn TunDevice>> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(|error| {
                Error::Io(error).context("open /dev/net/tun (root or CAP_NET_ADMIN required)")
            })?;
        let name_bytes = adapter_name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() >= 16 {
            return Err(Error::config(
                "tun adapter name must be 1..15 bytes on Unix",
            ));
        }
        let mut request = IfReq {
            name: [0u8; 16],
            flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        request.name[..name_bytes.len()].copy_from_slice(name_bytes);
        let result = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &request) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            return Err(Error::Io(error).context("ioctl TUNSETIFF"));
        }
        Ok(Box::new(FdTunDevice::new(
            file,
            format!("tun device {adapter_name}"),
            TunCancel::new(),
        )))
    }

    /// 复制一份外部传入的 fd（例如 Android VpnService 的 TUN 描述符）。
    ///
    /// cancel 用来在宿主断开时让读线程退出：Rust 侧持有的是 dup 出来的描述符，
    /// 只关宿主那一份不会摘掉 VPN 接口。
    pub fn from_raw_fd(
        fd: RawFd,
        description: &str,
        cancel: TunCancel,
    ) -> Result<Box<dyn TunDevice>> {
        let duplicated = unsafe { libc::dup(fd) };
        if duplicated < 0 {
            let error = std::io::Error::last_os_error();
            return Err(Error::Io(error).context("dup tun fd"));
        }
        // SAFETY: duplicated 是刚由 dup 返回的、当前进程独占的合法描述符。
        let file = unsafe { File::from_raw_fd(duplicated) };
        Ok(Box::new(FdTunDevice::new(
            file,
            description.to_string(),
            cancel,
        )))
    }
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::ptr::null_mut;

    use br_core::error::{Error, Result};
    use windows::core::{PCSTR, PCWSTR};
    use windows::Win32::Foundation::{FreeLibrary, HMODULE};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    use super::TunDevice;

    /// Wintun 的会话与适配器句柄。
    struct WintunSession {
        adapter: *mut c_void,
        session: *mut c_void,
        library: HMODULE,
    }

    // Wintun 的结构体不透明，这里只保存指针。
    unsafe impl Send for WintunSession {}

    type CreateAdapterFn = unsafe extern "system" fn(
        PCWSTR,
        PCWSTR,
        PCWSTR,
        *mut windows::core::GUID,
    ) -> *mut c_void;
    type OpenAdapterFn = unsafe extern "system" fn(PCWSTR) -> *mut c_void;
    type StartSessionFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
    type ReceivePacketFn =
        unsafe extern "system" fn(*mut c_void, *mut *mut u8, *mut u32) -> i32;
    type SendPacketFn = unsafe extern "system" fn(*mut c_void, *const u8, u32) -> i32;
    type GetReceivedLuidFn = unsafe extern "system" fn(*mut c_void, *mut windows::core::GUID) -> i32;
    type EndSessionFn = unsafe extern "system" fn(*mut c_void);
    type CloseAdapterFn = unsafe extern "system" fn(*mut c_void);

    /// 加载 Wintun 并打开（或创建）适配器。
    pub fn open(adapter_name: &str) -> Result<Box<dyn TunDevice>> {
        unsafe {
            let library = LoadLibraryW(PCWSTR(
                wide("wintun.dll").as_ptr(),
            ))
            .map_err(|error| {
                Error::internal(format!(
                    "failed to load wintun.dll (put it next to BOOMRouter-daemon.exe): {error}"
                ))
            })?;
            let name = wide(adapter_name);
            let create: CreateAdapterFn = std::mem::transmute::<unsafe extern "system" fn() -> isize, CreateAdapterFn>(
                GetProcAddress(
                    library,
                    PCSTR(ansi("WintunCreateAdapter").as_ptr()),
                )
                .ok_or_else(|| {
                    Error::internal("wintun.dll lacks WintunCreateAdapter")
                })?,
            );
            let open_adapter: OpenAdapterFn = std::mem::transmute::<unsafe extern "system" fn() -> isize, OpenAdapterFn>(
                GetProcAddress(
                    library,
                    PCSTR(ansi("WintunOpenAdapter").as_ptr()),
                )
                .ok_or_else(|| Error::internal("wintun.dll lacks WintunOpenAdapter"))?,
            );
            let mut guid = windows::core::GUID::zeroed();
            let created = create(
                PCWSTR(name.as_ptr()),
                PCWSTR(wide("BOOMRouter").as_ptr()),
                PCWSTR::null(),
                &mut guid,
            );
            let adapter = if created.is_null() {
                // 已存在同名适配器时直接打开。
                open_adapter(PCWSTR(name.as_ptr()))
            } else {
                created
            };
            if adapter.is_null() {
                return Err(Error::internal(
                    "failed to create or open the Wintun adapter (administrator rights required)",
                ));
            }
            let start: StartSessionFn = std::mem::transmute::<unsafe extern "system" fn() -> isize, StartSessionFn>(
                GetProcAddress(
                    library,
                    PCSTR(ansi("WintunStartSession").as_ptr()),
                )
                .ok_or_else(|| Error::internal("wintun.dll lacks WintunStartSession"))?,
            );
            let session = start(adapter, 0x400000);
            if session.is_null() {
                return Err(Error::internal("failed to start the Wintun session"));
            }
            Ok(Box::new(WintunDeviceImpl {
                inner: WintunSession {
                    adapter,
                    session,
                    library,
                },
                receive: std::mem::transmute::<unsafe extern "system" fn() -> isize, ReceivePacketFn>(
                    GetProcAddress(
                        library,
                        PCSTR(ansi("WintunReceivePacket").as_ptr()),
                    )
                    .ok_or_else(|| {
                        Error::internal("wintun.dll lacks WintunReceivePacket")
                    })?,
                ),
                send: std::mem::transmute::<unsafe extern "system" fn() -> isize, SendPacketFn>(
                    GetProcAddress(library, PCSTR(ansi("WintunSendPacket").as_ptr()))
                        .ok_or_else(|| {
                            Error::internal("wintun.dll lacks WintunSendPacket")
                        })?,
                ),
                get_received_luid: std::mem::transmute::<unsafe extern "system" fn() -> isize, GetReceivedLuidFn>(
                    GetProcAddress(
                        library,
                        PCSTR(ansi("WintunGetReceivedLUID").as_ptr()),
                    )
                    .ok_or_else(|| {
                        Error::internal("wintun.dll lacks WintunGetReceivedLUID")
                    })?,
                ),
                end_session: std::mem::transmute::<unsafe extern "system" fn() -> isize, EndSessionFn>(
                    GetProcAddress(library, PCSTR(ansi("WintunEndSession").as_ptr()))
                        .ok_or_else(|| {
                            Error::internal("wintun.dll lacks WintunEndSession")
                        })?,
                ),
                close_adapter: std::mem::transmute::<unsafe extern "system" fn() -> isize, CloseAdapterFn>(
                    GetProcAddress(
                        library,
                        PCSTR(ansi("WintunCloseAdapter").as_ptr()),
                    )
                    .ok_or_else(|| {
                        Error::internal("wintun.dll lacks WintunCloseAdapter")
                    })?,
                ),
                last_luid: windows::core::GUID::zeroed(),
            }))
        }
    }

    /// 基于 Wintun 的设备实现。
    struct WintunDeviceImpl {
        inner: WintunSession,
        receive: ReceivePacketFn,
        send: SendPacketFn,
        get_received_luid: GetReceivedLuidFn,
        end_session: EndSessionFn,
        close_adapter: CloseAdapterFn,
        /// 上一次读取到的 LUID，用来判断是否有新包。
        last_luid: windows::core::GUID,
    }

    impl TunDevice for WintunDeviceImpl {
        fn has_pending(&self) -> bool {
            unsafe {
                let mut luid = windows::core::GUID::zeroed();
                if (self.get_received_luid)(self.inner.session, &mut luid) == 0 {
                    return false;
                }
                luid != self.last_luid
            }
        }

        fn receive(&mut self) -> Option<Vec<u8>> {
            unsafe {
                let mut data: *mut u8 = null_mut();
                let mut size: u32 = 0;
                if (self.receive)(self.inner.session, &mut data, &mut size) == 0 {
                    return None;
                }
                if data.is_null() || size == 0 {
                    return None;
                }
                let packet = std::slice::from_raw_parts(data, size as usize).to_vec();
                let mut luid = windows::core::GUID::zeroed();
                if (self.get_received_luid)(self.inner.session, &mut luid) != 0 {
                    self.last_luid = luid;
                }
                Some(packet)
            }
        }

        fn send(&mut self, packet: &[u8]) -> Result<()> {
            unsafe {
                let result = (self.send)(self.inner.session, packet.as_ptr(), packet.len() as u32);
                if result == 0 {
                    return Err(Error::internal("WintunSendPacket failed"));
                }
            }
            Ok(())
        }

        fn description(&self) -> String {
            "wintun adapter".to_string()
        }
    }

    impl Drop for WintunDeviceImpl {
        fn drop(&mut self) {
            unsafe {
                (self.end_session)(self.inner.session);
                (self.close_adapter)(self.inner.adapter);
                let _ = FreeLibrary(self.inner.library);
            }
        }
    }

    /// ANSI 字符串（GetProcAddress 使用）。
    fn ansi(text: &str) -> Vec<u8> {
        text.as_bytes().iter().copied().chain(std::iter::once(0)).collect()
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }
}
