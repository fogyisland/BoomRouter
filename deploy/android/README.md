# BOOMRouter Android 版

基于 Rust 自研内核 + Android `VpnService` 的代理客户端，支持 arm64-v8a / armeabi-v7a / x86_64。

## 工作方式

1. `MainActivity` 启动 `BoomingVpnService`（前台服务），通过 `VpnService.Builder` 建立 TUN 接口：
   - 地址 `10.0.0.1/24`，路由 `0.0.0.0/0`，DNS `1.1.1.1` / `8.8.8.8`；
   - `addDisallowedApplication(packageName)` 把本应用排除在 VPN 之外，代理自身的出站连接不会回环。
2. `BoomingVpnService` 把 TUN 文件描述符和配置文件路径交给 JNI 库 `libbr_android.so`
   （`crates/br-android`），由它在进程内启动完整的 `BOOMRouter-daemon`：
   - SOCKS5 / HTTP 混合入站 `127.0.0.1:10808`；
   - 控制接口与内嵌 Web 面板 `http://127.0.0.1:9090/ui`；
   - TUN 透明代理（IPv4 TCP / UDP，DNS 53 端口强制直连）。
3. 主界面用 WebView 直接加载控制面板，节点切换、测速、日志、连接列表全部复用现有面板。
4. 配置文件位于应用私有目录 `files/BOOMRouter.conf`，在主界面「配置」里可直接编辑，保存后自动重启内核。
5. 节点池（跳板）注册依赖 WiFi 判定：Android 无法直接读取 `/sys/class/net`，
   由 `BoomingVpnService` 每 2 秒通过 `ConnectivityManager` 判定当前是否存在 WiFi 网络，
   再调用 `BoomingCore.nativeSetWifiConnected` 注入内核；蜂窝或有线网络下不会注册跳板。

## 构建

前置：Android SDK / NDK（默认 `D:\AndroidTools\sdk`）、JDK 17、Gradle 8.13、Rust Android targets
（`rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`）。

```powershell
# 1. 交叉编译 Rust JNI 库并复制到 android/app/src/main/jniLibs/
.\scripts\build-android.ps1

# 2. 用统一打包脚本生成 APK（自动写入 local.properties、签名）
powershell -ExecutionPolicy Bypass -File D:\packageAPK\package-apk.ps1 `
    -ProjectDir "E:\ToolDevelop/BoomingRouter\android" -BuildType release `
    -OutputFile "E:\ToolDevelop/BoomingRouter\dist\android\BOOMRouter.apk"
```

## 已知限制

- TUN 只处理 IPv4 的 TCP / UDP；IPv6 报文会被丢弃，且未接管 IPv6 路由（IPv6 流量可能绕过 VPN）。
- DNS 请求（UDP 53）强制直连，不经过代理。
- 没有分应用代理的图形界面（`process:` 规则在 Android 上不可用）。
