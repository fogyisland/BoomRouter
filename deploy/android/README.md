# BOOMRouter Android 版

基于 Rust 自研内核 + Android `VpnService` 的代理客户端，支持 arm64-v8a / armeabi-v7a / x86_64。

## 工作方式

1. **应用进程启动即拉起内核**（`BoomingApp` → `BoomingCore.nativeStart`），内核**不带 TUN** 运行：
   控制接口 `http://127.0.0.1:9090`、SOCKS5 / HTTP 入站 `127.0.0.1:10808` 立即可用，
   节点 / 配置 / 日志 / 流量随时可读改 —— 界面不必等 VPN 授权。
2. 用户点「连接代理」时启动 `BoomingVpnService`（前台服务）：
   - `VpnService.Builder` 建立 TUN 接口：地址 `10.0.0.1/24`，路由 `0.0.0.0/0`，DNS `1.1.1.1` / `8.8.8.8`；
   - `addDisallowedApplication(packageName)` 把本应用排除在 VPN 之外，代理自身的出站连接不会回环；
   - 把 TUN 文件描述符交给内核（`BoomingCore.nativeAttachTun`），内核的 TUN 服务开始收发 IP 包；
   - 断开时关闭描述符：TUN 服务停止，**内核与界面继续运行**。
3. 界面按屏幕形态分两套：
   - **手机**（`smallestScreenWidthDp < 600`）：`PhoneUi` 原生界面（状态 / 节点 / 日志 / 设置），
     数据走 `DaemonApi`（与 Web 面板同一套控制接口），**不加载网页**；
   - **平板及以上**：整屏 WebView 加载控制面板（地址取自配置文件的 `api`），
     面板按宽度自适应（顶部导航 / 桌面侧栏），原生层通过 `BoomingAndroid` JS 桥
     提供「隧道状态 + 启停 VPN」。
4. 配置文件位于应用私有目录 `files/BOOMRouter.conf`：
   - 界面提供结构化表单（**代理模式**、监听地址、控制接口、选路策略、DNS、订阅、例外规则）；
   - 「原始配置」可查看 / 编辑配置文件原文（等价 `GET/POST /config/raw`，写盘前先校验）。
   - **代理模式**（直连 / 规则分流 / 全局代理 / 非国内）决定本机流量怎么分流，
     与 Windows 的「系统代理」开关无关：三端共用同一个 `mode` 配置，热生效。
5. 节点池（跳板）注册依赖 WiFi 判定：Android 无法直接读取 `/sys/class/net`，
   由 `BoomingVpnService` 每 2 秒通过 `ConnectivityManager` 判定当前是否存在 WiFi 网络，
   再调用 `BoomingCore.nativeSetWifiConnected` 注入内核；蜂窝或有线网络下不会注册跳板。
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
