# BOOMRouter 部署指南（按系统 / 平台）

同一份 Rust 内核，按目标系统提供不同形态的产物。先按这张表选产物，再跳到对应章节：

| 目标系统 / 平台 | 产物 | 部署入口 | 详细说明 |
| --- | --- | --- | --- |
| Windows 10 1809+ / Windows 11（x64） | `Up/Windows/BOOMRouter-Windows.zip`（WPF 图形客户端） | 解压后双击 `BOOMRouter.exe` | [1.1](#11-windows-图形客户端wpf推荐) |
| Windows（轻量桌面端） | `Up/Windows/BOOMRouter-desktop.exe`（egui 客户端） | 与 `BOOMRouter.conf` 同目录运行 | [1.2](#12-windows-纯-rust-桌面端egui) |
| Windows（命令行 / 守护进程） | `Up/Windows/BOOMRouter-daemon.exe` / `BOOMRouter-cli.exe` | `BOOMRouter-daemon.exe --config ...` | [1.3](#13-windows-命令行与守护进程) |
| Android 7.0+（arm64-v8a / armeabi-v7a / x86_64） | `Up/Android/BOOMRouter.apk` | `adb install -r` 或手机直接安装 | [2. Android](#2-android) |
| OpenWrt / 通用 Linux 路由器（x86_64 / aarch64 / armv7） | `Up/Linux/`（musl 静态二进制 + 安装脚本） | `sh install.sh` | [3. 通用 Linux / OpenWrt 路由器](#3-通用-linux--openwrt-路由器) |
| 小米 BE6500 Pro（aarch64，MiWiFi 原厂固件） | `Up/Linux/boomingrouter-be6500pro.tar.gz` | `.\scripts\deploy-router.ps1` | [4. 小米 BE6500 Pro](#4-小米-be6500-pro) |
| 小米 BE6500 / RN02（armv7，MiWiFi 原厂固件） | `Up/Linux/boomingrouter-be6500.tar.gz` | `.\scripts\deploy-router.ps1 -Model be6500` | [5. 小米 BE6500](#5-小米-be6500) |
| 公网 Linux 服务器（Ubuntu / Debian，x86_64 / aarch64 / armv7） | `Up/RelayServer/` | `sudo bash install.sh` | [6. 公网服务器（RelayServer）](#6-公网服务器relayserver) |

> 所有产物都由 `scripts/package.ps1` 生成在 `Up/` 下（质量门禁通过才会产出）。
> 路由器 / Android 的二进制不会随 `package.ps1` 重建，改了 Rust 代码后要先按
> `README.md` 的「构建」一节重建，再重新打包。

---

## 1. Windows

### 1.1 Windows 图形客户端（WPF，推荐）

**产物**：`Up/Windows/BOOMRouter-Windows.zip`（内含 `BOOMRouter.exe`（WPF 界面）、
`BOOMRouter-daemon.exe`、`BOOMRouter-cli.exe`、`BOOMRouter.conf.sample`、WebView2 依赖）。

**前置条件**

| 项目 | 说明 |
| --- | --- |
| 系统版本 | Windows 10 1809 及以上 / Windows 11，x64 |
| .NET 运行时 | **.NET 8 Desktop Runtime（x64）**——程序是框架依赖发布，没有它无法启动 |
| WebView2 Runtime | 内嵌面板需要；Windows 11 自带，Windows 10 装过 Edge 一般已有 |
| 管理员权限 | 仅 **TUN 透明代理** 需要（系统代理、局域网共享不需要） |
| `wintun.dll` | 仅 TUN 需要；本仓库不附带，从 <https://www.wintun.net/> 下载后放 `BOOMRouter-daemon.exe` 同目录 |

**部署步骤**

```powershell
# 1. 解压到任意目录（例如 D:\BOOMRouter）
Expand-Archive Up\Windows\BOOMRouter-Windows.zip -DestinationPath D:\BOOMRouter -Force
# 2. 双击 D:\BOOMRouter\BOOMRouter.exe
```

首次运行会在 `%APPDATA%\BOOMRouter\` 生成 `BOOMRouter.conf`、`.env` 与 `daemon.log`；
界面里添加订阅或节点 → 点「连接」即可。客户端会自己在后台拉起同目录的
`BOOMRouter-daemon.exe`，无需手工启动。

**数据与配置位置**

| 路径 | 内容 |
| --- | --- |
| `%APPDATA%\BOOMRouter\BOOMRouter.conf` | 主配置（节点、规则、代理模式） |
| `%APPDATA%\BOOMRouter\.env` | 端口配置（`BR_API` / `BR_LISTEN` / `BR_API_TOKEN`，优先级高于 `.conf`） |
| `%APPDATA%\BOOMRouter\daemon.log` | 守护进程日志 |
| 程序目录 `BOOMRouter-daemon.exe` | 守护进程二进制；TUN 的 `wintun.dll` 放这里 |

**端口**：本地代理 `127.0.0.1:10808`（SOCKS5 + HTTP 混合），控制接口 / Web 面板
`127.0.0.1:49090`（来自随包分发的 `BOOMRouter.conf.sample`；浏览器打开
`http://127.0.0.1:49090/ui`）。端口可用 `%APPDATA%\BOOMRouter\.env` 覆盖。

### 1.2 Windows 纯 Rust 桌面端（egui）

**产物**：`Up/Windows/BOOMRouter-desktop.exe`（无 .NET 依赖的轻量客户端）。

```powershell
# 与 daemon 同目录放一份 BOOMRouter.conf（或放到 %APPDATA%\BOOMRouter\BOOMRouter.conf）
Copy-Item Up\Windows\BOOMRouter-daemon.exe D:\BOOMRouter\
Copy-Item Up\Windows\BOOMRouter-desktop.exe D:\BOOMRouter\
Copy-Item Up\Windows\BOOMRouter.conf.sample D:\BOOMRouter\BOOMRouter.conf
D:\BOOMRouter\BOOMRouter-desktop.exe
```

它通过控制接口连接守护进程，自动读取配置里的 `api` 与 `api_token`。
关闭窗口即最小化到托盘，托盘右键可恢复或退出。

### 1.3 Windows 命令行与守护进程

不装图形界面也能用：

```powershell
# 前台启动守护进程（默认读当前目录 BOOMRouter.conf，可用 --config / BR_CONFIG 指定）
Up\Windows\BOOMRouter-daemon.exe --config D:\BOOMRouter\BOOMRouter.conf

# 另一个窗口：命令行管理
Up\Windows\BOOMRouter-cli.exe status
Up\Windows\BOOMRouter-cli.exe nodes list
Up\Windows\BOOMRouter-cli.exe probe
Up\Windows\BOOMRouter-cli.exe region probe        # AI 可用性评估（Gemini/AG/ChatGPT/Claude/Grok）
```

托盘、系统代理、开机自启由守护进程的 `tray on` / `BOOMRouter-cli system-proxy on` /
`BOOMRouter-cli autostart on` 控制，说明见 `README.md` 的「配置」与「命令行」两节。

---

## 2. Android

**产物**：`Up/Android/BOOMRouter.apk`（`versionName` 见 `android/app/build.gradle.kts`）。

**前置条件**

| 项目 | 说明 |
| --- | --- |
| 系统版本 | Android 7.0（API 24）及以上 |
| ABI | arm64-v8a / armeabi-v7a / x86_64（模拟器可装 x86_64） |
| 权限 | 首次点「连接代理」时系统会弹 **VPN 授权**，必须允许 |

**安装**

```powershell
# 方式一：adb 安装（手机开启 USB 调试）
adb install -r Up\Android\BOOMRouter.apk

# 方式二：把 APK 传到手机（微信 / 网盘 / 数据线），在文件管理器里点击安装
#        需要允许「安装未知来源应用」
```

**使用**

- 应用启动即拉起内核（不带 TUN），节点 / 配置 / 日志 / 流量随时可用；
  点「连接代理」才建立 VPN 隧道。
- **手机（< 600dp）**：原生界面（状态 / 节点 / 日志 / 设置 / 关于），状态页有实时吞吐曲线与
  五项 AI 可用性（Gemini / Antigravity / ChatGPT / Claude / Grok）评估入口。
- **平板 / 桌面（≥ 600dp）**：整屏 Web 面板（与路由器 / Windows 面板同一套）。
- 配置文件位于应用私有目录 `files/BOOMRouter.conf`，界面里「设置 → 原始配置」可直接编辑。

**签名**：APK 用本机统一打包工具 `D:\packageAPK\local-release.keystore`（证书 `CN=LocalAPK`）签名，
覆盖安装同一台机器上的旧版本不需要卸载。

---

## 3. 通用 Linux / OpenWrt 路由器

适用于 **OpenWrt 与通用 Linux 发行版**（Debian / Ubuntu / Armbian 等），
架构支持 `x86_64`（软路由 / 迷你主机）、`aarch64`（ARM64 路由器 / 树莓派 4+）、
`armv7`（32 位 ARM 路由器 / 树莓派 2/3），全部是 **musl 静态二进制**（无 libc 依赖）。

**产物**：`Up/Linux/` 整个目录

```
Linux/
  x86_64-unknown-linux-musl/BOOMRouter-daemon · BOOMRouter-cli
  aarch64-unknown-linux-musl/BOOMRouter-daemon · BOOMRouter-cli
  armv7-unknown-linux-musleabihf/BOOMRouter-daemon · BOOMRouter-cli
  install.sh                  一键安装（按 uname -m 选架构）
  BOOMRouter-daemon.init      OpenWrt procd 启动脚本
  BOOMRouter-daemon.service   systemd 服务单元
  BOOMRouter.conf.sample      示例配置
```

**部署步骤**

```bash
# 1. 把整个 Linux/ 目录传到路由器 /tmp（SSH 可达时）
scp -O -r Up/Linux root@<路由器IP>:/tmp/router
#    （OpenWrt / dropbear 没有 SFTP 子系统，OpenSSH 9+ 必须加 -O 用传统 SCP 协议）

# 2. 登录路由器（root），执行安装
cd /tmp/router
sh install.sh
```

`install.sh` 会：按 `uname -m` 选架构 → 安装到 `/usr/local/bin` → 首次写入
`/etc/boomingrouter/BOOMRouter.conf`（已有则保留）→ 注册并启动系统服务
（OpenWrt 用 procd，systemd 发行版用 systemd）→ 打印面板与代理地址。

**前置条件**：root 权限；TUN 需要 `/dev/net/tun`（OpenWrt 可 `opkg install kmod-tun`，
仅缺设备节点时可 `mkdir -p /dev/net && mknod /dev/net/tun c 10 200`）。
TUN 不可用时守护进程打印警告并自动跳过，本地代理端口照常工作。

**默认端口**：本地代理 `<路由器IP>:10808`（SOCKS5 + HTTP），控制接口 / Web 面板
`<路由器IP>:49090`（`http://<路由器IP>:49090/ui`）。
（通用的 `install.sh` 用的是 `BOOMRouter.conf.sample`，里面就是这两个端口；
`README.md` 里出现的 `9090` 是旧的默认值示例，以 `BOOMRouter.conf` 的实际值为准。）

**卸载**

```bash
# OpenWrt
/etc/init.d/BOOMRouter-daemon stop
/etc/init.d/BOOMRouter-daemon disable
rm -f /etc/init.d/BOOMRouter-daemon /usr/local/bin/BOOMRouter-daemon /usr/local/bin/BOOMRouter-cli
rm -rf /etc/boomingrouter

# systemd
systemctl disable --now BOOMRouter-daemon
rm -f /etc/systemd/system/BOOMRouter-daemon.service
systemctl daemon-reload
```

更多（TUN 策略路由、日志与存储上限、地址族规则）见 [`deploy/router/README.md`](router/README.md)。

---

## 4. 小米 BE6500 Pro

**硬件 / 系统**：aarch64、MiWiFi 原厂固件、`/data/other` 约 125.3MB 闪存，SSH 端口 **22**。
持久层 `/data/other/boomingrouter`，运行层 `/tmp/boomingrouter`（tmpfs，不写闪存）。

**产物**：`Up/Linux/boomingrouter-be6500pro.tar.gz`（脚本 + aarch64 二进制，单文件）。

### 一键发布（推荐）

在仓库目录执行（用系统自带的 OpenSSH，密码交互输入）：

```powershell
.\scripts\deploy-router.ps1
```

脚本做三件事：`scp -O` 传包到 `/tmp` → `ssh` 解压并执行 `install.sh`（**保留已有配置**）→
`ssh` 校验 `start.sh status` 并打印日志末尾。

### 手动发布

```powershell
# 1. 上传（Windows 自带 scp；OpenSSH 9+ 必须加 -O 走传统 SCP 协议；
#    小米固件的 dropbear 只提供 ssh-rsa，HostKeyAlgorithms 要写精确列表）
scp -O -o HostKeyAlgorithms=ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa `
    Up\Linux\boomingrouter-be6500pro.tar.gz root@192.168.31.1:/tmp/

# 2. 登录路由器（ssh -o HostKeyAlgorithms=ssh-rsa root@192.168.31.1）后
cd /tmp
rm -rf boomingrouter-be6500pro
tar -xzf boomingrouter-be6500pro.tar.gz
cd boomingrouter-be6500pro
sh install.sh
```

`install.sh` 会：停旧进程 → 原子替换 `BOOMRouter-daemon` / `BOOMRouter-cli`
（先写 `.new` 再 `mv`，避免 Text file busy）→ 更新 `start.sh` / `ensure.sh` / `br` / 域名表 →
**保留已有配置**（日志里出现 `保留已有配置：/data/other/boomingrouter/BOOMRouter.conf`）→
补齐 `/data/auto_ssh/auto_ssh.sh` 自启钩子与 `/etc/crontabs/root` 每 5 分钟看门狗 →
立即启动并打印面板地址与 token。

**部署后验证**

```powershell
ssh -o HostKeyAlgorithms=ssh-rsa root@192.168.31.1 `
    "sh /data/other/boomingrouter/start.sh status; tail -n 20 /tmp/boomingrouter/daemon.log"
```

浏览器打开 `http://192.168.31.1:49090/ui?token=<BOOMRouter.conf 里的 api_token>`。

**闪存回收（可选）**：SQLite 删记录不会缩小文件，新策略只阻止继续增长。要真正腾出空间，
升级后单独做一次（不影响配置与节点，下次启动自动重建空库）：

```sh
sh /data/other/boomingrouter/start.sh stop
rm -f /data/other/boomingrouter/BOOMRouter.db*
sh /data/other/boomingrouter/start.sh start
df -h /data/other
```

更多见 [`deploy/router/be6500pro/README.md`](router/be6500pro/README.md)。

---

## 5. 小米 BE6500

**硬件 / 系统**：型号 RN02，armv7l（32 位用户态）、MiWiFi 原厂固件、`/data` 128MB 闪存，
SSH 端口 **2222** 且只支持 `ssh-rsa`。
持久层 `/data/boomingrouter`（`bin/`、`log/`、`run/`），靠 `/etc/crontabs/root` 每分钟
调用 `ensure.sh` 拉起并守护。

**产物**：`Up/Linux/boomingrouter-be6500.tar.gz`（脚本 + armv7 二进制，单文件）。

### 一键发布（推荐）

```powershell
.\scripts\deploy-router.ps1 -Model be6500
```

脚本自动带上 BE6500 需要的 `-o HostKeyAlgorithms=ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa`
与端口 `2222`。

### 手动发布

```powershell
# 1. 上传（注意端口 2222 与 ssh-rsa 算法）
scp -O -P 2222 -o HostKeyAlgorithms=ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa `
    Up\Linux\boomingrouter-be6500.tar.gz root@192.168.31.1:/tmp/

# 2. 登录路由器后
cd /tmp
rm -rf boomingrouter-be6500
tar -xzf boomingrouter-be6500.tar.gz
cd boomingrouter-be6500
sh install.sh
```

`install.sh` 会：把二进制装到 `/data/boomingrouter/bin/` → 装 `br` 菜单与域名表 →
首次生成 `/data/boomingrouter/BOOMRouter.conf`（已有则保留）→ 写 cron 守护 →
立即执行 `ensure.sh` 启动并打印面板地址。

**部署后验证**

```powershell
ssh -p 2222 -o HostKeyAlgorithms=ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa root@192.168.31.1 `
    "sh /data/boomingrouter/br status; tail -n 20 /data/boomingrouter/log/daemon.log"
```

**日常管理**：`sh /data/boomingrouter/br`（交互菜单）或
`sh /data/boomingrouter/br status|start|stop|restart|mode ...`。
默认端口与 BE6500 Pro 相同：代理 `10808`、面板 `49090`。

> **SSH 只支持 ssh-rsa**：新版 OpenSSH 默认不再启用该算法，上面的命令里
> `-o HostKeyAlgorithms=ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa` 不能省。
> 必须写成精确列表 `HostKeyAlgorithms=ssh-rsa`，**不要用 `+ssh-rsa`**（追加到默认列表）：
> 实测该 dropbear 在客户端同时 advertise `rsa-sha2-*` 时会在 KEX 阶段直接断开
> （`Connection closed by ... port 22`）。

更多见 [`deploy/router/be6500/README.md`](router/be6500/README.md)。

---

## 6. 公网服务器（RelayServer）

节点池（跳板）云端整包：`BOOMRouter-relay` 中继 + `console` Web 控制台（Node.js，零 npm 依赖）。

**产物**：`Up/RelayServer/`

| 文件 | 适用 |
| --- | --- |
| `BOOMRouter-relay.exe` | Windows 服务端 |
| `linux-x86_64/BOOMRouter-relay` | Linux x86_64 |
| `linux-aarch64/BOOMRouter-relay` | Linux arm64 |
| `linux-armv7/BOOMRouter-relay` | Linux armv7 |
| `install.sh` | 一键部署（Ubuntu / Debian） |
| `console/` | Web 控制台 |
| `BOOMRouter-relay.conf.sample` · `BOOMRouter-relay.service` · `nginx.sample.conf` | 配置样例与 systemd / nginx 单元 |

**Linux VPS（Ubuntu / Debian，1 核 512M 起步）**

```bash
# 上传整个目录到服务器后执行（需 Node.js >= 22.5，脚本找不到会自动安装）
sudo bash install.sh
sudo bash install.sh --dir /www/wwwroot/br        # 指定部署目录
sudo bash install.sh --admin-password '强密码'      # 指定控制台管理员密码
```

**Windows 服务端**：直接运行 `BOOMRouter-relay.exe`（可配合 nssm 注册为服务）。

逐步手动部署（配置、nginx 统一入口、防火墙、TLS、安全清单）见
[`deploy/relay-server/README.md`](relay-server/README.md)。

---

## 7. 通用排查

| 现象 | 原因与处理 |
| --- | --- |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` | 小米路由器的 `/etc` 是 ramfs，**重启后会换一把新的 SSH 主机密钥**。确认是自己的设备后执行 `ssh-keygen -R 192.168.31.1` 删掉旧指纹再连。 |
| `scp` 传输阶段报错 / 卡住 | OpenSSH 9+ 默认用 SFTP，而小米固件与多数 OpenWrt 的 dropbear 没有 SFTP 子系统。加 `-O` 用传统 SCP 协议（`deploy-router.ps1` 已默认加）。 |
| BE6500 连不上 / `no matching key exchange` | 只支持 `ssh-rsa`，加 `-o HostKeyAlgorithms=ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa`（**精确列表**，不要 `+ssh-rsa`），端口 `2222`。 |
| `Connection closed by ... port 22`（KEX 阶段断开） | 多半是把 `HostKeyAlgorithms=+ssh-rsa` 写成了追加形式：dropbear 看到 `rsa-sha2-*` 会直接断开。改成精确列表 `HostKeyAlgorithms=ssh-rsa`。 |
| `Host key verification failed` | 本机 `known_hosts` 里没有该地址（或指纹已变）。确认是自己的路由器后先 `ssh-keygen -R 192.168.31.1`，再连接一次并在提示里输入 `yes`。 |
| 路由器面板打不开 | 确认 `BOOMRouter.conf` 里 `api 0.0.0.0:49090` 且防火墙放行；面板地址要带 `?token=<api_token>`。 |
| 升级后配置没变 | 正常：`install.sh` 只在配置**不存在**时生成新配置，已有配置一律保留。 |
| 路由器闪存被历史数据写满 | 设 `log_retention_minutes 10` + `max_db_mb 16`；已膨胀的旧库需停机后 `rm -f BOOMRouter.db*` 重建（SQLite 不会自己缩小文件）。 |
| `cp: write error: No space left on device`（升级时） | `/data/other`（BE6500 Pro）或 `/data`（BE6500）被旧数据库 / 旧日志吃满。先按下面「闪存腾空间」清一遍再重跑 `deploy-router.ps1`。 |
| Android 装不上 / 签名冲突 | 用 `Up/Android/BOOMRouter.apk` 覆盖安装；若提示签名不一致，先卸载旧版（数据在应用私有目录，会一并清空）。 |
| Windows 启动提示缺少 .NET | 安装 **.NET 8 Desktop Runtime（x64）**；或改用 `BOOMRouter-desktop.exe`（无 .NET 依赖）。 |

### 闪存腾空间（路由器）

`/data/other`（BE6500 Pro，约 125MB）或 `/data`（BE6500，128MB）空间不足时，
`install.sh` 会在复制前拦下并报剩余 / 需要多少 KB；按下面顺序清（都不影响节点配置）：

```sh
# 0) 先看谁在占
df -h /data/other /data/usr
du -sh /data/other/* 2>/dev/null | sort -h | tail -10
du -sh /data/usr/*   2>/dev/null | sort -h | tail -10

# 1) 历史数据库（最大头，通常几十 MB；下次启动自动重建空库）
sh /data/other/boomingrouter/start.sh stop
rm -f /data/other/boomingrouter/BOOMRouter.db*
sh /data/other/boomingrouter/start.sh start

# 2) 小米自己的历史 syslog（/data/usr 是独立卷；别删 messages 当前文件）
rm -f /data/usr/log/messages.0 /data/usr/log/messages.1 /data/usr/log/messages.2

# 3) 上次安装中断留下的半截文件与旧日志
rm -f /data/other/boomingrouter/*.new
rm -f /tmp/boomingrouter/daemon.log.1
rm -rf /tmp/boomingrouter-be6500pro /tmp/boomingrouter-be6500pro.tar.gz
```

清完重跑 `.\scripts\deploy-router.ps1`。BE6500 的路径换成 `/data/boomingrouter`（`sh /data/boomingrouter/br stop`）。
更详细的排查见 [`deploy/router/be6500pro/README.md`](router/be6500pro/README.md) 的「8.5 闪存空间不足时怎么腾空间」。

## 8. 相关文档

- [`README.md`](../README.md)：项目总览、构建、配置、命令行、控制接口。
- [`deploy/router/README.md`](router/README.md)：路由器版通用说明（TUN 策略路由、日志与存储、地址族）。
- [`deploy/router/be6500pro/README.md`](router/be6500pro/README.md)：小米 BE6500 Pro 专用说明。
- [`deploy/router/be6500/README.md`](router/be6500/README.md)：小米 BE6500 专用说明。
- [`deploy/android/README.md`](android/README.md)：Android 版工作方式、构建与限制。
- [`deploy/relay-server/README.md`](relay-server/README.md)：公网服务器（节点池）部署。
