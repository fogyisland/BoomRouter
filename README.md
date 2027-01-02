# BOOMRouter

> 项目仓库：<https://github.com/fogyisland/BoomRouter> · 作者：fogyisland (`10853913@qq.com`)

轻量级代理客户端（Windows 桌面 / 路由器 / Android）：目标是替代结构复杂、长时间运行后越来越卡的 v2rayNG。
代理内核完全自研（Rust），不依赖 Xray-core / sing-box 进程，也不依赖外部 TLS 库的握手实现。

同一套内核提供三种形态：

- **Windows 桌面版**：WPF 图形客户端 `BOOMRouter.exe`（`wpf/BOOMRouter.Desktop/`，启动/停止守护进程、
  状态与流量卡片、节点切换、内嵌 WebView2 面板、托盘图标），底层是 `BOOMRouter-daemon.exe` + `BOOMRouter-cli.exe`
  （系统托盘、系统代理、开机自启、TUN）。另有纯 Rust 轻量客户端 `BOOMRouter-desktop.exe`
  （`crates/br-desktop/`，egui + Win32 托盘，节点列表/测速/切换/流量统计/系统代理三态）。
- **路由器版**：`Up/Linux/` 下的 musl 静态二进制（x86_64 / aarch64 / armv7），
  带 `install.sh`、OpenWrt procd 与 systemd 服务脚本，见 `deploy/router/README.md`；
  小米 BE6500（MiWiFi 原厂固件）专用部署见 `deploy/router/be6500/README.md`。
- **Android 版**：`BOOMRouter.apk`（`VpnService` + JNI 嵌入守护进程 + WebView 面板），
  见 `deploy/android/README.md`。

**按系统 / 平台选产物的部署指南见 [`deploy/README.md`](deploy/README.md)**
（Windows 桌面 / Android / OpenWrt / 小米 BE6500 Pro / 小米 BE6500 / 公网服务器，含前置条件与排查表）。

## 功能总览

### 协议与传输

- **VLESS** over `TCP + TLS`、`WS + TLS`、`HTTPUpgrade + TLS`、`gRPC + TLS`、`XHTTP + TLS`、
  `REALITY`（`X25519MLKEM768` / `X25519`），以及 `REALITY + Vision` / `TLS + Vision`
  （`xtls-rprx-vision`）。
- **Trojan**：`trojan://` 链接，支持 `TCP / WS / gRPC` 传输与 TLS 层；请求头按规范使用
  `hex(SHA224(password))`（自研 SHA-224）。
- **Shadowsocks**：`ss://`（SIP002 与旧版两种写法），支持 `aes-128-gcm` / `aes-256-gcm` /
  `chacha20-poly1305`（2017 版，`EVP_BytesToKey` + `HKDF-SHA1`）与 `2022-blake3-aes-128-gcm` /
  `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305`（`blake3::derive_key`）。
- **SOCKS5 / HTTP 出站**：`socks5://`（含用户名密码认证）与 `http(s)://` 正向代理。
- **VMess**：`vmess://`（Base64 JSON）链接可解析；AEAD 握手已实现（自研嵌套 HMAC-SHA256 KDF、
  AES-128-GCM 头封装、`aes-128-gcm` / `chacha20-poly1305` 分块载荷）；经典 UDP
  （`Command=UDP`，每条报文一个载荷块，上限 8174 字节）已实现。
- **WireGuard**：`wireguard://` 纯用户态实现（Noise_IKpsk2 握手 + ChaCha20-Poly1305 传输 +
  隧道内 DNS 解析与用户态 TCP/UDP 会话），无需系统驱动与管理员权限；目标地址暂只支持 IPv4。
- **Hysteria2**：`hy2://` QUIC 传输（TCP 双向流 + UDP 数据报会话）；Salamander 混淆暂不支持。
- **TUIC**：`tuic://` v5（QUIC 传输，TCP 双向流 + UDP Datagram 会话，连接池复用）。
- **TLS 1.3 客户端**：自研最小实现，套件
  `TLS_AES_128_GCM_SHA256` / `TLS_AES_256_GCM_SHA384` / `TLS_CHACHA20_POLY1305_SHA256`。
- **浏览器指纹**：ClientHello 轮廓可选 `chrome` / `edge` / `firefox` / `safari` / `ios` /
  `android` / `randomized`（在非 Chrome 轮廓间随机挑选）。
- **VLESS Encryption**（`mlkem768x25519plus`）：自研 ML-KEM-768 + X25519 握手，
  模式 `native` / `xorpub` / `random`，支持 `1rtt` 与 `0rtt`（票据复用）。
- **Mux 多路复用**：Xray `xmux` 协议，单条物理连接承载多条 TCP 逻辑流。
- **UDP**：SOCKS5 `UDP ASSOCIATE` + VLESS UDP（`Command=UDP`），逐目标独立上游。

### 平台管理

- 本地 **SQLite** 历史库：日志、流量采样、测速结果、订阅历史，按保留期自动清理。
  两张采样表**只保留最近一轮**（测速表每个节点一条、流量表只留最新一秒），
  体积是常数级的，设备存储不会被采样数据撑满。
- **分流规则**：`domain:` / `full:` / `keyword:` / `ip:<cidr>` / `geoip:cn`（内置中国 IPv4
  地址段，数据随二进制发布）/ `port:` / `process:<exe>`，
  动作为 `direct | proxy | block`，首条命中优先。
  规则可带第三段**出站地址形态**：`auto`（默认，保留客户端选定的地址族）/
  `ipv4` / `ipv6`，例如 `rule domain:antigravity.google.com proxy ipv4`。
  规则还可带第四段**节点选择器**：`node:<节点名>`（固定走该节点）或
  `node:auto`（自动挑选对该服务可用且延迟最低的节点）。第四段必须写在最后 ——
  节点名里可能带空格，`node:` 之后的全部内容都算节点名。例如
  `rule domain:claude.ai proxy node:新加坡-01` 或 `rule domain:claude.ai proxy node:auto`。
  没写第四段的规则照旧按全局选节点（当前节点 / 自动选择策略）。
  ```text
  rule domain:claude.ai proxy node:auto            # 自动挑「Claude 可用 + 最快」的节点
  rule domain:chatgpt.com proxy node:新加坡 B01     # 固定走某个节点
  rule domain:claude.ai proxy ipv6 node:新加坡 B01  # 第三段与第四段可以同时写
  ```
  节点收到域名会自行解析并按自己的偏好挑地址族（多半是 AAAA），
  客户端选的 IPv4 可能被改写成 IPv6、出口 IP 随之漂移 —— 这一段就是用来钉死它的。
  该形态**只作用于出站**（交给节点的目标地址），不影响客户端侧的 DNS 应答：
  客户端是 IPv4-only 也能写 `ipv6` —— 守护进程把目标换成该域名的 IPv6 地址，
  节点从自己的 IPv6 出口连出去（出口 IP 的地区随之改变）。
  换族时用的是 **DNS 应答时记下的另一族地址**（境外解析、未污染），
  记不下才退回域名交给节点在境外解析 —— 所以「某些网站走 IPv4、某些网站转 IPv6」
  可以逐条定，例如：
  ```text
  rule domain:claude.ai proxy ipv6     # 这个站点的流量从节点的 IPv6 出口出去
  rule domain:chatgpt.com proxy ipv6   # 同上
  rule domain:github.com proxy ipv4    # 这个站点保持 IPv4 出口
  ```
  注意：**纯 IP 字面量**的目标（客户端直接连 `1.2.3.4`）无法换族 ——
  IPv4 地址没有对应的 IPv6 地址，真要凭空转换需要 NAT64（RFC 6146/6147）。
- **出口地址族**（全局 `egress_family auto|ipv4|ipv6`，默认 `auto`）：
  把「客户端侧地址族」与「出口侧地址族」**解耦**。客户端照样用 IPv4 连进来，
  这里决定**节点用什么族去连目标** —— 也就是出口 IP 落在哪个地区。
  同一个节点 IPv4 出口在坏区、IPv6 出口在支持区时，用 `ipv6` 把流量从 IPv6 出口送出去。
  还可以**按节点**单独设置（`node_egress ipv6 <节点名>`，面板节点表的「出口」列）：
  只给指定节点换族，其余节点保持默认不转换。
  **优先级**：规则第三段 > 按节点设置 > 全局设置。
- **内置默认 AI 规则**（配置项 `ai_rules on|off`，**默认关闭**）：当前这些 AI 服务的域名
  在规则页里有一组默认规则库（`proxy node:auto` —— 自动落到对该服务可用且最快的节点上）：
  Gemini（`gemini.google.com` / `aistudio.google.com` / `generativelanguage.googleapis.com` /
  `ai.google.dev` / `geller-pa.googleapis.com` 等 25 个）、
  Antigravity（`antigravity.google.com` / `aicode.googleapis.com` /
  `daily-cloudcode-pa.googleapis.com` / `cloudcode-pa.googleapis.com` /
  `cloudaicompanion.googleapis.com` 等 12 个 —— 含 Antigravity CLI 实际调用的后端）、
  ChatGPT（`chatgpt.com` / `openai.com` / `chat.com` / `oaistatic.com` / `oaiusercontent.com` 等 9 个）、
  Claude（`claude.ai` / `anthropic.com` / `claude.com` / `claudeusercontent.com` 等 12 个）、
  Grok（`grok.com` / `x.ai` / `grok.x.com` 等 5 个），共 63 个域名。
  **默认不启用**（不参与路由，流量照旧走当前节点）；
  打开 `ai_rules on`（或面板「规则」页的开关）后才生效，且排在用户规则之后 ——
  自己写的同名规则优先。`node:auto` 的「可用」数据来自「AI 可用性评估」
  （`POST /probe/region`），没有评估结果时退回全局选节点（当前节点）。
  面板「规则」页可以看默认规则库、增删用户规则、逐条修改 / 删除内置 AI 规则、
  切换 `ai_rules` 开关（全部热生效）。
- **按应用代理**：识别发起连接的本地进程（`GetExtendedTcpTable` + PID 反查），
  例如 `rule process:chrome.exe direct`。
- 节点导入与**订阅**（明文或整体 Base64 链接列表、Clash / Clash Meta YAML），支持**定时自动更新**。
- **自动选优 / 故障切换**：按测速延迟与失败次数挑选节点，单节点失败自动换节点重试。
- **本地控制接口**（HTTP，可选 `api_token` 鉴权）+ 内嵌 **Web 管理面板**（`/ui`）。
- **CLI 工具** `BOOMRouter-cli`：节点、规则、订阅、测速、统计、历史、开关系统代理等。

### 桌面与系统能力

- **系统代理**：一键开关 Windows Internet 选项，支持全局（`ProxyEnable` / `ProxyServer`）与
  PAC 模式（`AutoConfigURL` 指向 daemon 的 `GET /pac`，把 `rule` 分流规则编译成 `FindProxyForURL`）。
- **开机自启**：`HKCU\...\CurrentVersion\Run` 注册项。
- **桌面快捷方式**：通过 `IShellLinkW` 生成 `.lnk`。
- **系统托盘图标**：右键菜单可打开面板、开关系统代理 / 开机自启、退出守护进程。
- **终端管理界面（TUI）**：`BOOMRouter-cli tui`，实时展示节点、流量、规则与日志。
- **TUN 透明代理**：IPv4 / IPv6 双栈的 TCP / UDP 经代理转发（需要管理员权限与 `wintun.dll`）；
  内置 DNS 内核劫持 53 端口查询（A / AAAA + 缓存），`ipv6 on` 开启双栈路由。

### 云端节点池（跳板，高风险）

- **agent 侧**：`br-core::pool::relay_agent` 主动连接中继、按需建立出口隧道（私网阻断双端校验）。
- **服务端** `BOOMRouter-relay`（`crates/br-relay/`）：控制面（注册 / 心跳 / 注销、节点列表、隧道票据）
  + 数据面（agent 反向隧道、四层转发、私网阻断、负载调度），详见 docs/relay.md。

- 本机在**连接 WiFi** 时可注册为云端节点池里的「跳板节点」，为他人提供出口；
  非 WiFi（有线 / 蜂窝）环境自动注销，云端接口契约见 `docs/pool-api.md`。
- **风险提示（界面与文档均强制展示）**：跳板出口不可信、稳定性不可靠，仅适合应急或补充使用，
  长期稳定使用请优先选择**通用机场**（商业节点）；他人借你的出口可能触发运营商风控、封 IP 或投诉。
- 开启跳板必须显式确认风险：面板弹出二次确认，控制接口要求 `POST /pool/enable?ack=1`。
- WiFi 判定：Windows 走 Native WiFi（WLAN API），Linux / 路由器读 `/sys/class/net`，
  Android 由系统 `ConnectivityManager` 判定后注入内核。

## 目录结构

```
crates/br-core/    协议与核心实现（TLS/REALITY、VLESS、Trojan、Shadowsocks、SOCKS5/HTTP 出站、
                   WS、HTTPUpgrade、gRPC、XHTTP、Mux、VLESS Encryption、Vision、分流、配置、
                   SOCKS5/HTTP 入站握手、中继、HTTP 客户端、节点模型与链接解析）
crates/br-daemon/  守护进程：混合入站监听、本地控制接口、状态与热重载、TUN（Windows Wintun / Linux /dev/net/tun）、
                   节点池（跳板）接入与 WiFi 判定
crates/br-cli/     命令行工具（BOOMRouter-cli）与终端管理界面
crates/br-desktop/ 纯 Rust 桌面客户端（egui + Win32 托盘，连接 daemon 控制接口）
crates/br-android/ Android JNI 桥：把守护进程嵌入 VpnService（cdylib）
android/           Android Gradle 工程（VpnService + WebView 面板）
wpf/BOOMRouter.Desktop/  Windows 桌面图形客户端（.NET 8 WPF + WebView2）
deploy/router/     路由器安装脚本、OpenWrt procd / systemd 服务、示例配置与说明
deploy/router/be6500/  小米 BE6500（MiWiFi 原厂固件）专用安装/守护/卸载脚本与说明
deploy/android/    Android 版说明
scripts/build.ps1         Windows 唯一构建入口
scripts/package.ps1       质量门禁 + 生成 Up/ 部署包
scripts/build-wpf.ps1     构建 WPF 图形客户端并合并 BOOMRouter-daemon / BOOMRouter-cli
scripts/build-android.ps1 交叉编译 br-android 并输出 jniLibs
scripts/build-router.sh   在 WSL / Linux 交叉编译路由器 musl 二进制
scripts/check-router.sh   在 WSL 中对 Linux 目标做 cargo check
```

## 构建

需要 Rust 工具链（`rustc` / `cargo`，目标 `x86_64-pc-windows-gnu`）。
统一通过 `scripts/build.ps1` 构建：

```powershell
# 运行全部测试
.\scripts\build.ps1 test

# 调试构建 / 发布构建
.\scripts\build.ps1 build
.\scripts\build.ps1 build --release

# 系统代理不可用时加 -Direct（设 NO_PROXY=*，cargo 直连 crates.io）
.\scripts\build.ps1 -Direct build --release

# 运行某个测试或示例（参数前用 -- 分隔）
.\scripts\build.ps1 test -- -p br-core
```

构建产物位于 `target\x86_64-pc-windows-gnu\<profile>\BOOMRouter-daemon.exe` 与 `BOOMRouter-cli.exe`。

`build.ps1` 说明：

- 当 Rust 工具链路径包含非 ASCII 字符（如中文用户名）时，MinGW `ld` 在链接行长到需要响应文件时会出错。
  脚本会自动在项目根目录创建 `.toolchain` 目录联接，并编译极小的 `scripts/rustc_wrapper.rs`，
  通过 `RUSTC_WRAPPER` 为每个 `rustc` 调用追加 `--sysroot <ASCII 路径>`。传 `-NoSysroot` 可跳过此逻辑。
- Windows 上杀毒软件会短暂占用 `target/` 里的中间产物，脚本会自动重试若干次；
  同时关闭增量编译（`CARGO_INCREMENTAL=0`）以减少中间文件。
- 调试用示例：`.\scripts\build.ps1 run --example tls_probe -- --help`。

## 部署包

```powershell
.\scripts\package.ps1 -Direct
```

脚本按顺序执行质量门禁（**本地**完成，服务器只负责运行）：

1. `cargo clippy --all-targets -- -D warnings`
2. `cargo test`
3. `cargo build --release`（输出到 `target/pkg/`）

全部通过后才会生成部署包到 `Up/`，并按平台分目录，打印文件数量与更新时间。
任一步失败都不会产出部署包：

```
Up/
├── README.md
├── Windows/           # Windows 桌面端
│   ├── BOOMRouter-daemon.exe / BOOMRouter-cli.exe / BOOMRouter-desktop.exe / BOOMRouter.conf.sample
│   ├── wpf/           # WPF 图形客户端（内嵌 daemon / cli / WebView2 资源）
│   └── BOOMRouter-Windows.zip   # wpf/ 的压缩包，便于分发
├── Android/
│   └── BOOMRouter.apk           # Android 安装包
├── Linux/             # 路由器 / Linux 服务器
│   ├── x86_64-unknown-linux-musl/ · aarch64-…/ · armv7-…/  # 三架构静态二进制
│   ├── install.sh · BOOMRouter-daemon.service · BOOMRouter-daemon.init · BOOMRouter.conf.sample
│   ├── be6500/        # 小米 BE6500 专用脚本
│   └── boomingrouter-be6500.tar.gz
└── RelayServer/       # 公网服务器整包：BOOMRouter-relay（Windows + Linux 三架构）
                        # + Node Web 控制台 + nginx 样例 + 部署指南
```

`BOOMRouter-desktop.exe` 是纯 Rust（egui）桌面客户端：与 daemon 同目录放一份 `BOOMRouter.conf`
（或位于 `%APPDATA%\BOOMRouter\BOOMRouter.conf`）即可运行，自动读取其中的 `api` 与
`api_token` 连接控制接口。提供节点列表 / 全部测速 / 节点切换 / 流量统计，
以及系统代理三态切换（直连 / PAC / 全局）。关闭窗口即最小化到托盘，
托盘右键可恢复窗口或退出。

## 配置

默认配置文件为当前目录的 `BOOMRouter.conf`，可用 `--config <path>` / `-c` 或环境变量 `BR_CONFIG` 指定。
配置为行式文本，`#` 开头为注释，空行忽略（兼容 UTF-8 BOM）：

```text
listen 127.0.0.1:10808
api 127.0.0.1:9090
selected 香港-01
subscription https://example.com/sub
default proxy
node vless://uuid@host:443?encryption=none&security=tls&sni=example.com&type=tcp#香港-01
rule domain:cn direct
rule process:chrome.exe direct
```

- `listen <addr>`：混合 SOCKS5 / HTTP 代理监听地址。
  默认 `127.0.0.1:10808`（只本机可用）；改成 `0.0.0.0:10808` 即**对局域网开放**，
  同一网络的其它设备把代理指向「本机 IP:10808」即可使用（SOCKS5 与 HTTP 都支持）。
  面板「系统代理 → 局域网共享」开关可一键切换（**热生效，无需重启**）；
  Windows 防火墙需要放行入站端口（需管理员权限，界面会弹 UAC 提权执行）。
  注意：代理入口没有鉴权，能连上本机的设备都能借用你的节点，建议只在可信网络里开启。
- `api <addr>`：本地控制接口监听地址。
- `selected <name>`：当前选中节点名；`proxy` 的流量使用该节点。
- `subscription <url>`：订阅地址（`BOOMRouter-cli sub update` 拉取并替换节点）。
- `sub_interval <秒>`：订阅自动更新间隔（`0` 表示只手动更新）。
- `default <action>`：未命中任何规则时的动作，`direct | proxy | block`。
- `mode <模式>`：代理模式，决定本机流量怎么分流（默认 `rules`）：
  - `rules` 规则分流：例外条目 + 用户规则依次匹配，未命中走 `default`；
  - `direct` 直连：全部直连，不代理任何流量；
  - `global` 全局代理：全部走代理（忽略用户规则）；
  - `geo` 非国内：国内地址（`geoip:cn`）直连，其余走代理。
  该项热生效（`POST /config/set?key=mode&value=global`），面板与手机端都有对应的切换控件。
- `api_token <token>`：控制接口访问令牌（留空表示不校验，仅接受回环连接）。
- `db off` / `db <路径>`：关闭历史库或指定 SQLite 文件路径。
- `history_days <天>`：历史保留天数（`0` 表示不自动清理）。
  采样表只保留最近一轮，这项主要作用于落库日志与旧版本遗留的历史采样行。
- `log_retention_minutes <分钟>`：落库日志的保留时长（默认 `10`，`0` 表示不自动清理）。
  逐连接、逐 DNS 查询这类明细日志只在 `debug` 级别记录（`BR_LOG_LEVEL=debug`），
  只进内存环形缓冲（默认保留一分钟）、**不落库**，否则几小时就能把设备存储写满。
- `max_db_mb <MB>`：历史数据库体积上限（默认 `0` 表示不限制）。超出上限时按
  「占用最多的表先删最旧记录」回收，保证数据库文件不再继续增长。
  两项都可在网页「日志与存储」里直接改（热生效）。
- `strategy auto|manual`：节点选择策略（`auto` 按延迟与健康度自动选优）。
- `probe_target <host:port>`、`probe_interval <秒>`、`probe_timeout <秒>`：测速参数。
- `tray on`：显示系统托盘图标。
- `tun on`：启用 TUN 透明代理（可选 `tun <适配器名>` 指定适配器名称）。
- `dns <IP>`：DNS 上游服务器（可多条）。TUN 模式下 53 端口的查询会被内置 DNS
  内核劫持并用这些上游解析后本地应答（A/AAAA 均支持，带 120 秒缓存）；
  无法识别的报文或解析失败时回退直连转发。留空使用内置默认（223.5.5.5 / 119.29.29.29）。
  该项支持热更新（`POST /config/set?key=dns&value=223.5.5.5,1.1.1.1`），对新 UDP 流立即生效。
- `ipv6 on|off`：TUN 的 IPv6 双栈开关（默认 `off`）。开启后适配器额外配置
  `fd00:4242:4242::1/64` ULA 地址与 `::/0` 默认路由（Windows / Linux / Android 一致），
  IPv6 流量与 IPv4 一样走 TUN 分流；上游物理网络没有 IPv6 时自动降级为仅 IPv4。
  该项需重启守护进程生效。
- `egress_family auto|ipv4|ipv6`：**出站地址族**（默认 `auto`），只作用于交给节点的
  目标地址，不影响客户端侧。`auto` 保留客户端选定的地址族；`ipv6` 时即使客户端连的是
  IPv4，也把目标换成该域名的 IPv6 地址交给节点 —— 流量从节点的 **IPv6 出口**出去，
  出口 IP 的归属地随之改变（同一个节点 IPv4 出口在坏区、IPv6 出口在支持区时用这个）。
  目标域名没有 IPv6 地址、或客户端用了自己的解析结果时无法换族，退回由节点在境外解析。
  该项支持热更新（`POST /config/set?key=egress_family&value=ipv6`），对新连接立即生效。
- `node_egress <auto|ipv4|ipv6> <节点名>`：**按节点**覆盖出站地址族，粒度比全局更细。
  只有列出的节点换族，其余节点照旧（跟随全局 `egress_family`）——
  典型场景是「只有个别节点的 IPv6 出口落在支持区」，就只给这几个节点写
  `node_egress ipv6 香港-01`，其余节点默认不转换。写 `auto` 即取消该节点的覆盖。
  族写在前面、节点名写在后面（节点名可以带空格）。同样支持热更新：
  `POST /config/set?key=node_egress&value=ipv6 香港-01`（面板节点表的「出口」列同效）。
- `ai_rules on|off`：**内置默认 AI 规则**开关（**默认 `off`**）。这组规则只是
  **默认规则库**（规则页可见，默认不参与路由）；写 `ai_rules on` 开启后这些 AI 服务的域名
  命中 `proxy node:auto`（自动挑「对该服务可用且最快」的节点）：
  Gemini（`gemini.google.com` / `aistudio.google.com` / `generativelanguage.googleapis.com` /
  `ai.google.dev` / `geller-pa.googleapis.com` 等 25 个）、
  Antigravity（`antigravity.google.com` / `aicode.googleapis.com` /
  `daily-cloudcode-pa.googleapis.com` / `cloudcode-pa.googleapis.com` /
  `cloudaicompanion.googleapis.com` 等 12 个 —— 含 Antigravity CLI 实际调用的后端）、
  ChatGPT（`chatgpt.com` / `openai.com` / `chat.com` / `oaistatic.com` / `oaiusercontent.com` 等 9 个）、
  Claude（`claude.ai` / `anthropic.com` / `claude.com` / `claudeusercontent.com` 等 12 个）、
  Grok（`grok.com` / `x.ai` / `grok.x.com` 等 5 个），共 63 个域名。
  内置规则排在用户规则之后，自己写的同名规则优先；
  只在 `rules` / `geo` 模式生效（直连 / 全局模式本来就不做分流）。
  支持热更新（`POST /config/set?key=ai_rules&value=on`）。
- `ai_rule <matcher> <action> [address_form] [node:<name|auto>]`：内置 AI 规则库的**一条**。
  规则页里逐条修改 / 删除内置 AI 规则时，改的就是这组 `ai_rule` 行
  （配置文件里没有 `ai_rule` 行时按默认 63 条补齐；`ai_rule off` 表示内置规则被删空）。
  例如 `ai_rule domain:claude.ai proxy node:auto`。
- `pool on|off`：是否允许作为跳板节点注册到云端节点池（默认 `off`，需同时配置 `pool_url` 与 `pool_token`）。
  跳板出口不可信、稳定性不可靠，仅适合应急/补充用途，长期使用请优先选择通用机场（商业节点）；
  云端接口契约见 `docs/pool-api.md`。配套指令：
  - `pool_url <url>`：节点池 API 根地址（`http://` 或 `https://`）。
  - `pool_token <token>`：设备令牌（注册接口鉴权，仅保存在本地配置，不要泄露）。
  - `pool_name <name>`：节点池中展示的名称（默认主机名）。
  - `pool_agent_id <id>`：agent 稳定标识（默认自动生成并回写）。
  需要管理员权限，并把 `wintun.dll`（<https://www.wintun.net/>）放在 `BOOMRouter-daemon.exe` 同目录。
  启用后守护进程会自动完成系统侧的配置，并在退出时全部回滚：
  - 给适配器配置 `10.0.0.1/24`（`ipv6 on` 时额外配置 `fd00:4242:4242::1/64`），
    并把接口度量值调到 `5`；
  - 安装 `0.0.0.0/0`（`ipv6 on` 时额外安装 `::/0`）默认路由，让流量优先进入 TUN；
  - 为代理服务器地址添加 `/32`（IPv6 节点为 `/128`）主机路由绕过 TUN，
    避免代理流量回灌形成死循环（切换节点后每 30 秒自动刷新）。
  - `tun` 开关在守护进程启动时生效，修改配置后需要重启守护进程。
  - Linux（路由器）下 `tun on` 会打开 `/dev/net/tun`，使用独立策略路由表 `2022` 接管 LAN
    转发流量（通过 rtnetlink 直接下发，不依赖 `ip` 命令）；本机流量通过 `pref 2021 iif lo lookup main`
    保持直连，代理服务器地址添加 `/32` 绕过路由。详见 `deploy/router/README.md`。
  - Android 下由 `VpnService` 建立 TUN 并把描述符交给内核，不走配置文件里的 `tun` 开关。
- `node <uri>`：节点。支持 `vless://`、`trojan://`、`ss://`、`vmess://`、`socks5://`、
  `http(s)://`、`wireguard://`、`hy2://`、`tuic://` 链接；VLESS 支持的查询参数：
  - `security=none|tls|reality`
  - `type=tcp|ws|httpupgrade|grpc|xhttp`
    - `ws` / `httpupgrade` 需 `path=`，可选 `host=`
    - `grpc` 可选 `serviceName=`、`authority=`、`mode=gun|multi`
    - `xhttp` 需 `path=`，可选 `host=`、`mode=stream-one`
  - `flow=xtls-rprx-vision`（仅 `tcp` + `tls`/`reality`）
  - TLS：`sni=`、`alpn=`、`allowInsecure=1`、`fp=chrome|edge|firefox|safari|ios|android|randomized`
  - REALITY：`sni=`（必填）、`pbk=`（公钥）、`sid=`（shortId，可选）、`fp=`
  - `encryption=none` 或 `encryption=mlkem768x25519plus.<mode>.<rtt|padding>.<keys...>`
    （`mode`：`native` / `xorpub` / `random`；`rtt`：`1rtt` / `0rtt`）
  - `mux=1`：启用多路复用，可选 `muxConcurrency=`、`muxMaxConns=`、`muxMaxReuse=`
- `rule <matcher> <action>`：
  - `domain:example.com`（含子域，忽略大小写与末尾点）
  - `full:example.com`
  - `keyword:google`
  - `ip:10.0.0.0/8`
  - `port:443` / `port:8000-9000`
  - `process:chrome.exe`（按客户端进程分流，仅 Windows；TUN 与系统代理两条路径都支持 TCP / UDP）
  - `geoip:cn`（内置中国 IPv4 地址段直连判定，IPv6 目标不命中）
  - `regexp:` / `geosite:` 及其他 `geoip:` 国家暂不支持，解析时报错
- `bypass <条目>`：代理例外，命中者**始终直连**（三种代理模式都生效）。
  - `example.com`（含子域名，忽略大小写）
  - `domain:example.com` / `.example.com`（等价写法）
  - `ip:192.168.0.0/16`（IPv4 CIDR）
  - 桌面端「例外规则」页与 `POST /proxy-bypass/set?items=...` 改的是同一份配置。
  - 例外名单另存一份独立文件 `BOOMRouter-bypass.conf`（与配置文件同目录）：
    配置文件被整体覆盖（切换档案、换配置、恢复备份）时例外不会丢。
- `geoip_file <路径>`：加载**外部**中国地址段表（每行一条 CIDR，IPv4 / IPv6 可混排），
  覆盖内置表。用途：**更新分流数据不必重新编译**——用
  `scripts/update-geoip.ps1 -RuntimeDir` 生成数据后在配置里指向它，重启守护进程即可生效。
  文件缺失或格式错误时保留内置表并写告警日志。
- 内置的中国地址段表：IPv4 4,109 段 + IPv6 2,047 段（`geoip:cn` 判定）。
  更新方式：`powershell -ExecutionPolicy Bypass -File scripts/update-geoip.ps1`（改内置表，需重新打包）
  或加 `-RuntimeDir`（生成到运行时目录，配合上面的 `geoip_file` 立即生效）。

- `dns_proxy on`：让 DNS 查询**经代理节点发出**（UDP over 节点），由节点在境外解析，
  从根上绕开本地 DNS 污染（默认 `off`）。影响两处：TUN 的 DNS 劫持应答、以及路由层的「按需解析」。
  需要节点支持 UDP（VLESS / VMess / Trojan / SS-2022 等；旧版 AEAD Shadowsocks 不支持，会自动退回直连）。
  未选中节点时同样退回直连，不会让 DNS 全废。

- `fakeip on`：**仅在启用 TUN 透明代理时生效**的 fake-ip 模式（默认 `off`）。
  开启后 TUN 劫持 DNS 时不再返回真实 IP，而是返回保留段 `198.18.0.0/15` 里的**假 IP**，
  并记录「域名 ↔ 假 IP」映射；客户端连到假 IP 时：
  - 路由按**域名**匹配 → `domain:` 规则与例外名单里的域名在 TUN 下也能生效；
  - 出站用**域名**连接 → 由节点在境外解析，**本地 DNS 污染不再影响连接目标**；
  - 顺带省掉一次真实 DNS 查询。
  代价：客户端拿到的是假 IP（个别做反向 DNS 的程序会失败）；用 DoH / 自定义 DNS 的应用
  不经过劫持，拿不到假 IP，仍走原来的 IP 路径。

- `tun_bypass <CIDR>`：**仅在启用 TUN 透明代理时生效**的绕过网段。
  这些目标的流量用主机 / 网段路由直接走物理网卡，**根本不进 TUN 设备**
  （Windows 走 `CreateIpForwardEntry2`，Linux 走 rtnetlink 策略路由表 2022）。
  - 写法：`192.168.10.0/24`、`10.0.0.0/8`、`10.0.0.5`（省略前缀按单台主机处理）。
  - 桌面端「例外规则 → TUN 绕过网段」可一键保存，
    也可用 `POST /config/set?key=tun_bypass&value=192.168.0.0/16,10.0.0.0/8`。
  - 配置变更后守护进程会**立即**重建绕过路由（不必重启）。

配置由守护进程按每秒比对 `(mtime, len)` 自动重载；重载失败保留旧配置并记录错误日志。

## 命令行

```
BOOMRouter-cli [--config <path>] <command> [args]

  run                        前台启动守护进程
  nodes [list|add|select|remove]
  rules [list|add|del|default|clear]
  sub [show|set|clear|update]
  test [--target host:port] [--timeout secs] [names...]
  status [--json]            查询守护进程状态
  stats [--json]             流量统计
  logs [--since N] [--limit N] [--json]
  history logs|traffic|latency|clear
  probe                      立即测速
  region [show] [--json]     查看上一次 AI 可用性（地区）评估结果
  region probe               逐节点评估 Gemini / Antigravity / ChatGPT / Claude / Grok 可用性
  pool [show|status|enable --ack|disable]
                              节点池（跳板）开关与状态（enable 需 --ack 确认风险）
  strategy [auto|manual]     切换节点选择策略
  system-proxy [on|off]      开关系统代理
  autostart [on|off]         开关开机自启
  shortcut                   创建桌面快捷方式
  tui                        终端管理界面
  prune                      清理过期历史
  shutdown                   优雅停止守护进程
  reload                     让守护进程重载配置
  version
```

## 控制接口

默认监听 `127.0.0.1:9090`，配置 `api_token` 后除 `/` 与 `/ui` 外都需要令牌
（`Authorization: Bearer <token>`、`X-Api-Token: <token>` 或 `?token=<token>`）。
所有端点加 `format=text` 返回便于终端阅读的纯文本。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 帮助文本 |
| GET | `/ui` | Web 管理面板 |
| GET | `/status` | 进程、配置与策略概况 |
| GET | `/stats` | 流量与连接统计 |
| GET | `/pool` | 节点池（跳板）状态：开关、WiFi、注册状态、限流策略 |
| GET | `/nodes` | 节点列表、选中项与健康状态 |
| GET | `/listen` | 入站监听信息：监听地址、端口、局域网 IP 列表、防火墙规则状态 |
| POST | `/listen/set` | 切换入站监听地址（`?address=0.0.0.0:10808&lan=1`，**热生效**；`lan=1` 同时尝试放行防火墙） |
| GET | `/logs` | 环形日志（`?since=&limit=`） |
| GET | `/history/logs` | 历史日志（`?level=&since_ms=&limit=`） |
| GET | `/history/traffic` | 流量采样（`?since_secs=&until_secs=&limit=`，只保留最新一轮） |
| GET | `/history/latency` | 测速结果（`?node=&since_ms=&limit=`，每个节点只留最近一次） |
| POST | `/reload` | 重新读取配置文件 |
| GET | `/config` | 可编辑的配置快照（监听、控制接口、策略、代理模式、DNS、TUN 等） |
| GET | `/rules` | 规则列表：用户规则 + 内置 AI 规则（默认规则库）+ `ai_rules` 开关状态 |
| POST | `/rules/add` | 新增一条用户规则（`?text=<matcher> <action> [address_form] [node:<name|auto>]`，**热生效**） |
| POST | `/rules/update` | 修改一条用户规则（`?index=<1 起序号>&text=<规则文本>`，**热生效**） |
| POST | `/rules/remove` | 删除一条用户规则（`?index=<1 起序号>`，**热生效**） |
| POST | `/rules/ai/add` | 新增一条内置 AI 规则（`?text=`，**热生效**） |
| POST | `/rules/ai/update` | 修改一条内置 AI 规则（`?index=&text=`，**热生效**） |
| POST | `/rules/ai/remove` | 删除一条内置 AI 规则（`?index=`，**热生效**） |
| GET | `/config/raw` | 配置文件原文（保留注释与排版） |
| POST | `/config/raw` | 覆盖写入配置文件（正文为配置文本；**先校验再落盘**，校验不通过返回 400 且不写文件） |
| POST | `/config/set` | 修改单个配置字段（`?key=&value=`，如 `key=tun&value=on`） |
| POST | `/select` | 切换选中节点（`?name=`） |
| POST | `/strategy` | 切换节点选择策略（`?value=auto|manual`） |
| POST | `/pool/settings` | 修改节点池设置（`?url=&token=&name=`，缺省表示保持不变） |
| POST | `/pool/enable` | 启用跳板（必须带 `?ack=1`，表示用户已确认风险） |
| POST | `/pool/disable` | 停用跳板 |
| POST | `/probe` | 立即测速 |
| GET/POST | `/probe/region` | AI 可用性（地区）评估：逐节点按 **IPv4 与 IPv6 两个出口分别**判定 Gemini / Antigravity / ChatGPT / Claude / Grok（`POST` 跑一轮，`GET` 取上次结果） |
| POST | `/subscription/update` | 立即更新订阅 |
| POST | `/prune` | 清理过期历史 |
| POST | `/history/clear` | 清空历史 |
| GET/POST | `/system-proxy` | 查询 / 开关系统代理（enable 支持 `?mode=global\|pac`，PAC 模式写入 AutoConfigURL） |
| GET | `/pac` | 生成 PAC 脚本（把 `rule` 分流规则编译成 `FindProxyForURL`；浏览器免 token 拉取） |
| GET/POST | `/autostart` | 查询 / 开关开机自启 |
| POST | `/shortcut` | 创建桌面快捷方式 |
| POST | `/shutdown` | 优雅退出守护进程 |

## 端口配置（.env）

端口的**单一来源**是 `.env`（与 `BOOMRouter.conf` / `BOOMRouter-relay.conf` 同目录），优先级高于配置文件：

| 位置 | 文件 | 作用 |
| --- | --- | --- |
| 客户端 | `%APPDATA%\BOOMRouter\.env` | 守护进程按 `BR_API` 监听，桌面端按同一个值连接 |
| 云端 Relay | `/opt/BOOMRouter-relay/.env` | BOOMRouter-relay 的 `BR_RELAY_LISTEN` / `BR_RELAY_TUNNEL` |

支持的键（大小写不敏感，`BR_API_PORT` 这类只给端口时 host 沿用配置文件）：

```ini
# 客户端侧
BR_API=127.0.0.1:19091        # 控制接口完整地址（守护进程监听 + 桌面端连接）
BR_API_PORT=19091             # 只改端口
BR_LISTEN=127.0.0.1:10810     # 代理入站地址（系统代理 / PAC 指向它）
BR_LISTEN_PORT=10810
BR_API_TOKEN=                  # 控制接口令牌（覆盖 BOOMRouter.conf）

# 云端 Relay 侧
BR_RELAY_LISTEN=127.0.0.1:9090   # 控制面（设备端注册 / 心跳）
BR_RELAY_LISTEN_PORT=9090
BR_RELAY_TUNNEL=0.0.0.0:9443     # 数据面（agent 反向隧道）
BR_RELAY_TUNNEL_PORT=9443
BR_RELAY_AGENT_TOKEN=             # 三个密钥：留空则由 install.sh 随机生成
BR_RELAY_API_TOKEN=
BR_RELAY_TICKET_KEY=
BR_RELAY_DB=/var/lib/BOOMRouter-relay/relay.db
```

- 改完需**重启对应进程**（端口是监听参数，不能热改）；`reload` 接口不会改变已绑定的端口。
- BOOMRouter-relay 的数据面地址会随注册 / 心跳 / 票据响应下发给前端，**改端口后前端自动跟随**，客户端无需改配置；
  服务器上只有控制台的 `relay_url` 需要与之对齐（`install.sh` 会自动按 `.env` 生成）。
- 模板见 `BOOMRouter.env.sample`（客户端首次运行时自动复制为 `.env`）。

## Android 与路由器版本构建

### 界面：手机用原生界面，平板 / 桌面用 Web 面板

Android 客户端按屏幕形态给出两种界面（`smallestScreenWidthDp` 600 为界）：

| 形态 | 界面 | 说明 |
| --- | --- | --- |
| 手机（< 600dp） | **原生界面**（Kotlin，无 WebView） | 状态 / 节点 / 日志 / 设置 / 关于 五个页面，数据来自内置守护进程的控制接口，**不加载任何网页**；状态页含实时吞吐曲线与五项 AI 可用性（Gemini / Antigravity / ChatGPT / Claude / Grok，IPv4 与 IPv6 出口分开计数），节点行同样显示 AI 判定 |
| 平板与桌面（≥ 600dp） | **Web 面板**（WebView） | 复用守护进程内置面板 `http://127.0.0.1:<api>/ui`，按宽度自适应 |

面板的三档布局：

| 断点 | 布局 |
| --- | --- |
| > 900px | 左侧固定导航栏 + 右侧内容区 |
| 641 ~ 900px | 顶部横向导航条 + 内容区 |
| ≤ 640px | 底部标签栏 + 单列卡片（可横滑的顶栏操作条） |

触摸设备（`pointer: coarse`）自动把按钮与输入框放大到 44px 起、输入框字号提到 16px
（避免系统自动缩放），并适配刘海 / 手势条安全区。

**隧道与界面解耦**：内核随应用进程启动，**不带 TUN** 运行 —— 节点、配置、日志随时可用，
界面不必等 VPN 授权；用户点「连接代理」时才建立隧道（`VpnService` 把 TUN 描述符
挂到运行中的内核上，断开隧道不影响界面与配置）。

配置不再需要手写配置文件：面板「设置」页与手机原生「设置」页都提供**结构化表单**
（代理模式、监听地址、控制接口、选路策略、DNS、订阅、例外规则），另有「原始配置」折叠区可查看 /
编辑配置文件原文（对应 `GET/POST /config/raw`，写盘前先校验，校验不通过不落盘）。

### 代理模式（直连 / 规则分流 / 全局代理 / 非国内）

配置项 `mode`（`direct` / `rules` / `global` / `geo`，默认 `rules`）决定**本机流量怎么分流**，
手机、平板、桌面三端共用：

| 模式 | 行为 |
| --- | --- |
| 直连 | 全部直连，不代理任何流量 |
| 规则分流 | 例外条目 + 用户规则依次匹配，未命中走 `default` |
| 全局代理 | 全部走代理（忽略用户规则） |
| 非国内 | 国内地址（`geoip:cn`）直连，其余走代理 |

内核路由（TUN / SOCKS5 / HTTP 入站）按该模式分流；Windows 的 PAC 脚本同样跟随
（`mode=geo` 时用 GEO 脚本，其余按上表生成）。可在面板「设置 → 代理模式」或手机端
「设置 → 代理模式」切换，**热生效**（`POST /config/set?key=mode&value=<模式>`）。

```powershell
# Android：交叉编译 JNI 库（arm64-v8a / armeabi-v7a / x86_64）并放进 jniLibs
.\scripts\build-android.ps1

# Android：打包 APK（需要 Android SDK / NDK 与 JDK 17）
powershell -ExecutionPolicy Bypass -File D:\packageAPK\package-apk.ps1 `
    -ProjectDir "E:\ToolDevelop/BoomingRouter\android" -BuildType release `
    -OutputFile "E:\ToolDevelop/BoomingRouter\dist\android\BOOMRouter.apk"
```

```bash
# 路由器：在 WSL / Linux 中交叉编译 musl 静态二进制
bash scripts/build-router.sh

# 路由器：只做 Linux 目标的 cargo check（修改了 Linux 条件代码后验证）
bash scripts/check-router.sh armv7-unknown-linux-musleabihf
```

```powershell
# 路由器：把 Up\Linux 的部署包 scp 到小米路由器并安装（密码交互输入）
.\scripts\deploy-router.ps1                       # BE6500 Pro（aarch64，端口 22）
.\scripts\deploy-router.ps1 -Model be6500         # BE6500（armv7，端口 2222 + ssh-rsa）
```

脚本用系统自带的 OpenSSH：`scp -O` 传包到 `/tmp`（小米固件的 dropbear 没有 SFTP 子系统，
必须用传统 SCP 协议）→ `ssh` 解压并执行 `install.sh`（保留已有配置）→ 打印运行状态与日志末尾。
小米路由器的 `/etc` 是 ramfs，重启后会换主机密钥，届时先 `ssh-keygen -R 192.168.31.1` 再重连。

```powershell
# Windows 图形客户端：发布 WPF 并合并 BOOMRouter-daemon / BOOMRouter-cli，产出 dist\wpf\app 与 zip
.\scripts\build-wpf.ps1
```

`package.ps1` 的打包范围：

- `dist/router/` 与 `dist/android/BOOMRouter.apk` 是**拷贝**（不会重建）——改了 Rust 代码后必须先按上面
  的命令重建，否则 `Up/` 里会混入旧产物。
- `dist/wpf/` 由 `package.ps1` **自动重建**（检测到 `dotnet` 即调用 `scripts\build-wpf.ps1`，取刚同步的
  `Up\Windows\BOOMRouter-daemon.exe`），随后对 zip 内嵌的 `BOOMRouter-daemon.exe` / `BOOMRouter-cli.exe` / `BOOMRouter.conf.sample`
  做 SHA-256 一致性门禁，不一致直接失败，杜绝「GUI 套件里的守护进程比 `Up\Windows` 旧一版」。
  没有 `dotnet` 时不会打包可能过期的 zip（仅在一致性校验通过时才收进 `Up/`）。
- `Up\Windows\BOOMRouter.conf.sample` 优先取仓库根的 `BOOMRouter.conf.sample`（单一来源），缺失时才用脚本内置模板。

## 系统代理 vs TUN 透明代理

两者**共用同一套**节点选择、分流规则、例外与出站实现（同一个 `router` + `outbound`），
区别只在「流量怎么进到代理」：

| 维度 | 系统代理（默认） | TUN 透明代理 |
| --- | --- | --- |
| 引流方式 | 注册表 `ProxyEnable` / `ProxyServer` | 虚拟网卡（Wintun / `/dev/net/tun`）+ 默认路由 + 劫持 UDP:53 DNS |
| 覆盖范围 | 只有「读系统代理」的程序（浏览器 / WinINET 应用） | 全部 IP 层流量（游戏 / 命令行 / 更新器 / UWP 等不认系统代理的程序） |
| UDP / QUIC | 不接管（QUIC 会绕过） | 接管（IPv4 / IPv6 双栈 TCP+UDP） |
| 权限 | 普通用户即可 | 需管理员 / root（Windows 还需 `wintun.dll`） |
| 生效时机 | 写注册表即时生效 | 需重启守护进程 |
| 冲突面 | 系统代理全局唯一，与其它代理软件互斥 | 与其它 VPN / 虚拟网卡抢默认路由 |

**按进程 / 按路径分流的生效边界**：

| 分流维度 | 系统代理 / SOCKS 入站 | TUN 透明代理 |
| --- | --- | --- |
| 域名 `domain:` / `full:` / `keyword:` | ✅ | ✅ |
| 网段 `ip:CIDR` / `geoip:cn` | ✅ | ✅ |
| 端口 `port:` | ✅ | ✅ |
| **进程 `process:<exe>`** | ✅ Windows + TCP / UDP<br>（`inbound.rs:340` 按本地 socket 反查属主） | ✅ Windows + TCP / UDP<br>（TCP：`process_name_for_outbound_flow`；UDP：`GetExtendedUdpTable` 按本地端点反查）<br>❌ Linux（无等价用户态查询） |
| 可执行文件完整路径 | ❌ 只匹配进程文件名（`rule process:steam.exe proxy`） | ❌ 同左 |
| URL 路径（如 `/api/`） | ❌ 无路径匹配维度 | ❌ 同左 |

**三种代理模式的判定语义**（桌面端顶栏切换）：

| 模式 | 判定依据 | 中国域名 / 中国 IP | 国外 IP |
| --- | --- | --- | --- |
| 非国内（geo，默认） | 内置中国域名后缀表 + 内置中国 IPv4 段表 | **直连** | 走代理 |
| 全局 | 无条件 | 走代理 | 走代理 |
| 直连 | 无条件 | 直连 | 直连 |

「非国内」模式的内置中国 IP 表覆盖常见段（含运营商与境外落地段），**不覆盖**的部分按国外处理（走代理）。
需要强制某个 IP 直连时，用「例外规则」加 `ip:<CIDR>`（例如 `ip:203.0.113.7/32`）——
例外优先级高于中国表判定。

> **例外名单在各条路径上的生效情况**（同一份 `bypass` 配置）：
>
> | 路径 | 例外里的域名 | 例外里的 `ip:<CIDR>` |
> | --- | --- | --- |
> | 系统代理 · 全局模式 | ✅（Windows `ProxyOverride`） | ✅（降级成通配写法） |
> | 系统代理 · 规则 / 非国内模式 | ✅（PAC 脚本） | ✅（PAC `isInNet`） |
> | SOCKS5 / HTTP 入站 | ✅（内核路由） | ✅（内核路由） |
> | TUN 透明代理 | ❌ **拿不到域名**（包里只有 IP） | ✅（内核路由） |
>
> TUN 模式下若要让「某个域名」直连，需要用 `tun_bypass`（按网段在路由层绕开），
> 或等 fake-ip 机制落地（见下）。

> **三种模式下的例外生效路径不同**（同一份 `bypass` 配置）：
>
> | 模式 | 例外里写 `ip:<CIDR>` 时怎么落地 |
> | --- | --- |
> | 全局（显式代理） | 写进 Windows `ProxyOverride`，WinINET **不认** `ip:<CIDR>`，会自动降级成通配写法：`/32` → `203.0.113.7`、`/24` → `198.51.100.*`、`/16` → `10.0.*`、`/8` → `10.*`；**非字节对齐前缀（如 /20）无法表达，会跳过并写告警日志** |
> | 规则（PAC） | 由 PAC 脚本的 `isInNet(ip, ...)` 判定，任意前缀都精确生效 |
> | 非国内（GEO） | 同上，任意前缀都精确生效 |
>
> 需要 `/20` 这类非字节对齐网段生效，请用**规则模式**（`POST /system-proxy/enable?mode=pac`），
> 或把网段拆成 `/8 /16 /24 /32` 的组合。

**用 IP 地址直接访问 HTTPS**（例如 `https://1.2.3.4/`）时：

- 代理本身只搬运 TCP 字节流，**不参与 TLS**，所以证书校验、SNI、Host 头都由浏览器与目标站决定；
- 浏览器对 IP 字面量**不发 SNI**（RFC 6066 §3 禁止），绝大多数站点的证书 SAN 里也没有该 IP，
  因此直连与走代理都会遇到证书不匹配——这是 HTTPS 的固有行为，不是代理故障；
- 需要「指定 IP + 正确域名」时用 `curl --resolve <域名>:443:<IP>` 或 Chrome 的
  `--host-resolver-rules="MAP <域名> <IP>"`，此时 SNI 与 Host 都是域名，证书正常；
- PAC 脚本对 IP 字面量做了短路处理（不调用 `dnsResolve`），因此直接输入 IP 不会被 PAC 判死。

**两套「例外」的分工与生效边界**：

| 例外 | 作用范围 | 配置位置 | 生效方式 |
| --- | --- | --- | --- |
| `bypass` | 命中者**始终直连**（仍进代理内核，但不走节点） | 应用内「例外规则」页 / `bypass` 指令 | 三种模式都生效 |
| `tun_bypass` | 命中者**不进 TUN 设备**（路由层直出） | 应用内「例外规则 → TUN 绕过网段」/ `tun_bypass` 指令 | 仅 TUN 模式 |
| Windows「Internet 选项 → 例外」 | 命中者直连 | 系统设置（`ProxyOverride`） | 全局模式生效；规则模式会被翻译进 PAC 脚本后生效 |

> Windows 例外列表（`ProxyOverride`）曾经「加了也不生效」，有两个原因，都已修复：
> ① 旧实现启用系统代理时会**整体覆盖** `ProxyOverride`，把用户手加的目标冲掉；
>    现在改为**合并**（内置默认 + 应用配置 + 系统已有），停代理 / 切 PAC 时也不再删除它。
> ② 规则模式（PAC / GEO）下 WinINET **完全忽略** `ProxyOverride`，只有 PAC 脚本说了算；
>    现在会把系统例外翻译成应用条目**注入 PAC / GEO 脚本**，手加的目标照常直连。

因此「只让某个应用走代理、其余直连」的可落地写法：

- `default direct` + `rule process:<exe> proxy`（Windows + TCP 有效；该应用若走 UDP / QUIC 会落到直连）
- 或用目标维度近似：`rule ip:<网段> proxy` / `rule domain:<域名> proxy`，其余保持直连
- 想要「按进程把流量**排除**出 TUN」目前做不到：TUN 是网卡级接管，没有进程级排除；
  要实现需要 Windows WFP / ETW 级别的「进程 ↔ 连接」关联。

## 与主流内核的能力对标（Xray / sing-box / mihomo）

> 三家**都不用 PAC 做分流**：Xray 官方文档没有 PAC，sing-box / mihomo 的入站列表里也没有 PAC；
> 社区里 Xray 的标准答复是「**不是 xray 使用 PAC，而是 PAC 返回 xray 的代理地址**」。
> 它们靠 **TUN / 透明代理 + 内核路由规则 + DNS 劫持** 做流式分流，PAC 只是浏览器侧的降级方案。
> 我们已经有 TUN、`tun_bypass`、进程匹配这些硬骨头，**方向是对的**；但内核路由侧还缺几块地基。

### 我们已经做到的

| 能力 | 我们的实现 | 对标 |
| --- | --- | --- |
| TUN 透明代理 + 绕过网段 | `tun_bypass`（Windows `CreateIpForwardEntry2` / Linux netlink table 2022，增量更新） | mihomo `route-exclude-address`、sing-box `route_exclude_address`（这两家 **Linux only**；**Xray 没有**）——我们 Windows 也支持，比 Xray 还多 |
| 代理服务器自身地址自动绕过 | `bypass_targets()` 自动带上节点地址 | Xray `autoOutboundsInterface`、sing-box `auto_detect_interface` |
| 按进程分流 | Windows `GetExtendedTcpTable` / `GetExtendedUdpTable` | 三家都有（我们只支持 Windows + 文件名） |
| 例外名单 | `bypass` 在**四条路径**上都生效（PAC 脚本、GEO 脚本、全局模式 `ProxyOverride`、内核路由） | — |
| 内核路由 | `rule domain/full/keyword/ip/port/process/geoip:cn` | — |

### 还缺的地基（按「收益 × 难度」排序）

| # | 能力 | 现状 | 他们怎么做 | 难度 |
| --- | --- | --- | --- | --- |
| 1 | **TUN 下拿到域名** | TUN 路径只有 IP（`host: None`）→ **域名类规则在 TUN 下永不生效** | Xray `sniffing`+`routeOnly`；mihomo `sniffer.override-destination`；sing-box `action:"sniff"` / **fake-ip** | 中 |
| 2 | **fake-ip** | 无 → TUN 下无域名 + DNS 污染无解 | mihomo `enhanced-mode: fake-ip`；sing-box `type:"fakeip"` + `reverse_mapping`；Xray `fakedns` | 中 |
| 3 | **DNS 与路由耦合** | DNS 模块只做编解码 + UDP 上游，**不按域名选路、不走代理** | Xray `dns.tag`→`inboundTag`、`+local`、`expectedIPs` 反污染；sing-box `dns.rules`+`action:"route"`+`match_response`；mihomo `nameserver-policy`+`respect-rules`+`fallback-filter` | 中 |
| 4 | **加密 DNS** | 仅明文 UDP，默认 `223.5.5.5` / `119.29.29.29` | 三家都支持 DoH / DoT / DoQ | 中 |
| 5 | **域名规则集（geosite 等价）** | 无（`regexp:` / `geosite:` 解析期直接拒绝） | Xray `geosite.dat`；sing-box `sing-geosite`；mihomo `rule-providers` | 中 |
| 6 | **GeoIP 数据升级** | 4,109 条、**仅 IPv4**、手工提交、无更新机制 | Xray CN 5,397 条（v4+v6）；mihomo CN 7,513 条（v4+v6），且支持 `geo-auto-update` | 中 |
| 7 | **规则组合（AND/OR/NOT）** | 一条规则 = 一个维度，线性扫描 | Xray 同规则多字段 AND；sing-box `type:"logical"`；mihomo `AND`/`OR`/`NOT`/`SUB-RULE` | 中 |
| 8 | **规则集 → TUN 路由表联动** | `tun_bypass` 只能手写 CIDR | mihomo `route-exclude-address-set`、sing-box `route_exclude_address_set` | 低中 |
| 9 | **策略组 / 负载均衡 / 故障切换** | 只有 直连 / 代理 / 拦截 三态 | Xray `balancers`；sing-box `selector`/`urltest`/`fallback`；mihomo `select`/`url-test`/`fallback`/`load-balance` | 中 |

### 顺带说明两点

- **SOCKS / HTTP 入站拿到的是域名而不是 IP** → `ip:` / `geoip:cn` 类规则对「域名目标」**现在会按需解析后再判定**（仅当规则里确实有 IP 维度条件时才解析，无额外 DNS 开销）；
  **实际连接仍使用域名**、由节点在境外解析 —— 本地 DNS 污染不会影响连接目标（语义对齐 sing-box 的 `action:"resolve"` + `route_only: true`）。
  三家的解法一致：**要么显式解析后再判定**（Xray `domainStrategy: IPIfNonMatch`、sing-box `action:"resolve"` + `route_only`），
  **要么在入站嗅探**（把连接目标改写成域名）。sing-box 的「默认不解析、需要时显式解析」模型最干净。
- **PAC 的表达能力上限是技术固有限制**（`port:` / `process:` / IPv6 CIDR / `geoip:` 都无法表达），
  **不建议继续往 PAC 里加能力** —— 这些应该做进内核路由。

## 已知限制

- `xhttp` 目前只实现 `stream-one` 模式（HTTP/2），`packet-up` / `stream-up` 会被显式拒绝。
- `Vision` 与 `mux` / `VLESS Encryption` 互斥（Vision 需要直连 TLS 记录层）。
- 与 Xray 服务端互通时，`httpupgrade` 传输在服务端关闭连接前会保留约 1 秒（Xray 服务端行为，不影响数据）。
- TUN 透明代理支持 IPv4 / IPv6 双栈的 TCP / UDP；IPv6 双栈默认关闭，配置 `ipv6 on` 开启
  （上游物理网络无 IPv6 时自动降级为仅 IPv4）。TCP 不处理 IPv6 扩展头链
  （带 Fragment / Routing 头的报文会被丢弃，普通流量不受影响）。
- TUN 模式（Windows）依赖 `wintun.dll` 与管理员权限；本仓库不附带该 DLL，请自行从
  <https://www.wintun.net/> 下载后放在 `BOOMRouter-daemon.exe` 同目录。
- TUN 模式（Linux / 路由器）依赖 `/dev/net/tun`（OpenWrt 需 `kmod-tun`）与 root / CAP_NET_ADMIN；
  地址、路由与策略规则通过 rtnetlink 直接下发，不依赖 `ip` 命令；本机流量不走 TUN。
- TUN 模式下 UDP 53 的 DNS 查询由内置 DNS 内核劫持解析（A / AAAA，带缓存），
  无法识别的报文或解析失败时回退直连转发；`dns` 配置可指定上游。
- TUN 的用户态 TCP 实现只做代理所需的最小功能：不重传、不做拥塞控制与窗口伸缩，
  乱序数据会缓存等待前面的片段。
