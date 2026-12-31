# 项目记忆（跨会话续作索引）

> 用途：每次功能轮次完成后更新本文件，供下次会话快速恢复上下文。
> 最后更新：2026-12-31 18:16（**v1.1.5 发布轮**：新增 ChatGPT / Claude / Grok 逐节点可用性评估（Web 面板 + 桌面端芯片）：
> 判据对齐社区开源脚本（vpscheck、clash-verge）：Cloudflare `/cdn-cgi/trace` 出口国家码 + 无认证 API
> （`api.openai.com/v1/models`、`api.anthropic.com/v1/models`、`api.x.ai/v1/models`）+ ChatGPT 移动端状态接口
> `ios.chat.openai.com/public-api/mobile/server_status/v1`；Web 节点表新增三列，总览卡片与桌面芯片同步展示五项服务；
> 升版 1.1.5（Android versionCode 7），全平台重建 + `Up/` 同步（62 文件 / 178.5 MB @ 18:16:15）+ GitHub Release `v1.1.5`）
>
> 上一次：2026-12-31 17:10（**v1.1.4 发布轮**：修复「Chrome 打不开谷歌/国外站 · ERR_CERT_COMMON_NAME_INVALID」：
> TUN DNS 劫持对代理域名的非 A/AAAA 查询（HTTPS/SVCB 等）不再转发国内 DNS，改回 NODATA；
> 此前国内 DNS 把 `www.google.com.hk` 的 HTTPS 记录污染成 `ipv4hint 31.13.94.49`，Chrome 拿提示 IP 建连导致证书域名不匹配；
> 升版 1.1.4（Android versionCode 6），全平台重建 + `Up/` 同步（62 文件 / 178.2 MB @ 17:06:57）+ GitHub Release `v1.1.4`）
>
> 上一次：2026-12-31 16:45（**v1.1.3 发布轮**：Gemini 与 Antigravity 合并为一次「Gemini / AG 评估」并在同一入口展示
> （卡片 `Gemini X/N · AG Y/N`、节点行 `G✓ A✓ 地区码`、toast 同时报两项）；升版 1.1.3（Android versionCode 5），
> 全平台重建 + `Up/` 同步（62 文件 / 178.2 MB @ 16:39:33）+ GitHub Release `v1.1.3`）
>
> 上一次：2026-12-31 16:25（**v1.1.2 发布轮**：Gemini「地区评估」改为逐节点模拟建连 + 会话级判定
> （识别 200 页面里的「Gemini 目前不支持你所在的地区」/ error 1060），港澳列入 Gemini 不支持名单；
> Web 面板「Gemini 评估」改调 `POST /probe/region` 并展示 `✓/✗ 地区码`；升版 1.1.2（Android versionCode 4），
> 重建全平台 + `Up/` 同步（62 文件 / 178.2 MB @ 16:20:36）+ GitHub Release `v1.1.2`）
>
> 上一次：2026-12-31 15:45（**v1.1.1 发布轮**：BE6500 Pro 专属包 + LAN DNS 接管 + 重启按钮落地后统一升版
> 1.1.0 → 1.1.1（Rust workspace / Android versionCode 3 / WPF / console）；
> `scripts/package.ps1` 兼容 cargo 未传 `--target` 时输出到 `target\pkg\release`（此前一直复制到旧目录里的过期 exe），
> `scripts/build-wpf.ps1` 按构建时间取最新 daemon；重建 Linux 三架构 musl + 双路由器包 + Android APK + WPF，
> `Up/` 同步（2026/12/31 15:41:52，62 文件 / 178.1 MB）；GitHub Release `v1.1.1` 发布 8 个资产（新增 BE6500 Pro 包））
>
> 上一次：2026-12-30 22:30（**v1.1.0 发布轮**：全平台版本号统一升至 1.1.0（Rust workspace / Android versionCode 2 / WPF / console）
> + 重建 Linux 三架构 musl 与 Android 三 ABI + APK，`Up/` 同步（2026/12/30 22:17:51，52 文件 / 168.3 MB）
> + GitHub Release `v1.1.0` 发布 7 个平台资产，手机（2b246389 / 25019PNF3C）已安装并验证运行）
>
> 上一次：2026-12-30 21:55（**关于页与捐赠界面补齐轮**：Web 面板新增「关于」页（项目介绍/版本/仓库复制/微信赞赏码）
> + 守护进程 `GET /ui/wechat-pay.png`（内嵌 PNG，ETag/304，免 token）+ Android 平板 WebView 外链交系统浏览器
> + 手机原生界面新增「关于」页（版本/作者/仓库/赞赏码/外链））
>
> 上一次：2026-12-30 21:28（**平板 APK 重编与安装**：三 ABI `.so` + APK 重打 + `Up/` 同步）
>
> 上一次：2026-12-30 18:20（**风险审计 P0/P1 修复轮**：系统代理备份/恢复 + 精确 PAC 判定 + JS 转义/配置校验
> + TUN 路由回滚 + 协议栈 8 项修复 + 后台任务监督 + relay 票据一次性/空 token 拒绝 + console XFF/备份路径收紧）
>
> 上一次：2026-12-30 15:10（**品牌 Logo 换新轮**：青→蓝→紫渐变圆角底 + 白色「多路汇聚 → 加速箭头」路由标记
> + 琥珀四芒星，桌面 ICO / WPF / Android 自适应与单色层 / 通知小图标 / egui 侧栏 / Web 面板 favicon 与 Logo 统一）
>
> 上一次：2026-12-30 01:30（**TUN「下载恒为 0」根因修复**：单任务串行循环改为每连接独立任务 +
> 国内域名库 `china-domains.txt` + 可配置分离 DNS + 分应用代理 + 界面 1:1 不缩放）
>
> 再上一次：2026-12-29 20:40（**安卓端代理不生效根因修复轮**：TUN TCP 序号 off-by-one + 窗口/MSS 分段 +
> DNS 三态 + TUN 断开取消令牌 + geoip 表扩容与 BOM 坑 + 手机端节点排序）
>
> 更早：2026-12-29 01:05（**Android 分形态界面轮**：手机原生界面 / 平板 Web 面板 +
> **内核与隧道解耦**（内核不带 TUN 启动，界面不必等 VPN 授权）+ **代理模式**（直连/规则/全局/非国内）
> + 订阅地址入口补齐 + `GET/POST /config/raw` + `/status` 增加 platform/mode 字段 +
> **APK 图标沿用桌面端样式**；顺带修复 **Android 交叉编译失败** 与 geoip 单测 flaky）

## 下一步（候选，待用户定顺序）

- 用户此前选定 A~D 全做 + E 提交：**已全部完成**（A 设备端感知闭环、B 通知增强、
  C 备份增强、D 管理员补强，均提交并同步 Up/）。
- **产物新鲜度已全量排雷**（2026-12-27 补漏轮）：Linux 路由器 / Android APK 陈旧、
  WPF 桌面整包双陈旧且从未入包、样例配置双来源漂移——全部修复并加了门禁
  （见「最近完成的轮次 · 补漏轮」与硬规则「产物重建顺序 / WPF 自动重建」）。
- **云端部署已就绪**（2026-12-27 部署就绪轮）：`Up\RelayServer` 带一键 `sudo bash install.sh`
  （自动架构/Node/随机令牌/配置/systemd/自检），宝塔只剩「建站点+反代、SSL、放行 9443」3 步；
  console 也可当标准 npm 项目（`npm install` → `npm run build` → `npm start`，启动文件 `scripts/start.js`）。
- 候选方向（未排期）：br-relay 侧令牌校验下沉（当前纯 console 查库）、
  邮件外发模板美化 / HTML 邮件、广播触达导出、会话异常登录提醒（新 IP/UA 通知）。
- **节点来源扩展已完成**（2026-12-27）：手动添加 / 复制粘贴 / 文件导入（`manual_node` 指令 +
  `POST /nodes/add|/nodes/import|/nodes/remove` + CLI `nodes import` + 桌面端「添加节点」区块）。
- **例外规则即时生效已修**（2026-12-27）：PAC URL 带脚本哈希 `?v=<hash>`（客户端不再用缓存旧 PAC）；
  裸 IP 例外归一成 `/32`；daemon 不再抢别的实例的系统代理。
- 候选方向（未排期）：① TUN 嗅探 SNI/HTTP Host（fake-ip 已覆盖大部分场景）② 域名规则集（geosite 等价）
  ③ 策略组/负载均衡（select/url-test/fallback/load-balance）④ DoH（需先给 http_client 补 HTTP/2）。
- **托盘悬浮提示已加**（2026-12-27）：悬停图标显示「代理 127.0.0.1:10808 / 全局 · 节点 XXX」，
  daemon 不可达时显示「未连接守护进程」。
- **局域网共享已实现**（2026-12-28）：面板「系统代理 → 局域网共享」开关把入站监听地址
  在 `127.0.0.1:<port>` 与 `0.0.0.0:<port>` 之间切换（**热生效**，不用重启进程）；
  同网络其它设备把代理填成「本机 IP:10808」即可（SOCKS5 / HTTP 都支持）。
  Windows 防火墙需放行入站端口（需管理员权限，界面弹 UAC 提权执行 netsh）。
  透明网关/旁路由仍只有 **Linux 路由器版**（`Up/Linux/be6500`）支持，Windows 版做不到。
- **开机自启已改为启动桌面端 GUI**（2026-12-28）：登记项指向 `BOOMRouter-desktop.exe --config … --hidden`，
  登录后只出现托盘图标；守护进程启动时会把「还指向守护进程」的旧条目自动改写（用户不用手动重勾）。
  透明网关/旁路由仍只有 **Linux 路由器版**（`Up/Linux/be6500`）支持，Windows 版做不到。
- 未决：无。

## 环境与命令硬规则

- **所有构建/测试/打包必须带 `-Direct`**：git 全局代理 `http://127.0.0.1:10810` 已失效，直连 crates.io 正常。
- 打包同步：`.\scripts\package.ps1 -Direct`（脚本自带质量门禁：clippy → test → release build → 同步 `Up/`）。
- **产物重建顺序（关键坑）**：`package.ps1` 对 Linux 路由器与 Android 只**拷贝** `dist/` 产物、**不重建**。
  凡 Rust 代码有改动，必须先依次跑：
  ① `wsl -e bash ./scripts/build-router.sh`（三架构 musl，产物 `dist/router/<triple>/`）
  ② `.\scripts\build-android.ps1`（三 ABI so → `android/app/src/main/jniLibs/`）
  ③ `powershell -ExecutionPolicy Bypass -File D:\packageAPK\package-apk.ps1 -ProjectDir E:\ToolDevelop\BoomingRouter\android -BuildType release -OutputFile E:\ToolDevelop\BoomingRouter\dist\android\BoomingRouter.apk`
  ④ 再跑 `package.ps1 -Direct`。核对产物新鲜度看 `dist/router/*/br-daemon` 与 APK 的 LastWriteTime
  是否晚于最近一次 Rust 提交；哈希复核脚本：`D:\Temp\opencode\verify-up-sync.js`（console+Windows+RelayServer）、
  `verify-up-router-android.js`（Linux+BE6500 tar.gz+APK）、`verify-wpf-zip.js`（WPF zip 内嵌守护进程一致性）。
- **WPF 桌面整包由 `package.ps1` 自动重建 + 门禁**（2026-12-27 新增）：脚本末尾检测到 `dotnet` 就调用
  `scripts\build-wpf.ps1`（取刚同步的 `Up\Windows\br-daemon.exe`），再对 zip 内嵌
  `br-daemon.exe` / `br-cli.exe` / `br.conf.sample` 做 SHA-256 一致性门禁，不一致直接 throw。
  历史坑：此前 `package.ps1` 完全没有 WPF 逻辑（README 却声称会打包），`dist\wpf` 停在 12-26，
  而 `wpf/` 源码 12-27 09:33 改过 → GUI 套件与内嵌守护进程双陈旧；且 `Up\Windows\br.conf.sample`
  是脚本 here-string 生成的精简版（419 B），与仓库根维护版（465 B，含 `# ipv6 on` / `# dns`）漂移——
  现已改为**优先拷贝仓库根 `br.conf.sample`**（单一来源）。
  注意：release 重编后 exe 字节会变（即使只改 `#[cfg(test)]` 代码），所以「先建 WPF 再打包」的旧顺序
  会让 zip 内嵌旧守护进程——必须走 package.ps1 的自动重建路径。
- **Windows 门禁编译不到 Linux-only 代码**：`br-daemon/src/tun/network.rs` 的 `mod linux` 块
  （`#[cfg(target_os = "linux")]`，Android 目标也走 `all(unix, not(target_os="linux"))` 分支不编译）
  只在 WSL 交叉构建时才检查——改动此类文件必须跑一次 `build-router.sh` 验证。
  历史：2026-12-27 曾因两处 `&self.bypass` 遍历中调用 `&mut self` 方法 E0502 失败
  （已修复：先 `collect` 待删列表 / `std::mem::take` 掏空再遍历，提交 `cbfb77c`）。
- **anytls 填充测试曾 flaky（已修复）**：`PaddingScheme::parse` 在**解析期**用 `ring::SystemRandom`
  落定每个区间尺寸，而 waste 帧只在 `size - remaining - 7 > 0` 时插入，默认方案下存在约 **3%** 窗口
  恰好不产生 cmdWaste（`large_writes_reach_the_wire_complete_and_in_order` 断言过强 → 偶发失败）。
  已改为：原用例只断言数据完整性与顺序，新增确定性用例 `waste_frames_are_inserted_for_fixed_scheme`
  （min==max 固定方案，必然 2 个 waste 帧）。产品行为无缺陷（填充是可选混淆，接收端按帧解析）。
- **瞬时文件锁 os error 32**：Windows 下 cargo 编译/测试偶发目标文件被占用
  （杀毒/索引服务），build.ps1 自动 30s 重试即可，无需干预。
- **PowerShell 传参坑**：`.\scripts\build.ps1` 的 param 块会把裸 `--`/`-D`/`-p` 吞掉当参数绑定，
  必须加引号：`.\scripts\build.ps1 -Direct test '-p' br-core '--test' pool_client`；
  clippy 透传：`... clippy --workspace --all-targets '--' '-D' warnings`。
  **绝不能直接调 cargo.exe**（中文用户名路径会让 MinGW ld 找不到 libstd-*.rlib）。
- **PowerShell 管道杀进程坑**：`node server.js ... | Select-Object -First N` 会在收满 N 行后
  终止上游（server 静默退出）。长驻进程用 shell 的 background 参数托管，不要接管道。
- **PowerShell `node -e` 内联双引号转义会破坏命令**：复杂逻辑写 .js 文件再跑。
- **console 端到端冒烟基建**：`D:\Temp\opencode\smoke-b.js`（通知/邮箱/SMTP，mock SMTP 全流程）、
  `smoke-d.js`（会话/广播触达，用 `BR_CONSOLE_PORT` 环境变量换端口）、`run-all.js`（等端口编排）、
  `contract-check.js`（网关错误契约）、`check-html-js.js`（index.html 内嵌 JS 语法提取检查）。
  server 用 spawn 托管并 kill，避免 PowerShell 管道杀进程坑。
- **eframe 的 `with_visible(false)` 无效**（2026-12-28 踩坑）：eframe 的 native 集成**总是**先用
  `.with_visible(false)` 建窗口（防白闪），首帧渲染后 `post_rendering()` 再 `set_visible(true)`。
  所以「开机只留托盘图标」必须自己用 Win32 `ShowWindow(hwnd, SW_HIDE)` 藏窗口，而且要等
  **首帧之后**（首帧里藏会被 eframe 顶回来）——实测第二帧 + 延迟 400ms 才稳。
  验证窗口可见性**不要用** `Process.MainWindowHandle`（隐藏窗口拿不到/拿错），
  要按标题 `EnumWindows` 枚举 + `IsWindowVisible`。
- **EnvOverrides::restore 的坑（2026-12-28 修复）**：`restore()` 原来**无条件**把
  `listen/api/api_token` 还原成启动时的原值，导致「运行期改过的监听地址」在下一次保存配置时
  被悄悄改回去（配置文件热重载后又变回去）。现在只还原 `.env` 真正接管了的字段。
  症状：`POST /listen/set` 返回成功、运行期也对，但 1 秒后配置文件监视器重载又给改回去。
- **桌面端会自己拉起 daemon 子进程**（2026-12-28 踩坑）：测试里只 kill 桌面端不够，
  它 spawn 的 daemon 会留下来（`package.ps1` 的「Up\ 有正在运行的进程」门禁会因此拒绝打包）。
  收尾要按**命令行**（含测试配置路径）一并清掉。
- **清理测试进程务必按 PID 精确杀**（2026-12-27 踩坑）：用
  `Get-Process BOOMRouter-daemon | Where-Object { $_.Path -like "*BoomingRouter*" }` 会把
  仓库里的 `E:\ToolDevelop\BoomingRouter\Up\Windows\BOOMRouter-daemon.exe` 也一起杀掉——
  **用户本机正在跑的 `D:\BoomingRouter\BOOMRouter-daemon.exe` 被误杀**（代理当场断）。
  正确做法：`Get-CimInstance Win32_Process -Filter "Name LIKE 'BOOMRouter%'"` 看 CommandLine，
  只按**确认过的 PID** 结束；误杀后恢复：`Start-Process D:\BoomingRouter\BOOMRouter-daemon.exe
  -ArgumentList "--config","D:\BoomingRouter\BOOMRouter.conf" -WorkingDirectory D:\BoomingRouter`。
- **PowerShell 脚本要纯 ASCII 或带 UTF-8 BOM**：PS 5.1 没有 BOM 时按 ANSI(GBK) 解码，
  脚本里的中文注释会让后面的**单引号配对错乱**（报「缺少 using 指令」「参数为空」）。
  写 .ps1 时用纯英文，或用 Node 写文件时加 `\uFEFF` 前缀。
- **UI Automation 读托盘 tooltip 在本机不可行**（Win11 + 多显示器）：通知区域图标在
  「显示隐藏的图标」XAML 溢出面板里，UIA 遍历拿不到它们的 Name（托盘 tooltip 本来就是 Name）；
  `Shell_TrayWnd` 下能读到 chevron 按钮（name=显示隐藏的图标，AutomationId=SystemTrayIcon）
  并能 Invoke 打开面板，但面板内元素仍不暴露名字 → 只能靠用户肉眼确认。
  托盘 tooltip 更新走 `Shell_NotifyIconW(NIM_MODIFY)`（与已验证可用的气泡提示同一路径）。
- **测试实例绝不能改系统代理**（2026-12-27 踩坑）：daemon 在 `POST /proxy-bypass/set` 后会
  「重新应用」系统代理（PAC 写 `AutoConfigURL`、全局写 `ProxyServer`）——**测试实例会把用户正在用的
  AutoConfigURL 顶成自己的端口**，进程一停浏览器就再也取不到 PAC 脚本，PAC 与 GEO（非国内）两种模式
  全网打不开（当时误判成「旧版 PAC 有 bug」）。代码已加护栏：只有系统代理确实指向本实例时才重写，
  指向别的实例就跳过并告警。**测试脚本仍须收尾恢复**：跑完用用户自己的 daemon 调
  `POST /system-proxy/enable?mode=<原模式>`，并核对注册表 `AutoConfigURL` 指向用户实例。
  排查这类「打不开」先看注册表：`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`。
- **覆盖安装顺序**（用户本机 `D:\BoomingRouter`）：先退桌面端（它是 daemon 的父进程，exe 被占用），
  再覆盖 `BOOMRouter-daemon.exe / BOOMRouter-desktop.exe / BOOMRouter-cli.exe`；
  **保留** `BOOMRouter.conf`、`.env`、`BOOMRouter.db`（新版本读同一份配置，147 个节点与订阅都在里面）。
  覆盖后直接双击新桌面端即可（旧的 API 端口 49090 / 代理端口 10808 保持不变）。
- `vendor\wintun.dll` 缺失是已知**非阻塞**警告（打包时提示，需从 wintun.net 手动下载）。
- 构建：`.\scripts\build.ps1`（处理非 ASCII 工具链路径，自动建 junction `.toolchain` / `.cargo-home`）。
- **rustup 默认 toolchain 必须是 `stable-x86_64-pc-windows-gnu`**（2026-12-31 踩坑）：Android 三个 target
  只装在 gnu toolchain 上；若被切到 msvc，`build-android.ps1` 会报缺少 `aarch64-linux-android`。
  修复：`rustup default stable-x86_64-pc-windows-gnu`。

## 最近完成的轮次

### 2026-12-31 · v1.1.5 · ChatGPT / Claude / Grok 节点可用性评估

- 需求：在 Gemini / Antigravity 逐节点地区评估基础上，增加 ChatGPT、Claude、Grok 三个服务的可用性判定，
  Web 面板节点表新增 3 列 ✓/✗，总览卡片与桌面端芯片同步展示各服务可用节点数。
- 判定逻辑（`crates/br-daemon/src/region.rs`，对齐 GitHub 社区脚本 vpscheck / clash-verge）：
  - 每节点并发 10 条请求：Google 三条（google.com 降级检测 / Gemini 页面 / Antigravity 接口）+
    ChatGPT（trace + `api.openai.com/v1/models` + `ios.chat.openai.com/public-api/mobile/server_status/v1`）+
    Claude（`claude.ai/cdn-cgi/trace` + GET `api.anthropic.com/v1/models`）+
    Grok（`grok.com/cdn-cgi/trace` + `api.x.ai/v1/models`）。
  - 新增 `ServiceProbe`（Available/Denied/Unknown）、`extract_cf_loc`、`classify_service_reply`、`evaluate_service`、`probe_cf_loc`；
    文案标记 19 条（`unsupported_country` / `vpn_detected` / `cf_details` / `Request not allowed` 等）。
  - 黑名单（仅作 trace 兜底）：ChatGPT `CN HK MO RU BY IR KP SY CU`；Claude `AF BY CN CU HK IR KP MO RU SY`；
    Grok `BY CN CU IR KP RU SY`（不含港澳，对齐社区脚本）。
  - 优先级：任一接口明确地区拒绝 → 不可用；trace/出口地区命中黑名单 → 不可用；接口可达 → 可用；
    接口无法判定但 trace 未命中 → 可用；全部失败 → 不可用。
  - `RegionInfo` 新增 `chatgpt/claude/grok` 字段，`summary()` 为 `SG Gemini✓ AG✓ GPT✓ Claude✗ Grok✓`；
    `effective_region` 补充 trace 国家码来源（`region2 → ag_region → hk_redirect → gpt_loc → claude_loc → grok_loc`）；
    移除不再使用的 `http_post` / 请求体逻辑，`http_get` 统一 GET。
- `tasks.rs` / `api.rs`：区域探测轮统计并记录三服务可用数；`POST /probe/region` 响应与 `GET /probe/region`
  每条节点增加 `chatgpt/claude/grok`（布尔/计数）。
- `ui.js` / `ui.html`：总览卡片副文本补 ChatGPT/Claude/Grok 计数；节点行新增 3 个单元格；空列表 colSpan 8→11；
  表头新增 `ChatGPT / Claude / Grok` 三列；按钮/帮助文案改为「AI 可用性评估」五服务说明；toast 同时报 5 项。
- `crates/br-desktop/src/api.rs` / `app.rs` / `backend.rs`：`RegionNode` 解析新增三字段（旧 daemon 缺省 false）；
  `RegionService` 扩展为五服务芯片；行尾芯片显示 `R SG G✓ A✓ GPT✓ C✗ X✓`；帮助文案与探测提示同步。
- 验证：`node --check ui.js` OK；`cargo test -p br-daemon --lib` 93 passed、`cargo test -p br-core --lib` 371 passed；
  `package.ps1 -Direct` 全门禁（clippy/test/release/WPF）通过；`Up/` 62 文件 / 178.5 MB @ 18:16:15；
  be6500pro（aarch64）daemon md5 `41fc3ea7293de1b467e8d2fc5edaa230`；APK 31,579,459 字节（versionCode 7 / 1.1.5）；
  三个 verify 脚本全部 OK；版本 1.1.4 → 1.1.5。
- 待办：路由器实机需用户手动上传 `Up\Linux\boomingrouter-be6500pro.tar.gz` 并执行 `sh install.sh` 升级
  （SSH 无密钥）；升级后刷新面板点击「AI 可用性评估」刷新三列结果。
- 已发布 GitHub Release `v1.1.5`（8 资产）。

### 2026-12-31 · v1.1.4 · 修复 HTTPS 记录 DNS 污染导致 Chrome 证书域名不匹配

- 现象：升级后 Chrome 访问 `www.google.com.hk` 报
  `ERR_CERT_COMMON_NAME_INVALID`（HSTS 拦截），「完全无法打开谷歌和其他站点」；
  但 `curl -x http://192.168.31.1:10808` 与系统 DNS 的 curl 都正常。
- 根因：TUN DNS 劫持只解析 A/AAAA，其它类型（HTTPS/SVCB，type 65）原样转发国内直连上游；
  国内上游对境外域名的 HTTPS 记录被污染——实测路由器返回 `www.google.com.hk HTTPS` 的
  `ipv4hint 31.13.94.49`（Facebook 地址），`www.google.com` 的 hint 也是无关 IP；
  Chrome 会使用 HTTPS RR 的 ipv4hint/ECH 作为候选地址，于是连到错误 IP，证书域名对不上。
- `crates/br-core/src/dns.rs`：
  - 新增 `parse_question`（不限制 qtype，解析问题段域名与类型，`parse_query` 改为在其上过滤 A/AAAA）；
  - 新增 `QTYPE_HTTPS = 65` 与 `build_nodata_response`（NOERROR + ANCOUNT=0，保留问题段）；
  - 单测 `parse_question_accepts_https_qtype`、`nodata_response_keeps_question_without_answers`。
- `crates/br-daemon/src/tun/mod.rs`：UDP 53 劫持改为先 `parse_question`；非 A/AAAA 查询交给
  `handle_non_address_query`：
  - 走代理的域名（`dns_resolver_for(...).is_direct_transport() == false`）→ 回 NODATA，
    让浏览器退回 A/AAAA（代理 DNS 已正确解析，不再使用污染 hint）；
  - 直连域名 → 仍 `relay_dns_direct` 原样转发国内上游；
  - 解析不出问题段的畸形包 → 仍尽力 `relay_dns_direct`。
  - 单测 `proxy_https_query_is_answered_with_nodata`。
- 验证：`cargo test -p br-core --lib dns` 13 passed、`cargo test -p br-daemon --lib tun` 9 passed、
  `cargo check -p br-daemon`；实测代理 10808 与 TUN 路径 curl 均 200/302（说明只是 Chrome 受污染
  HTTPS 记录影响）；全平台重建 + `package.ps1 -Direct` 通过，`Up/` 62 文件 / 178.2 MB @ 17:06:57，
  be6500pro daemon md5 `7658d9c48b71b1ad3416b9feba5cd7d9`；版本 1.1.3 → 1.1.4（Android versionCode 6）。
- 已发布 GitHub Release `v1.1.4`（8 资产）。

### 2026-12-31 · v1.1.3 · Gemini / Antigravity 合并展示

- 用户诉求：Gemini 与 Antigravity 两个要放在一起评估。
- `ui.html`：按钮文案 `Gemini / AG 评估`（总览 + 节点页）；总览卡片 `Gemini / AG 可用`
  + `<small id="card-gemini-sub">` 动态说明；节点表头 `Gemini / AG`；帮助文案改为一次评估同时给出两个结论，
  节点行格式 `G✓ A✓ 地区码`（G=Gemini，A=Antigravity）。
- `ui.js`：`renderGeminiCard` 展示 `Gemini g/total · AG a/total`，副文案「已评估 N 个节点 · 逐节点模拟连接」；
  `geminiCell` 文本 `G{✓|✗} A{✓|✗} 地区码`，悬停说明「出口 · Gemini 可用/不可用 · Antigravity 可用/不可用 · detail」；
  `probe-gemini` toast 同时报 Gemini 与 Antigravity 的可用数；单元格 data-label 改 `Gemini / AG`。
- 后端无需改动（`run_region_probe_round` 本就并发探测 Gemini 页面与 Antigravity `fetchLicenses`，
  `POST /probe/region` 已返回两个计数）。
- 版本 1.1.2 → 1.1.3（Android versionCode 5）；重建 router → android → APK → `package.ps1 -Direct`，
  `Up/` 62 文件 / 178.2 MB @ 16:39:33，三个 verify 脚本 OK；be6500pro daemon md5
  `a2cc5b4ce4735a800ddba09b06c62f7b`（内嵌 `Gemini / AG` 已确认）；已发布 GitHub Release `v1.1.3`。

### 2026-12-31 · v1.1.2 · Gemini 评估改为逐节点会话级判定

- 用户反馈：路由器的「Gemini 评估」只看 HTTP 200 / 可连，实际打开 Gemini 是
  「获取创意灵感，提升工作效率 … Gemini 目前不支持你所在的地区。敬请期待！」——需要按
  「模拟各个节点去连接」做会话可用性评估。
- `crates/br-daemon/src/region.rs`：
  - 新增 `is_region_blocked_page`：对 Gemini 页面正文（小写化 + 弯引号折直）匹配中英繁日
    「地区不支持」文案（`isn't currently supported in your country`、`目前不支持你所在的地区`、
    `目前不支援你所在地區`、`gemini 目前不支持` 等 20 条），200 页面命中即判会话不可用；
  - 黑名单拆分为 `GEMINI_UNSUPPORTED_REGIONS`（9 个：原 7 个 + `HK`/`MO`）与
    `ANTIGRAVITY_UNSUPPORTED_REGIONS`（7 个，港澳以 Antigravity 后端位置检查为准）；
  - `evaluate(region, blocked_page, hk_redirect, ag)`：页面拦截 > 地区黑名单 > 有码白名单；
    `google.com.hk` 降级重定向 → 出口港澳 → Gemini 不可用（原逻辑误判为可用）；
  - `probe_node` 仍经 `outbound::connect(node, Domain(gemini.google.com))` 由**每个节点各自**
    解析并建连（不用当前选中出口）；`hk_redirect` 时把地区记为 `HK`。
- `api.rs`：`POST /probe/region` 响应补 `gemini` / `antigravity` 可用节点数（文本 + JSON）。
- Web 面板（`ui.js` / `ui.html`）：
  - `Gemini 评估` 按钮改调 `POST /probe/region`（timeout 300s），toast 显示 Gemini 与 Antigravity 可用数；
  - 轮询任务由 `extra-probe` 换成 `region-probe`（`GET /probe/region`，按节点名建映射）；
  - 总览卡片「Gemini 可连」→「Gemini 可用 / 逐节点模拟连接 · 含地区判定」，显示 `可用/已评估`；
  - 节点行 Gemini 单元格改为 `✓ SG` / `✗ HK`，悬停显示出口地区 + 判定原因（detail）；
  - 帮助文案同步说明「即使 200，页面提示地区不支持也判不可用」。
- 验证：`cargo test -p br-daemon --lib region` 15 passed、`--lib` 全量 87 passed、`cargo check -p br-daemon`；
  `node --check ui.js` OK；build-router → build-android → APK（31,509,827 字节，16:17）→
  `package.ps1 -Direct` 全门禁通过，`Up/` 62 文件 / 178.2 MB @ 16:20:36，be6500pro daemon md5
  `c95dd0cfaaeb7b955061e212182c6578`（内嵌 `probe/region` 与「Gemini 地区评估完成」已确认）。
- 版本：1.1.1 → 1.1.2（Android versionCode 4）。

### 2026-12-31 · v1.1.1 发布轮（全平台产物重建 + GitHub Release）

- **版本号**：`Cargo.toml` workspace / `console/package.json` / WPF `BOOMRouter.Desktop.csproj` /
  Android `versionName` 与 `MainActivity.version()` 统一 `1.1.0 → 1.1.1`，Android `versionCode 2 → 3`。
- **打包链修复**（此前发布包里的 Windows exe 一直滞后）：`scripts/package.ps1` 在 cargo 未传 `--target` 时
  产物落在 `<target>/release` 而非 `x86_64-pc-windows-gnu/release`，旧脚本固定读后者 → 复制了上次构建的过期 exe
  （15:24 前 `Up/Windows/BOOMRouter-daemon.exe` 还是 12-30 22:17 的版本）。现按 `BOOMRouter-daemon.exe`
  的最后写入时间在两个目录里取最新；`scripts/build-wpf.ps1` 同规则挑 daemon，避免 GUI 内嵌旧版。
  `D:\Temp\opencode\verify-up-sync.js` 的 `pkgDir` 同步改为按时间选目录。
- **产物重建顺序**：`build-router.sh`（三架构 musl + relay）→ `build-android.ps1`（三 ABI .so）→
  `package-apk.ps1` 出 APK（31,505,731 字节，复制为 `dist/android/BOOMRouter.apk`）→
  `package.ps1 -Direct`（门禁 clippy/test/蒸发布 + 双路由器 tar + WPF zip），
  `Up/` 62 文件 / 178.1 MB @ 2026-12-31 15:41:52；三个 verify 脚本全 OK。
- **GitHub Release `v1.1.1`** 8 个资产（由 `Up/` 组装，资产前缀统一 `BOOMRouter-1.1.1-*`）：
  `windows-x64.zip`、`android.apk`、`linux-{x86_64,aarch64,armv7}.tar.gz`（三二进制 + 安装脚本 + 服务单元）、
  `be6500.tar.gz`、`be6500pro.tar.gz`（**新增**，含 aarch64 daemon + `start.sh`/`install.sh` 等 DNS 接管脚本）、
  `relayserver.zip`。

### 2026-12-31 · LAN DNS 接管（防运营商 DNS 污染）

- 实机现象：`curl -x http://192.168.31.1:10808 https://www.google.com` 200、`probe` 147 节点通，
  但电脑 `nslookup www.google.com 192.168.31.1` 返回 `2001::1` / `174.132.167.252`（典型污染）。
  根因：LAN 设备 DNS 走路由器 dnsmasq（53）→ 运营商 DNS，不经过 TUN。
- `deploy/router/be6500pro/start.sh`：新增 `DNS_SINK=198.18.255.53`、`detect_lan_iface`
  （br-lan/br0）、`tun_routing_active`（`ip rule show | grep 'lookup 2022'`）、`cleanup_dns_takeover`、
  `setup_dns_takeover`（nat PREROUTING 对 LAN udp/53 DNAT 到汇地址 → 表 2022 默认路由进 TUN，
  仅 tun on 且表 2022 规则已存在时写入）、`wait_tun_routing`（启动后最多等 8s）。并入
  `cleanup_firewall`，`do_start` 运行中/新启动两路都调用，`do_stop` 杀进程前先撤 DNS 规则；
  `uninstall.sh` 同步清理该 nat 规则。
- Rust DNS 劫持路径加固（`tun/mod.rs`、`state.rs`、`br-core/src/dns.rs`）：
  - `parse_query` 只认 A/AAAA，其它类型（HTTPS/SVCB、MX、TXT）改为 `relay_dns_direct`
    到 `state.domestic_dns_upstreams()` 原样转发（每个上游独立 socket，3s 超时）；
  - A/AAAA 无匹配记录（如只有 A 没 AAAA）直接回空回答 NODATA；
  - 解析失败回 `build_error_response(query, 2)`（SERVFAIL，新增于 br-core dns，带单测）；
  - 移除 `fallback_send` 与 `UdpUpstream::Dns.fallback` 字段（connect 过的 UDP socket 收不到
    其它源回包，不能再用于转发）。
- 验证：WSL `sh -n`、`cargo check`、dns 11 passed / tun 8 passed、沙箱 `test-be6500pro.sh` 全过；
  重建 build-router（14:08）→ build-android → APK（30.05 MB）→ `package.ps1 -Direct` 全门禁通过，
  `Up/Linux/boomingrouter-be6500pro.tar.gz` 9,987,078 字节（14:15:41），aarch64 daemon md5
  `c77c85aba604ac0967b93a09c386f85e`；三个 verify 脚本 OK。

### 2026-12-31 · Web 面板「重启核心」按钮（POST /restart）

- `crates/br-daemon/src/api.rs`：新增 `POST /restart`（`restart_response` / `restart_script_path` /
  `spawn_restart_script`），查找与配置文件同目录的 `start.sh`，用独立会话（`setsid`）延时 1 秒执行
  `/bin/sh start.sh restart`，先返回 `{"ok":true,"restarting":true}`；找不到脚本返回 400；
  更新 HELP_TEXT 与 405 路由表。
- `ui.html` / `ui.js`：设置 → 配置与维护新增「重启核心」按钮与 `restart` 动作（确认 → POST /restart →
  每 1.5s 轮询 `/status` 最长 45s → 恢复后重新加载节点与状态）。
- 验证：WSL 用 x86_64 musl 二进制 + mock `start.sh` 实测 `/restart` 返回 ok 且脚本收到 `restart`、
  无脚本时返回 400 提示；`node --check ui.js` 通过；重建 build-router / build-android / APK /
  `package.ps1 -Direct` 全门禁通过，`Up/` 同步 + 三个校验脚本 OK。

### 2026-12-31 · BE6500 Pro 专属部署包 + ShellCrash 式持久化 + 全屋智能/本地流量防走偏

- **新部署目录** `deploy/router/be6500pro/`（aarch64 + musl，区别于 BE6500 RN02 的 armv7l）：
  `install.sh` / `uninstall.sh` / `start.sh`（start|stop|restart|status） / `ensure.sh` /
  `br`（ShellCrash 风格交互菜单，模式切换按内容回收托管规则） / `BOOMRouter.conf.sample` /
  `br-china-domains.txt` / `br-local-domains.txt` / `README.md`。
- **持久化（ShellCrash 思路）**：持久层 `/data/other/boomingrouter`（二进制/配置/域名表/脚本），
  运行层 `/tmp/boomingrouter`（PID/日志/tmp，tmpfs 不磨闪存）；启动时用 `cp` + 原地截断轮转 >1MB 日志
  （避免 `mv` 后运行进程 fd 指向旧 inode）；`install.sh` 写 `/data/auto_ssh/auto_ssh.sh` 延时自启钩子 +
  `/etc/crontabs/root` 每 5 分钟看门狗；`start.sh` 每次启动幂等自愈：`/usr/bin/br`、`br-start` 软链、
  auto_ssh 钩子、crontab 看门狗与 crond、`/dev/net/tun` mknod、IPv4/IPv6 转发、iptables/ip6tables FORWARD。
- **防走偏 · 内核策略路由**：`crates/br-daemon/src/tun/network/netlink_msg.rs` 新增 `FRA_DST` 与
  `rule_body_to`；`netlink.rs` 新增 `add_rule_to` / `delete_rule_to`；`network.rs` 新增 `LAN_RULE_PREF=2020`，
  在 TUN 规则（pref 2022）前写 IPv4 9 条 + IPv6 4 条 `to <cidr> lookup main`（保留网段/组播/链路本地），
  启动清残留、Drop 按标志回滚。跨 VLAN、mDNS、SSDP、DHCP 等根本不进 TUN。
- **防走偏 · 分流规则**：`br-local-domains.txt` 覆盖小米/米家/小爱、Aqara/Yeelight/涂鸦/BroadLink/天猫精灵/
  ESP/Sonoff/Shelly/Home Assistant、`.local/.lan/.home.arpa` 与 NTP；`br` 在所有模式下都下发保留网段（含 IPv6）
  与本地域名直连，并在切换模式时按内容回收 + 去重（本地表与国内表重叠只留一条），用户自定义规则原样保留。
- **打包**：`scripts/package.ps1` 新增 BE6500 Pro 段，输出 `Up/Linux/boomingrouter-be6500pro.tar.gz`
  （`boomingrouter-be6500pro/` 内含 aarch64 二进制与 9 个文件）；`deploy/router/README.md` 增补说明。
  校验脚本 `verify-up-router-android.js` 扩展为同时解包校验 be6500pro tar。
- **验证**：WSL `sh -n` 全通过；`D:\Temp\opencode\test-be6500pro.sh` 沙箱全过（start/status/幂等/
  ensure.sh/日志轮转/restart/stop/br 模式切换、本地域名去重、自定义规则保留）；Rust 重建
  `build-router.sh` → `build-android.ps1` → APK（`dist/android/BOOMRouter.apk`，12:15，31,493,443 字节）→
  `package.ps1 -Direct` 全门禁通过（clippy / 全量测试 / release / WPF），`Up/` 62 文件 / 178 MB，
  三个校验脚本（同步/router+android/WPF）全部 OK。
- **环境坑**：再次遇到 rustup 默认 toolchain 被切到 msvc（`build-android.ps1` 报 can't find crates `core`），
  执行 `rustup default stable-x86_64-pc-windows-gnu` 后恢复。
- **实机修复（FRA_DST 常量写错）**：20:30 实机日志报
  `install LAN bypass rule (ipv4): netlink add rule to failed: Invalid argument (errno 22)`。
  原因：`netlink_msg.rs` 里把 `FRA_DST` 写成 2（实际是 `FRA_SRC=2`，`FRA_DST=1`），
  内核收到 `FRA_SRC` 但 `src_len=0` 判 EINVAL，导致整个 TUN 网络配置失败、流量统计为 0。
  修复：`FRA_DST: u16 = 1`，补两条单测（`rule_body_to` IPv4/IPv6 属性解析，WSL 下 cargo test 通过），
  `lib.rs` 在 apply 失败时追加警告「tun routing rules were not installed」；
  重建 build-router/build-android/APK/`package.ps1 -Direct` 全套，`Up/` 62 文件 / 178 MB 同步完成。

### 2026-12-31 · 全端 Apple 风格注入轮（手机端 App 质感增强）

- **设计语言**：Apple 深色系统色（纯黑 `#000` 底、`#1C1C1E` 分组卡片、`#2C2C2E` 控件、
  `#0A84FF` 系统蓝、`#30D158/#FF9F0A/#FF453A` 语义色），大标题、16~18px 圆角、发丝分隔线、
  磨砂材质、分段控件、按压缩放 / 水波纹 / 触感反馈。
- **Android 手机端（原生 View）**：`UiKit.kt` 重写为 Apple 设计系统（色板、RippleDrawable、
  按压缩放、触感、卡片 16dp 圆角 + elevation、分段控件 `UiKit.Segmented`、填充式输入框）；
  `PhoneUi.kt` 顶栏大标题 + 扩展进状态栏、连接卡片强化、底栏改为矢量图标（`res/drawable/ic_tab_*.xml`）
  + 磨砂底 + 安全区、页面切换淡入上移、模式/策略/DNS 全部改用分段控件；`MainActivity.kt`
  手机端系统栏 inset 交由 PhoneUi 处理（edge-to-edge 透明系统栏，面板底色改纯黑）。
- **Web 控制台** `console/public/index.html`：`:root` 改 Apple 色板 + 末尾追加 Apple 覆盖层
  （毛玻璃导航/通知/Toast、大标题 Hero、分段式 tabs、系统蓝按钮、安全区、移动端收拢），
  通知铃铛 emoji 换 SVG，拓扑图配色同步。
- **内嵌面板** `crates/br-daemon/src/ui.css`：深浅双主题变量改 Apple 色、磨砂侧栏/顶栏/手机底部标签栏、
  分段控件 `.seg`、表格/日志/卡片圆角与阴影；随 Rust 内嵌重新编译。
- **WPF 桌面壳** `Theme/Styles.xaml` + `MainWindow.xaml`：Apple 深色调色板、卡片圆角 16、
  按钮圆角 12、列表选中态 Apple 蓝 tinted。
- **egui 桌面端** `crates/br-desktop/src/theme.rs`：DARK/LIGHT 调色板改 Apple 系统色、圆角 10/14/16。
- **产物**：`build-router.sh`（三架构）、`build-android.ps1`（三 ABI so）、APK（`dist/android/BOOMRouter.apk`，
  11:09:35，31,493,443 字节）、`package.ps1 -Direct` 全门禁通过 + WPF 重建，`Up/` 52 文件 / 168.4 MB 同步完成
  （`verify-up-sync.js` / `verify-up-router-android.js` / `verify-wpf-zip.js` 全部 OK）。
- **环境坑**：本轮发现 rustup 默认 toolchain 被切到 `stable-x86_64-pc-windows-msvc`，导致
  `build-android.ps1` 报缺少 `aarch64-linux-android` target；需 `rustup default stable-x86_64-pc-windows-gnu`
  （Android targets 只装在 gnu toolchain 上）。

### 2026-12-30 · v1.1.0 发布轮（版本统一 + 全平台产物 + GitHub Release）

- **版本号**：`Cargo.toml` workspace `0.1.0 → 1.1.0`（各 crate 自动继承，`Cargo.lock` 同步）；
  Android `versionCode 1 → 2`、`versionName 1.1.0`，`MainActivity.kt` 内嵌版本 `1.1.0`；
  WPF `BOOMRouter.Desktop.csproj` `<Version>1.0.0 → 1.1.0`；`console/package.json` `1.1.0`。
- **产物重建**：`build-android.ps1`（三 ABI `.so`，22:07–22:13）+ APK（`dist/android/BOOMRouter.apk`，22:14:36，
  31,448,107 字节，aapt 校验 versionCode=2 / versionName=1.1.0）+ `build-router.sh`（三架构 Linux 22:08–22:09）
  + `package.ps1 -Direct` 全门禁通过（clippy 0 warning / 全量测试 / release / WPF），
  `Up/` → **2026/12/30 22:17:51，52 文件 / 168.3 MB**。
- **GitHub Release**：commit `79d1c8c` + 标签 `v1.1.0` 推送至 `origin/main`；Release 发布 7 个资产：
  `BOOMRouter-1.1.0-windows-x64.zip`、`BOOMRouter-1.1.0-android.apk`、`BOOMRouter-1.1.0-linux-{x86_64,aarch64,armv7}.tar.gz`、
  `BOOMRouter-1.1.0-be6500.tar.gz`、`BOOMRouter-1.1.0-relayserver.zip`。
  URL：https://github.com/fogyisland/BoomRouter/releases/tag/v1.1.0
- **网络坑**：本机 git 直连 github.com 常超时（配置了 `http.proxy=127.0.0.1:10808` 且 `curloptResolve=140.82.113.3`）；
  WSL 内 git 可直连 GitHub，用 `GIT_TERMINAL_PROMPT=0 git -c credential.helper= -c "http.extraheader=AUTHORIZATION: basic ..."`
  配合 `gh auth token` 完成 push；`gh release create` 走 api.github.com 正常。
- **设备安装**：手机 `2b246389`（25019PNF3C）`adb install -r` 成功，启动后确认顶栏 `v1.1.0` 与底栏「关于」项；
  平板 `30481af8` 本轮连接断开，已装 APK 为 21:43 的 0.1.0（无版本号变化需求时可按需重装 1.1.0 APK）。
- **注意**：`D:\BoomingRouter\` 下 exe 仍为 21:50 的 0.1.0 构建（未用 1.1.0 覆盖）。

### 2026-12-30 · 关于页与捐赠界面补齐轮（平板 Web 面板 + 手机原生界面）

- **Web 面板（`crates/br-daemon/src/ui.html|ui.css|ui.js`）**：新增「关于」导航项（快捷键 7），
  展示项目名称 / 当前版本 / 作者 / 项目仓库（含复制地址）与「支持与赞赏」（GitHub Star 链接 + 微信赞赏码）。
  `ui.js` 复制按钮按目标标签区分提示文案（CODE=示例，其余=已复制到剪贴板）。
- **赞赏码服务端（`api.rs` + `crates/br-daemon/assets/wechat-pay.png`）**：`Response` 新增 `binary` 字段，
  新增 `GET /ui/wechat-pay.png`（`image/png`，内嵌 PNG 字节，ETag/304 复用）；加入免鉴权 `is_public`
  白名单（`<img src>` 无法带 token）。新增单测 `donate_qr_asset_serves_png_bytes_with_etag_reuse`。
- **Android**：`MainActivity.kt` 的 `PanelWebViewClient` 把非本机 http/https 外链交给系统浏览器（原为直接拦截）；
  `PhoneUi.kt` 新增「关于」底栏页（项目信息、版本随 `/status` 更新、后台从 `http://<api>/ui/wechat-pay.png`
  拉取收款码、GitHub 链接用 `Intent.ACTION_VIEW` 打开）。
- **产物**：三架构 Linux 路由器 musl（`build-router.sh`）+ 三 ABI Android `.so`（`build-android.ps1`）+
  APK（`dist\android\BOOMRouter.apk`，31,448,107 字节，21:43:42）+ `package.ps1 -Direct` 全门禁通过，
  `Up/` → **2026/12/30 21:50:25，52 文件 / 168.3 MB**。
- **安装验证**：`adb install -r Up\Android\BOOMRouter.apk` 到平板 `30481af8`（24018RPACC）成功；
  启动后切到「关于」页确认项目信息与微信赞赏码正常显示（截图核对）。
  注意：Windows 本机部署目录 `D:\BoomingRouter\` 本轮未覆盖（仅同步 `Up/`，未重启 daemon / 未动系统代理）。
- **遗留**：`D:\BoomingRouter\` 三 exe 仍为上轮版本，需要时按「覆盖安装顺序」更新。

### 2026-12-30 · 风险审计 P0/P1 修复轮（安全与健壮性加固）

- **范围**：上轮风险审计 P0 全修 + 低成本高价值 P1；`Up/` 更新时间 **2026/12/30 18:16:54，52 文件 / 165.9 MB**，
  已部署 `D:\BoomingRouter\`（保留 `BOOMRouter.conf` / `.env` / `desktop.json` / db / 日志）。
- **系统代理（`win/sysproxy.rs`、`win/mod.rs`、`api.rs`、`lib.rs`）**：
  - 接管前把用户原设置（enable/server/bypass/auto_config/auto_detect，hex 编码）备份到
    `%LOCALAPPDATA%\BOOMRouter\sysproxy-backup.txt`；关闭/退出优先恢复并删除备份；
  - `strip_own_proxy` 在备份时剔除“当前设置其实指向本实例”的字段（旧版本遗留 PAC/全局代理），
    避免关闭代理时把失效地址恢复回去；`enable` / `enable_pac` / `enable_system_proxy` 新增 `api` 参数；
  - `pac_url_matches` 精确匹配主机/端口/路径（`/pac`），`pac_mode_from_url` 精确匹配 `mode=geo` query 值；
  - `cleanup_on_exit` 只清理指向本实例的代理；`reapply_system_proxy_if_owned` 用 `pac_url_points_to_instance`。
- **PAC / JS / 配置校验**：`pac.rs`/`geo.rs` 新增 `escape_js_string`（引号/反斜杠/控制字符/非 ASCII → `\uXXXX`）
  并用于 bypass、规则、PROXY；`isBypassDomain` 同时匹配 apex 与子域（**PAC 脚本里的注释也必须纯 ASCII**，
  曾因中文注释导致 `geo pac script must be pure ascii` 单测失败）；`normalize_bypass` 拒绝引号/反斜杠/控制字符并去尾点；
  `router.rs` domain/full 去尾点 + `validate_js_safe` 拒绝危险字符；`config.rs` `save()` 顺序写出全部订阅（修掉丢首条）。
- **TUN（`tun/network/platform.rs`、`tun/mod.rs`）**：`update_bypass` 先补装新增项（失败回滚新增项并返回 Err）再删失效项；
  `apply()` 无物理默认路由时返回 Err；第 6 步失败回滚 Guard；`sockaddr_in` 支持 IPv6 不再 `unreachable!`；
  `refresh_bypass` 目标为空或失败时保留旧路由并 warn。
- **协议栈**：SS legacy AEAD 改全零 nonce 前缀 + `legacy_master`/`ReadPhase::LegacySalt` 消费服务端 salt 派生读密钥；
  SS `poll_flush` 循环加密/写出直至 pending 清空，`poll_shutdown` 全量刷出；ShadowTLS HMAC 链补 `update(tag)`；
  TLS/split/ws/shadowtls/vision 清理 `write_pending`/`pending_plain`；hysteria2 分片先校验 `fragment_count` 一致；
  http_client chunked 全部 `checked_add`；padding 上界 ≤ 65535；mux 半关闭 `poll_shutdown` 只发一次 End 帧
  （`end_sent`），`finish()`/Drop 才 `remove_session`。
- **后台任务（`tasks.rs`、`lib.rs`）**：新增 `spawn_supervised` 监督日志/流量/探测/订阅任务；`persist_logs` 无 hub 时
  不再返回 pending；relay 隧道任务键含（地址、token、TLS 指纹），任一变化即重启；任务池 token 变更重启。
- **relay（`br-relay`）**：`tunnel.rs` 票据一次性（`used_tickets` 防重放）；`httpd.rs` 空 `api_token` 时
  `/relay/nodes` 与 `/relay/tickets` 返回 401（`reject_unauthenticated_client`），新增拒绝用例。
- **console**：`auth.js` 仅在 `BR_TRUST_PROXY=1/true` 时信任 `X-Forwarded-For`；`backup.js` `--snapshot` 路径限制在 `backupDir` 内。
- **P1**：dns 空答案记录错误并继续下一上游 + 直连回落过滤不可用地址；wireguard `to_uri` base64 百分号编码、
  quic `to_uri` query 拼接修正；`uri.rs` `percent_decode` 不再把 `+` 当空格（base64 密钥依赖）；
  `launcher.rs` 停止时 Windows 用 `taskkill /PID <pid> /T /F` 杀进程树。
- **暂缓（已知未做）**：fakeip 池满覆盖在途映射（现有测试依赖回收行为）、Android/白名单/WPF 单实例。
- **门禁**：clippy `-D warnings` 0 error；全 workspace 测试通过（br-core 368 passed/2 ignored + 集成 13+9；
  br-daemon 90；br-desktop 21+1 ignored；br-relay 25/23 + 2 e2e）；release + WPF 自动重建成功
  （`vendor\wintun.dll` 缺失仍为已知非阻塞警告）。
- **部署核验**：覆盖三 exe 后重启 daemon（PID 30056）+ desktop；重新 `POST /system-proxy/enable?mode=geo`；
  `/pac?mode=geo` 707,820 字节纯 ASCII；`sysproxy-backup.txt` 仅含 `enable 0` + bypass（未把自己备份成原设置）。
  注意：`/shutdown` 优雅退出会清理系统代理，重启后仍需重新启用 `mode=geo`。
- **平板/Android APK 重编**（2026-12-30 21:27）：三 ABI `.so` 重编 `.\scripts\build-android.ps1`，
  APK 重打 `dist\android\BOOMRouter.apk`（31,083,563 字节，21:27:09），`package.ps1 -Direct` 重同步
  `Up/` → **2026/12/30 21:28:05，52 文件 / 166.0 MB**。Linux 路由器三架构 musl 二进制本轮未重建
  （`dist/router` 仍为 12-29 版本，后续若有需要按硬规则跑 `build-router.sh`）。

### 2026-12-30 · GEO PAC 超 Chromium 大小上限修复轮（系统代理已启用但浏览器不走）

- **根因**：`/pac?mode=geo` 达 **1,523,660 字节**（`CN_SUFFIX_BLOB` 1,355,383 字符 / 107,590 条后缀 + `CN_IPS` 165 KB），
  超过 Chromium（Chrome/Edge）约 **1 MiB** 的 PAC 脚本硬上限（实测 1,000,000 可用、1,200,000 失败），
  浏览器拒绝整段脚本后**静默直连** → 表现为「系统代理已启用但网页仍直连」。注册表 `AutoConfigURL`、
  `/system-proxy` 均显示 enabled/mode=geo，PAC 逻辑本身无误（Node 评估路由正确）。
- **修复**：`crates/br-daemon/src/geo_codec.rs`（新，Rust 编码器 + `#[cfg(test)]` 解码器）+ `geo.rs`：
  域名表压缩（排序 + 公共前缀长度编码 0..24 / 转义 63，符号集 `-.0-9a-z` 共 38 + 26 前缀 = 64；
  一阶上下文 Huffman，码长 ≤15，超限退等长；6-bit 码流用 `B64` 字符集）。
  输出 `CN_SUFFIX_DATA` / `CN_SUFFIX_TABLES` / `CN_SUFFIX_COUNT` / `CN_SUFFIX_MAP`，
  JS 端 `cnSuffixBlob()` 解码并缓存到 `CN_SUFFIX_MAP`（失败返回空 map → 全走代理，fail-safe）；
  `domain_table()` 用 `OnceLock` 缓存避免每次 `/pac` 重复编码。
  脚本从 **1.52 MB → 707,667 字节**（数据+码表 < 560 KB 断言 + 整脚本 < 800 KB 单测）。
- **验证**：Rust 单测 4 个（往返/长前缀转义/真实表压缩往返+抽样/确定性）；
  Node 对实际 daemon 生成的 PAC 解码与原 `CN_SUFFIX_BLOB` **逐字符一致**（0 diff）、38 个 host 路由 0 mismatch、
  截断数据安全返回空；Chrome headless：新 PAC 下 google/youtube/github 走代理、baidu 直连，
  旧 PAC（1.52 MB）google 仍 `ERR_CONNECTION_RESET`；部署后 Chrome 读**系统 PAC**（无参数）访问
  google/robots 成功（经 `chrome.exe` 命中代理日志）。
- **注意**：`POST /shutdown` 优雅退出会 `disable_system_proxy()`（`lib.rs:290`），重启 daemon 后需重新
  `POST /system-proxy/enable?mode=geo` 才会写回 `AutoConfigURL`（桌面端启动本身不恢复）。
- **次要（非本 bug）**：WinHTTP（`netsh winhttp show proxy`）、`.NET WebRequest`、curl/node 等 CLI 不读 WinINET PAC，
  需手动代理或规则/TUN 模式；GEO PAC 只判 IPv4。
- 已部署到 `D:\BoomingRouter\`（备份 `_backup_20261230_1714\`，daemon/cli 更新、desktop 哈希不变）；
  `Up/` 更新时间：**2026/12/30 17:12:29，52 文件 / 165.7 MB**。

### 2026-12-30 · 品牌 Logo 换新轮（全套图标与界面统一）

- **设计（`scripts/logo.py`，共享绘制模块）**：圆角方块底（外边距 8 / 圆角 58，256 设计空间）
  + 斜向三色渐变（青 `#00C2FF` → 蓝 `#2F6BFF` → 紫 `#6D28D9`，高饱和、明暗背景都醒目）；
  白色标记 = 左侧三条带节点的支路（y=70/128/186）汇入中心节点 (102,128) → 实心圆角粗箭头（base 150 / tip 228）；
  右上角琥珀四芒星（中心 (200,56)，r 22 / core 6，`#FFB020`）呼应 BOOM。
  图形外接框中心 (136.5, 117.5) 用于居中；4x 超采样 + LANCZOS 缩放。
- **各端形态（同一套几何）**：
  - 桌面端 ICO → `scripts/gen_desktop_icon.py` 重写：7 帧（256/128/64/48/32/24/16），仍为 32 位 BGRA 原始 BMP 帧
    （`icon.rs` 解析器不支持 PNG 帧，必须保持）；同时复制到 `wpf/BOOMRouter.Desktop/app.ico`，
    WPF csproj 加 `<ApplicationIcon>app.ico</ApplicationIcon>`（窗口标题栏随 exe 图标）。
  - Android → `scripts/gen_android_icon.py` 重写：旧版 `mipmap-*/ic_launcher{,_round}.png`、
    自适应前景 `ic_launcher_foreground.png`（`ADAPTIVE_SCALE = 0.72`，安全圆内约 75.5 < 78）、
    新渐变 `drawable/ic_launcher_background.xml`、`mipmap-anydpi-v26/ic_launcher{,_round}.xml`
    （含 `<monochrome>` 指向新 `mipmap-*/ic_launcher_monochrome.png`，Android 13+ 主题图标）、
    通知栏小图标 `drawable-*/ic_stat_logo.png`（`BoomingVpnService` 的 `setSmallIcon(R.drawable.ic_stat_logo)`
    替换 `android.R.drawable.ic_lock_lock`）。
  - egui 桌面端侧栏（`app.rs`）：`ensure_logo_texture` 用 `icon::rgba_nearest(64)` 懒加载内嵌图标纹理，
    替代原先自绘的蓝色 "BR" 方块（加载失败仍回退 "BR"）。
  - 手机原生 UI 顶栏（`PhoneUi.kt`）：`ImageView` 28dp 显示 `R.mipmap.ic_launcher`，位于 "BOOMRouter" 文字左侧。
  - Web 面板：`ui.html` 加 `<link rel="icon" ...>`（base64 SVG data URL），侧栏 `.brand .logo` 的 "BR"
    改为 CSS background 的同一份 SVG（`scripts/logo.py` 的 `svg_icon()` 生成）；`ui.css` 的 `.brand .logo` 相应改写。
- **测试与校验**：`crates/br-desktop/src/icon.rs` 断言更新为「不透明高饱和蓝底像素 + 透明圆角 + 白色箭头像素 + 琥珀星芒像素」；
  `cargo check` / clippy / 全量测试全过；`package.ps1 -Direct` 完成（WPF 重建后 exe 图标经 `ExtractAssociatedIcon`
  抽查为新 Logo）；Android 三 ABI 重建 + `package-apk.ps1` 出新包 30,923,819 字节（`dist/android/BOOMRouter.apk`
  已拷入 `Up/Android/`）；平板 `30481af8` 安装成功；自适应图标 72dp 裁切模拟（圆角/圆形/48/36/24px）均清晰。
- **其它**：`.gitignore` 加 `__pycache__/`、`*.pyc`；手机 `2b246389` 本轮未插线（图标未在手机实机确认）。

### 2026-12-30 · TUN「下载恒为 0」根因修复 + 分流/DNS/域名库/界面收尾轮

- **主症状**：手机 TUN 连接后上传字节持续增长，**下载几乎不动**（`/stats` `down` 长期不变），
  经代理的 TUN 连接建连后没有数据回传；同一目标不断换新源端口重试。
- **根因**：`TunService::run()` 是**单任务串行循环**，每处理一个包就 `await` 网络 I/O：
  - 新连接直接在循环里 `connect_tcp().await`（代理握手 0.5~1s、不可达目标挂到系统超时 ~35s）；
  - 已存在流在循环里 `writer.write_all().await`；UDP 也在循环里 `await` 上游解析/建连。
  → 只要有一条慢连接，**整个隧道停摆**，所有连接的下载数据都发不出去。
  日志时间线佐证：`tun tcp … -> 0.0.0.1:43861 direct` 之后下一条 TUN 日志要等 **35.5 秒**。
- **修复（`crates/br-daemon/src/tun/mod.rs`）**：
  - 主循环 `handle_packet` 改为**纯解析 + 投递、零网络 I/O**；
  - 每个 TCP 连接一个独立任务（`spawn_tcp_flow` → `run_tcp_flow`：建连 → 握手 → 双向转发全在任务里，
    `TcpEntry` 只存 `sender` 通道 + `last_seen`）；
  - 每个 UDP 会话一个独立任务（`spawn_udp_flow` / `build_udp_upstream`）；
  - 直连建连加 10s 超时（`DIRECT_CONNECT_TIMEOUT`）；不可路由目标（`0.0.0.0/8`、`::`）
    **直接复位**（`is_unroutable_target`）；UDP 同样补上 `is_local_target` 一律直连；
  - 建连失败立刻回 RST 并记 `tun tcp … connect failed` 日志。
- **实机验证（手机 2b246389，新 APK）**：开淘宝 12s `down 125 KB → 8.37 MB`（`up 89 KB → 636 KB`）；
  开 B 站 `down_rate` 峰值 **687 KB/s**、`down` 累计 11.8 MB、`conns_active` 43；日志连续无 35s 空洞。
- **本轮同批未提交改动（8ca91c3 之后）**：
  - **国内域名库**：`crates/br-core/src/geoip/china-domains.txt`（107,590 条，源 `felixonmars/dnsmasq-china-list`），
    `scripts/update-china-domains.ps1` 更新脚本；`Matcher::GeoSiteCn`（`geosite:cn`）+ 后缀 `HashSet` 按标签查；
    GEO 模式 `effective_rules()` 用 3 条规则替代 N 条 `domain:`；PAC 压成 `CN_SUFFIX_BLOB` + 运行时 `chinaSuffixMap()`。
  - **可配置 DNS**：`dns_domestic`（国内 / 直连解析）与 `dns_servers`（国际 / 代理解析），
    Android `addDnsServer` 改用国内 DNS；DNS 日志 `dns <domain> via direct|proxy -> [...]`；
    DoT（TCP 853）全局回 RST 让 Android 专用 DNS 秒回退；`is_unusable_address()` 过滤废地址。
  - **分应用代理**：`AppRules.kt`（白名单 `addAllowedApplication` / 排除 `addDisallowedApplication` 互斥）。
  - **界面**：平板 Web 面板锁定 1:1 不缩放（`ui.css` / `ui.html` viewport / `MainActivity.kt` WebView 禁用缩放）、
    长订阅链接折行、窄屏（≤900px）表格改纵向卡片（`td.dataset.label` + `::before`）；
    Playwright 六个视图全部 `scrollWidth == innerWidth`。
- **门禁与产物**：clippy 0 error、全 workspace 测试全过（br-core 367 / br-daemon 82 / br-relay 46 /
  br-desktop 21 / br-android 2）；`package.ps1 -Direct` → `build-android.ps1`（三 ABI）→ `package-apk.ps1`；
  `Up/` 52 文件 / 165.4 MB（APK 已同步新包 30,824,675 字节）。

### 2026-12-29 · 安卓端「代理不生效」根因修复轮（TUN TCP 序号 off-by-one 等 6 个 bug）

- **主症状**：手机连上代理后「国外能上、国内 App 不通」，HTTPS 报
  `TLS connect error: ENCRYPTED_LENGTH_TOO_LONG`；实抓响应首字节是 `54 54 50 2f 31 2e 31`
  = **"TTP/1.1 200 OK"——首字节 "H" 被吃掉**。
- **根因（真 bug）**：`crates/br-core/src/tun/tcp.rs` 的 `TcpFlow` 用 `initial_sequence` 发 SYN-ACK，
  **没给 SYN 占用序号**（RFC：SYN 占 1）→ 客户端期望的首个数据序号是 ISS+1，我们发的是 ISS
  → Linux 客户端把首字节当重复数据裁掉 → **TLS 流整体错位一字节** → 记录头被解析成荒谬长度
  → `ENCRYPTED_LENGTH_TOO_LONG`；纯 HTTP 也少一个字节（curl 报 "Received HTTP/0.9"）。
  - 修复：SYN-ACK 固定用 ISS（新增 `build_syn_ack`），发完把 `next_sequence` 推进到 ISS+1。
  - 回归测试：`tun::tcp::tests::syn_consumes_one_sequence_number`（锁死首字节）。
- **顺带修的 5 个 bug**：
  1. **超窗丢数据**：`push_upstream` 把上游一次读到的最多 16 KB 塞进**一个 TCP 段**发出去
     （> TUN MTU 1500），且**完全无视客户端通告的窗口** → 超窗部分被客户端丢弃 → 后续字节错位。
     修复：按 MSS 1400 分段 + 跟踪 `client_window/unacked/acked_upto`，窗口不足时入队等 ACK 再发
     （新增 `out_queue` / `flush_output` / `fin_pending`；测试 `upstream_data_waits_for_the_client_window`）。
  2. **TUN 路径流量统计恒为 0**：`tun/mod.rs` 的设备线程只统计 SOCKS/HTTP 入站，
     Android 上整机流量都走 TUN → 面板「实时流量」永远是 0。修复：读写包都记 `record_up/down`，
     新建流计 `conn_opened`、上游结束计 `conn_closed`。
  3. **DNS 被污染**：`www.google.com` 在国内解析成 31.13.92.37（Facebook 的 IP）→ 分流失真。
     新增 `dns_proxy` **三态**（`auto|on|off`，默认 auto = 除直连模式外都走代理）；
     `auto` 下代理 DNS 失败会**退回直连解析**（宁可解析到坏 IP 也别解析不出来）。
     手机/平板界面加「DNS 查询」三档开关；`/config` 返回 `dns_proxy`。
  4. **断开代理后 VPN 图标不消失**：Rust 侧 `dup` 了 fd，`shutdown()` 对 TUN **字符设备**无效
     （ENOTSOCK）。改为**取消令牌**（`TunCancel`：置位后读线程退出 → 关闭 dup 的 fd → 系统摘掉接口），
     新增 `nativeDetachTun()`；Kotlin 侧 `stopVpn()` 先 detach 再关 ParcelFileDescriptor。
  5. **内核被启动两次**（日志同一毫秒两遍启动记录）：VPN 服务的兜底启动会**停掉旧实例再拉起**。
     新增 `nativeEnsureStarted()`（幂等：已在跑就什么都不做），「重启内核」按钮仍走 `nativeStart`。
- **geoip 表扩容 + 两个坑**：`scripts/update-geoip.ps1` 修好后重跑，IPv4 表
  **4109 → 9912 段**（合并 17mon/Loyalsoldier/gaoyifan），IPv6 2047 段。
  - 坑①：脚本缺 **UTF-8 BOM** → PS 5.1 按 ANSI(GBK) 解码 → 中文注释把引号配对搞崩 → 报「Try 语句缺少 Catch」。
  - 坑②：脚本用 `Set-Content -Encoding utf8` 写 geoip 文件会带 **BOM** → 内置表首行不是合法注释/CIDR
    → **整张表解析失败（0 条）** → geo 模式变成「全部走代理」。修法：解析器 `trim_start_matches('\u{feff}')`
    + 脚本改用 `[System.IO.File]::WriteAllLines(..., UTF8Encoding($false))`。
  - 坑③：APNIC 的 delegated 文件是 `application/octet-stream` → `Invoke-WebRequest` 返回 **byte[]**，
    按字符串切分会把每个字节当一行 → IPv6 提取到 0 段（脚本里加 `ConvertTo-Text` 解码）。
- **手机端节点排序**：节点页新增「按名称 / 按延迟」切换；按名称用**自然序**（B02 < B10）。
- **PAC 与规则的关系（用户问）**：PAC 是「规则」在**系统代理层面**的另一种落地，
  两者共用同一份规则源（`pac_script()` → `mode_rules()` + `effective_default_action()`），
  `mode=pac` 在配置解析里就是 `rules` 的别名。**但 Android 没有「系统代理」概念**，
  PAC 只对 Windows 桌面端有意义；手机上对应的是**内核 TUN 的规则分流**。
- **实机验证（手机 Xiaomi 15 Ultra / 2b246389）**：baidu.com → 200、gstatic → 204、google.com → 204、
  纯 HTTP 首字节完整（`<!DOCTYPE html>`）；实时流量 up/down/rate 全部非 0。
- **新增/改动文件**：`crates/br-core/src/tun/tcp.rs`（序号+窗口+分段）、
  `crates/br-core/src/dns.rs`（代理 DNS 失败退回直连）、`crates/br-core/src/config.rs`（`DnsProxy`）、
  `crates/br-core/src/geoip.rs`（BOM 容错）、`crates/br-daemon/src/tun/{device,mod}.rs`（取消令牌+流量统计）、
  `crates/br-daemon/src/{api,settings}.rs`（`dns_proxy`）、`crates/br-android/src/lib.rs`（detach/ensure）、
  `android/.../{BoomingCore,BoomingVpnService,BoomingApp,MainActivity,PhoneUi}.kt`。

### 2026-12-29 · 代理模式轮（直连 / 规则分流 / 全局代理 / 非国内）

- **起因**：用户反馈「移动端三种模式需要设置，当前没有看到设置位置」。
- **新增配置项 `mode`**（`br_core::config::ProxyMode`）：
  `direct` 直连 / `rules` 规则分流（默认）/ `global` 全局代理 / `geo` 非国内。
  - **内核路由**（TUN / SOCKS5 / HTTP 入站）按模式分流：
    `Config::effective_rules()` + `Config::effective_default_action()`；
    `geo` 模式用 `geoip:cn` 规则把国内地址直连；`direct`/`global` 不分流。
  - **Windows PAC 脚本**跟随该模式（`pac_script()` 改用 `mode_rules()` +
    `effective_default_action()`；`?mode=geo` 仍走 GEO 脚本）。
  - 热生效：`POST /config/set?key=mode&value=<模式>`（`settings.rs` 的 HOT_FIELDS 加 `mode`）。
  - `/config` 与 `/status` 都返回 `mode`；面板与手机端都有分段控件切换。
- **注意区分**：Windows 的「系统代理」开关（WinINET 层面）与 `mode`（内核路由层面）是两件事，
  面板里两个控件都在「设置」页，不要混为一谈。
- **单测**：br-core `proxy_mode_changes_the_effective_routing`（四种模式的有效规则/默认动作 +
  配置往返 + 非法值拒绝）。

### 2026-12-29 · 手机端崩溃修复 + 底栏分隔线 bug + 日志本地时区（桌面/手机/平板三端）

- **手机端打不开（崩溃）**：`IllegalStateException: The specified child already has a parent`
  —— 首页重做时把 `statusValue`/`statusHint` 同时加进了「顶部卡片」和「首页主卡片」，
  一个 View 不能有两个父容器。修法：节点/连接按钮留在顶部卡片（所有页面都可见），
  首页只放「代理模式」分段控件。
  → 教训：复用 View 前先确认它只被 addView 一次；已加 `D:\Temp\opencode\check-phoneui.js` 静态检查。
- **底栏整行空白**：分隔线放在**横向** LinearLayout 里且宽度 MATCH_PARENT → 把整行占满，
  4 个图标被挤成 0 宽。修法：底栏改成竖向容器（分隔线 + 横向图标行）。
- **日志时间显示成 UTC（桌面/手机/平板都有）**：
  - br-core 新增 `set_local_offset` / `format_time_local`（UTC 串 `format_time` 保持不变，兼容旧客户端）；
  - br-daemon 新增 `tz.rs`：Unix 用 `localtime_r` + `mktime`/`timegm` 差值（musl 无 `tm_gmtoff`），
    Windows 用 `GetTimeZoneInformation`（新增 windows crate 的 `Win32_System_Time` feature）；
    守护进程启动时探测一次写进 br-core → **stderr 日志文件也是本地时间**；
  - 接口：日志记录新增 `time_local`（本地时区）与 `time_ms`（纪元毫秒）；
  - 三端显示：桌面端用 `time_local`；手机端用 `time_local`（缺失时按纪元毫秒本地格式化）；
    平板/Web 面板按**浏览器时区**换算 `time_ms`（远端路由器上的面板看到的也是用户本地时间）。
  - **Android 的坑**：C 库时区在 Android 上通常是 UTC（`TZ` 环境变量没设），
    所以 `localtime_r` 探测不到真实时区 → 由 Kotlin 用 `TimeZone.getDefault()` 算权威偏移，
    经 `nativeSetLocalOffset` 传给内核（br-core 的 `set_local_offset_if_unset` 保证
    宿主给出的值不被自动探测覆盖）。
  - **32 位 Android 编译坑**：`libc::time_t` 在 armeabi-v7a 是 i32，
    `local_secs - utc_secs` 类型不匹配 → 显式转 i64（Windows 门禁发现不了）。

### 2026-12-29 · 手机端首页优化 + 形态判定修复（dp/density 换算坑）


- **形态判定连踩四个坑**（都在 `MainActivity.isPhoneLayout()`）：
  1. `configuration.smallestScreenWidthDp`：MIUI 小窗/分屏会改成**窗口**尺寸（自由窗口 420dp）→ 平板被误判成手机；
  2. `display.getRealMetrics()`：给的是**物理像素 + 物理密度**（某机型 1440×3200 @3.75）→ 手机被误判成平板；
  3. **真正的元凶**：dp 换算用错了字段——`dp = px * 160 / dpi`，**dpi 要用 `densityDpi`（450），
     不能用 `density`（缩放系数 2.8125）**，否则结果大 160 倍（384dp 算成 61440dp）；
  4. **MIUI 小窗连 `display.getMetrics()` 也不可信**（小窗里返回窗口尺寸 1050×1867）→
     平板在自由窗口里跑出了手机界面。**最终方案：`Display.Mode.physicalWidth/Height`
     （面板原生分辨率，小窗不会改）+ 应用密度** → 平板 2032×3048@2.5 = 812dp、
     手机 1440×3200@2.8125 = 512dp。
  判定日志留在 logcat（`BoomingRouter: layout check: metrics=… physical=… -> smallestDp=… tablet`），便于现场核对。
- **手机端首页（状态页）重做**：
  - 主卡片：当前节点 + 副标题（模式 · 选路策略 · 监听地址 · 节点/规则数）+ **实心主按钮**
    （未连接=蓝色实心「连接代理」，已连接=红色描边「断开代理」）+ **代理模式快捷切换**（四档分段控件）；
  - 「还没有节点」引导卡：无节点时出现，一键跳到节点页添加节点/订阅；
  - 实时流量与快速操作保持两列网格。
- **底栏（必须清晰可见）**：改为 **图标 + 文字**（◈ 状态 / ≣ 节点 / ≡ 日志 / ⚙ 设置），
  顶部分隔线 + 抬升阴影 + 略亮底色；**选中态用图标底色块**（不再整条高亮，之前 1/4 宽的色块很笨重）。
- APK 已重新安装到手机（Xiaomi 15 Ultra / 25019PNF3C，序列号 2b246389）。

### 2026-12-29 · 订阅地址入口补齐（移动端）+ geoip 单测 flaky 修复


- **用户反馈**：「移动端的 URL 引用地址在什么地方？只有添加节点」→ 订阅地址（订阅 URL）入口缺失。
  - 手机端：**节点页**新增「订阅」卡片（订阅来源列表 + 订阅地址输入框 + 添加 / 删除 / 更新全部订阅），
    走 `GET /subscriptions`、`POST /subscriptions/add|remove`、`POST /subscription/update`。
  - 面板（平板/桌面）：**节点页**新增「订阅管理」折叠区（同样支持多来源增删），
    「更新订阅」超时从 60s 提到 120s。
  - 设置页保留「主订阅地址」（改的是 `config.subscription`），并注明与节点页订阅列表的关系。
- **geoip 单测 flaky 修复**：`router::tests::geoip_cn_routes_china_ipv4_direct` 偶发失败——
  `geoip` 的生效表是**全局 RwLock**，`geoip::tests::external_file_overrides_the_builtin_table`
  会临时把表换成外部文件，**并行**跑时路由测试会读到被替换的表。
  修法：把测试用的全局表锁提到 `geoip::table_lock()`（`#[cfg(test)] pub(crate)`），
  路由测试也拿同一把锁 → 改表与读表测试串行。

### 2026-12-29 · APK 图标沿用桌面端样式（+ 平板/手机形态判定修正）

- 新增 `scripts/gen_android_icon.py`：**复用桌面端图标设计**（深蓝渐变圆角底 + 青色广播信号，
  与 `gen_desktop_icon.py` 同配色）产出 Android 图标：
  - 旧版图标 `res/mipmap-{m,h,xh,xxh,xxxh}dpi/ic_launcher.png`（48~192px）；
  - 自适应图标（API 26+）：`res/drawable/ic_launcher_background.xml`（渐变矢量）+
    `res/mipmap-*/ic_launcher_foreground.png`（居中的信号图形）+ `res/mipmap-anydpi-v26/ic_launcher.xml`；
  - `AndroidManifest.xml` 补 `android:icon` / `android:roundIcon`（此前没声明，桌面是默认图标）。
- **平板/手机形态判定修正（重要坑）**：原先用 `configuration.smallestScreenWidthDp`，
  但 **MIUI 小窗/分屏会把它改成窗口尺寸**（实测自由窗口下是 420dp）→ 平板会被误判成手机。
  现改为按**真实屏幕尺寸**算：`display.getRealMetrics()` → 最小边(dp) < 600 才算手机。
  判定在 `MainActivity.isPhoneLayout()`。
- **平板实机验证**（小米 Pad，MIUI 自由窗口）：走 Web 面板分支，顶栏出现「连接代理」按钮
  （`BoomingAndroid` JS 桥生效），卡片显示「规则分流 · 手动选路」；小窗宽度下自动用手机版布局
  （底部标签栏）。截图：`D:\Temp\opencode\shots\tablet-panel-01.png`。

### 2026-12-29 · Android 分形态界面轮（手机原生 / 平板面板，内核与隧道解耦）

- **起因**：用户反馈「界面太丑、非常难配置」，并问「pad 与手机是分开两套还是做适配」；
  随后明确「**建立 VPN 后弹出网页**、**手机端不需要网页**」。
  → 结论落地：**手机 = 原生界面（无 WebView）；平板/桌面 = Web 面板（自适应）**。
- **面板（平板 / 桌面浏览器）改造**（`crates/br-daemon/src/ui.{html,css,js}`）：
  - 三档断点：>900px 左侧栏 / 641~900px 顶部导航 / ≤640px **底部标签栏** + 单列卡片；
  - `@media (pointer: coarse)`：按钮/输入框 ≥44px、输入框字号 16px（防系统缩放）、安全区适配；
  - 新增「**基础配置**」结构化表单（监听 / 控制接口 / 选路策略 / DNS / TUN）
    与「**原始配置**」折叠编辑器（读写 `/config/raw`）；
  - 按平台隐藏不适用的设置：`[data-win-only]`（系统代理/自启/快捷方式/局域网共享）、
    `[data-not-android]`（TUN 开关，Android 的 TUN 由系统 VPN 接管）；
  - 顶栏新增「连接代理」按钮（仅 Android 壳层注入 `BoomingAndroid` JS 桥时显示）。
- **手机原生界面**（新增 `PhoneUi.kt` / `UiKit.kt` / `DaemonApi.kt`，零第三方依赖）：
  状态 / 节点 / 日志 / 设置 四页 + 底部导航；数据走 `DaemonApi`（与面板同一套控制接口）。
  节点页支持选用/测速/添加/批量导入；设置页支持监听、接口、策略、DNS、订阅、例外规则、原始配置。
- **内核与隧道解耦（本轮最关键的架构改动）**：
  - `br_daemon::EmbeddedTun{Disabled,Device,Host}`；新增 `embedded_state()` /
    `attach_embedded_tun()`；`run_embedded_without_tun()`。
  - `br-android`：`nativeStart(configPath)` **不再带 fd**；新增 `nativeAttachTun(fd)`。
  - Android：`BoomingApp`（Application）随进程启动内核 → **界面/配置随时可用**；
    `BoomingVpnService` 只负责建 TUN 并挂到运行中的内核；断开隧道 = 关闭 fd，内核继续跑。
  - 判定：`resources.configuration.smallestScreenWidthDp < 600` → 手机原生界面，否则 Web 面板。
- **新端点**：`GET /config/raw`（读原文）、`POST /config/raw`（覆盖写，**先解析+validate 再落盘**，
  校验不过返回 400 且不写文件）；`GET /status` 增加 `platform`（windows/linux/android）。
- **顺手修的坑**：
  - **`crate::win::autostart_target` 是 `#[cfg(windows)]`，被 api.rs 无条件调用**
    → Android / Linux **交叉编译直接失败**（提交 `dabcbec` 引入）。
    修复：`api.rs::shortcut_target` 分平台返回 `Error::unsupported`。
    **教训**：Windows 门禁编译不到 Android/Linux 代码，改到 `win/` 或平台相关文件必须跑一次
    `.\scripts\build-android.ps1`。
  - `Config::validate()` **不校验 listen / api 地址** → 原始配置接口能把配置写坏（实测写进
    `api not-a-valid-address` 竟然成功）。已加宽松校验（`validate_bind_address`：
    必须 `host:port` 且端口是数字；允许空主机 `:10808` 与端口 0，避免误杀历史配置）。
  - Kotlin：`action(progress, block: () -> Any?)` 的尾随 lambda 报
    **`Expected a value of type Any?`**（赋值表达式当尾表达式）→ 改成 `() -> Unit` 即好。
  - **adb 设备 serial 会变**：平板 `30481af8`(sheng/Xiaomi Pad) 掉线后连上的是手机
    `2b246389`(xuanyuan/Xiaomi 15 Ultra)；写脚本别写死 serial，取 `adb devices` 第一台。
- **验证**：平板上装的是**旧 APK**（jniLibs 12-27 11:33，crates 12-28 已改 → 面板标题还是
  "BoomingRouter"）；本轮重编三 ABI .so + 重新打包 APK，在**手机**上验证原生界面（截图见
  `D:\Temp\opencode\shots\phone-native-0*.png`），平板待重新连接后再验。
- **门禁**：clippy 0 error；测试 br-core 359(+13+9) / br-daemon 81 / br-desktop 21 /
  br-relay 24+22+2 / br-android 2 全通过。

### 2026-12-27 · 节点来源扩展轮 + 例外即时生效修复（已完成，提交 `0fd20eb`，Up/ 已同步）

- **节点来源扩展**：节点不再只能来自在线订阅。
  - 配置层新增 `manual_node <uri>` 指令；`Config.manual_nodes` 单独留档，订阅刷新只替换订阅节点、
    手动节点重新解析后追加回来（`append_manual_nodes`）。
  - `Config::add_manual_node / import_manual_nodes / remove_node`；重名自动加 `(2)` 后缀，
    去重按**去片段指纹**（`uri_fingerprint`，去掉 `#节点名`），节点改名不会导致重复添加。
  - 解析器不再只认 `vless://`：新增 `NODE_LINK_PREFIXES` 识别全部协议前缀（http/https 需同时含 `@`
    才算节点，避免把订阅地址误判）。新增宽松解析 `parse_manual_node_links`：
    顶层 `proxies:` 段走 Clash YAML、其余行走链接、每行还可再解 base64 → **混合粘贴一次全吃下**，
    坏链接只进 `skipped` 不整份失败。
  - API：`POST /nodes/add?uri=`、`POST /nodes/import`（正文）、`POST /nodes/remove?name=`；
    控制接口新增**请求正文支持**（Content-Length 与 chunked 两种，上限 4 MiB）。
  - CLI：`nodes add` 走手动通道、`nodes import <file>`；桌面端节点页新增「添加节点」区块
    （单条粘贴 / 批量粘贴 / 从文件导入）+ 节点行「删除」按钮；新增 `file_picker.rs`（Win32 原生文件框，
    需 `Win32_UI_Controls_Dialogs` 特性，路径是 `windows::Win32::UI::Controls::Dialogs`）。
- **例外规则即时生效**（回答用户「加了例外是不是及时生效」）：
  - 内核路由（SOCKS5/HTTP 入站/TUN/代理模式）：`update_config` 立刻重建 `Router`，**新连接立即生效**
    （已建立的长连接不改变）；已实测：加例外后下一次连接日志由 `proxy request …` 变成 `direct …`。
  - 系统代理·全局模式：保存后重写 `ProxyOverride` → 立即生效。
  - 系统代理·PAC/GEO：此前 **AutoConfigURL 不变 → 客户端继续用缓存的旧 PAC 脚本**，新例外不生效；
    现改为 URL 带脚本内容哈希 `?v=<hash>`（`script_version` FNV-1a），脚本变 → URL 变 → 客户端重拉。
  - 例外条目写法：`ip:1.2.3.4`（无 /32）此前直接 400；裸 IP 此前被**当域名**接受（永远匹配不上，静默失效）；
    现统一归一成 `ip:<addr>/32`（IPv6 `/128`）。
- **不抢别的实例的系统代理**：`/proxy-bypass/set` 重设系统代理前先确认 `AutoConfigURL`/`ProxyServer`
  指向本实例，否则跳过并告警（曾因测试实例顶掉用户 AutoConfigURL 导致 PAC+GEO 全网打不开）。
- 验证脚本：`D:\Temp\opencode\check-nodes-e2e.js`（手动/导入/订阅刷新保留/chunked/删除）、
  `check-45197.js`（45.197.12.253 直连 vs 代理路径）、`compare-pac.js`（旧/新实例 PAC 脚本对比）、
  `run-pac.js`（用 WinINET 桩实跑 PAC 脚本）。
- 门禁：clippy 0 error；全量测试 br-core 350(+13+9) / br-daemon 73 / br-desktop 19 / br-relay 48 / br-android 2 全通过；
  `Up/` 52 文件 / 142.4 MB @ 2026-12-27 23:05:00。


### 2026-12-27 · TUN 开关归位轮（已完成，提交待补，Up/ 已同步）

- 用户诉求：「启用 TUN 模式应该放在**节点管理**界面」+ 询问 TUN 与当前代理模式的差别。
- 改动（桌面端 br-desktop）：
  - 「节点管理」页顶栏下方新增「**启用 TUN 透明代理（全局接管流量）**」开关 + 提示
    「需管理员权限 + wintun.dll；与系统代理共用节点与分流规则」；
  - 切换即 `UiCommand::SetConfigField("tun", on/off)` 并**自动重启守护进程**
    （`tun` 属「重启生效」字段）；状态从配置快照 `ConfigSnapshot.tun` 读取；
  - 「系统设置」页移除原 TUN 开关与 `SettingsState.tun` 字段（`basic_section` 的
    `daemon_online` 参数随之删除）。
- **TUN vs 系统代理（实现依据）**：
  | 维度 | 系统代理（默认） | TUN 透明代理 |
  | --- | --- | --- |
  | 引流方式 | 注册表 `ProxyEnable/ProxyServer`（`win/sysproxy.rs`） | 虚拟网卡（Wintun / `/dev/net/tun`）+ 改默认路由 + 劫持 UDP:53 DNS（`daemon/src/tun/`） |
  | 覆盖范围 | 只有「读系统代理」的程序（浏览器 / WinINET 应用） | 全部 IP 层流量（游戏 / 命令行 / 更新器 / UWP 等不认系统代理的程序） |
  | UDP / QUIC | 不接管（QUIC 会绕过） | 接管 ✓（IPv4/IPv6 双栈 TCP+UDP） |
  | 权限 | 普通用户即可 | **需管理员 / root**，Windows 还需 `wintun.dll`（`daemon/src/lib.rs`） |
  | 生效时机 | 写注册表即时 | 需重启守护进程；与其他 VPN 抢默认路由 |
  | 共用部分 | **节点选择 / 分流规则 / bypass / 出站完全相同**（同一 router + outbound），区别只在「流量怎么进到代理」 |
- Web 面板（`daemon/src/ui.js`）原本就没有 TUN 开关，保持不变。
- 文档与提示：README 新增「**系统代理 vs TUN 透明代理**」章节（差异对照 + 分流维度生效矩阵 +
  「只让某个应用走代理」的可行写法）；节点页 TUN 开关提示改为「需管理员权限 + wintun.dll；
  **进程规则仅 Windows TCP 生效**」。
- **分流维度生效边界（代码依据，别记错）**：
  | 维度 | 系统代理 / SOCKS 入站 | TUN |
  | --- | --- | --- |
  | domain / full / keyword / ip / geoip / port | ✅ | ✅ |
  | `process:<exe>`（按**进程名**，非完整路径） | ✅ Windows+TCP（`inbound.rs:340`） | ✅ Windows+TCP/UDP（`tun/mod.rs` `lookup_tun_process` → `process_name_for_outbound_flow`；UDP → `lookup_tun_udp_process` → `GetExtendedUdpTable`）；❌ Linux |
  | URL 路径（`/api/`） | ❌ 无该维度 | ❌ 同左 |
  → 「按进程把流量排除出 TUN」做不到：TUN 是网卡级接管；需 WFP/ETW 级进程-连接关联。
- **UDP 进程识别补齐（2026-12-27）**：此前 TUN 的 UDP 分支固定 `process: None`，导致
  `rule process:<exe>` 在游戏 / QUIC 流量上失效；现用 `GetExtendedUdpTable`（UDP 表无远端地址，
  按 TUN 捕获的源 IP+端口即应用 socket 本地端点匹配）补齐 → Windows 下 TCP/UDP 都能按进程分流。
  - 踩坑：windows 0.61 的符号是 `UDP_TABLE_OWNER_PID`（**没有** `UDP_TABLE_OWNER_PID_ALL`）；
    `GetExtendedUdpTable` 返回 `u32`（非 `WIN32_ERROR`）。
  - 踩坑：迁移脚本的收尾字符串漏了 `]`（`#[cfg(not(windows))`）→ rustc 报「unclosed delimiter」，
    而 PowerShell 控制台 GBK 解码会**吞掉换行**导致 `git diff` 看起来像「多行被合并」——
    排查文件字节问题要用 Node 读文件，别信控制台回显。

### 2026-12-27 · PAC 脚本修复轮：规则模式 + GEO 模式三个真 bug（已完成，Up/ 已同步）

- 用户反馈：「**只要启用了代理，访问某些国外 IP 的 HTTPS 就失败；取消代理就正常**」。
  排查结论：不是网络问题，是**我们生成的 PAC 脚本本身有 bug**（用 Node 模拟 PAC 内置函数
  拉真实 daemon 产出的脚本跑出来的）。
- **Bug A（规则模式 PAC）**：`pac.rs` 里用了**裸标识符 `DIRECT`**，但脚本顶部没有
  `var DIRECT = "DIRECT";` 声明（GEO 脚本有，规则脚本漏了）→ 命中**例外条目**或
  **本地/私网地址**时抛 `ReferenceError: DIRECT is not defined` → **整段 PAC 评估失败** →
  浏览器「连不上」。修复：顶部声明常量。
- **Bug B（规则模式 PAC）**：对 **IP 字面量**无条件调用 `dnsResolve(host)`（还调了 4 次，
  每个私网段一次）→ Firefox 对 IP 字面量 `dnsResolve` 会抛异常 → 整段 PAC 评估失败；
  即使 Chrome 不抛也是 4 次无意义的同步 DNS 查询。修复：新增 `isIPv4Literal(host)` 短路，
  字面量直接当 IP 用；域名只解析一次；例外 `ip:` 与 `ip:` 规则都改用已解析的 `ip` 变量。
- **Bug C（GEO 模式 PAC，最严重）**：`geo.rs` 生成的 IP 表是**嵌套数组**
  （`BYPASS_IPS = [[net,mask]]`、`CN_IPS = {1:[[net,mask],...]}`），而脚本里的遍历是
  **扁平数组**（`i += 2`）→ `BYPASS_IPS[i]` 取到的是数组、`ToInt32` → 0 → 判定**恒为 false** →
  **`inChina()` 与 `isBypassIp()` 永远返回 false** → 「非国内」模式实际变成「**全部走代理**」，
  且 GEO 模式下的 IP 例外完全失效。修复：两张表都改成扁平 `[net,mask,...]`。
  - 实证（修复前 → 修复后）：`inChina("114.114.114.114")` false→**true**、
    `inChina("223.5.5.5")` false→**true**、`inChina("8.8.8.8")` false→false（境外正确）、
    例外 IP `203.0.113.7` PROXY→**DIRECT**。
  - **行为变更提醒**：「非国内」模式现在**真的**只把中国域名/IP 直连（之前一律走代理）。
    需要某 IP 强制直连用「例外规则」`ip:<CIDR>`（例外优先级高于中国表）。
- **踩坑：现有单测把这个 bug 锁死了** —— `geo.rs` 里断言 `var BYPASS_IPS = [[`，
  等于在保护错误实现。已改成**结构断言**（扁平、无嵌套、元素数成偶数）。
- 踩坑：`bypass ip:1.2.3.4` **必须带前缀**（`ip:1.2.3.4/32`），否则配置校验直接拒绝。
- 踩坑：`build.ps1` 测试失败会**自动重试 8 次**，单测写错时日志刷屏 —— 先本地跑一次再进 build.ps1。
- 复测工具：`D:\Temp\opencode\test-pac-ip-literal.js`（规则/GEO × Chrome 式/Firefox 式 dnsResolve
  × IP 字面量/例外域名/例外 IP）、`test-geo-ip-table.js`（inChina/isBypassIp 真值表）。
- 单测新增：`pac::tests` 3 个（DIRECT 声明 / 不解析 IP 字面量 / 无未声明标识符）、
  `geo::tests` 2 个（扁平表 / net-mask 成对）；既有 5 个断言旧脚本文本的用例改成按性质断言。

### 2026-12-27 · 对标 Xray / sing-box / mihomo 的调研结论（供后续排期）

- 调研结论（子代理完成，结论带官方来源 URL，已写进 README「与主流内核的能力对标」章节）：
  - **三家都不用 PAC 分流**：Xray 官方文档无 PAC（社区采纳答案：「不是 xray 使用 PAC，
    而是 PAC 返回 xray 的代理地址」）；sing-box / mihomo 的入站列表里也没有 PAC。
    → **我们的 PAC 定位应该是「WinINET / 浏览器兼容入口」，主战场是 TUN + 内核路由**。
  - PAC 的表达能力上限（port/process/IPv6 CIDR/geoip）是技术固有限制，**不要往 PAC 里加能力**。
  - 数据量级对比（CN）：Xray `geoip-lite.dat` **5,397 条**（v4 4,092 + v6 1,305）；
    mihomo `geoip-lite.dat` **7,513 条**（v4 5,497 + v6 2,016）；sing-box `geoip-cn.db` 216 KB；
    我们 **4,109 条纯 IPv4**（来源 `gaoyifan/china-operator-ip` = 运营商 IP，**不含云厂商/CDN 的中国段**）。
  - **Xray 没有 per-rule 的 `no-resolve`**（只有全局 `domainStrategy`：AsIs / IPIfNonMatch / IPOnDemand）；
    **mihomo 有 per-rule `no-resolve`**（但不能撤销更早规则已发生的解析）；
    **sing-box 默认就是 no-resolve**，用 `action:"resolve"` 显式开启（还能 `route_only` 解耦
    「判定用的 IP」与「实际连接的域名」）—— **sing-box 的模型最干净，值得作为我们后续的设计参考**。
  - `geoip:private`：Xray 的 private 类别共 35 条（v4 18 + v6 17），比我们的 `netguard`
    和 GEO PAC 里手抄的 `isPrivateIp` 覆盖面大（缺 100.64/10、198.18/15、224/4 等）。
  - **绕过网段**：mihomo `tun.route-exclude-address`、sing-box `route_exclude_address` **都只支持 Linux**
    （需 nftables）；**Xray 完全没有**。我们 `tun_bypass` **Windows 也支持**，这块比 Xray 强。
  - DNS 污染规避手段对比：DoH/DoT/DoQ、fake-ip、ECS、`expectedIPs`/`unexpectedIPs`、
    `fallback-filter`、`nameserver-policy`、`dns.tag`→`inboundTag`、`respect-rules` ——
    **我们目前只有「明文 UDP 上游 + 53 端口劫持」**，其余全缺。
  - 下一轮最该做的两件（对应我们的痛点）：
    ① **TUN 下拿到域名**（嗅探 SNI/HTTP Host，或 fake-ip 映射表）——
       直接解决「TUN 下域名类规则不生效」+「DNS 污染」两个问题；
    ② **内核路由按需解析**（Xray `IPIfNonMatch` / sing-box `action:"resolve"`）——
       解决「SOCKS/HTTP 入站只有域名 → `ip:`/`geoip:cn` 规则不生效」。
    两者可合并做：路由层加一个「按需解析 + 缓存」的中间层。
  - 完整报告要点见 README 新增章节；官方链接见该章节表格。
### 2026-12-27 · D 轮：GeoIP 数据升级 + 运行时加载（已实现，Up/ 已同步）

- 目标（对齐 Xray / mihomo 的 `geo-auto-update`）：数据能更新、覆盖更大、含 IPv6。
- 之前的现状：中国 IP 表 **4,109 条纯 IPv4**（来源 `gaoyifan/china-operator-ip` = 运营商 IP，
  **不含云厂商 / CDN 的中国段**）；IPv6 一律判为国外；无任何更新机制。
- 实现：
  - `br-core/src/geoip.rs` 重构：
    - `ChinaGeoip` 表结构 = IPv4 按首字节分桶 + IPv6 段列表（`(u128, prefix)`），
      **IPv4 / IPv6 可混排在同一份文件里**；
    - `load_external(path)` / `use_embedded()`：运行时加载**外部文件**覆盖内置表；
    - `is_china_ip(IpAddr)`：IPv6 也参与判定（`router.rs` 的 `Matcher::GeoCn` 已接上）。
  - `crates/br-core/src/geoip/china-ipv6.txt`（新）：**2,047 段** CN IPv6，
    来源 APNIC delegated 统计表（`apnic|CN|ipv6|<起始地址>|<前缀长度>|...`）。
    抽查阿里 `2400:3200::/32`、教育网 `240e::/16` 均命中。
  - 配置项 `geoip_file <路径>`：运行时加载外部表 → **更新数据不必重新编译**。
    守护进程启动时载入（`state.rs` 的 `apply_geoip_file`），失败保留内置表并 warn。
  - `scripts/update-geoip.ps1`（新）：
    IPv4 = 合并 17mon(7,456) + Loyalsoldier(5,404) + gaoyifan(4,109) 去重；
    IPv6 = 从 APNIC delegated 提取 CN 段；
    `-RuntimeDir` 额外写到 `%APPDATA%\BOOMRouter\geoip\china.txt` 供 `geoip_file` 直接用。
- 注意：**GEO PAC 脚本仍然只判 IPv4**（PAC 的 `isInNet` 只支持 IPv4 点分十进制），
  所以 GEO 模式下 IPv6 目标仍走代理；内核路由侧（`geoip:cn` 规则）已支持 IPv6。
- 数据源探测结论（供后续更新参考）：
  - APNIC `delegated-apnic-latest`：CN ipv4=8,800 段（起始+数量，需自己转 CIDR）、ipv6=2,047 段（自带前缀）。
  - APNIC `delegated-apnic-extended-latest`：IPv6 段**不带前缀**（第 5 字段是前缀长度，位置不同，易踩坑）。
### 2026-12-27 · C 轮：DNS 走代理（已实现，Up/ 已同步）

- 目标：绕开本地 DNS 污染。调研结论（对齐 Xray / sing-box / mihomo）：
  三家的 DNS 都能**与路由耦合**（Xray `dns.tag`→`inboundTag`、sing-box `dns.rules`+`action:"route"`、
  mihomo `respect-rules`），而我们此前 DNS 模块与路由**完全解耦**。
- 实现（选「DNS 走代理」而不是 DoH）：
  - **DoH 需要 HTTP/2**：我们的 `http_client` 只协商 `http/1.1`（ALPN），
    而 Cloudflare / Google 的 DoH 端点强制 h2 → 做 DoH 得先补 h2，代价大。
  - 改做 **`dns_proxy on`**：DNS 查询经节点发出（UDP over 节点，复用 `outbound::connect_udp`），
    **由节点在境外解析** → 不受本地污染影响；同时路由层的「按需解析」也拿到干净的 IP。
  - `br-core/src/dns.rs`：新增 `DnsTransport { Direct, Proxy(Box<NodeConfig>) }`；
    `query_upstream` 按传输方式分流，代理分支走 `query_via_proxy`。
  - `br-core/src/config.rs`：配置项 `dns_proxy on|off`（默认 off）。
  - `br-daemon/src/state.rs`：共享解析器在「上游列表 / 代理开关 / **选中节点**」任一变化时重建；
    走代理但没选中节点 → 退回直连（不让 DNS 全废）。
- 已知边界：
  - 需要节点支持 UDP（VLESS / VMess / Trojan / SS-2022 等）；旧版 AEAD Shadowsocks 明确不支持 → 自动退回直连。
  - 只覆盖**我们自己发的** DNS 查询（TUN 劫持 + 路由按需解析）；
    浏览器用 DoH / 自定义 DNS 时不在此链路内（但那种情况下 DNS 本来就是干净的）。
### 2026-12-27 · B 轮：TUN fake-ip（已实现，Up/ 已同步）

- 目标：让 TUN 模式下也能**按域名分流**（原本只有 IP → `domain:` 规则永远不生效），
  并顺带绕开本地 DNS 污染。
- 做法（对齐 Xray `fakedns` / mihomo `fake-ip` / sing-box `fakeip`）：
  TUN 劫持 DNS 时**不返回真实 IP**，而是返回保留段 `198.18.0.0/15` 里的**假 IP**并记录映射；
  客户端连到假 IP 时 → 查出域名 → ① 路由按域名匹配 ② 出站用域名（节点境外解析）。
  **完全不解析真实域名**，因此既省一次上游查询，也不受本地污染影响。
- 实现：
  - `br-core/src/fakeip.rs`（新模块）：`FakeIpPool` —— 域名哈希决定起始槽位、冲突向后探测、
    满时覆盖回收；同一域名始终得到同一个假 IP。
  - `br-core/src/config.rs`：新配置项 `fakeip on|off`（默认 off，与主流项目一致）。
  - `crates/br-daemon/src/tun/mod.rs`：
    - `TunService.fakeip: Option<Arc<Mutex<FakeIpPool>>>`（按配置创建）；
    - `fakeip_domain(ip)`：假地址 → 域名；
    - DNS 劫持：A 查询直接答假 IP（**不走真实解析**），AAAA 查询仍按原逻辑直连转发；
    - TCP / UDP 建连：目标 IP 是假地址时用**域名**路由 + 用**域名**出站。
- 单测：`fakeip::tests` 5 个（稳定映射 / 大小写与尾点归一 / 未知地址 / 不越界 / 满时回收）、
  `tun::tests::fakeip_maps_fake_addresses_back_to_domains`、
  `config::tests::every_config_field_survives_a_save_and_reload` 已覆盖 `fakeip` 字段。
- 踩坑：clippy `never_loop` —— 槽位探测循环里我直接 `return`，语义也错了
  （本意是找**空槽位**，写成了直接覆盖）；已改为「先找空槽，全满才覆盖起始槽」。
### 2026-12-27 · A 轮：路由层「按需解析」（已修，Up/ 已同步）

- 目标：补上「入站只有域名 → `ip:` / `geoip:cn` 规则匹配不上」的维度错配。
  语义对齐 sing-box 的 `action:"resolve"` + `route_only: true`。
- 实现：
  - `br-core/src/router.rs`：`Router::needs_ip()` / `needs_host()` ——
    「规则里有没有需要目标 IP / 目标域名的条件」，调用方据此决定要不要解析 / 嗅探。
  - `br-daemon/src/state.rs`：**共享 DNS 解析器**（`AppState::dns_resolver()`，上游列表变化时重建）
    + `resolve_for_routing(host)`：优先 IPv4，失败退回任意地址族。
    TUN 的 DNS 劫持与路由层按需解析**共用同一个实例** → 同一份 TTL 缓存。
  - `br-daemon/src/inbound.rs`：SOCKS5 / HTTP 入站，目标是域名且 `needs_ip()` 为真时
    **先解析出 IP 供判定**，**实际连接仍用域名**（由节点在境外解析）。
  - `br-daemon/src/tun/mod.rs`：TUN 改用共享解析器，去掉自己那份。
- 效果：`ip:` / `geoip:cn` / 例外名单里的 `ip:<CIDR>` 现在能匹配**域名目标**了
  （SOCKS5 / HTTP 入站）。**没有 IP 维度规则时零 DNS 开销**（needs_ip=false → 不解析）。
- 验证（`check-a-resolve-on-demand.js`，全本地：起 127.0.0.1:53 的 DNS 服务器把 test.local
  答成本机局域网 IP）：
  | 配置 | 解析 | DNS 查询数 | 路由 |
  | --- | --- | --- | --- |
  | `rule ip:<本机IP>/32 direct` | Some(<本机IP>) | 2 | ✔ Direct（规则命中） |
  | 不写 ip 规则 | 无解析 | 0 | ✔ Proxy（没命中，且零开销） |
- 踩坑（**测试脚本自身**，不是产品问题）：
  ① 应答记录的 name 字段只能是 QNAME，我错写成了「整个 question（含 QTYPE/QCLASS）」→ 解析失败；
  ② IPv4 的 RDATA 是 4 字节，我却用 `writeUInt16BE` 写 → 解析出 0.0.0.0；
  ③ 直连路径用**系统解析器**连域名（不是我们配置的 `dns`）→ 本地测试域名必然连不上，
     所以断言要看**路由判定**（日志里的 direct/proxy），不能要求最终连通。
### 2026-12-27 · 全仓审计轮：例外名单在内核路由完全失效（已修，Up/ 已同步）

- 起因：用户要求「扫描下还有什么坑留下的，顺便对齐下其他 github 上的」。
  审计方法：① 用 Node 模拟 PAC 内置函数跑真实 daemon 产出的脚本；② 写**配置项全字段往返测试**；
  ③ 对每条「例外生效路径」做端到端实测（起真 daemon + 真客户端握手）。
- **Bug E（本轮最大）：例外名单（`bypass`）在内核路由路径**完全失效**。
  - 根因：`Router::new(config.rules.clone(), ...)` 里**只有 rules、没有 bypass**；
    `br_core::router` 整个模块**没有 bypass 概念**。例外只在 PAC 脚本、GEO 脚本、
    全局模式的 Windows `ProxyOverride` 三处生效 → **SOCKS5 / HTTP 入站 / TUN 全都无视它**。
  - 危害：用户在「例外规则」里配了一堆目标，在 curl / 脚本 / 游戏 / TUN 场景下**静默走代理**；
    这是「用户以为配了、其实没配」的典型坑。
  - 实测（修复前）：配置 `default proxy` + `bypass example.com` 且**不配任何节点**，
    HTTP `CONNECT example.com:80` 返回 **502 Bad Gateway**（= 走了代理但无节点）→ 例外没生效。
  - 修复：新增 `Config::effective_rules()`——把例外条目折算成「永远直连」的规则并排到**最前面**
    （与 PAC 脚本「例外条目最先输出」一致），再喂给 Router；
    `state.rs` 的 7 处 `Router::new` 全部改用它。
  - 实测（修复后，A/B 对照，脚本 `check-bypass-kernel-ab.js`）：
    目标用**本机局域网地址**（不能用 127.0.0.1——内核路由对回环「一律直连」，测不出差别）：
    | 配置 | SOCKS5 | HTTP |
    | --- | --- | --- |
    | `bypass ip:<本机IP>/32` | ✔ 成功（直连） | ✔ 200 Connection Established |
    | 不写 bypass | ✘ REP=1 | ✘ 502 Bad Gateway |
    → 例外确实生效，且只对列出的目标生效。
  - **踩坑（测试脚本自身，两个都踩了）**：
    ① SOCKS5 的方法协商 greeting **必须在 connect 事件里立刻发**，写到 data 回调里会与
       daemon 互相等待 → 死等 → 表现为「超时」，误判成「例外没生效」；
    ② 目标不能用 `127.0.0.1`：`router.rs` 的 `is_loopback` 判定让回环地址**一律直连**，
       会把「例外生效」和「回环直连」混在一起，测不出真假。
- **新增两个永久回归测试**：
  - `config::tests::every_config_field_survives_a_save_and_reload`——29 个字段逐个设成非默认值 →
    `to_text()` → `parse()` → 逐字段比对（任何字段在保存时丢失就会红）。
    写这个测试时发现 `db_path` 在 `db off` 时会丢——**但那是正确语义**（`db off` = 不要数据库），
    于是把断言改成「启用时必须保住路径」，并另加 `db_off_disables_the_database`。
  - `config::tests::bypass_entries_become_direct_rules_with_top_priority`——
    例外在内核路由生效且优先级高于同名用户规则。
- **数据去重**：`br-daemon/src/geo/china-ipv4.txt` 与 `br-core/src/geoip/china-ipv4.txt`
  是同一份 4109 条数据的两个副本（sha256 相同）→ 改成 geo.rs 直接引用 `br_core::geoip::CHINA_IPV4_LIST`，
  删除副本。避免「内核 geoip:cn 规则」与「GEO PAC 脚本」两套表漂移。
- **审计结论（已知边界，不是 bug）**：
  - TUN 模式**拿不到域名**（包里只有 IP）→ 例外里的域名条目在 TUN 下不生效（`ip:` 条目生效）；
    要让某域名在 TUN 下直连得用 `tun_bypass`（路由层）或等 fake-ip。
  - 中国域名后缀表只有 **79 条**（GEO PAC 脚本内联），靠 4109 条中国 IP 段表兜底。
  - 中国 IP 表来源是 `gaoyifan/china-operator-ip`（**运营商 IP**，不含云厂商/CDN 的中国段）
    → 部分国内云服务的 IP 会被判成国外。
  - 例外名单在**全局模式**下只能表达字节对齐前缀（WinINET 限制），见上一条记录。
- 复测脚本（都在 `D:\Temp\opencode\`）：
  `check-bypass-kernel-path.js`（例外在内核路径是否生效）、`check-bypass-in-all-modes.js`（三种模式）、
  `test-pac-ip-literal.js` / `test-geo-ip-table.js`（PAC 脚本行为）、`audit-config-roundtrip.js`（配置往返）。

### 2026-12-27 · 例外名单含国外 IP 的场景（已补第 4 个 bug，Up/ 已同步）

- 用户提醒：「**我们绕过的名单很可能也是国外的**」→ 提醒我按「三种模式 × 例外类型」逐条验证，
  果然又挖出第 4 个 bug（前三轮只验了 PAC 脚本）。
- **Bug D（全局模式）**：应用内部的例外条目是 `ip:<CIDR>` 格式，但**全局模式**把它
  **原样写进 Windows 的 `ProxyOverride`**——而 WinINET 只认「域名 / 裸 IP / 通配 IP / <local>」，
  **不认 `ip:` 前缀** → **全局模式下所有 IP 形式的例外条目静默失效**（用户以为配了例外，
  目标照样走代理 → 国外 IP 打不开）。
  - 修复：新增 `sysproxy::translate_bypass_entry()`，写 `ProxyOverride` 前把 CIDR 降级成通配：
    `/32` → 裸 IP、`/24` → `a.b.c.*`、`/16` → `a.b.*`、`/8` → `a.*`；
    非字节对齐前缀（/20 等）WinINET 无法表达 → **跳过 + warn 日志**（用规则模式可精确生效）。
  - 实证（修复前后）：`ProxyOverride` 里 `ip:203.0.113.7/32` → 现在是 `203.0.113.7`；
    `ip:198.51.100.0/24` → 现在是 `198.51.100.*`。
- **三种模式的例外生效路径（别记混）**：
  | 模式 | 例外载体 | `ip:<CIDR>` 能否精确表达 |
  | --- | --- | --- |
  | 全局 | Windows `ProxyOverride` | ❌ 只能字节对齐前缀（降级成通配） |
  | 规则 / 非国内 | PAC 脚本 `isInNet(ip, ...)` | ✅ 任意前缀 |
- **用户实例 `45.197.12.253` 的实测结论**：
  - 不在中国 IP 表内 → GEO 模式按国外处理（走代理）；
  - 直连（本机 → 目标）：443 / 80 / 22 均连通（~250ms），8443 不通；
  - TLS 握手能完成（TLSv1.3），但证书**自签、无 subject、无 SAN** → 浏览器必然弹证书警告；
  - 走代理失败属**目标侧**问题（自签服务常见「按来源 IP 放行 / 数据中心 IP 风控」），
    不是我们代码的判定问题——代理只搬运 TCP 字节流，不参与 TLS。
- 踩坑：`bypass ip:<CIDR>` 在 **WinINET 全局模式**下要走「降级翻译」这条路，
  而在 PAC 两模式里走「精确 CIDR」——两条路径的语义差别很容易漏测。

### 2026-12-27 · TUN 绕过网段轮 + 系统例外修复（已完成，Up/ 已同步）

- 诉求两条：① 做「自定义绕过网段」（流量**根本不进 TUN 设备**）；② 用户反馈
  「在 Windows 系统里设置的例外目标，加了依然不生效」。
- **② 根因有两个，都已修**：
  - 旧实现 `sysproxy.rs::enable()` **整体覆盖** `ProxyOverride`（内置默认 + 配置），
    把用户在「Internet 选项 → 例外」里手加的目标冲掉；`disable()` / `enable_pac()` 还会
    **直接删除**它。现改为：**启用时合并**（内置默认 + 配置 `bypass` + 系统已有，去重、忽略大小写），
    **停用 / 切 PAC 时保留**（不删 `ProxyOverride`）。
  - 规则模式（PAC / GEO）下 **WinINET 完全忽略 `ProxyOverride`**，只有 PAC 脚本说了算 →
    现新增 `sysproxy::system_bypass_entries()`，把系统例外翻译成内部 `bypass` 条目
    （`*.example.com`→域名后缀；`192.168.*`→`ip:192.168.0.0/16`；`10.0.0.1`→`ip:10.0.0.1/32`）
    **注入 PAC / GEO 脚本**（`api.rs::pac_response`）。
- **① TUN 绕过网段（`tun_bypass`）**：
  - 配置项：`tun_bypass <CIDR>`（`br-core::config::parse_tun_bypass` 校验 + 序列化 + `validate()`）；
    热改通道 `POST /config/set?key=tun_bypass&value=192.168.0.0/16,10.0.0.0/8`；
  - 路由层：`tun::network::BypassTarget { address, prefix_len }`，
    Windows 走 `CreateIpForwardEntry2`、Linux 走 rtnetlink（策略路由表 2022）；
    `bypass_targets()` = 代理服务器主机路由（/32、/128）+ 用户网段；
  - **配置一改立即重建路由**：新增 `AppState::config_notify` + `wait_config_change()`，
    TUN 主循环 `select!` 到它就 `refresh_bypass()`（不必等 30 秒 ticker）；
  - Windows `update_bypass` 改为**增量**（只删失效、只补缺失，`bypass_routes` 存 `(目标, 路由行)`）；
  - 桌面端「例外规则」页新增「**TUN 绕过网段**」输入框（一键保存，逗号分隔）。
- **三套「例外」的分工（别记混）**：
  | 例外 | 作用范围 | 生效模式 |
  | --- | --- | --- |
  | `bypass` | 命中者**始终直连**（进代理内核但不走节点） | 三种模式 |
  | `tun_bypass` | 命中者**不进 TUN 设备**（路由层直出） | 仅 TUN |
  | Windows「Internet 选项 → 例外」 | 命中者直连 | 全局模式直接生效；规则模式经翻译注入 PAC 后生效 |
- 踩坑：`192.168.*` → CIDR 时补零补少一段（写成 `192.168.0/16`，应为 `192.168.0.0/16`）→ 已被单测抓住。
- 单测新增：`br-core`（`tun_bypass` 解析 / 往返）、`br-daemon`（`BypassTarget::parse`、
  `combine_bypass` 三例、`system_override_entries_translate_to_bypass_rules`）。

### 2026-12-27 · 单进程托管轮：一个 Node 进程拉起全部服务（已完成，提交 `d2afa49`）

- 诉求：「云端一个 Node 进程可以拉起所有服务吧」→ 宝塔里只需建**一个** Node 项目。
- 实现：`console/scripts/start.js` 升级为**唯一入口**，除处理 node:sqlite 版本差异外，还负责**托管
  `BOOMRouter-relay` 子进程**：
  - 启动器：环境变量 `BOOM_ROUTER_RELAY_BIN` / `BOOM_ROUTER_RELAY_CONFIG`；
    缺省时在「控制台同目录 / 上级目录」探测 `BOOMRouter-relay[.exe]` 与同名 `.conf`；
  - relay 的 stdout/stderr 转发到同一进程输出（面板日志两边都能看到）；
  - 控制台退出（SIGINT/SIGTERM/exit）时自动结束 relay 子进程；
  - 找不到 relay 时不报错（可另行用 systemd 独立托管）。
- `install.sh` 改为**只装一个 systemd 单元**（`BOOMRouter-console.service`，含两个环境变量），
  不再单独启用 relay 单元（避免两进程抢同一端口）；包内仍保留 `BOOMRouter-relay.service` 供手动使用。
- 实测（`supervisor-test.js`）：同一 Node 进程内 relay 控制面 9090 与控制台 8089 同时监听 ✓、
  relay `/health` 200 ✓、控制台登录 200 ✓、控制台↔relay 联通 200 ✓、relay 日志转发同进程 ✓、
  控制台退出后 relay 子进程被清理（端口关闭）✓；`install.sh` 过 `bash -n` ✓。
- 文档：`deploy/relay-server/README.md` 与 `console/README.md` 补「一个进程拉起全部服务」说明。

### 2026-12-27 · 全面改名轮：所有程序名 → BOOMRouter（已完成，提交 `d2afa49`，Up/ 已同步）

- 用户要求「将当前的所有程序名称修改为 BOOMRouter」。范围（**用户可见的程序名 / 文件名 / 品牌**）：
  | 原 | 新 |
  | --- | --- |
  | `br-daemon(.exe)` | `BOOMRouter-daemon(.exe)` |
  | `br-cli(.exe)` | `BOOMRouter-cli(.exe)` |
  | `br-desktop(.exe)` | `BOOMRouter-desktop(.exe)` |
  | `br-relay(.exe)` | `BOOMRouter-relay(.exe)` |
  | `BoomingRouter.exe`（WPF） | `BOOMRouter.exe` |
  | `BoomingRouter.apk` | `BOOMRouter.apk` |
  | `BoomingRouter-Windows.zip` | `BOOMRouter-Windows.zip` |
  | `br.conf` / `br.db` | `BOOMRouter.conf` / `BOOMRouter.db` |
  | `br-relay.conf(.sample)` | `BOOMRouter-relay.conf(.sample)` |
  | `br-relay.service` / `br-console.service` | `BOOMRouter-relay.service` / `BOOMRouter-console.service` |
  | `/opt/br-relay` / `/opt/br-console` / `/var/lib/br-relay` | `/opt/BOOMRouter-relay` / `/opt/BOOMRouter-console` / `/var/lib/BOOMRouter-relay` |
  | 品牌文案 "BoomingRouter" | "BOOMRouter"（控制台页面标题/邮件/通知、WPF 窗口、Android app_name、文档） |
- **刻意不改**：内部 crate 名（`br-core` / `br_daemon` / `br_relay` / `br_android`）、cargo 包名（`br-daemon` 等，
  改名会牵连 `path = "../br-*"` 依赖键与 300+ 处 `use br_core::`）、Java 包 `com.boomingrouter.*`、
  JNI 库 `libbr_android.so`、仓库目录名 `E:\ToolDevelop\BoomingRouter`（用户实际路径）。
  → 实现方式：只改 `[[bin]] name`（Cargo 允许大写 bin 名），lib 目标名保持 `br_*`。
- **改名后的兼容（关键）**：`br.conf` 改名会让老用户「节点全没了」（节点写在配置里）→
  新增 `br_core::config::Config::migrate_legacy_files()`，在**守护进程启动**、**桌面端定位配置**、
  **WPF EnsureConfig**、**Android ensureExists** 四处自动把 `br.conf`/`br.db` 改名到新名（目标已存在则不动）。
- 改名副作用修正：
  - 脚本/文档里的**仓库绝对路径**被一并改名 → 还原（`/mnt/e/ToolDevelop/BoomingRouter`）；
  - `crates/br-*` 目录路径引用（`gen_desktop_icon.py` 等）被误改 → 还原；
  - `br-console` 目录 / systemd 单元名未纳入映射 → 统一 `BOOMRouter-console`；
  - cargo `[package] name` 被误改（会让依赖键对不上）→ 还原为 `br-*`，只留 `[[bin]]` 新名。
- 坑：改名脚本**非幂等**（二次运行会重复应用）；往测试模块插入新测试时锚点要连 `#[test]` 一起取，
  否则属性错位（`duplicate_macro_attributes` + 原测试变 dead_code）。

### 2026-12-27 · 端口 .env 轮 + 评估绕过代理（已完成，提交 `06b8a18`，Up/ 已同步）

- `Up/` 更新时间：**2026/12/27 16:33:20，52 文件 / 141.6 MB**（新增 `Windows\br.env.sample`）。
- **① 端口统一走 `.env`**（用户诉求：br-relay 端口放 .env → 交给前端 → 按端口拉起）：
  - 新增 `crates/br-core/src/dotenv.rs`（极简 .env 解析 + `EnvOverrides`，6 个单测）：
    `KEY=VALUE`、`#` 注释、`export` 前缀、引号、键名大写归一；`env_path(config_path)` = 与配置文件同目录的 `.env`。
  - **br-relay**：`Config::load_with_env` 读同目录 `.env`，支持
    `BR_RELAY_LISTEN(_PORT)` / `BR_RELAY_TUNNEL(_PORT)` / `BR_RELAY_AGENT_TOKEN` / `BR_RELAY_API_TOKEN` /
    `BR_RELAY_TICKET_KEY` / `BR_RELAY_DB`。**数据面地址本就随注册 / 心跳 / 票据响应下发，前端自动跟随**，
    客户端不需要知道端口；服务器上只有控制台的 `relay_url` 要对齐（install.sh 自动按 .env 生成）。
  - **br-daemon**：`.env` 覆盖 `api` / `listen` / `api_token`；保存 br.conf 前用 `restore()` 还原原值
    （端口不固化进配置文件）；设置页改 api/listen 时若由 .env 管理则报错提示去改 .env。
  - **桌面端（egui + WPF）**：读同一份 `.env`（`BR_API` / `BR_API_PORT` / `BR_API_TOKEN`）连接守护进程；
    首次运行自动写 `.env` 模板（`br.env.sample` → `%APPDATA%\BoomingRouter\.env`）。
  - **install.sh**：读部署包 `.env` → 生成 `br-relay.conf` 的 listen/tunnel/密钥 与 `console/config.json` 的
    `relay_url`（WSL 实测：.env 里 19099/19443/三个密钥全部正确落地，relay_url 与控制面一致）。
  - 文档：README 新增「端口配置（.env）」章节。
- **② 评估 / 面板请求必须绕过已设置的代理**（用户提示）：
  - 排查结论：探测本身走 `outbound::connect(node, ...)`（经候选节点出站，不碰系统代理 ✓），
    **真正的坑在 PAC 脚本**：规则模式 PAC（`pac.rs`）缺本地地址直连规则 → 浏览器访问本机控制接口
    `127.0.0.1:19091` 被导进代理 → 代理再按规则把它送到远端节点 → 节点访问不到本机 → 面板与
    「地区评估」拿不到正确结果。geo 模式本来就有 `isPrivateIp` ✓，全局模式有 ProxyOverride ✓。
  - 修复：`pac.rs` 生成脚本时先输出本地直连（`isPlainHostName`/localhost/::1 + 127/8 + 10/8 + 172.16/12 +
    192.168/16），排在用户规则之前；`br-core::router` 对**回环目标一律直连**（把本机回环送远端节点必然失败）。
- 坑记档：
  - 迁移脚本**非幂等**：同一脚本二次运行会把已应用片段再应用一次（`pub mod dotenv;` ×2、`pub pub fn`）。
    每个脚本只跑一次，或先确认文件状态再跑。
  - 往测试模块**插入新测试**时若锚点只取 `fn xxx()`（不含其 `#[test]`），原属性会落到新函数上 →
    报 `duplicate_macro_attributes` 且原测试变 dead_code；锚点要连 `#[test]` 一起取。
- 门禁：clippy 0 error、全量测试通过（新增 dotenv 6 + pac 本地直连 + router 回环用例）、WPF 一致性门禁通过、
  三套哈希核验 22/31/8 全绿。

### 2026-12-27 · 托盘唤出 + 系统代理收尾轮（已完成，提交 `39be9b4`，Up/ 已同步）

- `Up/` 更新时间：**2026/12/27 16:02:29，51 文件 / 141.5 MB**。
- **① 托盘唤不回窗口（真根因）**：egui 窗口被 `ViewportCommand::Visible(false)` 隐藏后，
  Windows **不再派发 WM_PAINT** → eframe 不再执行 `App::update()` → 托盘事件（Show）躺在 channel 里
  没人消费 → 窗口永远唤不回来（症状：菜单能弹出，但「显示主窗口」与双击都无效）。
  - 修复：托盘线程**绕开 egui 事件循环**用 Win32 直接唤出——
    `EnumWindows` + `GetWindowThreadProcessId`（**按当前 PID 过滤**，避免命中 WPF 客户端同名窗口）
    + 标题匹配 `BoomingRouter` → `ShowWindow(SW_RESTORE/SW_SHOW)` + `SetForegroundWindow`；
    随后仍发 `TrayEvent::Show`，让 UI 恢复后把 egui viewport 状态同步回来。
- **② 停止代理时取消 Internet 选项「代理」那一行**（用户诉求）：
  - 背景：桌面端默认「非国内(geo)」模式走 PAC（写 `AutoConfigURL` = Internet 选项里「自动配置脚本 /
    自动代理」那一行）；进程退出后该地址失效，WinINET **回落到 WPAD** → 对话框里变成「自动检测设置 /
    自动代理」被勾上，而不是「为 LAN 使用代理」被取消勾选。
  - 修复：
    1. `win/sysproxy.rs`：`enable` / `enable_pac` / `disable` 都显式写 `AutoDetect=0`（取消「自动检测设置」）；
       `disable` 把 `ProxyEnable=0`（取消「为 LAN 使用代理」勾选）+ 删 `AutoConfigURL`；
    2. 守护进程**优雅退出时清理系统代理**（`cleanup_on_exit`）：只清理**指向本实例**的设置
       （`server == listen` 或 `pac_url` 指向本实例 `/pac`），避免误伤用户手动配置的代理；
    3. egui 客户端停机顺序改为：`POST /system-proxy/disable`（确定性）→ `POST /shutdown` → **等 800ms**
       → 才强杀（原来只等 250ms，守护进程来不及写注册表）；WPF 客户端本就有优雅退出（等 3s）✓ 直接受益。
- 坑：`BOOL` 在 `windows::core`（不是 `Win32::Foundation`）；`GetWindowTextW` 在 windows 0.61 是
  `&mut [u16]` 切片签名。
- 门禁：clippy 0 error、全量测试通过、WPF 一致性门禁通过、三套哈希核验 22/31/8 全绿。

### 2026-12-27 · 托盘交互轮：右键菜单 + 双击唤出（已完成，提交 `f29fc16`，Up/ 已同步）

- `Up/` 更新时间：**2026/12/27 15:43:54，51 文件 / 141.5 MB**。
- 现象：点 X 能最小化到托盘，但**托盘图标右键弹不出菜单**、**双击不唤出 egui**
  （用户当时在跑 `Up\Windows\br-desktop.exe`，即 egui + Win32 托盘那版）。
- 根因（4 处，均在 `crates/br-desktop/src/tray.rs`）：
  1. 窗口类未注册 `CS_DBLCLKS` → 系统**永不**发 `WM_LBUTTONDBLCLK`（双击只会是两次单击）；
  2. 右键只处理 `WM_RBUTTONUP`，而新版 Windows 任务栏常只发 `WM_CONTEXTMENU`；
  3. `TrackPopupMenu` 未用 `TPM_RETURNCMD`（隐藏窗口未获前台时 WM_COMMAND 会丢，菜单项点了没反应），
     也没加 `TPM_RIGHTBUTTON`；
  4. 菜单关闭后未补发 `WM_NULL` → 「菜单残留 / 下次弹不出来」的经典问题。
- 修复：
  - 窗口类加 `style: CS_DBLCLKS`；右键同时处理 `WM_RBUTTONUP | WM_CONTEXTMENU`；
    `TrackPopupMenu` 改用 `TPM_BOTTOMALIGN|TPM_LEFTALIGN|TPM_RIGHTBUTTON|TPM_RETURNCMD` 并直接派发返回值，
    关闭后 `PostMessageW(WM_NULL)`；菜单命令抽成 `handle_menu_command`（WM_COMMAND 仅作兜底）。
  - **窗口类名改为 `BoomingRouterDesktopTray`**：br-daemon 的托盘类名同为 `BoomingRouterTray`
    （`crates/br-daemon/src/win/tray.rs:239`），跨进程 `FindWindowW` 会命中守护进程窗口 →
    气泡提示打到错误图标。tooltip 也改成「BoomingRouter 桌面端」以便与守护进程托盘区分。
  - `TrayEvent::Show` 追加 `ViewportCommand::Minimized(false)`（窗口若处于最小化也一并还原）。
- 排查要点：`%APPDATA%\BoomingRouter\br.conf` 里没有 `tray on` → **br-daemon 不会建托盘图标**，
  托盘里那个图标就是桌面端的（此前怀疑「两个同名图标」不成立）。
- 坑：Windows 托盘图标在进程被**强杀**后会留下「幽灵图标」（点不动、无菜单、无反应）——本轮之前
  强杀过几次 br-desktop 造成；排查同类现象时先把鼠标悬停在图标上让系统清理，或重启 explorer.exe。
- 门禁：clippy 0 error、全量测试通过、WPF 一致性门禁通过、三套哈希核验 22/31/8 全绿。

### 2026-12-27 · 桌面端关闭行为轮：X = 稳定最小化到托盘（已完成，提交 `f780fe1`，Up/ 已同步）

- `Up/` 更新时间：**2026/12/27 15:33:45，51 文件 / 141.5 MB**。
- 背景：用户反馈「点击 X 应缩小到状态栏」。核查发现两个客户端**早已实现**关闭拦截，但失败分支有坑：
  1. **br-desktop（egui）**：`intercept_close()` 无条件 `CancelClose + Visible(false)`；若托盘线程启动失败
     （`add_tray_icon` 报错即 return），窗口会消失且**没有托盘图标可恢复** → 只能任务管理器杀进程；
     且没有气泡提示，托盘图标被系统折叠在溢出区时用户会以为「直接退出了」。
  2. **WPF**：托盘初始化只 catch `InvalidOperationException / Win32Exception`（其他异常会直接崩启动），
     失败后 `_tray = null` → `OnWindowClosing` **直接退出**，且失败原因只写 `Debug.WriteLine`（用户看不到）。
- 修复：
  - **br-desktop**：`tray.rs` 新增 `TRAY_READY: AtomicBool`（`add_tray_icon` 成功后置 true、消息循环退出置 false）
    与 `is_ready()` / `show_balloon()`（`FindWindowW` 定位托盘窗口 + `Shell_NotifyIconW(NIM_MODIFY, NIF_INFO)`；
    `set_tip` 泛化为 `set_wide`）；`app.rs` 的 `intercept_close` 改为：**托盘就绪 → 隐藏 + 首次弹气泡**；
    **托盘不可用 → 最小化到任务栏 + 界面提示（绝不隐藏成隐形进程）**。
  - **WPF**：`InitializeTray` 改为 catch 全部异常并记录 `_trayError`；`OnWindowClosing` 关闭时**重试一次**初始化，
    仍不可用则**最小化到任务栏 + 一次性 MessageBox 说明**（不再直接退出）；新增窗口内「退出 BoomingRouter」
    按钮（`OnExitClick` → `ExitAsync`），保证托盘不可用时也能正常退出。
  - **打包加固**：`package.ps1` 在清空 `Up/` **之前**检测是否有进程从 `Up\` 运行（曾因用户正在运行
    `Up\Windows\br-daemon.exe` 导致清空到一半失败、留下残缺 `Up/`），占用则报可读错误并中止，不再清一半才炸。
- 踩坑：`FindWindowW` 在 windows 0.61 返回 `Result<HWND>`（不是裸 HWND）；WPF 的 `MessageBox` 在
  `UseWindowsForms=true` + 隐式 using 下与 `System.Windows.Forms.MessageBox` 歧义，必须写全
  `System.Windows.MessageBox`。
- 门禁：clippy 0 error（br-desktop 定向 + 全 workspace）、全量测试通过、`dotnet publish` 成功、
  WPF zip 一致性门禁通过；三套哈希核验 22 / 31 / 8 全绿。

### 2026-12-27 · 部署就绪轮：npm 流程 + 一键安装（已完成，提交 `991f5df`，Up/ 已同步）

- `Up/` 更新时间：**2026/12/27 15:03:12，51 文件 / 141.5 MB**（新增 `RelayServer\install.sh`、
  `console\scripts\{start,preflight}.js`）。
- 起因：用户要在**宝塔面板 + Ubuntu** 上部署，且要「傻瓜模式」。

**1. console 变成标准 npm 项目（不动业务逻辑）**
- `console/scripts/start.js`：启动包装器。Node ≥ 23.4 免 flag 直接 `require('../server.js')`；
  22.5 ~ 23.3 自动带 `--experimental-sqlite` 重启子进程（`BR_CONSOLE_SQLITE_RESPAWN=1` 防循环）；
  < 22.5 给可读报错。`--config` 等参数原样透传（server.js 用 `process.argv.slice(2)` 解析）。
- `console/scripts/preflight.js`：`npm run build` = 部署预检（Node 版本 / node:sqlite /
  config.json 占位值 / 数据目录可写）；`postinstall` 用 `--soft` 只告警不失败。
- `package.json`：`engines.node >= 22.5`、`start = node scripts/start.js`、新增 `build` / `postinstall`。
- `server.js`：端口优先级加入 `PORT`（宝塔 Node 项目常用）：
  `BR_CONSOLE_PORT > PORT > config.json > package.json > 8089`。
- 验证：`start-wrapper-test.js`（真实启动 + `--config` 透传 + 登录 200）、
  `respawn-test.js`（打桩模拟缺 sqlite → 带 flag 重启 → 子进程成功加载）全过；
  smoke-b 25/25、smoke-d 17/17 无回归。

**2. 一键部署 `deploy/relay-server/install.sh`**（`sudo bash install.sh`）
- 自动：识别架构选 br-relay、找 Node（系统 / 宝塔 `/www/server/nodejs/*` / NodeSource 装 24）、
  生成随机 `agent_token` / `api_token` / `ticket_key` / 管理员密码、写 `br-relay.conf` +
  `console/config.json`（令牌互相一致）、`chmod 600`、跑预检、装并启动两个 systemd 单元、
  curl 自检、打印交付信息 + 宝塔剩余 3 步。
- 已有配置默认**沿用**（`--force` 才重生成令牌并备份 `*.bak-<时间戳>`）；带 CRLF 自愈
  （`tr -d '\r'` 后重跑）。
- 参数：`--dir` / `--admin-password` / `--node` / `--no-install-node` / `--no-systemd` / `--force`。
- 演练：WSL（`wsl -u root`，Node v24.15.0）`--no-systemd --dir /tmp/br-install-test` 全链路通过
  （令牌一致、权限 0755/0600、预检通过）。**WSL 默认用户无 sudo，演练必须 `-u root`**。

**3. 打包脚本加固**
- `.gitattributes`：`*.sh / *.service / *.conf / *.sample` 锁 `eol=lf`（`core.autocrlf=true` 会在
  下次 checkout 把它们变 CRLF → bash / systemd / nginx 解析异常）。
- `package.ps1`：拷 `install.sh` 进 `Up\RelayServer`；拷完对 `RelayServer` / `Linux` 下的
  `*.sh / *.service / *.conf / *.sample` 做 CRLF→LF 归一化兜底；
  **console 拷贝后删除 `config.json` / `data/` / `node_modules/`**
  （此前 `data/` 会被打进部署包，可能泄露本地运行库）。
- 核验：`Up install.sh CRLF=0`、`Up\RelayServer\console\data` 不存在、三套哈希脚本 22/31/8 全绿。

**4. 部署事实（易踩，务必记住）**
- console 是**设备接入网关**：nginx 把 `/agents/*`、`/relay/*` 反代到 console 8089（**不是 9090**），
  console 校验设备 Token / 订阅后转发 br-relay → **console 挂了设备注册不了**；`api_token` 两边必须一致。
- `force_https=true` 依赖反代转发 `X-Forwarded-Proto`（`server.js:261`），缺失则 GET 308 循环、
  POST（登录 / 设备注册）返回 `400 HTTPS required`；install.sh 默认写 `false`，配好 SSL 后再改 true。
- 数据面 9443 必须公网放行（宝塔防火墙 **+** 云安全组），不经 nginx。
- `console_password` 已废弃（仅在 `admin_password` 为空时作初始密码回退）；
  `clientIp` 取 `X-Forwarded-For` 首段（反代需转发，否则会话/审计 IP 全是 127.0.0.1）。

### 2026-12-27 · 补漏轮：四端产物新鲜度 + 打包脚本缺口（已完成，提交 `cbfb77c` + `2e887e7`，Up/ 已同步）

- `Up/` 更新时间：**2026/12/27 13:20:55，48 文件 / 141.5 MB**（新增 `Windows\BoomingRouter-Windows.zip`）。
- 起因：用户追问「服务器端 / Windows / 路由器 / Android 是否都同步到 Up」→ 逐目录 SHA-256 复核，
  查出**三类陈旧 / 漂移**并全部修复：
1. **Linux 路由器与 Android APK 早于 A 轮提交**（12-26 构建，不含设备端感知闭环）→ 重建三架构 musl
   （WSL）+ 三 ABI so + APK（23.67 MB）。期间暴露并修复 `tun/network.rs` 两处 E0502
   （Linux-only，Windows 门禁编译不到）→ 提交 `cbfb77c`。
2. **WPF 桌面整包双陈旧且从未入包**：`dist\wpf` 停在 12-26（`wpf/` 源码 12-27 09:33 改过），
   而 `package.ps1` 根本没有 WPF 逻辑（README 却声称会打包）→ 给 `package.ps1` 加
   「检测 dotnet 即自动重建 + zip 内嵌守护进程 / CLI / 样例 SHA-256 一致性门禁」，不一致直接 throw。
3. **样例配置双来源漂移**：`Up\Windows\br.conf.sample` 是脚本 here-string 生成的精简版（419 B），
   仓库根维护版 465 B（含 `# ipv6 on` / `# dns` 说明）→ 改为优先拷贝仓库根（单一来源）。
- 顺带修复 **anytls 填充测试 flaky**（解析期随机尺寸 + 断言过强，约 3% 失败率）→ 原用例只留
  数据完整性断言，新增确定性用例 `waste_frames_are_inserted_for_fixed_scheme`（提交 `2e887e7`）。
- 核验脚本沉淀：`verify-up-sync.js`（15 项）、`verify-up-router-android.js`（31 项）、
  `verify-wpf-zip.js`（8 项 + zip 内嵌一致性）——当前**全部哈希一致**。
- 门禁：clippy 0 error、全 workspace 测试 0 失败（含新增用例）、release + WPF 自动重建成功。

### 2026-12-27 · B/C/D 轮：通知增强 + 备份增强 + 管理员补强（已完成，提交 `ac2e527`，Up/ 已同步）

- `Up/` 更新时间：**2026/12/27 11:45:15，47 文件 / 132.6 MB**（含 A 轮后重建的
  Linux 三架构 musl、Android 三 ABI APK、`tun/network.rs` 借用修复 `cbfb77c`；
  体积较 124.6 MB 增长主要来自新 APK 与新 Linux 二进制）。
- 全部改动仅 console/（Rust 无 schema 变更；新列均走 `ensureColumns` 幂等迁移）：

**B · 通知增强**
1. 分页：`GET /api/my/notifications?limit=30&before_id=<游标>`，多取 1 条算 `has_more`；
   routeApi 签名加 `query`（URLSearchParams）参数。前端「加载更早的通知」+ `notifPaged`
   标记（翻过页后轮询只刷角标不重绘，避免打断浏览）。
2. 邮件外发：新增 `console/mailer.js`（零依赖 SMTP：465 直连 TLS / 其余 STARTTLS /
   `allow_plain` 明文 opt-in、LOGIN 认证、base64 正文、串行队列、单封 15s 超时）。
   `notify.js` 加 `configureMailer` + `{ email: true }` opt-in（审批/资金/工单/管理员待办
   共 14 处调用点），fire-and-forget 失败仅 warn。用户绑定邮箱：`POST /api/my/email`
   （需密码确认；空 = 解绑；正则与 mailer 一致）；users 加 `email` 列，auth.js SELECT/返回
   补 email（**坑：requireUser 的 user 是手工映射对象，加列必须同步改 auth.js SELECT 列表**）。
3. 前端：账号安全区「通知邮箱」卡（登录/refreshUser 回填）+ 单条「标为已读」（乐观更新）。
- 冒烟 `smoke-b.js`：mock SMTP（AUTH LOGIN 全流程）+ 25 断言全过（含广播不发邮件、
  队列排空等待逻辑）。**关键坑：mailer 最初漏了 DATA 结束符 `.` —— 已修复
  （`command(message + '\r\n.')`）；此 bug 曾导致 C3 假阳性（正文已记录但 deliver 超时）与
  串行队列卡死，靠 mailer-repro.js 最小复现定位。**

**C · 备份增强**（`console/backup.js` 全量重写）
1. `--verify [--snapshot <path>]` 恢复演练：复制快照到临时目录（等价真实恢复）→
  `PRAGMA integrity_check` → 必需表存在 + 活跃管理员账号断言 → 全表行数摘要 → 清理临时目录。
  损坏快照正确报错退出非零（已验证）。
2. `--remote <rclone target>` 或 `config.backup.remote`：db + config 副本 rclone copyto 上传；
  rclone 未安装/上传失败均退出非零且本地快照保留（已验证）；config.sample.json 加示例段。

**D · 管理员补强**
1. 会话管理：`GET /api/admin/sessions`（全部会话 join users，含 current 标记）+
  `POST /api/admin/sessions/revoke {token}`（禁下线当前会话 400；不存在 404；
  审计 `admin_revoke_session`）。前端新 tab「用户登录会话」（`adminRevokeSession`，
  与用户侧 `revokeSession` 命名区分）。
2. 广播触达：notifications 加 `broadcast_id` 列；`notifyBroadcast` 生成 `bc_<ts>_<rand>`
  写入每行；`GET /api/admin/broadcasts` 聚合（GROUP BY，read_count 统计）+
  `?broadcast_id=` 明细（join users）。前端新 tab「广播触达」+ 用户级明细下钻。
- 冒烟 `smoke-d.js`：17 断言全过（含 401/400/404 负向、审计、重新登录恢复）。

- 门禁：clippy 0 error、全 workspace 467 测试 0 失败、console README 补 SMTP/backup/触达文档。
- 坑：notifyAdmins 等 4 处中文模板串 edit 工具匹配失败 → node 迁移脚本 `fix-notifyadmins.js`
  解决（全角字符/编码疑似根因）；PowerShell 内联正则/转义复杂操作一律写 .js 文件执行。

### 2026-12-27 · A 轮：设备端感知闭环（已完成，提交 `7c02176`，Up/ 已同步）

- `Up/` 更新时间：**2026/12/27 10:12:35，46 文件 / 124.6 MB**。
- 问题：设备端 `ensure_success` 把 `{"error":"..."}` 原始 JSON 串当错误文案透传，
  用户看到 `unauthorized (401): {"error":...}`，不知道令牌过期/吊销/待审批的真正原因。
- 改动（全链路透传）：
  1. `br-core/pool/api.rs`：新增 `error_message_from`（解析 JSON `error` 字段提取干净文案，
     缺字段/非 JSON/空体三级 fallback）+ `kind()`（稳定类别 unauthorized/forbidden/...）+
     `message()`（人类可读正文；Display 保留结构化前缀供日志）。
  2. `br-core/pool/agent.rs`：`last_error_kind` 字段（失败记录、成功/换凭据清空）；
     `last_error` 改存 `message()` 干净正文；`AgentState::Fatal.reason` 同步变干净。
     日志不受影响（`describe_event` 用事件里完整 error 的 Display）。
  3. `br-daemon`：`PoolSnapshot.last_error_kind`（agent 无错误时回退 supervisor_error 且 kind 置空）；
     `/api/pool` 文本+JSON 输出；本地 UI `ui.js` fatal 状态按 kind 细化文案。
  4. `br-desktop`：解析 `last_error_kind`；`state_label` fatal 按 kind 细化；
     新增 `action_hint()`（unauthorized→去平台复制最新令牌；forbidden→查站内通知确认
     待审批/过期/吊销）；`app.rs` fatal 时用 warn 色渲染 hint。
  5. `docs/pool-api.md`：错误契约修正为实际行为（`{"error":"<人类可读说明>"}` 单字段）。
- 测试：pool_client 新增 2 个集成测试（JSON error 提取 + 三级 fallback）；既有测试改为断言
  干净文案 + kind；console 真实环境契约验证通过（contract-check.js：无效 401 / 待审批 403
  均为单字段中文 error）。门禁：clippy 0 error、全 workspace 470 测试 0 失败。
- 提交：历史轮次两笔（`eecded9` 内核与多端 66 文件、`9530f0f` console 四件套 24 文件）+ 本轮一笔。
- 坑：PowerShell `Add-Content -Encoding utf8` 追加后 edit 工具匹配失败（写 .js 迁移脚本解决）。

### 2026-12-27 · 租户管理补齐（已完成，Up/ 已同步）

- `Up/` 更新时间：**2026/12/27 9:16:12，46 文件 / 124.6 MB**（较上轮 +2：notify.js、backup.js）。
- 四件套全部落地（仅动 console/ 与文档，无 Rust 改动）：
  1. **Token 过期/轮换**：`agent_tokens` 新列 `expires_at/valid_days/rotated_at`（旧库 `ensureColumns`
     幂等迁移）；有效期激活时起算（pending 不计时）；`resolveDeviceToken` 实判 `expires_at` 拒绝
     （巡检 5 分钟只做状态标记+通知+kick，无真空期漏洞）；`POST /api/my/tokens/rotate` 用户自助
     轮换（旧值立即作废+kick）；`POST /api/admin/tokens/expiry` 管理员延期（过期实判 → 恢复激活）。
  2. **站内通知**：新表 `notifications` + `console/notify.js`（notifyUser/notifyAdmins/notifyBroadcast，
     广播扇出为每用户一行）；触发点：Token 审批/拒绝/吊销/过期/延期、充值到账/驳回、提现打款/驳回、
     月结+超量汇总（按用户聚合一条）、工单回复、余额调整；用户提交充值/提现/工单 → 提醒管理员；
     注册 → 提醒管理员。前端铃铛 30s 轮询 + 面板 + 全部已读；管理员「平台设置 → 站内通知广播」。
  3. **会话管理**：`sessions` 新列 `last_seen_at/user_agent`；`GET /api/my/sessions`（rowid 做 id，
     不回传 token）、`POST /api/my/sessions/revoke`（单条 / all_others）；改密码自动下线其他会话；
     管理员停用用户立即清会话；last_seen ≥60s 节流写库。补上了缺失的改密码 UI（账号与安全双卡）。
  4. **备份脚本**：`console/backup.js`（`VACUUM INTO` 在线快照 + config.json 留档 + `--keep` 保留策略，
     快照与 config 各自保留 N 份）；`npm run backup`；文档含 crontab/schtasks 示例。
- 测试：`D:\Temp\opencode\BOOMRouter-console-smoke\` 下 smoke.js（40 断言全过：登录/邀请注册/申请/审批/
  轮换/网关鉴权 401 vs 502/会话增删/通知读写/广播/改密码/过期拒绝+延期恢复）、migrate-test.js
  （旧库迁移）、ui-smoke.py（Playwright 全流程 + 截图，铃铛/有效期列/会话卡均验证）。
- 坑：PowerShell `node -e` 内联双引号转义会破坏命令（写 .js 文件再跑）；`with_server.py` 可托管
  console 冒烟；登录前 `/api/me` 的 401 console.error 是预期行为。

### 2026-12-26 · IPv6 + DNS 内核（已完成，Up/ 已同步）

- `Up/` 更新时间：**2026/12/26 23:10:23，44 文件 / 124.5 MB**。
- 新模块 `crates/br-core/src/dns.rs`：DNS 报文编解码（压缩指针、CNAME 跳过、RCODE 校验）、
  `DnsResolver`（A+AAAA 并行、120s TTL 缓存、上限 2048 条）、7 个单测。
  注意：本轮修了 `build_response` ANCOUNT 高字节重复写入的 bug（round-trip 测试捕获）。
- TUN 全链路双栈：`TcpFlow` `[u8;16]`+族标志、`TcpKey`/`UdpKey` 纯 `SocketAddr`、
  Linux netlink（AF_UNSPEC dump、v6 地址/规则/`::/0`、bypass /128）、
  Windows iphlpapi（ULA `fd00:4242:4242::1/64`、`::/0`、v6 bypass、分族度量值）、
  Android `BoomingVpnService.kt`（读 `ipv6 on` 配置，与内核 `IPV6_ADDRESS` 常量一致）。
- DNS 劫持：53 端口不再强制直连 → `UdpUpstream::Dns`（按 qtype 过滤应答；非查询/解析失败/记录
  类型不匹配时经 `fallback` 直连转发）。resolver 是 `TunService` 共享实例，
  `dns` 配置热更新时重建（`shared_dns_resolver()`，`spawn_udp_flow` 已改 `&mut self`）。
- WireGuard：IPv6 目标出站（`WgTunnel.local_v6`）、隧道内 DNS 改用 `br_core::dns`（A→AAAA 回退）、
  `build_tcp_packet(is_ipv6, source, remote, segment)` 分族封装。
- 配置：`dns <ip>`（HOT，多条去重校验）、`ipv6 on|off`（RESTART）；顺手修复 `settings.rs`
  RESTART match 缺 `tun` 臂的 `unreachable!` panic。
- be6500 脚本：`ensure.sh` 加 IPv6 转发 + ip6tables FORWARD 放行；`br` stop 时清理 ip6tables 规则。
- 已知边界：TCP 不处理 IPv6 扩展头链（带 Fragment/Routing 头丢弃）；上游无 v6 自动降级仅 IPv4。

### 更早轮次（概要）

- 数据面 9443 TLS：tokio-rustls 0.26 + rcgen 0.13，服务端自签 ECDSA P-256 持久化
  relay.db `tls_identity`，SHA-256 指纹经注册/心跳、`/relay/tickets`、`/admin/agents` 三处下发；
  9443 双模式（首字节 `0x16` 嗅探）；两端指纹 pin。
- 策略下发轮：策略 per-agent；日配额 UTC 日清零（console 月结是自然月，两者口径不同）。
- 双边市场计费轮、计费闭环轮、P0 安全轮（更早，细节看 git log / 会话 checkpoint）。

## 测试与编译经验

- daemon 测试：心跳需前进时间才触发；br-relay 测试：`Registry::new` db 参数是 `&Path`。
- clippy `-D warnings` 常拦：unused import、`large_enum_variant`、`clone_on_copy`（UdpKey 是 Copy）、
  `too_many_arguments`（netlink 函数已加 allow）、deprecated（`ring::default_provider` 用
  `#[allow(deprecated)]` + 注释）。
- rustls 0.26 API 教训：`WebPkiSupportedAlgorithms` 是 Copy；
  `Error::Other(OtherError(Arc::new(io::Error)))`；`TlsStream<IO>` 自动 Unpin。
- dns.rs 教训：`resolve` 的错误要带域名上下文（测试断言 error.to_string() 含域名）；
  DNS 报文头 12 字节必须逐字段构造，不要把计数字段的半个 u16 留在字面量里。
- Windows 联合体字段写入不需要 unsafe 块（`sin6_addr.u.Byte = ...` 直接赋值即可）。
- **用 Node 脚本改 Rust 源码的坑**：模板字符串里写 `\r\n` 会被 JS 解释成真实换行，
  把 Rust 注释劈成两行 → 语法错误（`unknown start of token`）；反斜杠要写成 `\\r\\n`。
  另外替换片段时若用 `slice(0, first) + new + slice(first + anchor.length)`，
  **必须确认 anchor 是否要保留**——曾把测试函数的 `#[test] fn xxx() {` 头连同后面的 `}` 拆散。
  稳妥做法：用 `edit` 工具做精确替换，或在替换文本里把 anchor 原样带上。
- **JS 里的箭头函数体尾部逗号是语法错误**：
  `res.on('end', () => resolve({...})),` 单行写法里那个逗号落在**函数体**里 →
  「Expression expected」。要写成两行：
  `res.on('end', () =>\n  resolve({...}),\n);`（逗号变成实参列表的尾逗号才合法）。
- **Node 的 `tls.connect` 不能把 IP 当 servername**（`ERR_INVALID_ARG_VALUE`）：探测 IP 的证书时
  传 `{ host, port, rejectUnauthorized: false }` 且**不设** `servername`。
- **跑 PAC 脚本**验证用 `new Function(...keys, script + 'return FindProxyForURL;')(...)` 注入
  `dnsResolve/isInNet/shExpMatch/myIpAddress` 等 WinINET 桩，可直接断言「某 URL 该走 PROXY 还是 DIRECT」。

## 工作区状态

- 大量用户未提交改动，**不可覆盖用户工作**；历轮改动也未提交（与用户改动混在同一工作区）。
- git status 约 90 个变更/未跟踪文件（2026-12-27）。
