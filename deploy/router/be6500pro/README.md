# BOOMRouter 路由器版 · 小米 BE6500 Pro 部署说明

适用于 **小米 BE6500 Pro（aarch64 + musl libc，原厂 MiWiFi 固件，`/data/other` 约 125.3MB 闪存空间）**。

本版本借鉴 **ShellCrash** 对“小米路由器小闪存 + 重启重置”的处理思路：持久化层与内存运行层分离、
统一 `start.sh` 启停入口、`/data/auto_ssh` 持久化自启、cron 看门狗、防火墙规则动态清理、日志防爆。

| 项目 | 说明 |
| --- | --- |
| 架构 | aarch64，静态链接 musl（`aarch64-unknown-linux-musl`，无 libc 依赖） |
| 持久层 | `/data/other/boomingrouter`：二进制、配置、域名表、脚本（低频写入，重启保留） |
| 运行层 | `/tmp/boomingrouter`：PID、日志、临时文件（tmpfs，重启清空，不磨损闪存） |
| 自启 | `/data/auto_ssh/auto_ssh.sh` 延时 10s 拉起（等待加密卷与网络就绪） |
| 守护 | `/etc/crontabs/root` 每 5 分钟调用 `start.sh start`（脚本幂等） |
| 网络配置 | 由 `BOOMRouter-daemon` 内部 rtnetlink 完成，不依赖 `opkg` / `iproute2` |

## 1. 解锁 SSH（一次性）

BE6500 Pro 原厂固件默认关闭 SSH，需借助 Web 管理页接口注入命令拉起 dropbear，
并确保 `/data/other` 闪存空间已开启。操作步骤参考社区教程（不同固件版本略有差异）：

- <https://github.com/Soraray/BE6500-SSH-Tutorial>

要点：

1. 电脑与路由器处于同一 LAN，登录 Web 管理页拿到 `stok`；
2. 通过管理页 `set_global_enable` 等接口开启 SSH（部分固件需在“系统设置”里关闭自动升级）；
3. `ssh root@<路由器IP>` 登录，确认 `/data/other` 可写：

```sh
mkdir -p /data/other/boomingrouter && touch /data/other/boomingrouter/.w && rm /data/other/boomingrouter/.w
```

## 2. 上传并安装

### 一键发布（推荐）

在仓库目录执行（走系统自带的 OpenSSH `scp` / `ssh`，密码交互输入）：

```powershell
.\scripts\deploy-router.ps1
```

脚本会 `scp` 把 `Up\Linux\boomingrouter-be6500pro.tar.gz` 传到 `/tmp`，
`ssh` 解压并执行 `install.sh`（保留已有配置），最后打印运行状态与日志末尾。
BE6500（armv7 / 2222 端口）用 `.\scripts\deploy-router.ps1 -Model be6500`。

### 手动上传

把 `boomingrouter-be6500pro.tar.gz` 上传到路由器 `/tmp` 并解压（`/tmp` 是内存盘，不会占闪存）：

```sh
# 在电脑上（OpenSSH 9+ 默认走 SFTP，小米固件的 dropbear 没有 SFTP，必须加 -O 用传统协议）
scp -O Up/Linux/boomingrouter-be6500pro.tar.gz root@192.168.31.1:/tmp/

# 在路由器上（ssh 登录后）
cd /tmp
tar -xzf boomingrouter-be6500pro.tar.gz
cd boomingrouter-be6500pro
sh install.sh
```

> 小米路由器的 `/etc` 是 ramfs，**重启后会换一把新的 SSH 主机密钥**，`ssh` / `scp` 会报
> `REMOTE HOST IDENTIFICATION HAS CHANGED`。确认是自己的路由器后执行
> `ssh-keygen -R 192.168.31.1` 删掉旧指纹再重连。

安装脚本会：

1. 停止旧进程；
2. 复制 `BOOMRouter-daemon` / `BOOMRouter-cli` 到 `/data/other/boomingrouter`（原子替换）；
3. 安装 `start.sh` / `ensure.sh` / `uninstall.sh` / `br` / `br-china-domains.txt` / 示例配置；
4. 首次安装生成带随机 `api_token` 的 `BOOMRouter.conf`（默认绕过大陆模式）；
5. 向 `/data/auto_ssh/auto_ssh.sh` 追加带 `sleep 10` 的自启钩子；
6. 向 `/etc/crontabs/root` 写入每 5 分钟一次的看门狗；
7. 立即启动并打印 Web 面板地址、本地代理端口、日志路径。

## 3. 启停与状态

统一入口 `start.sh`：

```sh
sh /data/other/boomingrouter/start.sh start     # 幂等：已运行则补齐 TUN / 转发 / 防火墙并轮转日志
sh /data/other/boomingrouter/start.sh status    # 查看 PID、持久层/运行层/日志路径
sh /data/other/boomingrouter/start.sh restart   # 停止后重新启动
sh /data/other/boomingrouter/start.sh stop      # SIGTERM 优雅退出，超时 8s 强杀，并清理防火墙规则
```

交互菜单（ShellCrash 风格）：

```sh
sh /data/other/boomingrouter/br
```

支持：运行状态与流量、启停、节点列表与切换、全部测速、代理模式切换（全局 / 绕过大陆 / 白名单 / 仅直连）、
订阅管理、手动添加节点、查看日志、卸载。

Web 面板「设置 → 配置与维护 → **重启核心**」会调用 `start.sh restart`（接口 `POST /restart`），
修改 `tun` / `ipv6` 等需要重启才能生效的字段后可直接点它，重启完成后页面自动重连。

## DNS 接管（避免 LAN 设备 DNS 污染）

路由器部署下，局域网设备的 DNS 默认由系统 `dnsmasq` 转发到运营商 DNS（53 端口），
这条路径**不经过 TUN**。因此即使代理节点正常（`curl -x http://192.168.31.1:10808 -I https://www.google.com`
返回 200），设备仍可能拿到被污染的结果（例如 `www.google.com` 解析到 `2001::1` / `174.132.167.252`），
表现为打不开谷歌、YouTube。

`start.sh` 在 TUN 策略路由生效后自动接管：

- 仅在配置为 `tun on` 且 `ip rule show` 已出现表 2022 规则时写入（否则跳过，避免 LAN 查询丢包）；
- 在 `nat PREROUTING` 插入 `-i br-lan -p udp --dport 53 -j DNAT --to-destination 198.18.255.53:53`，
  汇地址位于保留段，按表 2022 默认路由进入 TUN，由内置 DNS 内核按分流规则解析
  （国内域名用国内 DNS 直连解析，境外域名经当前节点在境外解析，解析结果同时记入 IP→域名表供建连使用）；
- 每次 `start.sh start`（含 cron 看门狗）都会补齐，`stop` / 卸载 / 切到 `tun off` 会自动移除；
- 非 A/AAAA 查询（HTTPS/SVCB、MX、TXT 等）转发到国内直连上游；解析失败回 SERVFAIL；
- mDNS / SSDP 等组播发现不受影响；`dnsmasq` 里的本地主机名（`/etc/hosts`、DHCP 租约名）
  不再被 LAN 查询使用，需要时按下面命令删除该 DNAT 规则即可。
- **IPv6 DNS 也接管**（`ipv6 on` 时）：客户端会拿到路由器下发的 IPv6 DNS（链路本地地址）
  并优先用它解析，那条路径不经过 IPv4 的 DNAT —— 不接管的话代理域名照样拿到 AAAA，
  IPv6 流量走路由器原生 IPv6 出网、**绕开隧道**（实测 IPv6 出口是中国移动，IPv4 出口才是节点）。
  接管规则：`ip6tables -t nat -I PREROUTING 1 -i br-lan -p udp --dport 53 -j DNAT --to-destination [2001:db8::53]:53`
  （汇地址不能用 ULA `fd00::`：那是 `fc00::/7` LAN 直通规则 2020 查 main 的网段，会绕过 TUN）。
  固件缺 `ip6tables nat` 时 `start.sh` 会打印警告，此时需在路由器 Web 管理页关掉 IPv6 DNS 下发
  （或 `ipv6 off`）作为兜底。

验证（在电脑上）：

```powershell
nslookup www.google.com 192.168.31.1
```

应返回真实的 Google 地址（`142.250.x.x` / `172.217.x.x` 等），而不是 `2001::1` / `174.132.167.252`。

手动关闭 / 恢复：

```sh
iptables -t nat -D PREROUTING -i br-lan -p udp --dport 53 -j DNAT --to-destination 198.18.255.53:53
```

## 4. 目录结构

```
/data/other/boomingrouter/        持久层
  BOOMRouter-daemon               守护进程（aarch64 静态）
  BOOMRouter-cli                  命令行管理工具
  BOOMRouter.conf                 主配置
  BOOMRouter.conf.sample          示例配置
  br-china-domains.txt            内置中国域名表
  br-local-domains.txt            本地 & 智能家居直连域名表（所有模式始终直连）
  mode                            当前代理模式标记
  start.sh                        统一启停脚本（start/stop/restart/status）
  ensure.sh                       兼容旧入口，转调 start.sh start
  uninstall.sh                    卸载脚本
  br                              交互菜单

/tmp/boomingrouter/               运行层（tmpfs）
  daemon.pid                      守护进程 PID
  daemon.log                      运行日志（超过 1MB 轮转为 daemon.log.1）
  daemon.log.1                    上一份日志
  tmp/                            菜单临时文件
```

## 5. 防火墙与网络

- `start.sh` 在启动阶段先 **完整清理** 本程序写入的规则再按需写入，`stop` 阶段完整卸载；
- 仅在 `tun on` 且 `/dev/net/tun` 存在时，向 `FORWARD` 链插入
  `-i BOOMRouter -j ACCEPT` 与 `-o BOOMRouter -j ACCEPT`；
- 若配置 `ipv6 on` 且内核提供 `ip6tables`，额外放行 IPv6 的 TUN 转发；
- 不修改默认策略，不会影响管理连接；如出现异常，`sh /data/other/boomingrouter/start.sh stop` 即可回滚。

## 6. 持久化机制（参考 ShellCrash）

MiWiFi 重启后 `/tmp` 清空、`/etc` 可能被重置，因此采用与 ShellCrash 相同的“持久层 + 内存层 + 自愈”方案：

| 层级 | 位置 | 内容 | 重启后 |
| --- | --- | --- | --- |
| 持久层 | `/data/other/boomingrouter` | 二进制、`BOOMRouter.conf`、域名表、脚本 | 保留 |
| 运行层 | `/tmp/boomingrouter` | `daemon.pid`、`daemon.log`（>1MB 轮转 `.1`）、`tmp/` | 自动清空 |
| 自启钩子 | `/data/auto_ssh/auto_ssh.sh` | `(sleep 10 && /data/other/boomingrouter/start.sh start) &` | 持久保留 |
| 看门狗 | `/etc/crontabs/root` | `*/5 * * * * /bin/sh .../start.sh start` | 被清空时由 `start.sh` 自动补回 |

`start.sh start` 每次启动（含开机 auto_ssh 拉起与 cron 看门狗）都会幂等执行：

1. 补齐运行目录并轮转/截断超过 1MB 的日志（复制后原地截断，不影响运行中守护进程的 fd）；
2. 自愈 `/usr/bin/br`、`/usr/bin/br-start` 软链接（`/usr` 是 ramfs）；
3. 自愈 `/data/auto_ssh/auto_ssh.sh` 里的自启钩子（缺失则补回）；
4. 自愈 `/etc/crontabs/root` 看门狗行，并确保 `crond` 在运行；
5. 创建 `/dev/net/tun`（`mknod`）、打开 IPv4 / IPv6 转发；
6. 清理后按需写入 `FORWARD` 放行规则；
7. 守护进程不在运行时拉起，已在运行时只做上述补齐（PID 不变）。

停止/重启流程中，`stop` 先发 SIGTERM 让守护进程回滚策略路由与 TUN 地址，8 秒未退出再 `kill -9`，
并卸载全部防火墙放行规则；因此反复 `start` / 重启路由器不会残留规则或重复进程。

## 7. 全屋智能设备与本地设备会不会“跑偏”？

不会。分三层保证（从内核路由到分流规则）：

1. **内核策略路由层（本次新增，daemon 内 rtnetlink 实现）**
   - 在 TUN 规则（pref 2022）之前写入 pref 2020 的
     `to <局域网/保留网段> lookup main` 规则（IPv4 9 条 + IPv6 4 条）；
   - 覆盖 `0/8、10/8、100.64/10、127/8、169.254/16、172.16/12、192.168/16、224/4、240/4`
     以及 `::1/128、fc00::/7、fe80::/10、ff00::/8`；
   - 跨 VLAN / 访客网络互访、mDNS（224.0.0.251:5353）、SSDP（239.255.255.250:1900）、
     DHCP 广播等直接查主路由表走本地，**根本不进入 TUN 设备**，不会被送去 WAN 或代理；
   - 守护进程自身与路由器本机 DNS 流量走 pref 2021 `iif lo lookup main`，同样不进 TUN；
     代理服务器地址自动加主机路由绕过，避免回环。

2. **分流规则层（`br` 菜单 `/ 安装生成`）**
   - `br` 在**所有模式**（全局代理 / 绕过大陆 / 白名单 / 仅直连）都会下发保留网段直连规则
     （含 IPv6）以及 `br-local-domains.txt` 中的本地与智能家居域名直连规则；
   - `br-local-domains.txt` 覆盖小米 / 米家 / 小爱、Aqara、Yeelight、涂鸦、BroadLink、
     天猫精灵、ESP、Sonoff、Shelly、Home Assistant，以及 `.local/.lan/.home.arpa`
     和 NTP 时间同步域名；
   - 切换模式时按内容回收旧的托管规则并去重（本地表与国内表重叠的域名只保留一条），
     用户自己写的 `rule ...` 永远原样保留。

3. **默认模式**
   - 首次安装默认“绕过大陆”：国内域名 / 国内 IP 直连，其余走代理；
   - 即便切到“全局代理”，局域网 / 本地 / 智能家居仍然直连，只有真正的外网流量走节点。

如果某台设备仍然“跑偏”，按顺序排查：

```sh
sh /data/other/boomingrouter/br status                  # 看运行状态与当前模式
cat /data/other/boomingrouter/mode                      # 当前模式标记
grep -E '^rule ' /data/other/boomingrouter/BOOMRouter.conf | head -30
```

- 确认该设备连的是路由器 LAN/访客网络正常 DHCP，没有手动设置代理为 `路由器IP:10808`；
- 确认它的云端域名不在自定义代理规则里（自定义 `rule domain:xxx proxy` 优先级高于托管规则）；
- 需要追加直连域名：在 `br-local-domains.txt` 里加一行后缀，再执行
  `sh /data/other/boomingrouter/br mode china` 重新下发即可。

## 8. 日志与内存防爆

- 运行日志落在 `/tmp/boomingrouter/daemon.log`（tmpfs，不写闪存）；
- 超过 1MB 自动轮转为 `daemon.log.1`，只保留一份，避免撑爆 `/tmp` 内存盘；
- 重启路由器后 `/tmp` 自动清空，`auto_ssh.sh` 延时 10s 重新拉起。

### 历史数据库也占闪存（务必设上限）

`/data/other` 只有约 125MB 闪存，历史数据库是除二进制外最大的占用者：

| 表 | 内容 | 增速 |
| --- | --- | --- |
| `logs` | 落库日志（逐连接 / 逐 DNS 查询明细） | 极高，几小时可写满 |
| `latency_samples` | 各节点测速结果 | 不增长：只保留最近一轮（每节点一条） |
| `traffic_samples` | 每秒上下行流量 | 不增长：只保留最新一秒 |

采样表只保留最近一轮：写入新采样时同事务删掉旧采样，
所以 147 个节点的测速表也只有 147 行、流量表只有 1 行，体积是常数级的。

对策（配置默认值已包含，可在 Web 面板「日志与存储」里改）：

```text
history_days 1          # 历史保留期（作用在落库日志与旧版本遗留数据上）
log_retention_minutes 10 # 落库日志只留 10 分钟
max_db_mb 16            # 数据库总体积上限 16MB
```

逐连接明细日志只在 `debug` 级别记录（`BR_LOG_LEVEL=debug`），只进内存环形缓冲、
**永不落库**；落库日志只到 `INFO` 及以上。

注意：SQLite 删除记录**不会缩小文件**，上限只能阻止继续增长。要收回已经占掉的空间，
必须停机后删库（下次启动自动重建）：

```sh
sh /data/other/boomingrouter/start.sh stop
rm -f /data/other/boomingrouter/BOOMRouter.db*
sh /data/other/boomingrouter/start.sh start
```

## 8.5 闪存空间不足时怎么腾空间

`/data/other` 只有约 125MB，装不下两个版本（`cp` 中途会报
`No space left on device`，并留下半截 `.new` 文件）。升级前先看一眼剩余空间，
不够就按下面顺序清。

### 1. 先看谁在占地方

```sh
df -h /data/other /data/usr          # 分区剩余
du -sh /data/other/boomingrouter/*   # 本程序占用（按文件）
ls -lh /data/other/boomingrouter/BOOMRouter.db*
ls -lh /data/usr/log/                # 小米自己的日志卷
```

### 2. 按收益从大到小清理（都不影响节点配置）

```sh
# ① 历史数据库（最大头，通常是几十 MB）
#    删了下次启动自动重建空库；节点/规则都在 BOOMRouter.conf 里，不受影响
sh /data/other/boomingrouter/start.sh stop
rm -f /data/other/boomingrouter/BOOMRouter.db*
sh /data/other/boomingrouter/start.sh start

# ② 小米自己的历史 syslog（/data/usr 是独立卷，满了会拖累整机）
rm -f /data/usr/log/messages.0 /data/usr/log/messages.1 /data/usr/log/messages.2
#    注意：不要删 /data/usr/log/messages（当前会话正在写）

# ③ 旧日志（运行层在 /tmp，一般不占闪存，但 /data/boomingrouter 下可能有）
rm -f /tmp/boomingrouter/daemon.log.1
ls -lh /data/other/boomingrouter/ | grep -i '\.log'   # 有的话再删

# ④ 残留的临时文件（上次安装中断留下的半截二进制）
rm -f /data/other/boomingrouter/*.new
rm -rf /tmp/boomingrouter-be6500pro /tmp/boomingrouter-be6500pro.tar.gz
```

### 3. 还不够：查有没有别的程序在占

```sh
du -sh /data/other/* 2>/dev/null | sort -h | tail -10   # /data/other 下的大户
du -sh /data/usr/*   2>/dev/null | sort -h | tail -10   # /data/usr 下的大户
```

### 4. 腾完再装

`install.sh` 现在会在复制前先算可用空间（需要约「两个二进制 + 1MB」），
不够就直接打印剩余 / 需要的 KB 与上面这几条清理命令并退出，不会写坏旧版本：

```
[install] 闪存空间不足：/data/other/boomingrouter 剩余 2048KB，本次安装需要约 21456KB
[install] 先释放空间（任选其一，都不影响节点配置）：
[install]   1) 删旧数据库（下次启动自动重建）：
[install]      sh /data/other/boomingrouter/start.sh stop; rm -f /data/other/boomingrouter/BOOMRouter.db*
...
```

清完重新执行 `.\scripts\deploy-router.ps1`（或手动 `sh install.sh`）即可。

### 5. 预防

- 配置里保持 `max_db_mb 16` + `log_retention_minutes 10`（`install.sh` 生成默认配置时已带上）；
- 采样表已经改成只保留最近一轮，不再按天增长；
- 定期（比如每月）跑一次上面的 ① ② 两条。

## 9. 卸载

```sh
sh /data/other/boomingrouter/uninstall.sh
```

会停止进程、清理 iptables/ip6tables 放行规则、移除 `auto_ssh.sh` 自启钩子与 cron 看门狗、
删除 `/data/other/boomingrouter` 与 `/tmp/boomingrouter`。

## 10. 与 BE6500（RN02）版本的区别

| 项目 | BE6500（RN02） | BE6500 Pro（本版本） |
| --- | --- | --- |
| CPU / 用户态 | armv7l（32 位） | aarch64（64 位） |
| 二进制 | `armv7-unknown-linux-musleabihf` | `aarch64-unknown-linux-musl` |
| 持久目录 | `/data/boomingrouter` | `/data/other/boomingrouter` |
| 运行目录 | `/data/boomingrouter/run`、`log` | `/tmp/boomingrouter`（tmpfs） |
| 自启 | `/etc/crontabs/root` 每分钟 `ensure.sh` | `/data/auto_ssh/auto_ssh.sh` 延时拉起 + cron 每 5 分钟看门狗 |
| 启停入口 | `br` + `ensure.sh` | 统一 `start.sh`（`br` 与 `ensure.sh` 均委托） |
| 日志轮转 | 2MB 滚动 | 1MB 轮转为 `.1`（单份） |
