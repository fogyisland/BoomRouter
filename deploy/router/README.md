# BOOMRouter 路由器版本

面向 OpenWrt 与通用 Linux 路由器的静态二进制版本（musl，无 libc 依赖）。
支持 `x86_64`（软路由 / 迷你主机）、`aarch64`（ARM64 路由器 / 树莓派 4+）、
`armv7`（32 位 ARM 路由器 / 树莓派 2/3）。

## 目录结构

```
router/
  x86_64-unknown-linux-musl/BOOMRouter-daemon
  x86_64-unknown-linux-musl/BOOMRouter-cli
  aarch64-unknown-linux-musl/BOOMRouter-daemon
  aarch64-unknown-linux-musl/BOOMRouter-cli
  armv7-unknown-linux-musleabihf/BOOMRouter-daemon
  armv7-unknown-linux-musleabihf/BOOMRouter-cli
  install.sh          一键安装脚本（root，OpenWrt / 通用 Linux）
  BOOMRouter-daemon.init      OpenWrt procd 启动脚本
  BOOMRouter-daemon.service   systemd 服务单元
  BOOMRouter.conf.sample      路由器示例配置
  be6500/             小米 BE6500（MiWiFi 原厂固件，armv7）专用脚本与说明
  boomingrouter-be6500.tar.gz   脚本 + armv7 二进制的单文件部署包
  be6500pro/          小米 BE6500 Pro（aarch64 + /data/other 持久层）专用脚本与说明
  boomingrouter-be6500pro.tar.gz 脚本 + aarch64 二进制的单文件部署包
```

## 安装

把整个 `router/` 目录上传到路由器（例如 `/tmp/router`），然后：

```sh
cd /tmp/router
sh install.sh
```

脚本会按 `uname -m` 选择对应架构的二进制，安装到 `/usr/local/bin`，
首次安装写入 `/etc/boomingrouter/BOOMRouter.conf`，并注册系统服务
（OpenWrt 用 procd，systemd 发行版用 systemd）。

卸载：

```sh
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

## 配置

编辑 `/etc/boomingrouter/BOOMRouter.conf`，填入节点（`node vless://...`），
改完后执行 `/etc/init.d/BOOMRouter-daemon restart`（systemd：`systemctl restart BOOMRouter-daemon`）。

- 局域网设备把代理设为 `<路由器IP>:10808`（SOCKS5 / HTTP 混合入站）。
- Web 控制面板：`http://<路由器IP>:9090/ui`。
  暴露到局域网时建议在配置里设置 `api_token <随机串>`，然后在面板右上角输入同一个令牌。
- 远程管理可用 SSH 端口转发：`ssh -L 9090:127.0.0.1:9090 root@<路由器IP>`。
- 节点池（跳板）默认关闭；开启（`pool on` + `pool_url` + `pool_token`）后仅在检测到无线接口
  （`/sys/class/net/*/wireless`）且已关联时注册，纯有线环境下不会注册。
  跳板出口不可信、稳定性差，长期使用建议选通用机场，详见 `docs/pool-api.md`。

## TUN 透明代理（局域网转发流量自动走代理）

配置 `tun on` 后，守护进程会：

1. 打开 `/dev/net/tun`，创建名为 `BOOMRouter`（可用 `tun <名称>` 修改）的 TUN 接口；
2. 给接口配置 `10.0.0.1/24`，并建立独立策略路由表 `2022`：
   - 默认路由 `dev BOOMRouter table 2022`；
   - 代理服务器地址的 `/32` 主机路由（经原网关直连，避免回环）；
3. 添加策略规则：
   - `pref 2021 iif lo lookup main`：**本机**发出的流量继续走主路由表（守护进程自身出站、
     DNS 解析等不会进入 TUN，避免回环）；
   - `pref 2022 lookup 2022`：**转发**流量（LAN 客户端）全部进入 TUN，由代理转发。

Linux 上的地址、路由与策略规则全部通过 `NETLINK_ROUTE`（rtnetlink）直接下发，
**不依赖 `ip` / iproute2**，原厂固件即使没有 `ip` 命令也能工作；上游默认出口同样
从内核路由表转储中读取。退出时（`stop` / 崩溃后重启前会清理残留）自动删除规则、
路由表与地址。

### 路由器前置条件

- **TUN 设备**：内核需启用 `CONFIG_TUN` 且存在 `/dev/net/tun`
  （OpenWrt 可 `opkg install kmod-tun`；若只是设备节点缺失，可尝试
  `mkdir -p /dev/net && mknod /dev/net/tun c 10 200`）。设备不可用时守护进程会
  打印警告并自动跳过 TUN，本地代理端口继续可用。
- **开启转发**：`sysctl -w net.ipv4.ip_forward=1`，并写入 `/etc/sysctl.conf` 持久化。
- **防火墙**：LAN → WAN 的转发链默认允许（OpenWrt 默认 `ACCEPT`）；
  TUN 接口 `BOOMRouter` 属于 WAN 区域时，如需由防火墙统一放行，可把它加入 WAN 区域。
- **DNS**：TUN 对目标端口 53 的 UDP 报文强制直连（`dnsmasq` 等本机解析器也走主路由表），
  因此域名解析不会被代理，也不会被 TUN 捕获形成回环。

### 小米 BE6500（RN02 / MiWiFi 原厂固件）

原厂固件没有 opkg、`/etc` 重启清空、用户态为 32 位 armv7l，安装方式与通用脚本不同，
详见 [`be6500/README.md`](be6500/README.md)：使用 `boomingrouter-be6500.tar.gz`
一键安装到 `/data/boomingrouter`，靠 `/etc/crontabs/root` 每分钟调用 `ensure.sh`
拉起并守护进程。

### 小米 BE6500 Pro（aarch64 / `/data/other` 125.3MB 闪存）

64 位 aarch64 + musl，借鉴 ShellCrash 的小闪存 / 重启重置架构：持久层 `/data/other/boomingrouter`
（二进制 / 配置 / 脚本），运行层 `/tmp/boomingrouter`（PID / 日志 / 临时文件），统一
`start.sh` 启停入口，`/data/auto_ssh/auto_ssh.sh` 延时自启 + cron 每 5 分钟看门狗（重启后由
`start.sh` 自愈补写），日志 1MB 轮转；daemon 在 Linux 策略路由 TUN 规则之前写入局域网 / 保留网段
`lookup main` 规则，`br` 在所有模式下发保留网段 + 本地/智能家居域名直连，保证全屋智能设备与
本地设备不“跑偏”。
详见 [`be6500pro/README.md`](be6500pro/README.md)，使用 `boomingrouter-be6500pro.tar.gz` 一键安装。

## 已知限制

- TUN 只处理 IPv4 的 TCP / UDP；IPv6 报文会被丢弃。
- 路由器本机自身流量不走 TUN；如需让本机进程走代理，请为对应程序设置
  `HTTP_PROXY=http://127.0.0.1:10808`，或直接使用 `BOOMRouter-cli` 的 `system-proxy`（仅 Windows）。
- 路由器版本没有系统托盘、系统代理与开机自启（由系统服务负责自启）。

## 自行交叉编译

在 WSL / Linux 上执行（需要 rustup 与 musl 交叉工具链）：

```bash
bash scripts/build-router.sh                       # 构建全部三个架构
bash scripts/build-router.sh aarch64-unknown-linux-musl
```

产物输出到 `dist/router/<triple>/`，随后 `scripts/package.ps1` 会把它复制到 `Up/router/`。
