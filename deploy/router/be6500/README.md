# BOOMRouter 路由器版 · 小米 BE6500（RN02）部署说明

适用于 **小米 BE6500 标准版（型号 RN02，原厂 MiWiFi 固件，实测 1.0.64）**：

| 项目 | 实测值 |
| --- | --- |
| SoC | IPQ5312，4×Cortex-A53 1.1GHz |
| 内存 / 闪存 | 512MB RAM / 128MB flash |
| 内核 | Linux 5.4.213，**armv7l**（32 位用户态） |
| 根文件系统 | `/` 为只读 squashfs，`/etc` 为 ramfs（重启清空），`/data` 为 ubifs 持久分区 |
| 软件环境 | 无 opkg，busybox + dropbear（2017.75），**不保证有 `ip` 命令** |

因此路由器端使用 `armv7-unknown-linux-musleabihf` 静态二进制（无 libc 依赖），
全部文件装在 `/data/boomingrouter/`，用 `/etc/crontabs/root` 每分钟调用
`ensure.sh` 守护进程；TUN 的网络配置由 `BOOMRouter-daemon` 内部直接走 **rtnetlink**，
不依赖 `ip`/`iproute2`。`ensure.sh` 会同时打开 IPv4 / IPv6 转发，并在 `tun on`
（`ipv6 on` 时额外用 `ip6tables`，若内核提供）下放行 TUN 接口的 FORWARD 转发。

## 1. 解锁 SSH（一次性）

BE6500 原厂固件默认关闭 SSH，需要借助 Web 管理页的 `set_global_enable` 接口注入命令，
把 dropbear 拉起来。操作步骤和原理请看社区教程（仅针对 RN02 / 1.0.64 固件验证过）：

- <https://github.com/Soraray/BE6500-SSH-Tutorial>
- <https://github.com/Miki994/Xiaomi-BE6500>

要点：

1. 电脑与路由器处于同一 LAN，登录 Web 管理页拿到 `stok`，通过 `X-Cmd` 头执行命令；
2. dropbear 监听在 LAN IP 的 **2222** 端口，且只支持 `ssh-rsa`，连接时需显式开启：

   ```bash
   ssh -p 2222 \
       -o HostKeyAlgorithms=ssh-rsa \
       -o PubkeyAcceptedAlgorithms=+ssh-rsa \
       root@192.168.31.1
   ```

   > `HostKeyAlgorithms` 要写**精确列表** `ssh-rsa`，不能用 `+ssh-rsa`（追加到默认列表）：
   > 这个 dropbear 在客户端同时 advertise `rsa-sha2-*` 时会在 KEX 阶段直接断开
   > （`Connection closed by ... port 22`）。

3. 原厂固件重启后 SSH 会关闭。教程里的做法是把拉起 dropbear 的命令写入
   `/etc/crontabs/root`（MiWiFi 上 `/etc/crontabs` 是持久绑定挂载）。本部署脚本
   同样复用这份 crontab，注意**不要删除教程写入的行**，也不要把本项目的行覆盖掉它。

## 2. 上传并安装

`Up/Linux/` 里与 BE6500 相关的内容：

```
Linux/
  boomingrouter-be6500.tar.gz          # 推荐：脚本 + armv7 二进制 + 管理菜单，一个包
  be6500/                              # 散件脚本（install.sh / br / ensure.sh / uninstall.sh / README.md / BOOMRouter.conf.sample / br-china-domains.txt）
  armv7-unknown-linux-musleabihf/      # 散件二进制（BOOMRouter-daemon / BOOMRouter-cli）
```

推荐用单包：

```bash
# 在电脑上（OpenSSH 9+ 默认走 SFTP，小米固件的 dropbear 没有 SFTP，必须加 -O 用传统协议）
scp -O -P 2222 -o HostKeyAlgorithms=ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa \
    Up/Linux/boomingrouter-be6500.tar.gz root@192.168.31.1:/tmp/

# 在路由器上（ssh 登录后）
cd /tmp
tar -xzf boomingrouter-be6500.tar.gz
cd boomingrouter-be6500
sh install.sh
```

> 也可以一键发布（在仓库目录执行，密码交互输入）：
> `.\scripts\deploy-router.ps1 -Model be6500`

也可以不用压缩包，直接把 `Up/Linux` 整个目录传上去后执行 `sh be6500/install.sh`
（脚本会自动在 `../armv7-unknown-linux-musleabihf` 找到二进制）。

安装脚本会：

1. 把 `BOOMRouter-daemon` / `BOOMRouter-cli` 复制到 `/data/boomingrouter/bin/`；
2. 安装交互管理菜单 `br` 与「绕过大陆」域名表 `br-china-domains.txt`，
   并尽力软链到 `/usr/bin/br`（重启后失效，持久入口是 `sh /data/boomingrouter/br`）；
3. 首次安装生成 `/data/boomingrouter/BOOMRouter.conf`（随机 `api_token`、`listen 0.0.0.0:10808`、
   `api 0.0.0.0:9090`、`tun on`）；
4. 在 `/etc/crontabs/root` 追加 `* * * * * /bin/sh /data/boomingrouter/ensure.sh`；
5. 立即执行一次 `ensure.sh` 启动守护进程并打印面板地址（含 token）。

## 3. 管理菜单（ShellCrash 风格）

安装完成后日常操作不需要手改配置，SSH 登录后执行：

```bash
sh /data/boomingrouter/br        # 交互菜单
# 或子命令：br start / br stop / br restart / br status
```

菜单能力：

| 菜单项 | 说明 |
| --- | --- |
| 运行状态与流量 | pid、版本、节点数、当前节点、流量统计 |
| 启动 / 停止 / 重启 | 停止时先 SIGTERM 让 TUN 策略路由回滚，超时才 SIGKILL |
| 节点列表与切换 | 编号选择，写入配置并通知 daemon 生效 |
| 全部测速 | 对所有节点做端到端延迟测试 |
| 代理模式切换 | **全局代理 / 绕过大陆 / 白名单 / 仅直连**，热重载立即生效 |
| 订阅管理 | 设置 / 立即更新 / 清除订阅 URL |
| 添加节点 | 粘贴 `vless://` 链接（其他协议请走订阅） |
| 查看日志 | 按行数查看 daemon 日志 |

代理模式说明（TUN 透明代理下对局域网所有设备生效）：

| 模式 | default | 托管直连规则 |
| --- | --- | --- |
| 全局代理 | `proxy` | 仅保留网段（局域网 / 链路本地 / 组播等 9 段） |
| 绕过大陆 | `proxy` | 保留网段 + `br-china-domains.txt` 内置国内域名（可自行扩充） |
| 白名单 | `direct` | 仅保留网段；想代理的站点用「自定义规则」加 `proxy` |
| 仅直连 | `direct` | 相当于暂停分流，守护进程保持运行 |

实现细节：

- 模式状态存放在 `/data/boomingrouter/mode`（BOOMRouter-cli 保存配置时会重写整个文件、
  丢弃注释，所以模式标记不能写进 BOOMRouter.conf）；
- 托管规则按内容识别：保留网段固定 9 条 `rule ip:`，绕过大陆模式按域名表逐条
  `rule domain:`；切换模式时只回收这些规则，**你自己添加的自定义规则永远原样保留**；
- 切换模式后调用 `BOOMRouter-cli reload` 热重载；daemon 未运行时下次启动自动生效。

## 4. 验证

```bash
# 进程与日志
cat /data/boomingrouter/run/BOOMRouter-daemon.pid
tail -n 50 /data/boomingrouter/log/daemon.log

# 控制接口（把 <token> 换成 /data/boomingrouter/BOOMRouter.conf 里的 api_token）
wget -qO- "http://127.0.0.1:9090/status?token=<token>"
wget -qO- "http://127.0.0.1:9090/stats?token=<token>"

# TUN 是否就绪（取决于固件内核是否启用 CONFIG_TUN）
ls -l /dev/net/tun
cat /proc/sys/net/ipv4/ip_forward
```

面板：`http://192.168.31.1:9090/ui?token=<token>`（电脑或手机浏览器打开）。
本地代理：`192.168.31.1:10808`，SOCKS5 与 HTTP 共用同一端口。

## 5. 编辑配置与节点

```bash
vi /data/boomingrouter/BOOMRouter.conf        # 添加 node vless://... 或 subscription
wget -qO- --post-data='' "http://127.0.0.1:9090/reload?token=<token>"
```

修改 `listen` / `api` / `tun` 这类启动期参数后需要重启守护进程：

```bash
kill $(cat /data/boomingrouter/run/BOOMRouter-daemon.pid)
sh /data/boomingrouter/ensure.sh
```

`tun on` 下若 `/dev/net/tun` 不可用，日志里会出现 `tun disabled: ...` 警告，
守护进程继续以本地代理模式运行，不影响 10808 端口使用。

## 6. 故障排查

| 现象 | 排查方式 |
| --- | --- |
| 面板打不开 | `tail -n 50 /data/boomingrouter/log/daemon.log`；确认 `api` 没有被改成 `127.0.0.1` |
| 返回 401 | 请求需携带 `?token=` 或 `Authorization: Bearer <token>`（面板 URL 自带 token） |
| 守护进程反复重启 | 看日志里的配置解析错误；`/data` 是否已满（`df -h /data`） |
| 日志出现 `tun disabled` / `failed to configure the tun interface` | 内核未启用 TUN 或缺少 CAP_NET_ADMIN；此时仅本地代理可用 |
| 局域网设备连不上 10808 | 确认 `listen 0.0.0.0:10808`；部分固件防火墙会拦截 LAN→路由器入站，需在防火墙放行 |
| 升级/恢复出厂后失效 | `/data` 会被清空，需要重新解锁 SSH 并重跑 `install.sh` |
| `cp: write error: No space left on device`（升级时） | `/data` 只有 128MB，被旧数据库 / 旧日志吃满。先按下面「闪存腾空间」清一遍再重跑 `install.sh`。 |

### 闪存腾空间

`install.sh` 现在会在复制前先算可用空间（需要约「两个二进制 + 1MB」），不够就直接打印
剩余 / 需要的 KB 与清理命令并退出，不会写坏旧版本。手动清理（都不影响节点配置）：

```sh
# 0) 先看谁在占
df -h /data /data/usr
du -sh /data/boomingrouter/* 2>/dev/null | sort -h | tail -10

# 1) 历史数据库（最大头；下次启动自动重建空库）
sh /data/boomingrouter/br stop
rm -f /data/boomingrouter/BOOMRouter.db*
sh /data/boomingrouter/br start

# 2) 小米自己的历史 syslog（/data/usr 是独立卷；别删 messages 当前文件）
rm -f /data/usr/log/messages.0 /data/usr/log/messages.1 /data/usr/log/messages.2

# 3) 上次安装中断留下的半截文件与旧日志
rm -f /data/boomingrouter/bin/*.new
rm -f /data/boomingrouter/log/daemon.log.1
rm -rf /tmp/boomingrouter-be6500 /tmp/boomingrouter-be6500.tar.gz
```

预防：配置里保持 `max_db_mb 16` + `log_retention_minutes 10`（`install.sh` 生成默认配置时已带上），
采样表已改成只保留最近一轮；定期跑一次上面的 ① ②。

## 7. 卸载

```bash
sh /data/boomingrouter/uninstall.sh
```

会停止进程（先 SIGTERM 让守护进程回滚路由）、移除本项目的 cron 行并删除
`/data/boomingrouter`。若进程被强杀导致策略路由残留，重启路由器即可清空
（表 2022、规则优先级 2021/2022）。
