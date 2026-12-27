# BOOMRouter 公网服务器部署包（RelayServer）

节点池云端完整部署：`BOOMRouter-relay` 中继（控制面 + 反向隧道数据面）+ `console` Web 控制台
（Node.js，零 npm 依赖）。上传整个目录即可完成部署，无需其他文件。

```
设备端(agent, WiFi) ──注册/心跳──> BOOMRouter-relay :9090 <──控制台/浏览器 :8089
        └── 数据面：其他设备凭票据经 BOOMRouter-relay :9443 直达 agent 出口 ──┘
```

## 目录内容

| 文件 | 说明 |
| --- | --- |
| `BOOMRouter-relay.exe` | Windows 服务端 |
| `linux-x86_64/BOOMRouter-relay` | Linux x86_64 服务端 |
| `linux-armv7/BOOMRouter-relay` | Linux armv7 服务端（软浮点路由器等） |
| `linux-aarch64/BOOMRouter-relay` | Linux arm64 服务端 |
| `BOOMRouter-relay.conf.sample` | 中继配置样例（生成正式 `BOOMRouter-relay.conf`） |
| `BOOMRouter-relay.service` | BOOMRouter-relay 的 systemd 单元 |
| `nginx.sample.conf` | nginx 统一入口样例（TLS 终止，控制台 + 控制面 API） |
| `console/` | Web 控制台（零 npm 依赖；`npm install` → `npm run build` → `npm start`，需 Node.js >= 22.5；含 `scripts/start.js` 启动包装器、`public/`、配置样例与 systemd 单元） |

## 一键部署（推荐，Ubuntu / Debian）

上传整个目录后执行一条命令即可：识别架构、找/装 Node、生成随机令牌与两份配置、安装并启动
systemd 服务、自检。**跑完只剩宝塔面板 3 步**（建站点 + 反向代理、申请 SSL、放行 9443）。

```bash
sudo bash install.sh                              # 默认装到 /opt/boomingrouter
sudo bash install.sh --dir /www/wwwroot/br        # 指定部署目录
sudo bash install.sh --admin-password '强密码'     # 指定管理员初始密码（默认随机生成并打印）
sudo bash install.sh --node /path/to/node         # 指定 Node（需 >= 22.5）
sudo bash install.sh --no-install-node            # 找不到合适 Node 时不自动安装
sudo bash install.sh --force                      # 覆盖已有配置并重新生成令牌（旧令牌失效）
```

- 需要 **Node.js >= 22.5**（console 用内置 `node:sqlite`；>= 23.4 免 flag，22.5 ~ 23.3 由
  `console/scripts/start.js` 自动带 `--experimental-sqlite`）。脚本找不到合适 Node 时会用
  NodeSource 装 Node 24（`--no-install-node` 可关闭）。
- `agent_token` / `api_token` / `ticket_key` 与管理员密码**全部随机生成**并打印在结尾；
  已有配置默认**沿用**（不覆盖），要重置才加 `--force`（旧令牌失效，设备端需同步换 `pool_token`）。
- 生成的配置默认 `force_https: false`（便于先本机验证）；配好 SSL 与反代后按结尾提示改成 `true`
  （反代必须转发 `X-Forwarded-Proto`，否则 GET 会 308 循环、POST 返回 400）。
- 手动逐步部署见下方「部署步骤」。

宝塔面板用户注意：**不要 `apt install nginx`**（宝塔自带 nginx），反代在「站点设置 → 反向代理」里配；
console 与 BOOMRouter-relay 由脚本用 systemd 托管，无需再在宝塔建 Node 项目（想用也可以：项目目录
`/opt/boomingrouter/BOOMRouter-console`、启动文件 `scripts/start.js`、端口 `8089`、进程数 `1`）。

**一个 Node 进程拉起全部服务**：`install.sh` 只安装并启用**一个** systemd 单元
（`BOOMRouter-console.service`），由控制台的启动器（`console/scripts/start.js`）托管
`BOOMRouter-relay` 子进程：

- 启动器识别 `BOOM_ROUTER_RELAY_BIN` / `BOOM_ROUTER_RELAY_CONFIG`（install.sh 自动写进单元）；
  relay 的 stdout/stderr 转发到同一进程输出（面板日志里两边都能看到）；控制台退出时 relay 子进程一并结束。
- 宝塔里也只需建**一个** Node 项目：项目目录 `/opt/BOOMRouter-console`、
  启动文件 `scripts/start.js`、端口 `8089`、进程数 `1`。
- 想让 relay 独立运行（不由控制台托管）：包里另有 `BOOMRouter-relay.service`，手动启用即可；
  注意**不要**与托管模式同时跑，两个进程会抢同一端口。

## 部署步骤（Linux VPS，1 核 512M 起步）

以下假设部署到 `/opt/BOOMRouter-relay`（中继）与 `/opt/BOOMRouter-console`（控制台），按需调整。
推荐最终形态：**nginx 统一入口（443）→ 控制台 8089 + BOOMRouter-relay 控制面 9090**，
数据面 9443 直连（原生 TCP，不经 nginx）。

### 1. 上传与放置

```bash
# 把本目录上传到 VPS（scp / sftp 均可），然后：
uname -m   # x86_64 → linux-x86_64；aarch64 → linux-aarch64；armv7l → linux-armv7
mkdir -p /opt/BOOMRouter-relay /opt/BOOMRouter-console
cp linux-x86_64/BOOMRouter-relay /opt/BOOMRouter-relay/BOOMRouter-relay && chmod +x /opt/BOOMRouter-relay/BOOMRouter-relay
cp -r console/* /opt/BOOMRouter-console/
```

### 2. 配置并启动 BOOMRouter-relay

```bash
cd /opt/BOOMRouter-relay
cp BOOMRouter-relay.conf.sample BOOMRouter-relay.conf
# 编辑 BOOMRouter-relay.conf：
#   agent_token  → 随机长字符串（设备端 pool_token 必须与之一致）
#   api_token    → 随机字符串（保护 /relay/nodes、/relay/tickets，
#                  与控制台 config.json 的 api_token 一致）
#   ticket_key   → 随机 16 位以上字符串（票据 HMAC 密钥；轮换会使未过期票据全部失效）
#   db           → 会话持久化路径，如 /var/lib/BOOMRouter-relay/relay.db
#                  （同时保存 agent/客户端流量计量，换路径会清零计量）
#   listen       → 公网部署建议 127.0.0.1:9090（nginx 终结 TLS 后转发）
chmod 600 BOOMRouter-relay.conf
cp BOOMRouter-relay.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now BOOMRouter-relay
```

### 3. 配置并启动 Web 控制台

```bash
cd /opt/BOOMRouter-console
cp config.sample.json config.json
# 编辑 config.json：
#   relay_url        → http://127.0.0.1:9090（与 BOOMRouter-relay 同机）
#   agent_token      → 与上面 BOOMRouter-relay.conf 的 agent_token 一致
#   api_token        → 与上面 BOOMRouter-relay.conf 的 api_token 一致（网关转发时透传）
#   console_password → 强口令（公网必填！）
#   force_https      → true（nginx TLS 终结后强制 http→https 跳转，Cookie 加 Secure）
# 默认端口 8089 定义在 package.json（npm start / node server.js 均生效），
# 可用 config.json 的 port 或环境变量 BR_CONSOLE_PORT 覆盖。
chmod 600 config.json
cp BOOMRouter-console.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now BOOMRouter-console
```

### 4. nginx 统一入口（推荐）

`nginx.sample.conf` 是完整可用的样例：TLS 终止在 nginx，一个域名同时服务
控制台与 BOOMRouter-relay 控制面 API——

| 路径 | 转发到 | 说明 |
| --- | --- | --- |
| `/`（含 `/api/*`） | `127.0.0.1:8089` | Web 控制台 |
| `/agents/`、`/relay/`、`/health` | `127.0.0.1:9090` | BOOMRouter-relay 控制面（设备端 `pool_url` 可直接填 `https://pool.example.com`） |

```bash
apt install nginx          # 或 yum install nginx
cp nginx.sample.conf /etc/nginx/sites-available/boomingrouter.conf
ln -s /etc/nginx/sites-available/boomingrouter.conf /etc/nginx/sites-enabled/
# 编辑 server_name 与证书路径（certbot 可自动签发并改写）
certbot --nginx -d pool.example.com
nginx -t && systemctl reload nginx
```

### 5. 防火墙 / 安全组

| 端口 | 协议 | 用途 | 公网暴露 |
| --- | --- | --- | --- |
| 443/tcp | HTTPS | nginx 统一入口（控制台 + 控制面 API） | ✅ 唯一入口 |
| 9443/tcp | TCP | BOOMRouter-relay 数据面（反向隧道流量） | ✅ 必须直连 |
| 8089/tcp | HTTP | console 监听端口（package.json 默认） | ❌ 仅本机/内网 |
| 9090/tcp | HTTP | BOOMRouter-relay 控制面 | ❌ 仅本机/内网 |

```bash
# ufw 示例
ufw allow 443/tcp
ufw allow 9443/tcp
# 8089 / 9090 不放行，只接受 nginx 与本机访问
```

### 6. 验证

1. 浏览器打开 `https://pool.example.com`（或临时 `http://服务器IP:8089`），输入 `console_password` 进入；
2. 设备端（BOOMRouter 桌面/手机）节点池设置里填 `pool_url = https://pool.example.com`、
   `pool_token = agent_token`，WiFi 已连接时启用共享；
3. 控制台成员列表出现该设备（在线徽章），即注册链路已通；
4. 在控制台「签发访问票据」里填一个目标地址（如 `www.gstatic.com:80`）签发成功，
   说明整条链路就绪。

### 7. 安全清单

- [ ] `console_password` 已设置强口令
- [ ] `agent_token` / `api_token` / `ticket_key` 均为随机值，`BOOMRouter-relay.conf` 与 `config.json` 权限 600
- [ ] `api_token` 已在 `BOOMRouter-relay.conf` 与 `config.json` 中配置且一致（BOOMRouter-relay 对 `/relay/nodes`、`/relay/tickets` 强制鉴权）
- [ ] 8089 / 9090 不直接暴露公网（nginx 统一入口，仅 443 对外）
- [ ] 数据面 9443 已启用 TLS（自签证书持久化在 relay.db，指纹经控制面下发，agent/客户端按指纹 pin；旧版明文客户端仍可连接，全部升级后可通过防火墙只放行 TLS 流量）
- [ ] 控制台 `force_https = true`（http 请求自动 308 跳 https，会话 Cookie 带 Secure）
- [ ] 票据 5 分钟过期由服务端强制，无需额外配置
- [ ] 已配置 console 数据库定时备份（`node /opt/BOOMRouter-console/backup.js`，见 `console/README.md` 数据备份一节）

### 8. 数据面 TLS（隧道层加密）

数据面 9443 在原明文协议外叠加 TLS 1.3，双模式并行、平滑迁移：

- **证书**：BOOMRouter-relay 首次启动自动生成自签证书（ECDSA P-256），DER 持久化到 relay.db 的
  `tls_identity` 表（重启不换证书；删除该表会重新生成，两端需重连一次以刷新指纹）。
- **指纹下发**：SHA-256 证书指纹经控制面下发——agent 从注册/心跳响应的
  `relay.tls_sha256` 读取；客户端从 `/relay/tickets` 响应的 `relay.tls_sha256` 读取；
  管理端可从 `GET /admin/agents` 的 `tunnel_tls_sha256` 核对。
- **两端 pin**：agent 反向隧道与客户端票据隧道均按指纹校验服务端证书（不做 CA 校验），
  指纹不匹配直接断开；指纹缺失时回退明文连接（兼容未升级的旧 agent）。
- **服务端双模式**：首字节 `0x16`（TLS ClientHello）走 TLS，否则按原明文协议处理，
  新旧客户端可同时接入。
- 手动验证：启动 BOOMRouter-relay 后日志会打印 `tunnel tls enabled, certificate fingerprint: ...`，
  该值应与 `GET /admin/agents` 返回的 `tunnel_tls_sha256` 一致。

### 9. 流量计量（用户/节点双向）

- 节点计量：每 agent 的累计转发字节持久化在 relay.db 的 `agent_traffic` 表，控制台经 `GET /admin/agents`（agent_token）读取，用于贡献者 metered 结算。
- 用户计量：票据签发时带 `client: "u<用户ID>"` 标签，每用户的累计转发字节持久化在 `client_traffic` 表，控制台经 `GET /admin/clients`（agent_token）读取，用于套餐含量（默认 1GB）与超量扣费（默认 ¥9/GB）。
- 计量为自首次注册以来的累计字节；月结在 console 侧用水量位（`overage_bills.bytes_after`）切片，勿删除 relay.db，否则计量清零。

### 10. 节点策略下发（限速 / 配额 / 封禁端口）

管理端经 `POST /admin/policy`（Bearer agent_token）对任意在线 agent 下发限流策略：

```json
{
  "agent_id": "agent-xxxx",
  "max_bandwidth_kbps": 10240,
  "max_conns": 16,
  "daily_quota_mb": 2048,
  "blocked_ports": [25, 445]
}
```

- 字段均为可选，`0` 表示不限制（`blocked_ports` 缺省为空数组）；越界值返回 400（上限：带宽 10 Gbps、并发 4096、日配额 1 TB、封禁端口 64 个）。
- 策略即时写入内存并持久化到 relay.db（重启不丢）；agent 在下一个心跳响应中收到新策略后热更新。
- agent 侧由 `PolicyEnforcer` 强制执行：`OPEN` 前校验封禁端口 / 并发上限 / 日配额（超出回 `err:` 帧），双向数据经全局限速令牌桶整形，日配额按 UTC 日清零。
- `GET /admin/agents` 快照中的 `policy` 字段即当前生效策略，可据此核对下发结果。
