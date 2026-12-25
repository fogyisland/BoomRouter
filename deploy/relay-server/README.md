# BoomingRouter 公网服务器部署包（RelayServer）

节点池云端完整部署：`br-relay` 中继（控制面 + 反向隧道数据面）+ `console` Web 控制台
（Node.js，零 npm 依赖）。上传整个目录即可完成部署，无需其他文件。

```
设备端(agent, WiFi) ──注册/心跳──> br-relay :9090 <──控制台/浏览器 :8088
        └── 数据面：其他设备凭票据经 br-relay :9443 直达 agent 出口 ──┘
```

## 目录内容

| 文件 | 说明 |
| --- | --- |
| `br-relay.exe` | Windows 服务端 |
| `linux-x86_64/br-relay` | Linux x86_64 服务端 |
| `linux-armv7/br-relay` | Linux armv7 服务端（软浮点路由器等） |
| `linux-aarch64/br-relay` | Linux arm64 服务端 |
| `br-relay.conf.sample` | 中继配置样例（生成正式 `br-relay.conf`） |
| `br-relay.service` | br-relay 的 systemd 单元 |
| `nginx.sample.conf` | nginx 统一入口样例（TLS 终止，控制台 + 控制面 API） |
| `console/` | Web 控制台（`package.json` 定义默认端口 8089 + `server.js` + `public/` + 配置样例 + systemd 单元） |

## 部署步骤（Linux VPS，1 核 512M 起步）

以下假设部署到 `/opt/br-relay`（中继）与 `/opt/br-console`（控制台），按需调整。
推荐最终形态：**nginx 统一入口（443）→ 控制台 8089 + br-relay 控制面 9090**，
数据面 9443 直连（原生 TCP，不经 nginx）。

### 1. 上传与放置

```bash
# 把本目录上传到 VPS（scp / sftp 均可），然后：
uname -m   # x86_64 → linux-x86_64；aarch64 → linux-aarch64；armv7l → linux-armv7
mkdir -p /opt/br-relay /opt/br-console
cp linux-x86_64/br-relay /opt/br-relay/br-relay && chmod +x /opt/br-relay/br-relay
cp -r console/* /opt/br-console/
```

### 2. 配置并启动 br-relay

```bash
cd /opt/br-relay
cp br-relay.conf.sample br-relay.conf
# 编辑 br-relay.conf：
#   agent_token  → 随机长字符串（设备端 pool_token 必须与之一致）
#   ticket_key   → 随机 16 位以上字符串
#   db           → 会话持久化路径，如 /var/lib/br-relay/relay.db
chmod 600 br-relay.conf
cp br-relay.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now br-relay
```

### 3. 配置并启动 Web 控制台

```bash
cd /opt/br-console
cp config.sample.json config.json
# 编辑 config.json：
#   relay_url        → http://127.0.0.1:9090（与 br-relay 同机）
#   agent_token      → 与上面 br-relay.conf 的 agent_token 一致
#   console_password → 强口令（公网必填！）
# 默认端口 8089 定义在 package.json（npm start / node server.js 均生效），
# 可用 config.json 的 port 或环境变量 BR_CONSOLE_PORT 覆盖。
chmod 600 config.json
cp br-console.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now br-console
```

### 4. nginx 统一入口（推荐）

`nginx.sample.conf` 是完整可用的样例：TLS 终止在 nginx，一个域名同时服务
控制台与 br-relay 控制面 API——

| 路径 | 转发到 | 说明 |
| --- | --- | --- |
| `/`（含 `/api/*`） | `127.0.0.1:8089` | Web 控制台 |
| `/agents/`、`/relay/`、`/health` | `127.0.0.1:9090` | br-relay 控制面（设备端 `pool_url` 可直接填 `https://pool.example.com`） |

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
| 9443/tcp | TCP | br-relay 数据面（反向隧道流量） | ✅ 必须直连 |
| 8089/tcp | HTTP | console 监听端口（package.json 默认） | ❌ 仅本机/内网 |
| 9090/tcp | HTTP | br-relay 控制面 | ❌ 仅本机/内网 |

```bash
# ufw 示例
ufw allow 443/tcp
ufw allow 9443/tcp
# 8089 / 9090 不放行，只接受 nginx 与本机访问
```

### 6. 验证

1. 浏览器打开 `https://pool.example.com`（或临时 `http://服务器IP:8089`），输入 `console_password` 进入；
2. 设备端（BoomingRouter 桌面/手机）节点池设置里填 `pool_url = https://pool.example.com`、
   `pool_token = agent_token`，WiFi 已连接时启用共享；
3. 控制台成员列表出现该设备（在线徽章），即注册链路已通；
4. 在控制台「签发访问票据」里填一个目标地址（如 `www.gstatic.com:80`）签发成功，
   说明整条链路就绪。

### 7. 安全清单

- [ ] `console_password` 已设置强口令
- [ ] `agent_token` / `ticket_key` 均为随机值，`br-relay.conf` 与 `config.json` 权限 600
- [ ] 8089 / 9090 不直接暴露公网（nginx 统一入口，仅 443 对外）
- [ ] 票据 5 分钟过期由服务端强制，无需额外配置
