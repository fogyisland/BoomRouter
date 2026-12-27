# BOOMRouter 节点池 Web 控制台

部署在云端、面向浏览器的节点池注册与管理页面。**零 npm 依赖**（`npm install` 不需要联网装包），
但持久化用 Node 内置 `node:sqlite`：**需要 Node.js >= 22.5**（>= 23.4 免 flag；
22.5 ~ 23.3 由 `scripts/start.js` 自动带 `--experimental-sqlite` 重启）。

```
浏览器 ──HTTP──> console(server.js, :8089) ──HTTP──> BOOMRouter-relay 控制面(:9090)
```

- `agent_token` / `api_token` 只保存在 console 服务端，浏览器永远不接触令牌；
- 设备接入与票据签发（`/agents/*`、`/relay/*`）由 console 充当网关：校验设备 Token 与订阅状态后
  转发给 BOOMRouter-relay，因此 **console 不可用时设备无法注册**；
- BOOMRouter-relay 数据面（`tunnel :9443`）与本控制台无关，浏览器只走控制面；
- `console_password` **已废弃**（仅在 `admin_password` 为空时作为初始管理员密码的回退）；
  真正的门禁是账号体系（`admin_username` / `admin_password` + 会话 Cookie）；
- 默认端口 `8089` 定义在 `package.json`（`npm start` / `node scripts/start.js` 生效），覆盖优先级：
  `BR_CONSOLE_PORT` > `PORT`（宝塔 Node 项目常用）> `config.json` 的 `port` > `package.json` 的
  `config.port` > `8089`；
- 生产环境建议 nginx 反代统一入口，见 `deploy/relay-server/nginx.sample.conf`；
  `force_https=true` 时反代**必须**转发 `X-Forwarded-Proto`，否则 GET 会 308 循环、POST 返回 400。

## 启动入口（一个进程拉起全部服务）

`npm start`（= `node scripts/start.js`）是**唯一入口**：

- 处理 Node 版本差异：>= 23.4 免 flag 直接启动；22.5 ~ 23.3 自动带 `--experimental-sqlite` 重启；
  < 22.5 给出可读报错（不再抛 "Cannot find module 'node:sqlite'"）。
- 可选托管 `BOOMRouter-relay` 子进程：启动器按 `BOOM_ROUTER_RELAY_BIN` /
  `BOOM_ROUTER_RELAY_CONFIG`（缺省时在控制台同目录 / 上级目录探测 `BOOMRouter-relay[.exe]`
  与同名 `.conf`）拉起 relay，relay 日志转发到同一进程输出，控制台退出时子进程一并结束。
  → 云端**一个 Node 进程**即可同时提供控制台与节点池中继。

## 功能

| 页面区块 | 说明 |
| --- | --- |
| 服务器状态 | 成员数、数据面地址、在线判定阈值 |
| 注册成员 | 全部 agent 列表：在线/离线、隧道连接、活跃连接数、最近心跳、限额 |
| 登记设备 | 手动注册 agent，返回 `session_token` 供设备配置心跳 |
| 签发访问票据 | 端到端验证共享链路（agent + target → ticket） |

## 部署（Linux VPS）

1. 上传 `console/` 目录到服务器，例如 `/opt/BOOMRouter-console/`（`public/` 必须与 `server.js` 同在）；
2. 准备配置：

   ```bash
   cd /opt/BOOMRouter-console
   cp config.sample.json config.json
   # 编辑 config.json：
   #   relay_url       → BOOMRouter-relay 控制面地址（同机即 http://127.0.0.1:9090）
   #   agent_token     → 与 BOOMRouter-relay.conf 的 agent_token 一致
   #   console_password→ 强口令（公网部署必填！）
   ```

3. 试运行：`node server.js`，浏览器打开 `http://服务器IP:8088`；
4. systemd 常驻：

   ```bash
   sudo cp BOOMRouter-console.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now BOOMRouter-console
   ```

5. 防火墙放行 `8088/tcp`（或用 Caddy/nginx 反代加 HTTPS，见下）。

## 安全建议

- **公网部署必须设置 `console_password`**，否则任何能访问该端口的人都能查看成员并签发票据；
- 建议用 Caddy/nginx 反代 8088 提供 HTTPS（口令与数据明文过网的风险同 BOOMRouter-relay 控制面）；
- `config.json` 含令牌，权限收紧：`chmod 600 config.json`，且不要提交到仓库；
- 环境变量（`BR_AGENT_TOKEN` 等）优先级高于 config.json，适合配合 systemd `Environment=` 使用。

## 配置项

| 字段 | 环境变量 | 默认 | 说明 |
| --- | --- | --- | --- |
| `relay_url` | `BR_RELAY_URL` | 无（必填） | BOOMRouter-relay 控制面地址 |
| `agent_token` | `BR_AGENT_TOKEN` | 无（必填） | 与 BOOMRouter-relay.conf `agent_token` 一致 |
| `api_token` | `BR_API_TOKEN` | 空 | 与 BOOMRouter-relay.conf `api_token` 一致（客户端接口令牌，可空） |
| `console_password` | `BR_CONSOLE_PASSWORD` | 空 | 页面访问口令（公网部署必填） |
| `host` | `BR_CONSOLE_HOST` | `0.0.0.0` | 监听地址 |
| `port` | `BR_CONSOLE_PORT` | `8089`（来自 package.json） | 监听端口 |
| `smtp` | 无 | 缺省停用 | 邮件外发（host/port/user/pass/from/allow_plain），见「关键通知邮件外发」 |
| `backup.remote` | 无 | 空 | rclone 远端目标（如 `b2:bucket/console`），备份后自动上传 |

## API（console 自身）

| 方法 | 路径 | 代理到 BOOMRouter-relay |
| --- | --- | --- |
| GET | `/` | 管理页面 |
| GET | `/api/agents` | `GET /admin/agents`（agent_token） |
| GET | `/api/nodes` | `GET /relay/nodes`（api_token，可空） |
| POST | `/api/register` | `POST /agents/register`（agent_token；wifi 默认 true） |
| POST | `/api/ticket` | `POST /relay/tickets`（api_token，可空） |
| GET | `/api/my/usage` | `GET /admin/clients`（用户流量用量：套餐含量 / 超量预估） |
| POST | `/api/admin/settlements/run` | `GET /admin/agents` + `GET /admin/clients`（月结：贡献者分成 + 用户超量扣费） |

## 用户侧流量计费（套餐含量 + 超量）

- 用户签发票据时，console 在服务端注入 `client: "u<用户ID>"` 标签；BOOMRouter-relay 数据面按标签累计每个用户的转发流量（双向，持久化于 relay 侧 `client_traffic` 表）。
- 平台设置：`user_included_gb`（每期套餐含量，默认 1GB）、`user_overage_price_cents_per_gb`（超量单价，默认 ¥9/GB）、`user_overage_enabled`（月结时是否扣费，默认开）。
- 月结触发时：对每个有效订阅用户，超出「水量位 + 本期含量」的字节按超量单价从余额扣费，写入 `overage_bills`（`UNIQUE(user_id, period)` 防重复扣）；余额不足则跳过并推进水量位重试下期。
- 营收 KPI 为现金制：`gross_revenue_cents` = 管理员确认到账的充值合计；订阅扣费与超量扣费属余额消耗，计入 `consumption_cents` 消费流水，不重复计入营收。

## 租户管理（Token 生命周期 / 站内通知 / 会话管理）

### 设备 Token 过期与轮换

- 申请时可选有效期（长期 / 30 / 90 / 365 天），存入 `agent_tokens.valid_days`；
  实际到期时间 `expires_at` 在令牌**激活时**起算（待审核状态不计时），管理员审批时可覆盖天数。
- 到期强制：网关鉴权（`resolveDeviceToken`）对 `expires_at` 已过的令牌一律 403（巡检 5 分钟
  一次将过期令牌置为 `expired` 并强制下线对应 agent），无真空期漏洞。
- 轮换：用户工作台对已激活令牌点击「轮换令牌」，生成新 `br_ag_` 值并**立即作废旧值**，
  relay 侧会话被强制下线（`agent_id` / 配额 / 有效期不变），客户端需改用新令牌重新接入。
- 延期：管理员可在后台对任意未吊销令牌设置有效期；已过期令牌设置后**自动恢复激活**并站内通知用户。

### 站内通知

- 通知表 `notifications` 按用户落库；前端顶部铃铛 30 秒轮询拉取，支持游标分页（默认 30 条，
  「加载更早的通知」按 `before_id` 续拉）与单条 / 全部已读。
- 自动触发：Token 审批通过 / 拒绝 / 吊销 / 过期 / 延期恢复、充值到账 / 驳回、提现打款 / 驳回、
  月结入账与超量扣费汇总、工单回复、余额调整；用户提交充值 / 提现 / 工单会提醒全体管理员。
- 管理员可在「平台设置 → 站内通知广播」向单个用户或全体活跃用户发送通知（类型：通知/成功/警告/严重）。

### 关键通知邮件外发（可选 SMTP）

- 用户在工作台「通知邮箱」绑定邮箱（需当前密码确认，防会话劫持后静默改道；清空保存即解绑）。
- 绑定后，关键通知（审批结果、结算/提现/充值/调账、工单回复、管理员定向消息、管理员待办）
  在站内落库的同时异步发送纯文本邮件；发送失败仅记录告警，不影响业务。广播不发邮件。
- SMTP 零依赖实现（`console/mailer.js`）：端口 465 直连 TLS，其余端口走 STARTTLS 升级；
  无 STARTTLS 且未显式 `smtp.allow_plain=true` 时拒绝明文发送。串行队列发送，单封超时 15s。
- 配置（可选）：`smtp.host` 缺省或为空时仅站内通知，不影响启动：

  ```json
  "smtp": { "host": "smtp.example.com", "port": 465, "user": "...", "pass": "...", "from": "notify@example.com", "allow_plain": false }
  ```

### 登录会话管理

- 会话记录登录 IP、User-Agent 与最近活跃时间（活跃时间 ≥60s 节流写库）。
- 用户工作台「登录会话管理」：查看活跃会话、下线单个会话、一键下线其他会话。
- 修改密码后自动下线其他全部会话（保留当前会话）；管理员停用用户时立即清除其全部会话。
- 管理员后台「用户登录会话」：跨用户查看全部会话（用户 / 设备 / IP / 最近活跃 / 过期时间），
  可强制下线任意会话（当前登录会话受保护，不可在本页下线；操作记入审计 `admin_revoke_session`）。

### 广播触达统计

- 全站广播扇出时为每行写入同一 `broadcast_id`；管理员后台「广播触达」列出每次广播的
  触达人数与已读数 / 触达率，可下钻查看用户级送达与已读明细（最近 100 次广播 / 明细 500 行）。

### 数据备份（backup.js）

- 对运行中的 SQLite 执行 `VACUUM INTO` 生成一致性快照（合并 WAL、不阻塞业务读写），
  `config.json` 一并留档；按 `--keep` 保留最近 N 份（默认 14），过期自动清理。
- 手动执行：`npm run backup` 或 `node backup.js [--config path] [--dir path] [--keep 14]`；
  默认输出到 `data/backups/`。
- 恢复演练（强烈建议纳入定时任务）：`node backup.js --verify` 把最新快照复制到临时目录
  （等价真实恢复动作），随后执行 `PRAGMA integrity_check`、必需表与管理员账号存在性断言、
  各表行数摘要输出，结束后清理临时目录；校验失败以非零码退出（定时任务可告警）。
  也可 `--snapshot path/to/console-*.db` 指定演练对象。
- 远端备份（可选）：`node backup.js --remote b2:my-bucket/console` 用 rclone 把快照与
  config 副本上传到远端（对象存储 / SFTP 等，需本机 `rclone config` 完成）；
  也可在 config.json 配置 `"backup": { "remote": "..." }` 自动生效。任一文件上传失败
  都会退出非零，本地快照保留。
- 定时任务：
  - Linux crontab：`17 3 * * * cd /opt/BOOMRouter-console && node backup.js --verify >> backup.log 2>&1`
  - Windows 计划任务：`schtasks /Create /TN "BRConsoleBackup" /SC DAILY /ST 03:17 /TR "node C:\BOOMRouter-console\backup.js --verify"`
- 恢复：停服后用快照覆盖 `db_path` 指向的数据库文件（删除同名 `-wal`/`-shm`），再启动 server.js。
