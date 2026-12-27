# BoomingRouter 节点池 Web 控制台

部署在云端、面向浏览器的节点池注册与管理页面。**零 npm 依赖**，只需 Node.js >= 18。

```
浏览器 ──HTTP──> console(server.js, :8089) ──HTTP──> br-relay 控制面(:9090)
```

- `agent_token` 只保存在 console 服务端，浏览器永远不接触令牌；
- 可选 `console_password`：页面访问需输口令（`x-console-password` 头，恒定时间比较）；
- br-relay 数据面（`tunnel :9443`）与本控制台无关，浏览器只走控制面；
- 默认端口 `8089` 定义在 `package.json`（`npm start` 或 `node server.js` 均生效），
  可被 `config.json` 或环境变量 `BR_CONSOLE_PORT` 覆盖；
- 生产环境建议 nginx 反代统一入口，见 `deploy/relay-server/nginx.sample.conf`。

## 功能

| 页面区块 | 说明 |
| --- | --- |
| 服务器状态 | 成员数、数据面地址、在线判定阈值 |
| 注册成员 | 全部 agent 列表：在线/离线、隧道连接、活跃连接数、最近心跳、限额 |
| 登记设备 | 手动注册 agent，返回 `session_token` 供设备配置心跳 |
| 签发访问票据 | 端到端验证共享链路（agent + target → ticket） |

## 部署（Linux VPS）

1. 上传 `console/` 目录到服务器，例如 `/opt/br-console/`（`public/` 必须与 `server.js` 同在）；
2. 准备配置：

   ```bash
   cd /opt/br-console
   cp config.sample.json config.json
   # 编辑 config.json：
   #   relay_url       → br-relay 控制面地址（同机即 http://127.0.0.1:9090）
   #   agent_token     → 与 br-relay.conf 的 agent_token 一致
   #   console_password→ 强口令（公网部署必填！）
   ```

3. 试运行：`node server.js`，浏览器打开 `http://服务器IP:8088`；
4. systemd 常驻：

   ```bash
   sudo cp br-console.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now br-console
   ```

5. 防火墙放行 `8088/tcp`（或用 Caddy/nginx 反代加 HTTPS，见下）。

## 安全建议

- **公网部署必须设置 `console_password`**，否则任何能访问该端口的人都能查看成员并签发票据；
- 建议用 Caddy/nginx 反代 8088 提供 HTTPS（口令与数据明文过网的风险同 br-relay 控制面）；
- `config.json` 含令牌，权限收紧：`chmod 600 config.json`，且不要提交到仓库；
- 环境变量（`BR_AGENT_TOKEN` 等）优先级高于 config.json，适合配合 systemd `Environment=` 使用。

## 配置项

| 字段 | 环境变量 | 默认 | 说明 |
| --- | --- | --- | --- |
| `relay_url` | `BR_RELAY_URL` | 无（必填） | br-relay 控制面地址 |
| `agent_token` | `BR_AGENT_TOKEN` | 无（必填） | 与 br-relay.conf `agent_token` 一致 |
| `api_token` | `BR_API_TOKEN` | 空 | 与 br-relay.conf `api_token` 一致（客户端接口令牌，可空） |
| `console_password` | `BR_CONSOLE_PASSWORD` | 空 | 页面访问口令（公网部署必填） |
| `host` | `BR_CONSOLE_HOST` | `0.0.0.0` | 监听地址 |
| `port` | `BR_CONSOLE_PORT` | `8089`（来自 package.json） | 监听端口 |

## API（console 自身）

| 方法 | 路径 | 代理到 br-relay |
| --- | --- | --- |
| GET | `/` | 管理页面 |
| GET | `/api/agents` | `GET /admin/agents`（agent_token） |
| GET | `/api/nodes` | `GET /relay/nodes`（api_token，可空） |
| POST | `/api/register` | `POST /agents/register`（agent_token；wifi 默认 true） |
| POST | `/api/ticket` | `POST /relay/tickets`（api_token，可空） |
| GET | `/api/my/usage` | `GET /admin/clients`（用户流量用量：套餐含量 / 超量预估） |
| POST | `/api/admin/settlements/run` | `GET /admin/agents` + `GET /admin/clients`（月结：贡献者分成 + 用户超量扣费） |

## 用户侧流量计费（套餐含量 + 超量）

- 用户签发票据时，console 在服务端注入 `client: "u<用户ID>"` 标签；br-relay 数据面按标签累计每个用户的转发流量（双向，持久化于 relay 侧 `client_traffic` 表）。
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

- 通知表 `notifications` 按用户落库；前端顶部铃铛 30 秒轮询拉取，支持单条 / 全部已读。
- 自动触发：Token 审批通过 / 拒绝 / 吊销 / 过期 / 延期恢复、充值到账 / 驳回、提现打款 / 驳回、
  月结入账与超量扣费汇总、工单回复、余额调整；用户提交充值 / 提现 / 工单会提醒全体管理员。
- 管理员可在「平台设置 → 站内通知广播」向单个用户或全体活跃用户发送通知（类型：通知/成功/警告/严重）。

### 登录会话管理

- 会话记录登录 IP、User-Agent 与最近活跃时间（活跃时间 ≥60s 节流写库）。
- 用户工作台「登录会话管理」：查看活跃会话、下线单个会话、一键下线其他会话。
- 修改密码后自动下线其他全部会话（保留当前会话）；管理员停用用户时立即清除其全部会话。

### 数据备份（backup.js）

- 对运行中的 SQLite 执行 `VACUUM INTO` 生成一致性快照（合并 WAL、不阻塞业务读写），
  `config.json` 一并留档；按 `--keep` 保留最近 N 份（默认 14），过期自动清理。
- 手动执行：`npm run backup` 或 `node backup.js [--config path] [--dir path] [--keep 14]`；
  默认输出到 `data/backups/`。
- 定时任务：
  - Linux crontab：`17 3 * * * cd /opt/br-console && node backup.js >> backup.log 2>&1`
  - Windows 计划任务：`schtasks /Create /TN "BRConsoleBackup" /SC DAILY /ST 03:17 /TR "node C:\br-console\backup.js"`
- 恢复：停服后用快照覆盖 `db_path` 指向的数据库文件（删除同名 `-wal`/`-shm`），再启动 server.js。
