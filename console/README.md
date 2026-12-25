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
