# BOOMRouter 云端节点池中继（BOOMRouter-relay）

`BOOMRouter-relay` 是节点池的**服务端**：接收 agent（用户设备）的注册与心跳，并为普通客户端
提供「经跳板出口」的隧道转发。

## 两个面

| 面 | 协议 | 说明 |
| --- | --- | --- |
| 控制面 | HTTP/1.1 | agent 注册 / 心跳 / 注销；客户端查询节点、申请隧道票据 |
| 数据面 | TCP + 私有帧协议 | agent 主动连上来的反向隧道；客户端凭票据经 agent 出口转发 |

## 快速开始

```bash
# 1. 配置
cat > BOOMRouter-relay.conf <<'EOF'
listen 0.0.0.0:9090
tunnel 0.0.0.0:9443
agent_token <与 agent 的 pool_token 相同的设备令牌>
ticket_key <至少 16 字符的票据签名密钥>
db /var/lib/BOOMRouter-relay/relay.db
heartbeat_timeout 120
max_conns_per_agent 64
EOF

# 2. 运行
BOOMRouter-relay --config BOOMRouter-relay.conf
```

## 控制面端点

| 方法 | 路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| GET | `/health` | 无 | 健康检查 |
| POST | `/agents/register` | `Bearer <agent_token>` | agent 注册，返回 `session_token`、心跳间隔、relay 地址与限流策略 |
| POST | `/agents/heartbeat` | `Bearer <session_token>` | 心跳，返回 `action`（`keep` / `drain` / `deregister`）与策略 |
| POST | `/agents/deregister` | `Bearer <session_token>` | 注销 |
| GET | `/relay/nodes` | 可选 `Bearer <api_token>` | 节点列表（含是否在线、当前隧道数） |
| POST | `/relay/tickets` | 可选 `Bearer <api_token>` | 申请隧道票据，body：`{"target":"host:port","agent_id":"可选"}` |

注册时 `wifi` 必须为 `true`：非 WiFi 环境不允许注册为跳板（与客户端的双端校验一致）。

会话令牌持久化在 SQLite（`db` 配置项）：中继重启后 agent 的会话仍然有效，
不会因为一次重启就被迫重新注册（客户端把 401 视为致命错误）。

## 数据面帧协议

帧格式：`[类型(1)][长度(2 BE)][载荷]`，单帧上限 256 KiB。

| 类型 | 方向 | 载荷 |
| --- | --- | --- |
| `0x01` HELLO | agent → relay | `agent_id\nsession_token` |
| `0x02` OPEN | relay → agent | `隧道号(4 BE) + 目标 host:port` |
| `0x03` OPEN_RESULT | agent → relay | `隧道号(4 BE) + "ok"` 或 `"err:原因"` |
| `0x04` DATA | 双向 | `隧道号(4 BE) + 数据` |
| `0x05` CLOSE | 双向 | `隧道号(4 BE)` |

客户端侧先发一行 `TICKET <票据>\n`；票据目标为 `*` 时再发 `TARGET <host:port>\n`；
中继建好隧道后回一行 `OK\n`（失败回 `ERR <原因>\n`），随后是隧道数据。

### 普通客户端经跳板出网

节点模型新增 `relay://` 节点（`crates/br-core/src/node/relay.rs`）：

```text
relay://<中继控制面 host:port>?token=<api_token>&agent_id=<可选>#<名称>
```

拨号流程（`crates/br-core/src/protocol/relay_client.rs`）：
1. `POST <控制面>/relay/tickets`，body `{"target":"*","agent_id":"…"}`，
   响应含 `ticket` 与 `relay.url`（数据面地址）；
2. 连接数据面，发送 `TICKET <票据>\n` + `TARGET <host:port>\n`；
3. 收到 `OK` 后该字节流即为隧道数据；收到 `ERR <原因>` 则拨号失败。

把 `relay://` 节点加入 `node …` 列表后，本地 SOCKS5 / HTTP 入站的流量就会经该跳板出网。

票据内容为 `agent_id | 目标 | 过期时间`，整体用 `ticket_key` 做 HMAC-SHA256 签名后 Base64 编码，
因此数据面无需访问数据库即可校验票据。

## 私网阻断（双端校验）

`crates/br-core/src/netguard.rs` 提供判定逻辑，relay 与 agent 两侧都执行：

- IPv4：`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、
  `172.16.0.0/12`、`192.168.0.0/16`、`198.18.0.0/15`、`224.0.0.0/4`、`240.0.0.0/4`；
- IPv6：`::/128`、`::1/128`、`fc00::/7`、`fe80::/10`；
- 域名：`localhost`、`*.local`、`*.lan`、`*.home.arpa`、`*.internal`、`*.intranet`。

relay 在解析出目标 IP 后判定一次；agent 在建立到目标的连接时再判定一次，
任一侧判定为私网即拒绝，避免跳板变成进入内网的入口。

## 调度与限流

- 中继按 `active_conns` 选负载最低的在线 agent；票据指定了 agent 时优先使用它。
- 全局并发上限：`max_conns_per_agent`；云端策略里的 `max_conns` 可以进一步收紧。
- 心跳超时（`heartbeat_timeout`）的 agent 会被清理，不再参与调度。

## 安全提示（务必向用户说明）

- 跳板出口不可信：出口方（用户设备的所有者）能看到使用者的目标域名、SNI 与流量特征。
- 稳定性不可靠：家庭宽带可能随时断线、出口 IP 变化。
- 连带风险：他人借你的出口可能触发运营商风控、封 IP 或投诉。
- 仅在 WiFi 下注册，且不会开放家庭 / 公司内网访问。
- 长期稳定使用请优先选择通用机场（商业节点）。

## 客户端接入

- **agent 侧**：`br_core::pool::relay_agent::serve`（`crates/br-core/src/pool/relay_agent.rs`）
  负责连中继、发 HELLO、处理 OPEN / DATA / CLOSE 并把目标连接双向转发；
  守护进程在 `tasks::pool_loop` 里维护这条连接，断线按 2s→60s 退避重连，
  目标地址同样走 `netguard` 私网阻断（relay 与 agent 双端校验）。
- **普通客户端**：`br-core::protocol::relay_client` 凭 `POST /relay/tickets` 拿到的票据，
  在数据面发送 `TICKET <票据>\n` + `TARGET <host:port>\n` 即可经由 agent 出口转发
  （票据绑定目标地址；客户端侧新增 `relay://` 节点类型，见上节）。

## 尚未实现

- 数据面目前是**明文 TCP**：生产部署请在前面放 TLS 终结（Nginx / Caddy）或自建证书，
  或等客户端侧接入 TLS 后再升级。
- 普通客户端（本地 SOCKS5 / HTTP 入站）尚未接入「经跳板出网」的节点类型：
  需要在节点模型里增加一种 `relay://` 节点，拨号时改走数据面票据流程。
- 流量计费与配额（`daily_quota_mb`）目前只下发不结算。
