# BoomingRouter 节点池云端 API 契约（v1）

本文档定义 BoomingRouter agent 在连接 WiFi 时注册为「跳板节点」所需的云端接口。
客户端实现位于 `crates/br-core/src/pool/`（`api.rs` 请求/响应与错误分类，`agent.rs` 注册/心跳状态机）。

> **风险提示（必须向用户展示）**：跳板节点由普通用户设备（WiFi 出口）提供，出口不可信、稳定性不可靠，
> 仅适合应急/补充用途；长期稳定使用请优先选择通用机场（商业节点）。跳板模式必须阻断私网目标，
> 不得成为进入家庭/公司内网的入口。

## 1. 通用约定

- 传输：HTTPS（生产环境强制）；请求与响应均为 `application/json; charset=utf-8`。
- 版本：请求体带 `protocol_version: 1`；服务端若不支持该版本应返回 `400`。
- 认证：
  - 设备令牌（注册接口）：`Authorization: Bearer <pool_token>`，由用户在云端控制台获取，保存在本地配置 `pool_token`。
  - 会话令牌（心跳/注销接口）：`Authorization: Bearer <session_token>`，由注册响应下发，仅存内存，不落盘。
- 时间：所有时间戳均为 Unix 秒（UTC）。
- 幂等：`agent_id` 在云端唯一；同一 `agent_id` 重复注册会覆盖旧会话并使旧 `session_token` 失效。
- 错误响应体：`{"error":"<人类可读说明>"}`（如 `{"error":"设备 Token 已过期，请重新申请或联系管理员延期"}`）；
  客户端优先提取 `error` 字段作为错误文案，字段缺失或非 JSON 时退回原文前 200 字符。
  客户端按状态码分类：401 令牌无效、403 被拒绝（待审批/已过期/已吊销/账号停用）、404/410 会话失效、429 限流；401/403 为致命错误，界面按 `kind` 标识渲染行动指引。

## 2. 端点

### 2.1 `POST /agents/register`

请求头：`Authorization: Bearer <pool_token>`

请求体：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `protocol_version` | int | 固定 `1` |
| `agent_id` | string | 设备稳定标识（本地配置 `pool_agent_id`，首次生成后持久化） |
| `name` | string | 展示名称（默认主机名，可用 `pool_name` 覆盖） |
| `version` | string | 客户端版本 |
| `platform` | string | `windows` / `android` / `linux` / `router` |
| `wifi` | bool | 当前是否连接 WiFi；仅 WiFi 下允许注册 |
| `nat_type` | string | `unknown` / `full_cone` / `restricted` / `port_restricted` / `symmetric` |
| `max_bandwidth_kbps` | int | 出口带宽上限（0 = 不限） |
| `max_conns` | int | 最大并发连接数（0 = 不限） |
| `daily_quota_mb` | int | 日流量上限（MB，0 = 不限） |

响应 `200 OK`：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `agent_id` | string | 服务端确认的 agent 标识（可省略，缺省取请求值） |
| `session_token` | string | 必填，短期会话令牌 |
| `heartbeat_interval_secs` | int | 心跳间隔，服务端可指定，客户端钳制到 `5..=3600`，缺省 `30` |
| `expires_at` | int | 会话过期时间（Unix 秒，0 = 未指定） |
| `relay` | object? | 反向隧道接入点 `{ "url": "wss://relay.example/pool", "token": "...", "tls_sha256": "<证书指纹>" }`；`tls_sha256` 为数据面 TLS 证书的 SHA-256 十六进制（64 字符），空表示数据面未启用 TLS |
| `policy` | object? | 限流策略，见下 |

`policy` 字段：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `max_bandwidth_kbps` | int | 出口带宽上限（kbps，0 = 不限） |
| `max_conns` | int | 最大并发连接数（0 = 不限） |
| `daily_quota_mb` | int | 日流量上限（MB，0 = 不限） |
| `blocked_ports` | int[] | 禁止转发的目标端口列表 |

### 2.2 `POST /agents/heartbeat`

请求头：`Authorization: Bearer <session_token>`

请求体：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `agent_id` | string | 注册时的标识 |
| `seq` | int | 从 1 开始单调递增的序号 |
| `wifi` | bool | 当前 WiFi 状态（应为 `true`，否则客户端会先注销） |
| `active_conns` | int | 当前活跃连接数 |
| `bytes_up` | int | 本次注册以来累计上行字节 |
| `bytes_down` | int | 本次注册以来累计下行字节 |
| `load_percent` | int | 负载百分比 `0..=100` |

响应 `200 OK`（也允许 `204` / 空响应体，等价于 `keep`）：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `action` | string | `keep`（继续）/ `drain`（停止接新连接，等存量结束）/ `deregister`（立即下线） |
| `heartbeat_interval_secs` | int? | 调整后的心跳间隔（`5..=3600`） |
| `expires_at` | int? | 更新后的会话过期时间 |
| `relay` | object? | 更新后的反向隧道接入点（结构同 2.1，含 `tls_sha256`） |
| `policy` | object? | 更新后的限流策略 |

`drain` 语义：客户端保留会话并继续心跳，但不再接受新连接；服务端随后可通过 `deregister` 结束会话。

### 2.3 `POST /agents/deregister`

请求头：`Authorization: Bearer <session_token>`

请求体：`{ "agent_id": "...", "reason": "..." }`

响应：`200`/`204` 视为成功；`404`/`410` 视为会话已失效（同样视为成功）。
注销失败不致命，客户端只记录日志。

### 2.4 `GET /admin/agents`（管理端，非本协议核心）

面向 Web 控制台的注册表快照；鉴权使用 `Authorization: Bearer <agent_token>`（与服务端
`agent_token` 配置一致），**不得**用 session_token 调用。

响应 `200`：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `now` | number | 服务端当前 Unix 秒 |
| `heartbeat_timeout_secs` | number | 在线判定阈值（秒） |
| `tunnel` | string | 数据面接入地址 |
| `tunnel_tls_sha256` | string | 数据面 TLS 证书指纹（空表示未启用 TLS） |
| `agents` | array | 注册表条目，按负载排序 |

每个 `agents[]` 条目：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `agent_id` | string | 成员标识 |
| `name` | string | 展示名称 |
| `platform` | string | 平台标识 |
| `tunnel_connected` | bool | 数据面是否已连接 |
| `active_conns` | number | 当前活跃隧道数 |
| `last_seen` | number | 最近心跳 Unix 秒 |
| `online` | bool | `now - last_seen < heartbeat_timeout_secs` |
| `policy` | object | 下发限流策略（`max_bandwidth_kbps` / `max_conns` / `daily_quota_mb` / `blocked_ports`） |

该端点只读，不含 `session_token`；供部署在云端的 Node 控制台（`console/`）轮询展示。

### 2.5 `POST /admin/policy`（管理端，非本协议核心）

面向 Web 控制台的策略下发；鉴权使用 `Authorization: Bearer <agent_token>`（同 2.4）。

请求体：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `agent_id` | string | 目标成员标识 |
| `max_bandwidth_kbps` | number | 带宽上限（kbps，`0` 不限，≤ 10,000,000） |
| `max_conns` | number | 并发隧道上限（`0` 不限，≤ 4096） |
| `daily_quota_mb` | number | 日流量配额（MB，`0` 不限，≤ 1,048,576） |
| `blocked_ports` | number[] | 封禁端口列表（1..=65535，去重，≤ 64 个），缺省为空 |

所有策略字段均可选；越界值返回 `400`，`agent_id` 不存在返回 `404`。

响应 `200`：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `ok` | bool | 固定 `true` |
| `agent_id` | string | 回显 |
| `policy` | object | 实际生效的策略（同 2.4 的 `policy`） |

语义：策略写入内存并持久化到 relay.db（重启不丢）；agent 在下一个心跳响应中收到
新策略后热更新，由 agent 侧 `PolicyEnforcer` 强制执行——`OPEN` 前校验封禁端口 /
并发上限 / 日配额（超出回 `err:` 帧），双向数据经全局限速令牌桶整形，日配额按
UTC 日清零。

### 2.6 `POST /admin/kick`（管理端，非本协议核心）

面向 Web 控制台的强制下线；鉴权使用 `Authorization: Bearer <agent_token>`（同 2.4）。

请求体：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `agent_id` | string | 要下线的成员标识 |

响应 `200`：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `ok` | bool | 固定 `true` |
| `agent_id` | string | 回显 |
| `removed` | bool | 是否实际移除了注册信息（不在线时为 `false`，幂等） |

语义：不校验会话令牌，直接删除注册信息并清空持久化记录。控制台在**吊销设备令牌**
或**停用账号**后调用，立即切断该 agent 的中继会话；agent 下一次心跳收到
「unknown agent」后按会话失效处理（重新注册需要有效的设备令牌，形成吊销闭环）。

## 3. 状态码与客户端行为

| 状态码 | 客户端分类 | 行为 |
| --- | --- | --- |
| `401` | `Unauthorized` | 致命：停止注册/心跳，需用户检查 `pool_token` |
| `403` | `Forbidden` | 致命：设备/账号被禁用 |
| `404` / `410`（心跳、注销） | `SessionExpired` | 重新注册 |
| `429` | `RateLimited` | 按 `Retry-After`（缺省指数退避）重试 |
| 其他 `4xx` | `Rejected` | 指数退避重试 |
| `5xx` | `Transient` | 指数退避重试 |
| 网络 / 超时 | `Network` | 指数退避重试 |
| 响应不合法 | `Protocol` | 指数退避重试 |

指数退避：`2s × 2^(失败次数-1)`，上限 `300s`；若服务端给出 `Retry-After` 则取其秒数（钳制 `1..=3600`）。
心跳失败时保留现有会话（不注销），按退避时间重试下一次心跳。

## 4. 生命周期

1. `pool off`（默认）：不注册。
2. `pool on` 且检测到 WiFi：`register` → 进入 `Active`，按 `heartbeat_interval` 发送心跳。
3. 失去 WiFi：立即 `deregister`（reason `wifi unavailable`），回到 `Idle`；重新连上 WiFi 后再注册。
4. 心跳返回 `drain`：保持会话、`draining = true`；返回 `deregister`：`deregister` 后延迟 30 秒再注册。
5. 收到致命错误（401/403）：进入 `Fatal`，直到配置变更（关闭再开启或修改令牌）才重置。
6. 进程退出：尽力发送一次 `deregister`（reason `shutdown`）。

## 5. 安全与隐私要求

- 会话令牌只存内存；日志中不得输出令牌、订阅地址或完整 URL 查询串。
- 服务端只能看到：`agent_id`、出口 IP、WiFi 出口能力（NAT 类型）、带宽/连接数/流量统计。
- 客户端本地只记录连接数、字节数等聚合统计，不记录被访问内容。
- 流量路径推荐反向隧道（agent 主动连接云端 relay），云端仅做四层转发，不解析代理协议；
  端到端仍使用 VLESS Encryption / TLS，跳板不可见明文内容。
- 必须硬性阻断私网目标：`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`127.0.0.0/8`、
  `169.254.0.0/16`、`100.64.0.0/10`、`::1`、`fc00::/7`、`fe80::/10`（由 relay 与 agent 双重校验）。

## 6. 版本演进

- 新增字段必须可选，旧客户端忽略未知字段。
- 破坏性变更需提升 `protocol_version`；服务端对不支持的版本返回 `400` 并在 `message` 中说明。

## 7. 客户端（agent）实现说明

实现位置：`crates/br-core/src/pool/`（协议层与状态机）、`crates/br-daemon/src/pool.rs`（守护进程接入）、
`crates/br-daemon/src/wifi.rs`（WiFi 判定）。

### 注册前置条件（全部满足才注册）

1. 配置 `pool on`（总开关，默认关闭）；
2. 已配置 `pool_url` 与 `pool_token`（缺任一项则不注册，并在面板提示缺失项）；
3. 当前设备**连接在 WiFi** 上。WiFi 判定方式：Windows 用 Native WiFi（WLAN API），
   Linux / 路由器读 `/sys/class/net/*/wireless` 配合 `operstate` 与 `/proc/net/wireless`，
   Android 由 Kotlin 侧 `ConnectivityManager` 判定后通过 `nativeSetWifiConnected` 注入内核。
   判定失败一律按「未连接」处理，避免把蜂窝 / 有线出口暴露出去。

### 风险确认

面板启用跳板前弹出二次确认框（列明出口不可信、稳定性差、连带风控与投诉风险，并建议改用通用机场）；
控制接口侧同样要求显式确认：`POST /pool/enable` 必须带 `ack=1`，否则返回 `400`。

### 退避与重试

注册 / 心跳失败按 `2s × 2^(失败次数-1)` 指数退避（上限 300s）；服务端返回 `Retry-After` 时取其秒数
（钳制 `1..=3600`）。心跳失败保留现有会话，不主动注销；会话失效（`404` / `410`）立即重新注册；
`401` / `403` 视为致命错误并停止重试，修改配置后恢复。

### 状态查询

`GET /pool` 返回：`enabled`（总开关）、`state`（`disabled` / `idle` / `active` / `fatal`）、
`wifi`（`connected` / `disconnected` / `unknown`）、`agent_id`、`relay_url`、`draining`、
`heartbeat_interval_secs`、`expires_at`、`registrations`、`last_error` 以及云端下发的限流策略。

