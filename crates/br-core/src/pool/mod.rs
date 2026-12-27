//! 云端节点池：API 客户端与 agent 注册/心跳状态机。
//!
//! 模块边界：
//! - [`api`]：请求/响应模型、JSON 编解码与错误分类（对应 `docs/pool-api.md`）。
//! - [`agent`]：纯状态机，按 `tick` 驱动注册、心跳、退避与注销，便于用 mock 后端做单元测试。

pub mod agent;
pub mod relay_agent;
pub mod api;
pub mod relay_tls;

pub use agent::{AgentState, AgentStats, PoolAgent, PoolAgentConfig, PoolBackend, PoolEvent};
pub use api::{
    PoolAction, PoolApiError, PoolClient, PoolPolicy, RelayEndpoint, DEFAULT_HEARTBEAT_SECS,
    POOL_API_VERSION,
};
