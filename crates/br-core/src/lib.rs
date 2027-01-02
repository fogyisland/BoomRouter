//! BOOMRouter 核心库。
//!
//! 分层约定（自底向上）：
//!
//! - [`tls`]：自研最小 TLS 1.3 客户端（可控制 ClientHello 指纹、挂接记录层）
//! - 传输与协议：VLESS / REALITY / Vision / WebSocket
//! - 入站与出站：SOCKS5、HTTP 代理、直连
//! - [`router`]：分流规则
//! - [`stats`]、[`log`]：流量统计与环形日志
//!
//! 设计红线：所有长驻对象都有明确的启动/停止边界，缓冲区全部有上限，
//! 不存在只增不减的集合。

pub mod crypto;
pub mod dial;
pub mod config;
pub mod db;
pub mod dns;
pub mod donate;
pub mod fakeip;
pub mod dotenv;
pub mod error;
pub mod grpc;
pub mod geoip;
pub mod http_client;
pub mod httpupgrade;
pub mod json;
pub mod log;
pub mod mux;
pub mod netguard;
pub mod node;
pub mod outbound;
pub mod pool;
pub mod protocol;
pub mod relay;
pub mod router;
pub mod socks5;
pub mod stats;
pub mod tls;
pub mod tun;
pub mod vision;
pub mod vless_encryption;
pub mod ws;
pub mod xhttp;
pub mod yaml;

pub use error::{Error, Result};
