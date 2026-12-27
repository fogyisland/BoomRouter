//! BoomingRouter 云端节点池中继（库）。
//!
//! - [`config`]：配置解析
//! - [`httpd`]：控制面 HTTP 端点
//! - [`registry`]：agent 注册表与限流
//! - [`ticket`]：隧道票据
//! - [`tls`]：数据面自签证书的生成与持久化
//! - [`tunnel`]：数据面（反向隧道与四层转发，支持 TLS 双模式）

pub mod config;
pub mod httpd;
pub mod registry;
pub mod ticket;
pub mod tls;
pub mod tunnel;
