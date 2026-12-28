//! 代理协议层：目标地址表示与各出站协议的编解码。
//!
//! - [`address`]：目标地址的表示与 SOCKS5 风格的 ATYP 线格式（VLESS / Trojan /
//!   Shadowsocks / VMess / SOCKS5 共用）。
//! - [`vless`]：VLESS 请求头 / 响应头与 addons。
//! - [`trojan`]：Trojan 请求头。
//! - [`shadowsocks`]：Shadowsocks AEAD（2017 / 2022）加密与分块。
//! - [`vmess`]：VMess AEAD 请求头 / 响应头与载荷编解码。
//! - [`vmess_stream`]：VMess 分块 AEAD 出站流。
//! - [`socks_client`]：SOCKS5 / HTTP 出站客户端握手。
//! - [`hysteria2`]：Hysteria2（QUIC 传输）出站与最小 h3 认证客户端。
//! - [`h3`]：自研最小 HTTP/3 认证（QPACK + HPACK Huffman 解码）。

pub mod address;
pub mod anytls;
pub mod h3;
pub mod huffman_table;
pub mod hysteria2;
pub mod naive;
pub mod padding;
pub mod qpack_static_table;
pub mod relay_client;
pub mod shadowsocks;
pub mod shadowtls;
pub mod socks_client;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;
pub mod vmess_crypto;
pub mod vmess_stream;
pub mod wireguard;

pub use address::Address;
pub use vless::{Addons, Command, RequestHeader, FLOW_VISION, VLESS_VERSION};
