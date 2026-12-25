//! 自研密码学工具：MD5（Shadowsocks 旧版密钥派生）、SHA-224（Trojan 认证串）
//! 与 SHA-256（ANYTLS 认证串）。
//!
//! 两者都只用于与既有服务端保持协议兼容，不用于新的安全设计；
//! 真正的加密仍由 `ring`（AES-GCM / ChaCha20-Poly1305 / HKDF / SHA-256）承担。

pub mod md5;
pub mod sha224;
pub mod sha256;
