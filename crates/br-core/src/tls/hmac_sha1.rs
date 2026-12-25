//! 可续链的 HMAC-SHA1（ShadowTLS v3 专用）。
//!
//! ShadowTLS v3 的帧认证是对整条连接做**连续** HMAC（每帧 update payload →
//! 取摘要前 4 字节作头 → 再 update 这 4 字节，链状态跨帧延续）。`ring::hmac::Context`
//! 的 `sign` 会消耗上下文、且不支持快照续算，因此基于 `sha1` crate
//!（`Sha1` 支持 `clone()`）手工实现 HMAC-SHA1，语义与 Go 的
//! `hmac.New(sha1.New, password)` + 连续 `Write`/`Sum` 完全一致。

use sha1::{Digest, Sha1};

const BLOCK_LEN: usize = 64;
const DIGEST_LEN: usize = 20;

/// 链式 HMAC-SHA1：`update` 累积数据，`tag` 返回当前状态的摘要而**不消耗**链。
pub struct HmacSha1Chain {
    /// 已吸收 ipad 的内层哈希基底（链状态）。
    inner_base: Sha1,
    /// 已吸收 opad 的外层哈希基底。
    outer_base: Sha1,
}

impl HmacSha1Chain {
    pub fn new(key: &[u8]) -> Self {
        // RFC 2104：密钥长于块长先哈希，短于块长补零
        let mut padded = [0u8; BLOCK_LEN];
        if key.len() > BLOCK_LEN {
            let mut hasher = Sha1::new();
            hasher.update(key);
            padded[..DIGEST_LEN].copy_from_slice(&hasher.finalize());
        } else {
            padded[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; BLOCK_LEN];
        let mut opad = [0x5cu8; BLOCK_LEN];
        for index in 0..BLOCK_LEN {
            ipad[index] ^= padded[index];
            opad[index] ^= padded[index];
        }
        let mut inner = Sha1::new();
        inner.update(ipad);
        let mut outer = Sha1::new();
        outer.update(opad);
        Self {
            inner_base: inner,
            outer_base: outer,
        }
    }

    /// 累积数据到链上。
    pub fn update(&mut self, data: &[u8]) {
        self.inner_base.update(data);
    }

    /// 当前链状态的 HMAC 摘要（不消耗链，可继续 update）。
    pub fn tag(&self) -> [u8; DIGEST_LEN] {
        let inner = self.inner_base.clone();
        let inner_digest = inner.finalize();        let mut outer = self.outer_base.clone();
        outer.update(inner_digest);
        let mut tag = [0u8; DIGEST_LEN];
        tag.copy_from_slice(&outer.finalize());
        tag
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// RFC 2202 HMAC-SHA1 测试向量。
    #[test]
    fn matches_rfc2202_vectors() {
        let cases: [(&[u8], &[u8], &str); 4] = [
            (b"key", b"The quick brown fox jumps over the lazy dog", "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9"),
            (
                &[0x0bu8; 20],
                b"Hi There",
                "b617318655057264e28bc0b6fb378c8ef146be00",
            ),
            (b"Jefe", b"what do ya want for nothing?", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
            (
                &[0xAAu8; 20],
                &[0xDDu8; 50],
                "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
            ),
        ];
        for (key, data, expected) in cases {
            let mut chain = HmacSha1Chain::new(key);
            chain.update(data);
            assert_eq!(hex(&chain.tag()), expected, "key {key:?}");
        }
    }

    /// 链式续算必须等于一次性 HMAC（对齐 Go hmac 的连续 Write/Sum 语义）。
    #[test]
    fn chained_update_equals_single_shot() {
        let key = b"shadowtls-pass";
        let parts: [&[u8]; 3] = [b"first chunk, ", b"second chunk, ", b"third chunk"];
        let mut chained = HmacSha1Chain::new(key);
        for part in &parts {
            chained.update(part);
            let _ = chained.tag();
        }
        let mut one_shot = HmacSha1Chain::new(key);
        one_shot.update(&parts.concat());
        assert_eq!(chained.tag(), one_shot.tag());
    }

    /// tag() 不消耗链：多次调用结果一致，且后续 update 仍正确累积。
    #[test]
    fn tag_does_not_consume_chain() {
        let mut chain = HmacSha1Chain::new(b"key");
        chain.update(b"hello");
        let first = chain.tag();
        assert_eq!(chain.tag(), first, "tag must be idempotent without update");
        chain.update(b" world");
        let mut expected = HmacSha1Chain::new(b"key");
        expected.update(b"hello world");
        assert_eq!(chain.tag(), expected.tag());
    }
}
