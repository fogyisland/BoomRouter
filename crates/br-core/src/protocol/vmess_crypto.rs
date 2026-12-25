//! VMess AEAD 所需的密码学原语。
//!
//! 线格式取自 Xray-core / v2ray-core v5 的 `proxy/vmess/aead`：
//!
//! - 嵌套 HMAC-SHA256 KDF：最内层密钥为 `"VMess AEAD KDF"`，之后按路径顺序逐层包裹；
//! - `authID = AES-ECB(KDF16(cmdKey, "AES Auth ID Encryption"), time(8) | rand(4) | crc32(4))`；
//! - 请求头 / 响应头使用 AES-128-GCM，载荷体按 `security` 选择 AES-128-GCM 或
//!   ChaCha20-Poly1305。

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305};

/// KDF 最内层使用的固定盐值。
pub const KDF_SALT: &[u8] = b"VMess AEAD KDF";

/// AEAD 标签长度（AES-128-GCM 与 ChaCha20-Poly1305 均为 16 字节）。
pub const AEAD_TAG_LEN: usize = 16;

/// AEAD nonce 长度（两种算法均为 12 字节）。
pub const AEAD_NONCE_LEN: usize = 12;

/// 标准 HMAC-SHA256（等价于 Go 的 `hmac.New(sha256.New, key)`）。
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = ring::digest::digest(&ring::digest::SHA256, key);
        key_block[..32].copy_from_slice(digest.as_ref());
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for index in 0..64 {
        ipad[index] = key_block[index] ^ 0x36;
        opad[index] = key_block[index] ^ 0x5c;
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = ring::digest::digest(&ring::digest::SHA256, &inner);
    let mut outer = Vec::with_capacity(64 + inner_hash.as_ref().len());
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(inner_hash.as_ref());
    let outer_hash = ring::digest::digest(&ring::digest::SHA256, &outer);
    let mut out = [0u8; 32];
    out.copy_from_slice(outer_hash.as_ref());
    out
}

/// 使用自定义哈希函数的 HMAC（等价于 Go 的 `hmac.New(h, key)`）。
///
/// `hash` 必须是上一层 KDF 的计算函数；Go 侧对应 `hmac.New(h.parent.Create, value)`，
/// 其中 `h.parent.Create` 每次调用都会新建一个父层实例，因此语义与此处一致。
fn hmac_with_hash<F>(hash: &F, key: &[u8], message: &[u8]) -> [u8; 32]
where
    F: Fn(&[u8]) -> [u8; 32],
{
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        // Go: `hm.outer.Write(key); key = hm.outer.Sum(nil)`，父层收到 key 后求和。
        let digest = hash(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for index in 0..64 {
        ipad[index] = key_block[index] ^ 0x36;
        opad[index] = key_block[index] ^ 0x5c;
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = hash(&inner);
    let mut outer = Vec::with_capacity(64 + inner_hash.len());
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    hash(&outer)
}

/// VMess 的嵌套 KDF。
///
/// 路径元素按给定顺序由内向外包裹：最内层是 `KDF_SALT` 的 HMAC-SHA256，
/// 每追加一个路径元素就再套一层 HMAC-SHA256（内层先算 `ipad`，外层再算 `opad`）。
pub fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut layers: Vec<&[u8]> = Vec::with_capacity(path.len() + 1);
    layers.push(KDF_SALT);
    layers.extend_from_slice(path);
    kdf_layer(&layers, layers.len() - 1, key)
}

/// KDF 的前 16 字节。
pub fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// 递归计算第 `index` 层（`0` 为最内层）。
fn kdf_layer(layers: &[&[u8]], index: usize, message: &[u8]) -> [u8; 32] {
    if index == 0 {
        return hmac_sha256(layers[0], message);
    }
    let parent = |data: &[u8]| kdf_layer(layers, index - 1, data);
    hmac_with_hash(&parent, layers[index], message)
}

/// CRC32-IEEE 校验值（VMess `authID` 的 4 字节校验）。
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// FNV-1a 32 位校验（VMess 请求头末尾的 4 字节校验）。
pub fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash = 0x811C_9DC5u32;
    for byte in data {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// 用 AES-ECB 加密一个 16 字节分组（生成 VMess `authID`）。
pub fn aes_ecb_encrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::generic_array::GenericArray;
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::Aes128;

    let cipher = Aes128::new_from_slice(key).expect("aes key must be 16 bytes");
    let mut out = *block;
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut out));
    out
}

/// SHA-256 摘要（响应体密钥由请求体密钥派生）。
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// 计算载荷分块的 nonce。
///
/// 与 Go 的 `GenerateChunkNonce` 一致：取 16 字节 IV，把前 2 字节替换为
/// 大端计数器，再截取前 12 字节作为 AEAD nonce。
pub fn chunk_nonce(iv: &[u8; 16], counter: u16) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[..2].copy_from_slice(&counter.to_be_bytes());
    nonce[2..].copy_from_slice(&iv[2..AEAD_NONCE_LEN]);
    nonce
}

/// 载荷加密算法。
#[derive(Clone)]
pub enum Aead {
    /// AES-128-GCM（`security=auto` / `aes-128-gcm`）。
    Aes128Gcm(LessSafeKey),
    /// ChaCha20-Poly1305（`security=chacha20-poly1305`）。
    ChaCha20Poly1305(LessSafeKey),
}

impl Aead {
    /// 构造 AES-128-GCM。
    pub fn aes128_gcm(key: &[u8; 16]) -> Self {
        let unbound = UnboundKey::new(&AES_128_GCM, key).expect("aes-128-gcm key must be 16 bytes");
        Aead::Aes128Gcm(LessSafeKey::new(unbound))
    }

    /// 构造 ChaCha20-Poly1305。
    pub fn chacha20_poly1305(key: &[u8; 32]) -> Self {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
            .expect("chacha20-poly1305 key must be 32 bytes");
        Aead::ChaCha20Poly1305(LessSafeKey::new(unbound))
    }

    /// 加密（输出为 `密文 || 标签`）。
    pub fn seal(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ring::error::Unspecified> {
        let mut buffer = plaintext.to_vec();
        let tag = match self {
            Aead::Aes128Gcm(key) => key.seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut buffer,
            ),
            Aead::ChaCha20Poly1305(key) => key.seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut buffer,
            ),
        }?;
        buffer.extend_from_slice(tag.as_ref());
        Ok(buffer)
    }

    /// 解密（输入为 `密文 || 标签`）。
    pub fn open(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>, ring::error::Unspecified> {
        if data.len() < AEAD_TAG_LEN {
            return Err(ring::error::Unspecified);
        }
        let (ciphertext, tag) = data.split_at(data.len() - AEAD_TAG_LEN);
        let mut buffer = ciphertext.to_vec();
        let tag = ring::aead::Tag::try_from(tag).map_err(|_| ring::error::Unspecified)?;
        match self {
            Aead::Aes128Gcm(key) => key.open_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                tag,
                &mut buffer,
                0..,
            ),
            Aead::ChaCha20Poly1305(key) => key.open_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                tag,
                &mut buffer,
                0..,
            ),
        }?;
        Ok(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 与 v2ray-core v5 / Xray-core `proxy/vmess/aead` 一致的固定向量。
    const DEMO_KEY: &[u8] = b"Demo Key for Auth ID Test";
    const DEMO_PATH: &[u8] = b"Demo Path for Auth ID Test";

    #[test]
    fn hmac_matches_rfc4231() {
        // RFC 4231 test case 2: key = "Jefe", data = "what do ya want for nothing?"
        let digest = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            digest,
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08,
                0x95, 0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec,
                0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
            ]
        );
    }

    #[test]
    fn kdf_matches_upstream_vector() {
        let full = kdf(DEMO_KEY, &[DEMO_PATH]);
        assert_eq!(
            full,
            [
                0x66, 0xe4, 0x1a, 0xd4, 0x7f, 0xa7, 0x45, 0xfb, 0xfd, 0x1e, 0x97, 0x32, 0x5e,
                0x93, 0xdb, 0xf4, 0xa0, 0x4d, 0xaa, 0xc0, 0x3e, 0x50, 0xfd, 0xf3, 0x05, 0x2d,
                0xa7, 0x13, 0x66, 0x62, 0xdf, 0xe1,
            ]
        );
        assert_eq!(kdf16(DEMO_KEY, &[DEMO_PATH]), full[..16]);
    }

    #[test]
    fn kdf_is_stable_and_path_sensitive() {
        assert_eq!(kdf(DEMO_KEY, &[DEMO_PATH]), kdf(DEMO_KEY, &[DEMO_PATH]));
        assert_ne!(kdf(DEMO_KEY, &[DEMO_PATH]), kdf(DEMO_KEY, &[b"other path"]));
        // 路径顺序不同，结果也不同（由内向外逐层包裹）。
        assert_ne!(kdf(DEMO_KEY, &[b"a", b"b"]), kdf(DEMO_KEY, &[b"b", b"a"]));
    }

    #[test]
    fn crc32_matches_reference() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn fnv1a32_matches_reference() {
        assert_eq!(fnv1a32(b""), 0x811C_9DC5);
        assert_eq!(fnv1a32(b"a"), 0xe40c_292c);
        assert_eq!(fnv1a32(b"foobar"), 0xBF9C_F968);
    }

    #[test]
    fn aes_ecb_matches_nist_vector() {
        // FIPS-197 附录 B
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
            0x0d, 0x0e, 0x0f,
        ];
        let block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
            0xdd, 0xee, 0xff,
        ];
        assert_eq!(
            aes_ecb_encrypt(&key, &block),
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70,
                0xb4, 0xc5, 0x5a,
            ]
        );
    }

    #[test]
    fn chunk_nonce_replaces_counter_in_first_two_bytes() {
        let iv = [0xAAu8; 16];
        let nonce = chunk_nonce(&iv, 0x0102);
        assert_eq!(&nonce[..2], &[0x01, 0x02]);
        assert_eq!(&nonce[2..], &iv[2..AEAD_NONCE_LEN]);
    }

    #[test]
    fn aead_round_trips_both_algorithms() {
        let gcm = Aead::aes128_gcm(&[0x11u8; 16]);
        let nonce = chunk_nonce(&[0x22u8; 16], 0);
        let sealed = gcm.seal(&nonce, b"aad", b"hello vmess").unwrap();
        assert_eq!(sealed.len(), b"hello vmess".len() + AEAD_TAG_LEN);
        assert_eq!(gcm.open(&nonce, b"aad", &sealed).unwrap(), b"hello vmess");
        assert!(gcm.open(&nonce, b"other", &sealed).is_err());

        let chacha = Aead::chacha20_poly1305(&[0x33u8; 32]);
        let sealed = chacha.seal(&nonce, b"", b"hello vmess").unwrap();
        assert_eq!(chacha.open(&nonce, b"", &sealed).unwrap(), b"hello vmess");
    }

    #[test]
    fn aead_open_rejects_short_input() {
        let gcm = Aead::aes128_gcm(&[0x11u8; 16]);
        let nonce = chunk_nonce(&[0x22u8; 16], 0);
        assert!(gcm.open(&nonce, b"", &[0u8; 4]).is_err());
    }
}
