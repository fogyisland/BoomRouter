// 赞赏收款码的密钥材料与 AEAD 封装。
//
// 这个模块同时被运行期（crate::donate 解密）与构建期工具
// （cargo run -p br-core --example pack_donate）使用，因此只暴露
// pub(crate) 级别的接口，避免把「能加密」的入口当成公共 API。
//
// 密钥设计：
//
// * 真正的种子被拆成四段 8 字节常量，逐段异或后才还原；
//   这样二进制里既不会出现一段可读的明文口令，也不会出现可以直接
//   拿去解密的整块密钥。
// * 种子再经 HKDF-SHA256（固定 salt + info）派生出 AES-256-GCM 的会话密钥，
//   不同用途不会撞到同一把密钥。
// * 附加认证数据（AAD）绑定用途：即使密文被搬到别的数据段，
//   AEAD 标签校验也会失败。

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};

/// 密钥种子的四个分段（异或后得到 32 字节种子）。
///
/// **改动这里的任何一段都会让已发布的 `donate-qr.bin` 无法解密**，
/// 必须同时用 `pack_donate` 重新打包密文。
#[allow(dead_code)]
const KEY_PARTS: [&[u8]; 4] = [
    &[0x66, 0xaf, 0x1a, 0x46, 0x4f, 0x62, 0x91, 0x19],
    &[0x9e, 0xb2, 0x29, 0x98, 0x01, 0xda, 0xf8, 0x9a],
    &[0xe6, 0x33, 0x25, 0xd6, 0xa5, 0x98, 0xd9, 0x96],
    &[0xfa, 0xb8, 0x68, 0x21, 0x33, 0x40, 0xce, 0x9b],
];

/// HKDF 的 salt。
#[allow(dead_code)]
const HKDF_SALT: &[u8] = b"boomingrouter-donate-v1";

/// HKDF 的 info（区分用途）。
#[allow(dead_code)]
const HKDF_INFO: &[u8] = b"donate-qr-aes-256-gcm";

/// AEAD 的附加认证数据：绑定「赞赏收款码」这一用途。
#[allow(dead_code)]
const AAD: &[u8] = b"boomingrouter-donate-qr";

/// AEAD nonce 长度（96 位）。
#[allow(dead_code)]
const NONCE_LEN: usize = 12;

/// AEAD 标签长度（128 位）。
#[allow(dead_code)]
const TAG_LEN: usize = 16;

/// 由四段常量异或出种子，再派生 AES-256-GCM 会话密钥。
#[allow(dead_code)]
pub(crate) fn derive_key() -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    for (index, part) in KEY_PARTS.iter().enumerate() {
        let offset = index * 8;
        for (position, byte) in part.iter().enumerate() {
            seed[offset + position] ^= byte;
        }
    }
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, HKDF_SALT);
    let prk = salt.extract(&seed);
    let okm = prk
        .expand(&[HKDF_INFO], hkdf::HKDF_SHA256)
        .map_err(|_| "hkdf expand failed".to_string())?;
    let mut key = [0u8; 32];
    okm.fill(&mut key)
        .map_err(|_| "hkdf fill failed".to_string())?;
    Ok(key)
}

/// 构造 AEAD 密钥对象。
#[allow(dead_code)]
fn aead_key() -> Result<LessSafeKey, String> {
    let key = derive_key()?;
    let unbound = UnboundKey::new(&AES_256_GCM, &key).map_err(|_| "aes-256-gcm key rejected".to_string())?;
    Ok(LessSafeKey::new(unbound))
}

/// 加密明文（构建期使用）：输出 `nonce(12) || 密文 || 标签(16)`。
#[allow(dead_code)]
pub(crate) fn seal(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let key = aead_key()?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| "secure random failure".to_string())?;
    let mut buffer = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(AAD),
        &mut buffer,
    )
    .map_err(|_| "aes-256-gcm seal failed".to_string())?;
    let mut output = Vec::with_capacity(NONCE_LEN + buffer.len());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&buffer);
    Ok(output)
}

/// 解密密文（运行期使用）：输入 `nonce(12) || 密文 || 标签(16)`。
#[allow(dead_code)]
pub(crate) fn open(blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < NONCE_LEN + TAG_LEN {
        return Err(format!(
            "blob too short: {} bytes (need at least {})",
            blob.len(),
            NONCE_LEN + TAG_LEN
        ));
    }
    let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
    let nonce_array: [u8; NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| "invalid nonce length".to_string())?;
    let key = aead_key()?;
    let mut buffer = ciphertext.to_vec();
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_array),
            Aad::from(AAD),
            &mut buffer,
        )
        .map_err(|_| "aes-256-gcm open failed (wrong key or tampered blob)".to_string())?;
    Ok(plaintext.to_vec())
}
