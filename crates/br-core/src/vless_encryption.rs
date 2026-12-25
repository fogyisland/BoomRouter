//! VLESS Encryption（`mlkem768x25519plus`）客户端实现，线协议对齐 Xray-core 26.11.9。
//!
//! 握手与记录层（`proxy/vless/encryption/{common,client,xor}.go`）：
//!
//! - 握手：`iv(16) + relays + 加密的 PFS 公钥交换(1250) + 加密 padding`；
//!   relays 是若干密钥槽位（X25519 公钥 32 字节 / ML-KEM-768 封装密文 1088 字节），
//!   槽位为下一把公钥的 BLAKE3 哈希，并用当前槽位共享密钥的 AES-CTR 流异或；
//! - 派生：AEAD 密钥 = `BLAKE3 derive_key(context_bytes, united_key)`，
//!   其中 `united_key = pfs_key(64) || nfs_key(32)`，AEAD 为 AES-256-GCM 或 ChaCha20-Poly1305
//!   （按 CPU 是否支持 AES-GCM 硬件指令选择，服务端首次解密失败会自动切换算法）；
//! - 记录层：TLS 1.3 记录头外形 `{23, 3, 3, len}`（明文头作为 AAD），单条最多 8192 字节明文，
//!   nonce 为 12 字节计数器（从第 12 字节向第 1 字节进位，首用值 1），
//!   计数器到达 `0xFF..FF` 时该帧改用回绕后的 0 号 nonce，并以整帧字节为 context 重新派生密钥；
//! - `xorpub`（mode=1）只额外异或 relays 槽位；`random`（mode=2）还会用 AES-CTR 异或每条记录的
//!   5 字节头（只异或头，业务密文不异或）；
//! - `0rtt`：首次握手成功后缓存 ticket 与 PFS 密钥，后续连接在 relays 后直接发送
//!   `Sealed(EncodeLength(32)) + Sealed(ticket)`，服务端以 16 字节随机数开局。

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes256;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, Key, KeyExport};
use ml_kem::{EncapsulationKey, MlKem768};
use ring::aead;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

use crate::error::{Error, Result};
use crate::outbound::BoxStream;

/// ML-KEM-768 封装公钥长度。
const MLKEM_EK_LEN: usize = 1184;
/// ML-KEM-768 封装密文长度。
const MLKEM_CT_LEN: usize = 1088;
/// X25519 公钥 / 私钥 / 共享密钥长度。
const X25519_LEN: usize = 32;
/// 记录层单帧最大明文（对齐 Xray `CommonConn.Write`）。
const MAX_FRAME_PLAINTEXT: usize = 8192;
/// 记录层合法密文长度范围（对齐 Xray `DecodeHeader`：TLS 1.3 最大记录 16640）。
const MIN_RECORD_LEN: usize = 17;
const MAX_RECORD_LEN: usize = 16640;
/// 计数器溢出时用于显式 nonce / 触发 rekey 的哨兵值。
const MAX_NONCE: [u8; 12] = [0xFF; 12];
/// 0-RTT 缓存键上限，超出时清理过期项。
const TICKET_CACHE_LIMIT: usize = 128;
/// 1-RTT 服务端 PFS 公钥密文长度：ML-KEM 密文 1088 + X25519 公钥 32 + tag 16。
const SERVER_PFS_LEN: usize = MLKEM_CT_LEN + X25519_LEN + 16;
/// 1-RTT 客户端 PFS 公钥交换段长度：长度帧 18 + 公钥密文 1232。
const PFS_EXCHANGE_LEN: usize = 18 + MLKEM_EK_LEN + X25519_LEN + 16;

// ---------------------------------------------------------------------------
// BLAKE3 derive_key（context 为任意字节）
// ---------------------------------------------------------------------------

/// `blake3::derive_key` 的高层 API 只接受 `&str` 作为 context，而 VLESS Encryption 把
/// 公钥、密文、整帧字节等任意二进制数据直接当作 context（Go 的 `string(ctx)`）。
/// 这里实现 BLAKE3 的参考树哈希（单线程、一次性输入），只用于这个需求。
mod derive {
    const IV: [u32; 8] = [
        0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A, 0x510E_527F, 0x9B05_688C, 0x1F83_D9AB,
        0x5BE0_CD19,
    ];
    const CHUNK_LEN: usize = 1024;
    const BLOCK_LEN: usize = 64;
    const CHUNK_START: u32 = 1 << 0;
    const CHUNK_END: u32 = 1 << 1;
    const PARENT: u32 = 1 << 2;
    const ROOT: u32 = 1 << 3;
    const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
    const DERIVE_KEY_MATERIAL: u32 = 1 << 6;
    const MSG_PERMUTATION: [usize; 16] = [
        2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
    ];

    fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
        state[d] = (state[d] ^ state[a]).rotate_right(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(12);
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
        state[d] = (state[d] ^ state[a]).rotate_right(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(7);
    }

    fn round(state: &mut [u32; 16], m: &[u32; 16]) {
        g(state, 0, 4, 8, 12, m[0], m[1]);
        g(state, 1, 5, 9, 13, m[2], m[3]);
        g(state, 2, 6, 10, 14, m[4], m[5]);
        g(state, 3, 7, 11, 15, m[6], m[7]);
        g(state, 0, 5, 10, 15, m[8], m[9]);
        g(state, 1, 6, 11, 12, m[10], m[11]);
        g(state, 2, 7, 8, 13, m[12], m[13]);
        g(state, 3, 4, 9, 14, m[14], m[15]);
    }

    fn permute(m: &mut [u32; 16]) {
        let mut permuted = [0u32; 16];
        for (index, slot) in permuted.iter_mut().enumerate() {
            *slot = m[MSG_PERMUTATION[index]];
        }
        *m = permuted;
    }

    fn compress(
        cv: &[u32; 8],
        block: &[u32; 16],
        counter: u64,
        block_len: u32,
        flags: u32,
    ) -> [u32; 16] {
        let mut state = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            IV[0],
            IV[1],
            IV[2],
            IV[3],
            counter as u32,
            (counter >> 32) as u32,
            block_len,
            flags,
        ];
        let mut message = *block;
        for step in 0..7 {
            round(&mut state, &message);
            if step < 6 {
                permute(&mut message);
            }
        }
        for index in 0..8 {
            state[index] ^= state[index + 8];
            state[index + 8] ^= cv[index];
        }
        state
    }

    fn words_from_block(block: &[u8; BLOCK_LEN]) -> [u32; 16] {
        let mut words = [0u32; 16];
        for (index, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                block[index * 4],
                block[index * 4 + 1],
                block[index * 4 + 2],
                block[index * 4 + 3],
            ]);
        }
        words
    }

    fn words_from_key(key: &[u8; 32]) -> [u32; 8] {
        let mut words = [0u32; 8];
        for (index, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                key[index * 4],
                key[index * 4 + 1],
                key[index * 4 + 2],
                key[index * 4 + 3],
            ]);
        }
        words
    }

    fn left_subtree_len(input_len: usize) -> usize {
        let total_chunks = input_len.div_ceil(CHUNK_LEN);
        let mut chunks = 1usize;
        while chunks * 2 < total_chunks {
            chunks *= 2;
        }
        chunks * CHUNK_LEN
    }

    /// 单个 chunk（≤ 1024 字节）的链值。
    fn chunk_cv(
        input: &[u8],
        chunk_counter: u64,
        key_words: &[u32; 8],
        base_flags: u32,
    ) -> [u32; 8] {
        let block_count = input.len().max(1).div_ceil(BLOCK_LEN);
        let mut cv = *key_words;
        for index in 0..block_count {
            let start = index * BLOCK_LEN;
            let end = (start + BLOCK_LEN).min(input.len());
            let mut block = [0u8; BLOCK_LEN];
            if start < input.len() {
                block[..end - start].copy_from_slice(&input[start..end]);
            }
            let mut flags = base_flags;
            if index == 0 {
                flags |= CHUNK_START;
            }
            if index + 1 == block_count {
                flags |= CHUNK_END;
            }
            let block_len = if start < input.len() {
                (end - start) as u32
            } else {
                0
            };
            let output = compress(
                &cv,
                &words_from_block(&block),
                chunk_counter,
                block_len,
                flags,
            );
            cv.copy_from_slice(&output[..8]);
        }
        cv
    }

    fn parent_cv(
        left: &[u32; 8],
        right: &[u32; 8],
        key_words: &[u32; 8],
        base_flags: u32,
    ) -> [u32; 8] {
        let mut block = [0u32; 16];
        block[..8].copy_from_slice(left);
        block[8..].copy_from_slice(right);
        let output = compress(key_words, &block, 0, BLOCK_LEN as u32, base_flags | PARENT);
        let mut cv = [0u32; 8];
        cv.copy_from_slice(&output[..8]);
        cv
    }

    /// 大于一个 chunk 的子树链值。
    fn subtree_cv(
        input: &[u8],
        chunk_counter: u64,
        key_words: &[u32; 8],
        base_flags: u32,
    ) -> [u32; 8] {
        if input.len() <= CHUNK_LEN {
            return chunk_cv(input, chunk_counter, key_words, base_flags);
        }
        let left_len = left_subtree_len(input.len());
        let left = subtree_cv(&input[..left_len], chunk_counter, key_words, base_flags);
        let right = subtree_cv(
            &input[left_len..],
            chunk_counter + (left_len / CHUNK_LEN) as u64,
            key_words,
            base_flags,
        );
        parent_cv(&left, &right, key_words, base_flags)
    }

    /// 计算 32 字节根输出（单次最终化，不做 XOF 扩展）。
    fn root_output(input: &[u8], key_words: &[u32; 8], base_flags: u32) -> [u8; 32] {
        let mut out = [0u8; 32];
        if input.len() <= CHUNK_LEN {
            let block_count = input.len().max(1).div_ceil(BLOCK_LEN);
            let mut cv = *key_words;
            for index in 0..block_count {
                let start = index * BLOCK_LEN;
                let end = (start + BLOCK_LEN).min(input.len());
                let mut block = [0u8; BLOCK_LEN];
                if start < input.len() {
                    block[..end - start].copy_from_slice(&input[start..end]);
                }
                let mut flags = base_flags;
                if index == 0 {
                    flags |= CHUNK_START;
                }
                if index + 1 == block_count {
                    flags |= CHUNK_END | ROOT;
                }
                let block_len = if start < input.len() {
                    (end - start) as u32
                } else {
                    0
                };
                let output = compress(
                    &cv,
                    &words_from_block(&block),
                    0,
                    block_len,
                    flags,
                );
                if index + 1 == block_count {
                    for (word_index, word) in output[..8].iter().enumerate() {
                        out[word_index * 4..word_index * 4 + 4]
                            .copy_from_slice(&word.to_le_bytes());
                    }
                    return out;
                }
                cv.copy_from_slice(&output[..8]);
            }
            return out;
        }
        let left_len = left_subtree_len(input.len());
        let left = subtree_cv(&input[..left_len], 0, key_words, base_flags);
        let right = subtree_cv(
            &input[left_len..],
            (left_len / CHUNK_LEN) as u64,
            key_words,
            base_flags,
        );
        let mut block = [0u32; 16];
        block[..8].copy_from_slice(&left);
        block[8..].copy_from_slice(&right);
        let output = compress(
            key_words,
            &block,
            0,
            BLOCK_LEN as u32,
            base_flags | PARENT | ROOT,
        );
        for (word_index, word) in output[..8].iter().enumerate() {
            out[word_index * 4..word_index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// `blake3::derive_key` 的任意字节 context 版本。
    pub fn derive_key(context: &[u8], key_material: &[u8]) -> [u8; 32] {
        let context_hash = root_output(context, &IV, DERIVE_KEY_CONTEXT);
        let key_words = words_from_key(&context_hash);
        root_output(key_material, &key_words, DERIVE_KEY_MATERIAL)
    }
}

// ---------------------------------------------------------------------------
// AES-256-CTR（BLAKE3("VLESS", key) 派生）与 AEAD 状态
// ---------------------------------------------------------------------------

/// 与 Go `cipher.NewCTR(aes-256, iv)` 一致的计数器模式（128 位大端计数）。
struct AesCtr {
    cipher: Aes256,
    counter: [u8; 16],
    keystream: [u8; 16],
    position: usize,
}

impl AesCtr {
    /// `Xray encryption.NewCTR(key, iv)`：先 `blake3.DeriveKey(..., "VLESS", key)`。
    fn new(key_material: &[u8], iv: &[u8; 16]) -> Self {
        let derived = blake3::derive_key("VLESS", key_material);
        Self::with_raw_key(&derived, iv)
    }

    fn with_raw_key(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        let cipher = Aes256::new(GenericArray::from_slice(key));
        Self {
            cipher,
            counter: *iv,
            keystream: [0u8; 16],
            position: 16,
        }
    }

    fn next_block(&mut self) {
        let mut block = GenericArray::clone_from_slice(&self.counter);
        self.cipher.encrypt_block(&mut block);
        self.keystream.copy_from_slice(&block);
        self.position = 0;
        for byte in self.counter.iter_mut().rev() {
            let (value, carry) = byte.overflowing_add(1);
            *byte = value;
            if !carry {
                break;
            }
        }
    }

    /// 等价于 `cipher.Stream.XORKeyStream`：用连续密钥流原地异或 `data`。
    fn xor(&mut self, data: &mut [u8]) {
        let mut offset = 0usize;
        while offset < data.len() {
            if self.position == 16 {
                self.next_block();
            }
            let available = 16 - self.position;
            let take = available.min(data.len() - offset);
            for index in 0..take {
                data[offset + index] ^= self.keystream[self.position + index];
            }
            self.position += take;
            offset += take;
        }
    }
}

/// 一条 AEAD 方向的状态：密钥、计数器与重派生用的密钥材料。
struct AeadState {
    key: aead::LessSafeKey,
    nonce: [u8; 12],
    key_material: Vec<u8>,
    use_aes: bool,
}

impl AeadState {
    /// `Xray encryption.NewAEAD(ctx, key, useAES)`。
    fn new(context: &[u8], key_material: Vec<u8>, use_aes: bool) -> Result<Self> {
        let derived = derive::derive_key(context, &key_material);
        let key = build_aead_key(&derived, use_aes)?;
        Ok(Self {
            key,
            nonce: [0u8; 12],
            key_material,
            use_aes,
        })
    }

    fn increase_nonce(&mut self) {
        for byte in self.nonce.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }

    fn open_with(
        &self,
        nonce: [u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let mut in_out = ciphertext.to_vec();
        let opened = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                &mut in_out,
            )
            .map_err(|_| Error::protocol("VLESS encryption: AEAD authentication failed"))?;
        let plain_len = opened.len();
        in_out.truncate(plain_len);
        Ok(in_out)
    }

    /// 自增计数器后用下一个 nonce 加密（无 AAD），用于握手阶段。
    fn seal_next(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.increase_nonce();
        let mut in_out = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(self.nonce),
                aead::Aad::empty(),
                &mut in_out,
            )
            .map_err(|_| Error::internal("VLESS encryption: AEAD seal failed"))?;
        Ok(in_out)
    }

    /// 自增计数器后用下一个 nonce 解密（无 AAD），用于握手阶段。
    fn open_next(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.increase_nonce();
        let nonce = self.nonce;
        self.open_with(nonce, ciphertext, &[])
    }

    /// 用显式 nonce 解密（不改动计数器），用于服务端 PFS 公钥的 `MaxNonce` 帧。
    fn open_explicit(&self, nonce: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.open_with(*nonce, ciphertext, &[])
    }

    fn rekey(&mut self, context: &[u8]) -> Result<()> {
        let derived = derive::derive_key(context, &self.key_material);
        self.key = build_aead_key(&derived, self.use_aes)?;
        self.nonce = [0u8; 12];
        Ok(())
    }

    /// 记录层加密：明文头作为 AAD，输出密文（明文 + 16 字节 tag）。
    /// 计数器为 `MaxNonce` 时按协议在加密后用整帧（头 + 密文）重派生密钥。
    fn seal_frame(&mut self, header: &[u8; 5], plaintext: &[u8]) -> Result<Vec<u8>> {
        let needs_rekey = self.nonce == MAX_NONCE;
        self.increase_nonce();
        let mut ciphertext = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(self.nonce),
                aead::Aad::from(header.as_slice()),
                &mut ciphertext,
            )
            .map_err(|_| Error::internal("VLESS encryption: AEAD seal failed"))?;
        if needs_rekey {
            let mut frame = Vec::with_capacity(5 + ciphertext.len());
            frame.extend_from_slice(header);
            frame.extend_from_slice(&ciphertext);
            self.rekey(&frame)?;
        }
        Ok(ciphertext)
    }

    /// 记录层解密：验证明文头 AAD 并处理 `MaxNonce` 重派生。
    fn open_frame(&mut self, header: &[u8; 5], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let needs_rekey = self.nonce == MAX_NONCE;
        self.increase_nonce();
        let nonce = self.nonce;
        let plaintext = self.open_with(nonce, ciphertext, header.as_slice())?;
        if needs_rekey {
            let mut frame = Vec::with_capacity(5 + ciphertext.len());
            frame.extend_from_slice(header);
            frame.extend_from_slice(ciphertext);
            self.rekey(&frame)?;
        }
        Ok(plaintext)
    }
}

fn build_aead_key(derived: &[u8; 32], use_aes: bool) -> Result<aead::LessSafeKey> {
    let algorithm = if use_aes {
        &aead::AES_256_GCM
    } else {
        &aead::CHACHA20_POLY1305
    };
    let unbound = aead::UnboundKey::new(algorithm, derived)
        .map_err(|_| Error::internal("VLESS encryption: failed to build AEAD key"))?;
    Ok(aead::LessSafeKey::new(unbound))
}

/// 对齐 Xray `protocol.HasAESGCMHardwareSupport`：有 AES-GCM 硬件指令时用 AES，否则 ChaCha20。
fn aes_hardware_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse4.1")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

fn random_bytes(dest: &mut [u8]) -> Result<()> {
    static RNG: OnceLock<SystemRandom> = OnceLock::new();
    let rng = RNG.get_or_init(SystemRandom::new);
    rng.fill(dest)
        .map_err(|_| Error::internal("VLESS encryption: system random source failed"))
}

fn random_u64() -> Result<u64> {
    let mut buf = [0u8; 8];
    random_bytes(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

// ---------------------------------------------------------------------------
// 配置解析（对齐 infra/conf/vless.go 的 parseVLESSEncryption）
// ---------------------------------------------------------------------------

/// `encryption=` 参数解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionConfig {
    /// 0 = native，1 = xorpub，2 = random
    pub xor_mode: u8,
    /// 是否启用 0-RTT ticket 复用（URI 中的 `0rtt`）
    pub zero_rtt: bool,
    /// 可选的 padding 规则串（`p-lo-hi` 以 `.` 分隔，偶数位为长度、奇数位为间隔）
    pub padding: Option<String>,
    /// 服务端公钥列表：每项 32 字节（X25519）或 1184 字节（ML-KEM-768 封装公钥）
    pub keys: Vec<Vec<u8>>,
}

impl EncryptionConfig {
    /// 解析 `encryption` 字段；`""` / `"none"` 返回 `Ok(None)`。
    pub fn parse(raw: &str) -> Result<Option<Self>> {
        let raw = raw.trim();
        if raw.is_empty() || raw == "none" {
            return Ok(None);
        }
        let segments: Vec<&str> = raw.split('.').collect();
        if segments.len() < 4 || segments[0] != "mlkem768x25519plus" {
            return Err(Error::config(format!(
                "unsupported VLESS encryption {raw:?}"
            )));
        }
        let xor_mode = match segments[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => {
                return Err(Error::config(format!(
                    "unsupported VLESS encryption mode {other:?}"
                )))
            }
        };
        let zero_rtt = match segments[2] {
            "1rtt" => false,
            "0rtt" => true,
            other => {
                return Err(Error::config(format!(
                    "unsupported VLESS encryption rtt {other:?}"
                )))
            }
        };
        // 第一个长度 >= 20 的段是公钥起点，之前的短段都是 padding 规则。
        let mut padding_bytes = 0usize;
        let mut key_start = None;
        for (index, segment) in segments[3..].iter().enumerate() {
            if segment.len() < 20 {
                padding_bytes += segment.len() + 1;
            } else {
                key_start = Some(index);
                break;
            }
        }
        let key_start = key_start
            .ok_or_else(|| Error::config("VLESS encryption is missing key segment"))?;
        let mut keys = Vec::new();
        for segment in &segments[3 + key_start..] {
            let decoded = URL_SAFE_NO_PAD.decode(segment).map_err(|_| {
                Error::config("VLESS encryption has an invalid key segment")
            })?;
            if decoded.len() != X25519_LEN && decoded.len() != MLKEM_EK_LEN {
                return Err(Error::config(format!(
                    "VLESS encryption key segment has invalid length {}",
                    decoded.len()
                )));
            }
            keys.push(decoded);
        }
        let padding = if padding_bytes > 0 {
            let start = 27 + segments[2].len();
            let end = start + padding_bytes - 1;
            let spec_bytes = raw
                .as_bytes()
                .get(start..end)
                .ok_or_else(|| Error::config("VLESS encryption padding is malformed"))?;
            let spec = std::str::from_utf8(spec_bytes)
                .map_err(|_| Error::config("VLESS encryption padding is not ASCII"))?;
            Some(spec.to_string())
        } else {
            None
        };
        let config = Self {
            xor_mode,
            zero_rtt,
            padding,
            keys,
        };
        config.validate()?;
        Ok(Some(config))
    }

    pub fn validate(&self) -> Result<()> {
        if self.xor_mode > 2 {
            return Err(Error::config(format!(
                "invalid VLESS encryption mode {}",
                self.xor_mode
            )));
        }
        if self.keys.is_empty() {
            return Err(Error::config(
                "VLESS encryption requires at least one key segment",
            ));
        }
        for key in &self.keys {
            if key.len() != X25519_LEN && key.len() != MLKEM_EK_LEN {
                return Err(Error::config(format!(
                    "VLESS encryption key has invalid length {}",
                    key.len()
                )));
            }
        }
        if let Some(padding) = &self.padding {
            parse_padding_rules(padding)?;
        }
        Ok(())
    }

    /// 还原为 `encryption=` 参数文本（用于 `to_uri`）。
    pub fn spec(&self) -> String {
        let mut out = String::from("mlkem768x25519plus.");
        out.push_str(match self.xor_mode {
            0 => "native",
            1 => "xorpub",
            _ => "random",
        });
        out.push('.');
        out.push_str(if self.zero_rtt { "0rtt" } else { "1rtt" });
        if let Some(padding) = &self.padding {
            out.push('.');
            out.push_str(padding);
        }
        for key in &self.keys {
            out.push('.');
            out.push_str(&URL_SAFE_NO_PAD.encode(key));
        }
        out
    }
}

type PaddingTriple = (i64, i64, i64);

struct PaddingRules {
    lens: Vec<PaddingTriple>,
    gaps: Vec<PaddingTriple>,
}

/// `Xray encryption.ParsePadding`。
fn parse_padding_rules(spec: &str) -> Result<PaddingRules> {
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    let mut max_len = 0i64;
    for (index, item) in spec.split('.').enumerate() {
        let parts: Vec<&str> = item.split('-').collect();
        if parts.len() < 3 || parts[0].is_empty() || parts[1].is_empty() || parts[2].is_empty() {
            return Err(Error::config(format!(
                "invalid VLESS encryption padding parameter {item:?}"
            )));
        }
        let mut values = [0i64; 3];
        for (slot, text) in values.iter_mut().zip(parts.iter()) {
            let value: i64 = text.parse().map_err(|_| {
                Error::config(format!(
                    "invalid VLESS encryption padding parameter {item:?}"
                ))
            })?;
            if !(0..=65535).contains(&value) {
                return Err(Error::config(format!(
                    "invalid VLESS encryption padding value in {item:?}"
                )));
            }
            *slot = value;
        }
        let triple = (values[0], values[1], values[2]);
        if index == 0 && (triple.0 < 100 || triple.1 < 35 || triple.2 < 35) {
            return Err(Error::config(
                "first VLESS encryption padding length must not be smaller than 35",
            ));
        }
        if index % 2 == 0 {
            max_len += triple.1.max(triple.2);
            lens.push(triple);
        } else {
            gaps.push(triple);
        }
    }
    if max_len > 18 + 65535 {
        return Err(Error::config(
            "total VLESS encryption padding length must not be larger than 65553",
        ));
    }
    Ok(PaddingRules { lens, gaps })
}

/// `Xray crypto.RandBetween`：`[from, to)`，from == to 时返回 from。
fn rand_between(from: i64, to: i64) -> Result<i64> {
    let (low, high) = if from <= to { (from, to) } else { (to, from) };
    let diff = high - low;
    if diff == 0 {
        return Ok(low);
    }
    let offset = (random_u64()? % diff as u64) as i64;
    Ok(low + offset)
}

const DEFAULT_PADDING_LENS: [PaddingTriple; 2] = [(100, 111, 1111), (50, 0, 3333)];
const DEFAULT_PADDING_GAPS: [PaddingTriple; 1] = [(75, 0, 111)];

/// `Xray encryption.CreatPadding`：返回 (总 padding 长度, 分段长度列表, 分段间隔列表)。
fn create_padding(rules: &PaddingRules) -> Result<(usize, Vec<usize>, Vec<Duration>)> {
    let (lens_rules, gaps_rules): (Vec<PaddingTriple>, Vec<PaddingTriple>) = if rules.lens.is_empty()
    {
        (
            DEFAULT_PADDING_LENS.to_vec(),
            DEFAULT_PADDING_GAPS.to_vec(),
        )
    } else {
        (rules.lens.clone(), rules.gaps.clone())
    };
    let mut total = 0usize;
    let mut lens = Vec::with_capacity(lens_rules.len());
    for &(probability, low, high) in &lens_rules {
        let roll = rand_between(0, 100)?;
        let value = if probability >= roll {
            rand_between(low, high)?
        } else {
            0
        };
        total = total
            .checked_add(value as usize)
            .ok_or_else(|| Error::config("VLESS encryption padding length overflow"))?;
        lens.push(value as usize);
    }
    let mut gaps = Vec::with_capacity(gaps_rules.len());
    for &(probability, low, high) in &gaps_rules {
        let roll = rand_between(0, 100)?;
        let value = if probability >= roll {
            rand_between(low, high)?
        } else {
            0
        };
        gaps.push(Duration::from_millis(value as u64));
    }
    Ok((total, lens, gaps))
}

// ---------------------------------------------------------------------------
// 0-RTT ticket 缓存
// ---------------------------------------------------------------------------

struct CachedTicket {
    expire: SystemTime,
    pfs_key: Vec<u8>,
    ticket: [u8; 16],
}

fn ticket_cache() -> &'static Mutex<HashMap<String, CachedTicket>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedTicket>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lookup_ticket(cache_key: &str) -> Option<(Vec<u8>, [u8; 16])> {
    let guard = ticket_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match guard.get(cache_key) {
        Some(entry) if SystemTime::now() < entry.expire => {
            Some((entry.pfs_key.clone(), entry.ticket))
        }
        _ => None,
    }
}

fn store_ticket(
    cache_key: &str,
    pfs_key: Vec<u8>,
    ticket: [u8; 16],
    seconds: u16,
) {
    let mut guard = ticket_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.len() >= TICKET_CACHE_LIMIT {
        let now = SystemTime::now();
        guard.retain(|_, entry| entry.expire > now);
        if guard.len() >= TICKET_CACHE_LIMIT {
            guard.clear();
        }
    }
    let expire = SystemTime::now() + Duration::from_secs(seconds as u64);
    guard.insert(
        cache_key.to_string(),
        CachedTicket {
            expire,
            pfs_key,
            ticket,
        },
    );
}

fn expire_ticket_if_matches(cache_key: &str, pfs_key: &[u8]) {
    let mut guard = ticket_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(entry) = guard.get(cache_key) {
        if entry.pfs_key == pfs_key {
            guard.remove(cache_key);
        }
    }
}

// ---------------------------------------------------------------------------
// 握手
// ---------------------------------------------------------------------------

fn encode_length(length: u16) -> [u8; 2] {
    length.to_be_bytes()
}

fn decode_length(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 8) | bytes[1] as usize
}

fn encode_record_header(length: usize) -> [u8; 5] {
    [
        23,
        3,
        3,
        (length >> 8) as u8,
        length as u8,
    ]
}

fn decode_record_len(header: &[u8; 5]) -> Result<usize> {
    let mut length = ((header[3] as usize) << 8) | header[4] as usize;
    if header[0] != 23 || header[1] != 3 || header[2] != 3 {
        length = 0;
    }
    if !(MIN_RECORD_LEN..=MAX_RECORD_LEN).contains(&length) {
        return Err(Error::protocol(format!(
            "VLESS encryption: invalid record header {header:?}"
        )));
    }
    Ok(length)
}

/// 与 Xray `XorConn` 中 `DecodeHeader` 的宽松用法一致：头部不合法时返回 0。
fn decode_xor_header_len(header: &[u8; 5]) -> usize {
    if header[0] != 23 || header[1] != 3 || header[2] != 3 {
        return 0;
    }
    ((header[3] as usize) << 8) | header[4] as usize
}

/// 在已建立的传输层连接上完成 VLESS Encryption 握手，返回加密流。
///
/// `cache_key` 用于区分 0-RTT ticket（建议包含服务端地址端口与加密参数）。
pub async fn handshake(
    mut conn: BoxStream,
    config: &EncryptionConfig,
    cache_key: &str,
) -> Result<BoxStream> {
    config.validate()?;
    let use_aes = aes_hardware_supported();
    let padding_rules = match &config.padding {
        Some(spec) => parse_padding_rules(spec)?,
        None => PaddingRules {
            lens: Vec::new(),
            gaps: Vec::new(),
        },
    };

    let mut relays_length = 0usize;
    for key in &config.keys {
        if key.len() == X25519_LEN {
            relays_length += X25519_LEN + 32;
        } else {
            relays_length += MLKEM_CT_LEN + 32;
        }
    }
    relays_length -= 32;
    let iv_relays_len = 16 + relays_length;
    let (padding_length, mut padding_lens, padding_gaps) = create_padding(&padding_rules)?;
    if padding_length < 34 {
        return Err(Error::config(
            "VLESS encryption padding length must be at least 34 bytes",
        ));
    }
    let total_len = iv_relays_len + PFS_EXCHANGE_LEN + padding_length;
    let mut hello = vec![0u8; total_len];

    let mut iv = [0u8; 16];
    random_bytes(&mut iv)?;
    hello[..16].copy_from_slice(&iv);

    // relays：每把服务端公钥生成一层临时密钥交换，并串起哈希与 CTR 链。
    let mut nfs_key = [0u8; 32];
    let mut last_ctr: Option<AesCtr> = None;
    let mut offset = 16usize;
    for (index_in_keys, key) in config.keys.iter().enumerate() {
        let slot_len = if key.len() == X25519_LEN {
            X25519_LEN
        } else {
            MLKEM_CT_LEN
        };
        if key.len() == X25519_LEN {
            let mut scalar = [0u8; 32];
            random_bytes(&mut scalar)?;
            let public = x25519(scalar, X25519_BASEPOINT_BYTES);
            hello[offset..offset + X25519_LEN].copy_from_slice(&public);
            let peer: [u8; 32] = key
                .as_slice()
                .try_into()
                .map_err(|_| Error::config("VLESS encryption: invalid X25519 public key"))?;
            let shared = x25519(scalar, peer);
            if shared == [0u8; 32] {
                return Err(Error::protocol(
                    "VLESS encryption: degenerate X25519 shared secret",
                ));
            }
            nfs_key = shared;
        } else {
            let array = Key::<EncapsulationKey<MlKem768>>::try_from(key.as_slice())
                .map_err(|_| Error::config("VLESS encryption: invalid ML-KEM-768 public key"))?;
            let encapsulation_key = EncapsulationKey::<MlKem768>::new(&array)
                .map_err(|_| Error::config("VLESS encryption: invalid ML-KEM-768 public key"))?;
            let (ciphertext, shared) = encapsulation_key.encapsulate();
            hello[offset..offset + MLKEM_CT_LEN].copy_from_slice(ciphertext.as_slice());
            nfs_key.copy_from_slice(shared.as_slice());
        }
        if config.xor_mode > 0 {
            let mut ctr = AesCtr::new(key, &iv);
            ctr.xor(&mut hello[offset..offset + slot_len]);
        }
        if let Some(ctr) = last_ctr.as_mut() {
            ctr.xor(&mut hello[offset..offset + 32]);
        }
        offset += slot_len;
        if index_in_keys + 1 < config.keys.len() {
            let next_hash = blake3::hash(&config.keys[index_in_keys + 1]);
            let mut ctr = AesCtr::new(&nfs_key, &iv);
            let mut hash_bytes = *next_hash.as_bytes();
            ctr.xor(&mut hash_bytes);
            hello[offset..offset + 32].copy_from_slice(&hash_bytes);
            last_ctr = Some(ctr);
            offset += 32;
        }
    }
    if offset != iv_relays_len {
        return Err(Error::internal(
            "VLESS encryption: relay slots length mismatch",
        ));
    }

    let mut nfs_aead = AeadState::new(&iv, nfs_key.to_vec(), use_aes)?;

    // 0-RTT：命中未过期 ticket 时跳过完整 PFS 交换。
    if config.zero_rtt {
        if let Some((pfs_key, ticket)) = lookup_ticket(cache_key) {
            let mut united_key = pfs_key.clone();
            united_key.extend_from_slice(&nfs_key);
            let encrypted_length = nfs_aead.seal_next(&encode_length(32))?;
            let encrypted_ticket = nfs_aead.seal_next(&ticket)?;
            hello[iv_relays_len..iv_relays_len + 18].copy_from_slice(&encrypted_length);
            hello[iv_relays_len + 18..iv_relays_len + 50].copy_from_slice(&encrypted_ticket);
            let pre_write = hello[..iv_relays_len + 50].to_vec();
            let upload = AeadState::new(&encrypted_ticket, united_key.clone(), use_aes)?;
            let xor_mode_random = config.xor_mode == 2;
            let out_ctr = if xor_mode_random {
                Some(AesCtr::new(&united_key, &iv))
            } else {
                None
            };
            let stream = CommonConn {
                io: conn,
                use_aes,
                key_material: Arc::new(united_key),
                upload,
                peer_aead: None,
                out_ctr,
                in_ctr: None,
                xor_enabled: xor_mode_random,
                in_skip: if xor_mode_random { 16 } else { 0 },
                in_header_buf: [0u8; 5],
                in_header_len: 0,
                pre_write,
                write_pending: Vec::new(),
                write_pos: 0,
                raw_in: Vec::new(),
                raw_pos: 0,
                plain_in: Vec::new(),
                plain_pos: 0,
                stage: ReadStage::ServerRandom {
                    buf: [0u8; 16],
                    filled: 0,
                },
                out: Vec::new(),
                out_pos: 0,
                eof: false,
                zero_rtt: Some((cache_key.to_string(), pfs_key)),
            };
            return Ok(Box::new(stream));
        }
    }

    // 1-RTT：加密 PFS 公钥交换 + padding。
    let length_cipher = nfs_aead.seal_next(&encode_length((PFS_EXCHANGE_LEN - 18) as u16))?;
    let (mlkem_decapsulation_key, mlkem_encapsulation_key) = MlKem768::generate_keypair();
    let mlkem_public = mlkem_encapsulation_key.to_bytes();
    let mut x25519_scalar = [0u8; 32];
    random_bytes(&mut x25519_scalar)?;
    let x25519_public = x25519(x25519_scalar, X25519_BASEPOINT_BYTES);
    let mut pfs_public = Vec::with_capacity(MLKEM_EK_LEN + X25519_LEN);
    pfs_public.extend_from_slice(mlkem_public.as_slice());
    pfs_public.extend_from_slice(&x25519_public);
    let pfs_public_cipher = nfs_aead.seal_next(&pfs_public)?;
    let padding_length_cipher =
        nfs_aead.seal_next(&encode_length((padding_length - 18) as u16))?;
    let padding_plain_len = padding_length - 18 - 16;
    let padding_cipher = nfs_aead.seal_next(&vec![0u8; padding_plain_len])?;
    if pfs_public_cipher.len() != PFS_EXCHANGE_LEN - 18
        || padding_length_cipher.len() != 18
        || padding_cipher.len() != padding_length - 18
    {
        return Err(Error::internal(
            "VLESS encryption: handshake segment size mismatch",
        ));
    }
    hello[iv_relays_len..iv_relays_len + 18].copy_from_slice(&length_cipher);
    hello[iv_relays_len + 18..iv_relays_len + PFS_EXCHANGE_LEN]
        .copy_from_slice(&pfs_public_cipher);
    let padding_start = iv_relays_len + PFS_EXCHANGE_LEN;
    hello[padding_start..padding_start + 18].copy_from_slice(&padding_length_cipher);
    hello[padding_start + 18..padding_start + 18 + padding_cipher.len()]
        .copy_from_slice(&padding_cipher);

    // 分段写出，制造与 TLS 类似的流量形态。
    if let Some(first) = padding_lens.first_mut() {
        *first += padding_start;
    } else {
        return Err(Error::internal(
            "VLESS encryption: padding plan is empty",
        ));
    }
    let mut written_total = 0usize;
    for (index, &segment_len) in padding_lens.iter().enumerate() {
        if segment_len > 0 {
            let end = written_total + segment_len;
            if end > hello.len() {
                return Err(Error::internal(
                    "VLESS encryption: padding plan exceeds handshake size",
                ));
            }
            conn.write_all(&hello[written_total..end])
                .await
                .map_err(|e| Error::Io(e).context("VLESS encryption: handshake write"))?;
            conn.flush()
                .await
                .map_err(|e| Error::Io(e).context("VLESS encryption: handshake flush"))?;
            written_total = end;
        }
        if let Some(gap) = padding_gaps.get(index) {
            if !gap.is_zero() {
                tokio::time::sleep(*gap).await;
            }
        }
    }
    if written_total != hello.len() {
        return Err(Error::internal(format!(
            "VLESS encryption: handshake wrote {written_total} of {} bytes",
            hello.len()
        )));
    }

    // 读取服务端 PFS 公钥（显式 MaxNonce），解封装得到 PFS 密钥。
    let mut encrypted_pfs = vec![0u8; SERVER_PFS_LEN];
    conn.read_exact(&mut encrypted_pfs)
        .await
        .map_err(|e| Error::Io(e).context("VLESS encryption: PFS public key read"))?;
    let server_pfs_public = nfs_aead.open_explicit(&MAX_NONCE, &encrypted_pfs)?;
    if server_pfs_public.len() != MLKEM_CT_LEN + X25519_LEN {
        return Err(Error::protocol(
            "VLESS encryption: invalid PFS public key length",
        ));
    }
    let mlkem_shared = mlkem_decapsulation_key
        .decapsulate_slice(&server_pfs_public[..MLKEM_CT_LEN])
        .map_err(|_| Error::protocol("VLESS encryption: ML-KEM decapsulation failed"))?;
    let peer_x25519: [u8; 32] = server_pfs_public
        [MLKEM_CT_LEN..MLKEM_CT_LEN + X25519_LEN]
        .try_into()
        .map_err(|_| Error::protocol("VLESS encryption: invalid server X25519 key"))?;
    let x25519_shared = x25519(x25519_scalar, peer_x25519);
    if x25519_shared == [0u8; 32] {
        return Err(Error::protocol(
            "VLESS encryption: degenerate X25519 shared secret",
        ));
    }
    let mut pfs_key = Vec::with_capacity(64);
    pfs_key.extend_from_slice(mlkem_shared.as_slice());
    pfs_key.extend_from_slice(&x25519_shared);
    let mut united_key = pfs_key.clone();
    united_key.extend_from_slice(&nfs_key);
    let upload = AeadState::new(&pfs_public, united_key.clone(), use_aes)?;
    let mut peer_aead = AeadState::new(&server_pfs_public, united_key.clone(), use_aes)?;

    // 服务端票据（16 字节明文，前 2 字节为 ticket 有效期秒数）。
    let mut encrypted_ticket = vec![0u8; 32];
    conn.read_exact(&mut encrypted_ticket)
        .await
        .map_err(|e| Error::Io(e).context("VLESS encryption: ticket read"))?;
    let ticket_plain = peer_aead.open_next(&encrypted_ticket)?;
    if ticket_plain.len() != 16 {
        return Err(Error::protocol("VLESS encryption: invalid ticket length"));
    }
    let seconds = decode_length(&ticket_plain[..2]) as u16;
    let ticket: [u8; 16] = ticket_plain
        .as_slice()
        .try_into()
        .map_err(|_| Error::protocol("VLESS encryption: invalid ticket length"))?;

    // 服务端下行 padding 长度：其密文长度就是客户端首次读取时要消费的字节数。
    let mut encrypted_length = vec![0u8; 18];
    conn.read_exact(&mut encrypted_length)
        .await
        .map_err(|e| Error::Io(e).context("VLESS encryption: padding length read"))?;
    let length_plain = peer_aead.open_next(&encrypted_length)?;
    if length_plain.len() != 2 {
        return Err(Error::protocol(
            "VLESS encryption: invalid padding length frame",
        ));
    }
    let peer_padding_len = decode_length(&length_plain);

    if config.zero_rtt && seconds > 0 {
        store_ticket(cache_key, pfs_key.clone(), ticket, seconds);
    }

    let xor_mode_random = config.xor_mode == 2;
    let (out_ctr, in_ctr) = if xor_mode_random {
        (
            Some(AesCtr::new(&united_key, &iv)),
            Some(AesCtr::new(&united_key, &ticket)),
        )
    } else {
        (None, None)
    };
    let stage = if peer_padding_len > 0 {
        ReadStage::PeerPadding {
            buf: Vec::with_capacity(peer_padding_len),
            total: peer_padding_len,
        }
    } else {
        ReadStage::Records(RecordParser::default())
    };
    let stream = CommonConn {
        io: conn,
        use_aes,
        key_material: Arc::new(united_key),
        upload,
        peer_aead: Some(peer_aead),
        out_ctr,
        in_ctr,
        xor_enabled: xor_mode_random,
        in_skip: if xor_mode_random { peer_padding_len } else { 0 },
        in_header_buf: [0u8; 5],
        in_header_len: 0,
        pre_write: Vec::new(),
        write_pending: Vec::new(),
        write_pos: 0,
        raw_in: Vec::new(),
        raw_pos: 0,
        plain_in: Vec::new(),
        plain_pos: 0,
        stage,
        out: Vec::new(),
        out_pos: 0,
        eof: false,
        zero_rtt: None,
    };
    Ok(Box::new(stream))
}

// ---------------------------------------------------------------------------
// 加密流（记录层 + XOR 层）
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RecordParser {
    header: [u8; 5],
    header_len: usize,
    body: Vec<u8>,
    body_len: Option<usize>,
}

enum ReadStage {
    /// 占位状态：`process_plain` 取出 stage 处理时使用。
    Empty,
    /// 0-RTT：读取服务端 16 字节随机数以派生下行 AEAD。
    ServerRandom { buf: [u8; 16], filled: usize },
    /// 1-RTT：读取并校验服务端下行 padding（推进 PeerAEAD 计数器）。
    PeerPadding { buf: Vec<u8>, total: usize },
    /// 正常记录层。
    Records(RecordParser),
}

struct CommonConn {
    io: BoxStream,
    use_aes: bool,
    key_material: Arc<Vec<u8>>,
    upload: AeadState,
    peer_aead: Option<AeadState>,
    out_ctr: Option<AesCtr>,
    in_ctr: Option<AesCtr>,
    xor_enabled: bool,
    in_skip: usize,
    in_header_buf: [u8; 5],
    in_header_len: usize,
    pre_write: Vec<u8>,
    write_pending: Vec<u8>,
    write_pos: usize,
    raw_in: Vec<u8>,
    raw_pos: usize,
    plain_in: Vec<u8>,
    plain_pos: usize,
    stage: ReadStage,
    out: Vec<u8>,
    out_pos: usize,
    eof: bool,
    /// 0-RTT 连接：记录 (缓存键, 使用的 PFS 密钥)，读取失败时让对应 ticket 失效。
    zero_rtt: Option<(String, Vec<u8>)>,
}

fn to_io_error(error: Error) -> io::Error {
    match error {
        Error::Io(io_error) => io_error,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}

impl CommonConn {
    /// 把 `raw_in` 中的原始字节解码到 `plain_in`（跳过控制段、还原被 XOR 的 5 字节记录头）。
    fn decode_raw(&mut self) -> bool {
        let mut progressed = false;
        loop {
            let available = self.raw_in.len() - self.raw_pos;
            if available == 0 {
                break;
            }
            if !self.xor_enabled {
                self.plain_in
                    .extend_from_slice(&self.raw_in[self.raw_pos..]);
                self.raw_pos = self.raw_in.len();
                progressed = true;
                break;
            }
            if self.in_skip > 0 {
                let take = available.min(self.in_skip);
                self.plain_in
                    .extend_from_slice(&self.raw_in[self.raw_pos..self.raw_pos + take]);
                self.raw_pos += take;
                self.in_skip -= take;
                progressed = true;
                continue;
            }
            let needed = 5 - self.in_header_len;
            let take = available.min(needed);
            let ctr = match self.in_ctr.as_mut() {
                Some(ctr) => ctr,
                None => break,
            };
            ctr.xor(&mut self.raw_in[self.raw_pos..self.raw_pos + take]);
            self.in_header_buf[self.in_header_len..self.in_header_len + take]
                .copy_from_slice(&self.raw_in[self.raw_pos..self.raw_pos + take]);
            self.in_header_len += take;
            self.raw_pos += take;
            progressed = true;
            if self.in_header_len == 5 {
                let body_len = decode_xor_header_len(&self.in_header_buf);
                self.plain_in.extend_from_slice(&self.in_header_buf);
                self.in_header_len = 0;
                self.in_skip = body_len;
            }
        }
        if self.raw_pos == self.raw_in.len() {
            self.raw_in.clear();
            self.raw_pos = 0;
        } else if self.raw_pos > 65536 {
            self.raw_in.drain(..self.raw_pos);
            self.raw_pos = 0;
        }
        progressed
    }

    /// 从 `plain_in` 消费已解 XOR 的逻辑流：握手尾部（随机数 / padding）与记录帧。
    fn process_plain(&mut self) -> io::Result<bool> {
        let mut progressed = false;
        loop {
            let mut stage = std::mem::replace(&mut self.stage, ReadStage::Empty);
            let available = self.plain_in.len() - self.plain_pos;
            let mut keep_going = false;
            match &mut stage {
                ReadStage::Empty => {}
                ReadStage::ServerRandom { buf, filled } => {
                    if available > 0 {
                        let take = available.min(16 - *filled);
                        buf[*filled..*filled + take]
                            .copy_from_slice(&self.plain_in[self.plain_pos..self.plain_pos + take]);
                        *filled += take;
                        self.plain_pos += take;
                        progressed = true;
                        if *filled == 16 {
                            let seed = *buf;
                            match AeadState::new(
                                &seed,
                                self.key_material.as_ref().clone(),
                                self.use_aes,
                            ) {
                                Ok(aead) => self.peer_aead = Some(aead),
                                Err(error) => {
                                    self.stage = stage;
                                    return Err(to_io_error(error));
                                }
                            }
                            if self.xor_enabled {
                                self.in_ctr = Some(AesCtr::new(&self.key_material, &seed));
                            }
                            stage = ReadStage::Records(RecordParser::default());
                            keep_going = true;
                        }
                    }
                }
                ReadStage::PeerPadding { buf, total } => {
                    if available > 0 {
                        let take = available.min(*total - buf.len());
                        buf.extend_from_slice(&self.plain_in[self.plain_pos..self.plain_pos + take]);
                        self.plain_pos += take;
                        progressed = true;
                        if buf.len() == *total {
                            let padding = std::mem::take(buf);
                            let opened = match self.peer_aead.as_mut() {
                                Some(aead) => aead.open_next(&padding),
                                None => Err(Error::internal(
                                    "VLESS encryption: missing peer AEAD for padding",
                                )),
                            };
                            if let Err(error) = opened {
                                self.stage = stage;
                                return Err(to_io_error(error));
                            }
                            stage = ReadStage::Records(RecordParser::default());
                            keep_going = true;
                        }
                    }
                }
                ReadStage::Records(parser) => {
                    if parser.body_len.is_none() {
                        if available > 0 && parser.header_len < 5 {
                            let take = available.min(5 - parser.header_len);
                            parser.header[parser.header_len..parser.header_len + take]
                                .copy_from_slice(
                                    &self.plain_in[self.plain_pos..self.plain_pos + take],
                                );
                            parser.header_len += take;
                            self.plain_pos += take;
                            progressed = true;
                            if parser.header_len == 5 {
                                match decode_record_len(&parser.header) {
                                    Ok(length) => parser.body_len = Some(length),
                                    Err(error) => {
                                        self.stage = stage;
                                        return Err(to_io_error(error));
                                    }
                                }
                                keep_going = true;
                            }
                        }
                    } else if available > 0 {
                        let total = parser.body_len.unwrap_or(0);
                        if parser.body.len() < total {
                            let take = available.min(total - parser.body.len());
                            parser
                                .body
                                .extend_from_slice(&self.plain_in[self.plain_pos..self.plain_pos + take]);
                            self.plain_pos += take;
                            progressed = true;
                        }
                        if parser.body.len() == total {
                            let header = parser.header;
                            let body = std::mem::take(&mut parser.body);
                            let opened = match self.peer_aead.as_mut() {
                                Some(aead) => aead.open_frame(&header, &body),
                                None => Err(Error::internal(
                                    "VLESS encryption: missing peer AEAD for record",
                                )),
                            };
                            match opened {
                                Ok(plaintext) => self.out.extend_from_slice(&plaintext),
                                Err(error) => {
                                    self.stage = stage;
                                    return Err(to_io_error(error));
                                }
                            }
                            *parser = RecordParser::default();
                            keep_going = true;
                        }
                    }
                }
            }
            self.stage = stage;
            if self.plain_pos == self.plain_in.len() {
                self.plain_in.clear();
                self.plain_pos = 0;
            } else if self.plain_pos > 65536 {
                self.plain_in.drain(..self.plain_pos);
                self.plain_pos = 0;
            }
            if !keep_going {
                break;
            }
        }
        Ok(progressed)
    }

    fn has_partial_data(&self) -> bool {
        if self.raw_pos < self.raw_in.len()
            || self.in_header_len > 0
            || self.plain_pos < self.plain_in.len()
        {
            return true;
        }
        match &self.stage {
            ReadStage::Empty => false,
            ReadStage::ServerRandom { filled, .. } => *filled > 0,
            ReadStage::PeerPadding { buf, .. } => !buf.is_empty(),
            ReadStage::Records(parser) => parser.header_len > 0 || parser.body_len.is_some(),
        }
    }

    fn expire_zero_rtt(&self) {
        if let Some((cache_key, pfs_key)) = &self.zero_rtt {
            expire_ticket_if_matches(cache_key, pfs_key);
        }
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_pending.len() {
            let Self {
                io,
                write_pending,
                write_pos,
                ..
            } = self;
            let written = match Pin::new(io).poll_write(cx, &write_pending[*write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(written)) => written,
            };
            if written == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "VLESS encryption: failed to write frame",
                )));
            }
            *write_pos += written;
        }
        self.write_pending.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for CommonConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.out_pos < this.out.len() {
                let take = (this.out.len() - this.out_pos).min(buf.remaining());
                buf.put_slice(&this.out[this.out_pos..this.out_pos + take]);
                this.out_pos += take;
                if this.out_pos == this.out.len() {
                    this.out.clear();
                    this.out_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let processed = match this.process_plain() {
                Ok(processed) => processed,
                Err(error) => {
                    this.expire_zero_rtt();
                    return Poll::Ready(Err(error));
                }
            };
            if this.out_pos < this.out.len() {
                continue;
            }
            let decoded = this.decode_raw();
            if processed || decoded {
                continue;
            }
            let mut temp = [0u8; 16384];
            let mut read_buf = ReadBuf::new(&mut temp);
            match Pin::new(&mut this.io).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    this.expire_zero_rtt();
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled().len();
                    if filled == 0 {
                        this.eof = true;
                        if this.has_partial_data() {
                            this.expire_zero_rtt();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "VLESS encryption: connection closed mid-record",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_in.extend_from_slice(&temp[..filled]);
                }
            }
        }
    }
}

impl AsyncWrite for CommonConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        let take = buf.len().min(MAX_FRAME_PLAINTEXT);
        let header = encode_record_header(take + 16);
        let ciphertext = match this.upload.seal_frame(&header, &buf[..take]) {
            Ok(ciphertext) => ciphertext,
            Err(error) => return Poll::Ready(Err(to_io_error(error))),
        };
        let prefix_len = this.pre_write.len();
        this.write_pending.clear();
        this.write_pending
            .reserve(prefix_len + 5 + ciphertext.len());
        this.write_pending.extend_from_slice(&this.pre_write);
        this.pre_write.clear();
        this.write_pending.extend_from_slice(&header);
        this.write_pending.extend_from_slice(&ciphertext);
        if let Some(ctr) = this.out_ctr.as_mut() {
            ctr.xor(&mut this.write_pending[prefix_len..prefix_len + 5]);
        }
        this.write_pos = 0;
        match this.poll_flush_pending(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "vless_encryption_tests.rs"]
mod tests;
