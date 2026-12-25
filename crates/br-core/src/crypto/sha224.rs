//! SHA-224 摘要（Trojan 协议用 `hex(SHA224(password))` 作为认证串）。
//!
//! SHA-224 与 SHA-256 共用压缩函数，区别只在初始向量与输出长度，
//! 因此这里复用同一套轮函数实现两种长度。

/// SHA-224 摘要长度（字节）。
pub const DIGEST_LEN: usize = 28;
/// 分组长度（字节）。
const BLOCK_LEN: usize = 64;

/// SHA-224 初始向量。
const IV: [u32; 8] = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
];

/// 轮函数常量（前 64 个素数立方根的小数部分）。
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// 计算 SHA-224 摘要。
pub fn digest(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut state = IV;
    let mut block = [0u8; BLOCK_LEN];

    let full_blocks = data.len() / BLOCK_LEN;
    for index in 0..full_blocks {
        block.copy_from_slice(&data[index * BLOCK_LEN..(index + 1) * BLOCK_LEN]);
        compress(&mut state, &block);
    }

    // 填充：0x80 + 0x00… + 长度（bit）大端。
    let rest = &data[full_blocks * BLOCK_LEN..];
    let mut tail = [0u8; BLOCK_LEN * 2];
    let mut tail_len = rest.len();
    tail[..tail_len].copy_from_slice(rest);
    tail[tail_len] = 0x80;
    tail_len += 1;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    // 长度始终写在第一个分组的末尾（56..64），中间用 0x00 填充；
    // 若剩余空间不足 8 字节，则需要额外的第二个分组。
    let padded = if tail_len + 8 > BLOCK_LEN {
        BLOCK_LEN * 2
    } else {
        BLOCK_LEN
    };
    tail[padded - 8..padded].copy_from_slice(&bit_len.to_be_bytes());
    let block_count = padded / BLOCK_LEN;
    for index in 0..block_count {
        block.copy_from_slice(&tail[index * BLOCK_LEN..(index + 1) * BLOCK_LEN]);
        compress(&mut state, &block);
    }

    let mut out = [0u8; DIGEST_LEN];
    for (index, word) in state.iter().enumerate() {
        let bytes = word.to_be_bytes();
        for (offset, byte) in bytes.iter().enumerate() {
            let position = index * 4 + offset;
            if position >= DIGEST_LEN {
                // SHA-224 只输出 28 字节（状态的最后 4 字节被截断）。
                break;
            }
            out[position] = *byte;
        }
    }
    out
}

/// 计算 SHA-224 摘要并输出小写十六进制（Trojan 认证串格式）。
pub fn hex(data: &[u8]) -> String {
    let digest = digest(data);
    let mut out = String::with_capacity(DIGEST_LEN * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// SHA-256 压缩函数的一轮。
fn compress(state: &mut [u32; 8], block: &[u8; BLOCK_LEN]) {
    let mut w = [0u32; 64];
    for index in 0..16 {
        w[index] = u32::from_be_bytes([
            block[index * 4],
            block[index * 4 + 1],
            block[index * 4 + 2],
            block[index * 4 + 3],
        ]);
    }
    for index in 16..64 {
        let s0 = w[index - 15].rotate_right(7)
            ^ w[index - 15].rotate_right(18)
            ^ (w[index - 15] >> 3);
        let s1 = w[index - 2].rotate_right(17)
            ^ w[index - 2].rotate_right(19)
            ^ (w[index - 2] >> 10);
        w[index] = w[index - 16]
            .wrapping_add(s0)
            .wrapping_add(w[index - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for index in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[index])
            .wrapping_add(w[index]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256 初始向量（仅用于自检压缩函数与填充逻辑）。
    const IV256: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    /// 用同一套压缩函数计算 SHA-256（仅测试用），验证核心实现无误。
    fn sha256(data: &[u8]) -> String {
        let mut state = IV256;
        let mut message = data.to_vec();
        let bit_len = (data.len() as u64).wrapping_mul(8);
        message.push(0x80);
        while message.len() % BLOCK_LEN != 56 {
            message.push(0);
        }
        message.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in message.chunks(BLOCK_LEN) {
            let mut block = [0u8; BLOCK_LEN];
            block.copy_from_slice(chunk);
            compress(&mut state, &block);
        }
        let mut out = String::new();
        for word in state.iter() {
            for byte in word.to_be_bytes() {
                out.push_str(&format!("{byte:02x}"));
            }
        }
        out
    }

    #[test]
    fn sha256_core_matches_reference() {
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn matches_known_vectors() {
        assert_eq!(
            hex(b"abc"),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            hex(b""),
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
        assert_eq!(
            hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525"
        );
    }

    #[test]
    fn handles_multi_block_input() {
        let data = vec![b'a'; 1000];
        assert_eq!(
            hex(&data),
            "4e8f0ce90b64661a2b5e84be6d93a7d9b76871062f1814433d04a03d"
        );
    }
}
