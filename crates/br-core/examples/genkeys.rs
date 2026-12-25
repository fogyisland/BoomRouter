//! 生成 VLESS Encryption 测试密钥对。
//!
//! 输出：
//! - `x25519_private` / `x25519_public`：32 字节 X25519 标量与公钥（base64url，无填充）
//! - `mlkem768_seed` / `mlkem768_public`：64 字节 ML-KEM-768 种子与 1184 字节封装公钥
//!
//! Xray 服务端入站的 `decryption` 用私钥（`mlkem768x25519plus.<mode>.<seconds>.<private>`），
//! 客户端 `encryption` / `vless://` 链接用公钥（`mlkem768x25519plus.<mode>.<rtt>.<public>`）。

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ml_kem::kem::KeyExport;
use ml_kem::{DecapsulationKey, MlKem768, Seed};
use ring::rand::{SecureRandom, SystemRandom};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

fn fill(rng: &SystemRandom, dest: &mut [u8]) -> Result<(), Box<dyn std::error::Error>> {
    rng.fill(dest)
        .map_err(|_| "system random source failed".into())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rng = SystemRandom::new();

    let mut scalar = [0u8; 32];
    fill(&rng, &mut scalar)?;
    let public = x25519(scalar, X25519_BASEPOINT_BYTES);
    println!("x25519_private={}", URL_SAFE_NO_PAD.encode(scalar));
    println!("x25519_public={}", URL_SAFE_NO_PAD.encode(public));

    let mut seed = [0u8; 64];
    fill(&rng, &mut seed)?;
    let seed_array = Seed::try_from(seed.as_slice())
        .map_err(|_| "failed to build ML-KEM-768 seed")?;
    let decapsulation = DecapsulationKey::<MlKem768>::from_seed(seed_array);
    let encapsulation = decapsulation.encapsulation_key().to_bytes();
    println!("mlkem768_seed={}", URL_SAFE_NO_PAD.encode(seed));
    println!(
        "mlkem768_public={}",
        URL_SAFE_NO_PAD.encode(encapsulation.as_slice())
    );

    Ok(())
}
