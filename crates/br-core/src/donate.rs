//! 赞赏收款码：密文内嵌、进程内解密。
//!
//! 背景：赞赏码是一张固定的二维码图片，此前以**明文 PNG** 的形式随二进制分发
//! （桌面端还允许用程序同目录的 `wechat-pay.png` 覆盖它）。这有两个问题：
//!
//! 1. **可被替换**：同目录放一张同名 PNG 就能把收款码换成别人的，
//!    程序完全不会察觉。
//! 2. **可被窃取**：明文 PNG 在磁盘上一眼就能看到、随手拷走。
//!
//! 现在收款码只以密文形式内嵌（[`QR_BLOB`]），由 [`qr_png`] 在进程内解密：
//!
//! * 磁盘 / 安装包里没有任何明文图片；
//! * AEAD 标签保证密文被改动（换成别的图）时解密**直接失败**，不会显示错误内容；
//! * 调用方（守护进程 / 桌面端 / Android）拿到的都是内存中的字节，
//!   没有任何「外置文件优先」的旁路。

use std::sync::OnceLock;

mod donate_key;

/// 赞赏收款码的密文：`nonce(12) || AES-256-GCM 密文 || 标签(16)`。
///
/// 由 `cargo run -p br-core --example pack_donate -- <明文PNG>` 生成。
const QR_BLOB: &[u8] = include_bytes!("../assets/donate-qr.bin");

/// 赞赏收款码的解密错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DonateError {
    /// 密文长度或格式非法。
    Format(String),
    /// 密钥派生或 AEAD 解密失败（含密文被篡改、被替换）。
    Crypto(String),
}

impl std::fmt::Display for DonateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DonateError::Format(message) => write!(formatter, "赞赏码资源格式错误：{message}"),
            DonateError::Crypto(message) => write!(formatter, "赞赏码解密失败：{message}"),
        }
    }
}

impl std::error::Error for DonateError {}

/// 取解密后的 PNG 字节。
///
/// * 结果在整个进程生命周期内只解密一次，之后复用；
/// * 返回的是 `'static` 切片，方便直接交给 HTTP 响应、纹理加载或 JNI。
pub fn qr_png() -> Result<&'static [u8], DonateError> {
    static CACHE: OnceLock<Result<&'static [u8], DonateError>> = OnceLock::new();
    CACHE
        .get_or_init(|| match donate_key::open(QR_BLOB) {
            Ok(bytes) => {
                let leaked: &'static [u8] = Box::leak(bytes.into_boxed_slice());
                Ok(leaked)
            }
            Err(message) => Err(DonateError::Crypto(message)),
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 密文本身不得是明文 PNG（否则等于没加密）。
    #[test]
    fn blob_is_not_plaintext_png() {
        assert!(
            !QR_BLOB.starts_with(b"\x89PNG"),
            "赞赏码必须以密文形式内嵌"
        );
        assert!(
            QR_BLOB.len() > 16,
            "密文长度应包含 nonce 与 AEAD 标签"
        );
    }

    /// 正常路径：解密出可用的 PNG。
    #[test]
    fn qr_png_decrypts_to_png_bytes() {
        let png = qr_png().expect("赞赏码应能解密");
        assert_eq!(&png[..4], b"\x89PNG", "解密结果应是 PNG");
        assert!(png.len() > 1024, "PNG 体积过小：{} 字节", png.len());
        // PNG 结尾固定是 IEND 块
        assert!(
            png.windows(4).any(|window| window == b"IEND"),
            "PNG 应以 IEND 块结束"
        );
    }

    /// 重复调用返回同一份缓存，不重复解密。
    #[test]
    fn qr_png_is_cached() {
        let first = qr_png().expect("赞赏码应能解密");
        let second = qr_png().expect("赞赏码应能解密");
        assert_eq!(first.as_ptr(), second.as_ptr());
    }

    /// 篡改密文（换图）必须解密失败。
    #[test]
    fn tampered_blob_is_rejected() {
        let mut tampered = QR_BLOB.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        let error = donate_key::open(&tampered).expect_err("篡改后的密文必须解密失败");
        assert!(error.contains("open failed"), "错误信息应说明解密失败：{error}");
    }

    /// 截断的密文必须被拒绝。
    #[test]
    fn truncated_blob_is_rejected() {
        let error = donate_key::open(&QR_BLOB[..8]).expect_err("截断的密文必须解密失败");
        assert!(error.contains("too short"), "错误信息应说明长度不足：{error}");
    }

    /// 密钥派生稳定：同一份常量每次派生出同一把密钥。
    #[test]
    fn key_derivation_is_stable() {
        let first = donate_key::derive_key().expect("密钥派生应成功");
        let second = donate_key::derive_key().expect("密钥派生应成功");
        assert_eq!(first, second);
        assert_eq!(first.len(), 32);
    }

    /// 往返一致性：刚加密出来的密文能被解开。
    #[test]
    fn seal_open_round_trip() {
        let plaintext = b"boomingrouter donate round trip";
        let blob = donate_key::seal(plaintext).expect("加密应成功");
        let decrypted = donate_key::open(&blob).expect("解密应成功");
        assert_eq!(decrypted, plaintext);
    }
}
