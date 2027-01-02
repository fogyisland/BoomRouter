//! 构建期工具：把明文赞赏收款码 PNG 打包成 `crates/br-core/assets/donate-qr.bin`。
//!
//! 运行期只解密、不加密，因此这个入口放在 `examples/` 下，
//! 不会进入任何被分发的二进制。
//!
//! 用法（在仓库根目录执行）：
//!
//! ```text
//! cargo run -p br-core --example pack_donate -- <明文PNG路径> [输出路径]
//! ```
//!
//! 默认输出路径为 `crates/br-core/assets/donate-qr.bin`。
//!
//! 明文 PNG **不入库**（见 `.gitignore` 的 `/assets-src/`），
//! 只有打包后的密文会随二进制分发。

// 密钥材料与 AEAD 封装与运行期共用同一份实现：
// 这里直接展开源文件，使 `pub(crate)` 可见性在示例 crate 内同样成立。
include!("../src/donate/donate_key.rs");

use std::fs;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(input) = args.next() else {
        eprintln!("用法：pack_donate <明文PNG路径> [输出路径]");
        return ExitCode::from(2);
    };
    let output = args
        .next()
        .unwrap_or_else(|| "crates/br-core/assets/donate-qr.bin".to_string());

    let plaintext = match fs::read(&input) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("[pack_donate] 读取 {input} 失败：{error}");
            return ExitCode::FAILURE;
        }
    };
    if !plaintext.starts_with(b"\x89PNG") {
        eprintln!("[pack_donate] {input} 不是 PNG 文件");
        return ExitCode::FAILURE;
    }

    let blob = match seal(&plaintext) {
        Ok(blob) => blob,
        Err(error) => {
            eprintln!("[pack_donate] 加密失败：{error}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(parent) = std::path::Path::new(&output).parent() {
        if let Err(error) = fs::create_dir_all(parent) {
            eprintln!("[pack_donate] 创建目录 {} 失败：{error}", parent.display());
            return ExitCode::FAILURE;
        }
    }
    if let Err(error) = fs::write(&output, &blob) {
        eprintln!("[pack_donate] 写入 {output} 失败：{error}");
        return ExitCode::FAILURE;
    }
    println!(
        "[pack_donate] 已写入 {output}（{} 字节，源图 {} 字节）",
        blob.len(),
        plaintext.len()
    );
    ExitCode::SUCCESS
}
