//! rustc 包装器：给每一次 rustc 调用追加 `--sysroot <ASCII 路径>`。
//!
//! 为什么需要它：工具链装在含中文的目录（`C:\Users\徐鹏\.rustup`）时，MinGW 的 ld
//! 在链接行过长（走临时响应文件）的情况下无法解析路径，报 `cannot find libstd-*.rlib`。
//! 用 `--sysroot` 指向一个纯 ASCII 的目录联接即可规避。
//!
//! 为什么不能只用 RUSTFLAGS：全局 cargo 配置里设了 `build.target`，此时 cargo 不会把
//! rustflags 应用到宿主产物（proc-macro、build script），`serde_derive` 这类
//! proc-macro 仍然会用原始 sysroot 链接而失败。`RUSTC_WRAPPER` 对所有 rustc 调用生效。
//!
//! 用法（由 scripts/build.ps1 完成）：编译本文件，设置
//! `RUSTC_WRAPPER=<本程序>` 与 `BR_RUSTC_SYSROOT=<ASCII sysroot>`。

use std::env;
use std::ffi::OsString;
use std::process::{Command, exit};

fn main() {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let Some(rustc) = args.first() else {
        eprintln!("rustc-wrapper: expected the rustc path as the first argument");
        exit(2);
    };
    let rest = &args[1..];
    let sysroot = env::var_os("BR_RUSTC_SYSROOT").filter(|value| !value.is_empty());

    // `--sysroot` 必须出现在 crate 参数分隔符 `--` 之前
    let mut forwarded: Vec<OsString> = Vec::with_capacity(rest.len() + 2);
    let mut inserted = sysroot.is_none();
    for argument in rest {
        if !inserted && argument == "--" {
            if let Some(sysroot) = &sysroot {
                forwarded.push(OsString::from("--sysroot"));
                forwarded.push(sysroot.clone());
            }
            inserted = true;
        }
        forwarded.push(argument.clone());
    }
    if !inserted {
        if let Some(sysroot) = &sysroot {
            forwarded.push(OsString::from("--sysroot"));
            forwarded.push(sysroot.clone());
        }
    }

    let status = Command::new(rustc).args(&forwarded).status();
    match status {
        Ok(status) => exit(status.code().unwrap_or(1)),
        Err(error) => {
            eprintln!("rustc-wrapper: failed to run {rustc:?}: {error}");
            exit(1);
        }
    }
}
