#!/usr/bin/env bash
# 在 WSL 中对 Linux 目标运行 cargo check / clippy，用于验证仅 Linux 编译的条件代码。
# 用法：bash scripts/check-router.sh [triple]
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export NO_PROXY='*'
export HTTPS_PROXY=''
export HTTP_PROXY=''
export https_proxy=''
export http_proxy=''

ROOT="${BR_ROOT:-/mnt/e/ToolDevelop/BoomingRouter}"
export CARGO_TARGET_DIR="${BR_TARGET_DIR:-$HOME/br-router-target}"
TC="$HOME/toolchains"
TRIPLE="${1:-armv7-unknown-linux-musleabihf}"

case "$TRIPLE" in
  x86_64-unknown-linux-musl)
    PREFIX=x86_64-linux-musl; DIR="$TC/x86_64-linux-musl-cross"; LOWER=x86_64_unknown_linux_musl ;;
  aarch64-unknown-linux-musl)
    PREFIX=aarch64-linux-musl; DIR="$TC/aarch64-linux-musl-cross"; LOWER=aarch64_unknown_linux_musl ;;
  armv7-unknown-linux-musleabihf)
    PREFIX=arm-linux-musleabihf; DIR="$TC/arm-linux-musleabihf-cross"; LOWER=armv7_unknown_linux_musleabihf ;;
  *) echo "[check] unsupported target: $TRIPLE" >&2; exit 1 ;;
esac

UPPER="$(echo "$TRIPLE" | tr '[:lower:]-' '[:upper:]_')"
export "CARGO_TARGET_${UPPER}_LINKER=$DIR/bin/$PREFIX-gcc"
export "CC_${LOWER}=$DIR/bin/$PREFIX-gcc"
export "AR_${LOWER}=$DIR/bin/$PREFIX-ar"

cd "$ROOT"
# WSL 工具链默认未安装 clippy，这里用 cargo check 验证 Linux 条件代码；
# 警告由输出中的 warning 行人工确认（需要 clippy 时先 rustup component add clippy）。
cargo check --target "$TRIPLE" -p br-daemon -p br-cli
