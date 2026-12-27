#!/usr/bin/env bash
# BOOMRouter 路由器版本构建脚本（在 WSL / Linux 上运行）
#
# 交叉编译目标：
#   x86_64-unknown-linux-musl      (x86_64 软路由 / 迷你主机)
#   aarch64-unknown-linux-musl     (ARM64 路由器 / 树莓派 4+)
#   armv7-unknown-linux-musleabihf (32 位 ARM 路由器 / 树莓派 2/3)
#
# 产物：dist/router/<triple>/BOOMRouter-daemon 与 BOOMRouter-cli（静态链接，无 libc 依赖）。
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"

ROOT="${BR_ROOT:-/mnt/e/ToolDevelop/BoomingRouter}"
DIST="$ROOT/dist/router"
export CARGO_TARGET_DIR="${BR_TARGET_DIR:-$HOME/br-router-target}"
TC="$HOME/toolchains"

if ! command -v cargo >/dev/null 2>&1; then
  echo "[router] cargo not found, run wsl-setup.sh first" >&2
  exit 1
fi

build_one() {
  local triple="$1"
  local prefix="$2"
  local tool_dir="$3"
  local upper="${triple^^}"
  upper="${upper//-/_}"
  local lower="${triple//-/_}"
  local gcc="$tool_dir/bin/$prefix-gcc"
  local ar="$tool_dir/bin/$prefix-ar"

  if [ ! -x "$gcc" ]; then
    echo "[router] missing cross compiler: $gcc" >&2
    exit 1
  fi

  export "CARGO_TARGET_${upper}_LINKER=$gcc"
  export "CC_${lower}=$gcc"
  export "AR_${lower}=$ar"

  echo "[router] building $triple"
  cargo build --release --manifest-path "$ROOT/Cargo.toml" --target "$triple" -p br-daemon -p br-cli -p br-relay

  mkdir -p "$DIST/$triple"
  cp "$CARGO_TARGET_DIR/$triple/release/BOOMRouter-daemon" "$DIST/$triple/BOOMRouter-daemon"
  cp "$CARGO_TARGET_DIR/$triple/release/BOOMRouter-cli" "$DIST/$triple/BOOMRouter-cli"
cp "$CARGO_TARGET_DIR/$triple/release/BOOMRouter-relay" "$DIST/$triple/BOOMRouter-relay"
  chmod +x "$DIST/$triple/BOOMRouter-daemon" "$DIST/$triple/BOOMRouter-cli" "$DIST/$triple/BOOMRouter-relay"
  ls -lh "$DIST/$triple/BOOMRouter-daemon" "$DIST/$triple/BOOMRouter-cli" "$DIST/$triple/BOOMRouter-relay"
}

# 只构建指定目标：./build-router.sh aarch64-unknown-linux-musl
if [ "$#" -gt 0 ]; then
  for triple in "$@"; do
    case "$triple" in
      x86_64-unknown-linux-musl)
        build_one "$triple" x86_64-linux-musl "$TC/x86_64-linux-musl-cross" ;;
      aarch64-unknown-linux-musl)
        build_one "$triple" aarch64-linux-musl "$TC/aarch64-linux-musl-cross" ;;
      armv7-unknown-linux-musleabihf)
        build_one "$triple" arm-linux-musleabihf "$TC/arm-linux-musleabihf-cross" ;;
      *)
        echo "[router] unsupported target: $triple" >&2
        exit 1 ;;
    esac
  done
else
  build_one x86_64-unknown-linux-musl x86_64-linux-musl "$TC/x86_64-linux-musl-cross"
  build_one aarch64-unknown-linux-musl aarch64-linux-musl "$TC/aarch64-linux-musl-cross"
  build_one armv7-unknown-linux-musleabihf arm-linux-musleabihf "$TC/arm-linux-musleabihf-cross"
fi

echo "[router] DONE: $DIST"
