#!/bin/sh
# BOOMRouter 路由器版安装脚本（OpenWrt / 通用 Linux，需要 root）
#
# 用法：
#   sh install.sh
#
# 脚本会：
#   1. 按本机架构选择 dist/router/<triple>/ 下的静态二进制
#   2. 安装 BOOMRouter-daemon / BOOMRouter-cli 到 /usr/local/bin
#   3. 首次安装时写入 /etc/boomingrouter/BOOMRouter.conf（来自 BOOMRouter.conf.sample）
#   4. 注册并启动系统服务（OpenWrt 用 procd，systemd 发行版用 systemd）
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN_ROOT="${BR_BIN_DIR:-$SCRIPT_DIR/..}"
INSTALL_BIN=/usr/local/bin
CONF_DIR=/etc/boomingrouter
CONF="$CONF_DIR/BOOMRouter.conf"

if [ "$(id -u)" -ne 0 ]; then
  echo "[install] please run as root" >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64|amd64) TRIPLE=x86_64-unknown-linux-musl ;;
  aarch64|arm64) TRIPLE=aarch64-unknown-linux-musl ;;
  armv7l|armv7*) TRIPLE=armv7-unknown-linux-musleabihf ;;
  *)
    echo "[install] unsupported architecture: $(uname -m)" >&2
    exit 1
    ;;
esac

SRC_DIR="$BIN_ROOT/$TRIPLE"
if [ ! -f "$SRC_DIR/BOOMRouter-daemon" ]; then
  # 兼容把脚本和二进制放在同一目录的扁平布局
  if [ -f "$SCRIPT_DIR/$TRIPLE/BOOMRouter-daemon" ]; then
    SRC_DIR="$SCRIPT_DIR/$TRIPLE"
  else
    echo "[install] binaries not found: $SRC_DIR/BOOMRouter-daemon" >&2
    echo "[install] set BR_BIN_DIR to the directory that contains <triple>/ subdirectories" >&2
    exit 1
  fi
fi

echo "[install] installing $TRIPLE binaries to $INSTALL_BIN"
mkdir -p "$INSTALL_BIN" "$CONF_DIR"
cp "$SRC_DIR/BOOMRouter-daemon" "$INSTALL_BIN/BOOMRouter-daemon"
cp "$SRC_DIR/BOOMRouter-cli" "$INSTALL_BIN/BOOMRouter-cli"
chmod 755 "$INSTALL_BIN/BOOMRouter-daemon" "$INSTALL_BIN/BOOMRouter-cli"

if [ ! -f "$CONF" ]; then
  if [ -f "$SCRIPT_DIR/BOOMRouter.conf.sample" ]; then
    cp "$SCRIPT_DIR/BOOMRouter.conf.sample" "$CONF"
  elif [ -f "$SCRIPT_DIR/../BOOMRouter.conf.sample" ]; then
    cp "$SCRIPT_DIR/../BOOMRouter.conf.sample" "$CONF"
  else
    echo "[install] BOOMRouter.conf.sample not found, creating a minimal config"
    cat > "$CONF" <<'EOF'
listen 0.0.0.0:10808
api 0.0.0.0:49090
default proxy
strategy manual
tun on
EOF
  fi
  chmod 600 "$CONF"
  echo "[install] wrote default config: $CONF"
else
  echo "[install] keeping existing config: $CONF"
fi

# 检查依赖：ip 命令（iproute2 / OpenWrt ip-full）
# 检查 TUN 设备（Linux 网络配置走 rtnetlink，不依赖 ip 命令）
if [ ! -e /dev/net/tun ]; then
  echo "[install] WARNING: /dev/net/tun not found; TUN mode needs kernel CONFIG_TUN (OpenWrt: opkg install kmod-tun)" >&2
  echo "[install] WARNING: the daemon will skip TUN and keep the local proxy port working" >&2
fi

# 注册并启动服务
if [ -f /etc/rc.common ]; then
  echo "[install] OpenWrt detected: installing procd service"
  cp "$SCRIPT_DIR/BOOMRouter-daemon.init" /etc/init.d/BOOMRouter-daemon
  chmod 755 /etc/init.d/BOOMRouter-daemon
  /etc/init.d/BOOMRouter-daemon enable
  /etc/init.d/BOOMRouter-daemon restart
  echo "[install] service enabled: /etc/init.d/BOOMRouter-daemon"
elif command -v systemctl >/dev/null 2>&1; then
  echo "[install] systemd detected: installing service"
  cp "$SCRIPT_DIR/BOOMRouter-daemon.service" /etc/systemd/system/BOOMRouter-daemon.service
  systemctl daemon-reload
  systemctl enable --now BOOMRouter-daemon
  echo "[install] service enabled: systemctl status BOOMRouter-daemon"
else
  echo "[install] no init system detected; start manually:"
  echo "  $INSTALL_BIN/BOOMRouter-daemon --config $CONF"
fi

echo "[install] done"
echo "[install] web panel: http://<router-ip>:49090/ui"
echo "[install] local proxy: <router-ip>:10808 (SOCKS5 + HTTP)"
