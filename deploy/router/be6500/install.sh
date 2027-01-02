#!/bin/sh
# BOOMRouter · 小米 BE6500（RN02，MiWiFi 原厂固件）安装脚本
#
# 用法：SSH 登录路由器（root）后执行
#   sh install.sh
#
# 设计要点：
#   * MiWiFi 的 / 是只读 squashfs、/etc 是重启清空的 ramfs，
#     只有 /data 持久化，因此程序、配置、日志、脚本全部装到 /data/boomingrouter；
#   * 不依赖 opkg / iproute2 / ip 命令：网络配置由 BOOMRouter-daemon 内部
#     rtnetlink 完成，TUN 设备节点缺失时尝试 mknod 创建；
#   * 通过 /etc/crontabs/root 每分钟调用 ensure.sh 拉起并守护进程
#     （MiWiFi 上 /etc/crontabs 是持久绑定挂载，重启后定时任务仍存在）。
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BASE=/data/boomingrouter
BIN_DIR="$BASE/bin"
LOG_DIR="$BASE/log"
RUN_DIR="$BASE/run"
CONF="$BASE/BOOMRouter.conf"
CRON_FILE=/etc/crontabs/root
CRON_LINE="* * * * * /bin/sh $BASE/ensure.sh"

if [ "$(id -u)" -ne 0 ]; then
  echo "[install] 请以 root 身份运行（解锁 SSH 后默认即 root）" >&2
  exit 1
fi

if [ ! -d /data ]; then
  echo "[install] 未找到 /data 分区，本脚本仅适用于小米 BE6500（MiWiFi 原厂固件）" >&2
  exit 1
fi
if [ ! -w /data ]; then
  echo "[install] /data 不可写，请检查挂载状态（mount | grep data）" >&2
  exit 1
fi

# ---------- 1. 定位 armv7 二进制 ----------
SRC_DIR="${BR_SRC_DIR:-}"
if [ -z "$SRC_DIR" ]; then
  for candidate in \
    "$SCRIPT_DIR" \
    "$SCRIPT_DIR/../armv7-unknown-linux-musleabihf" \
    "$SCRIPT_DIR/armv7-unknown-linux-musleabihf" \
    "$SCRIPT_DIR/../bin" \
    "$SCRIPT_DIR/.."
  do
    if [ -f "$candidate/BOOMRouter-daemon" ] && [ -f "$candidate/BOOMRouter-cli" ]; then
      SRC_DIR="$candidate"
      break
    fi
  done
fi
if [ -z "$SRC_DIR" ] || [ ! -f "$SRC_DIR/BOOMRouter-daemon" ] || [ ! -f "$SRC_DIR/BOOMRouter-cli" ]; then
  echo "[install] 找不到 armv7 产物（BOOMRouter-daemon / BOOMRouter-cli）" >&2
  echo "[install] 请使用 boomingrouter-be6500.tar.gz 解压后运行其中的 install.sh，" >&2
  echo "[install] 或通过 BR_SRC_DIR 指定 armv7-unknown-linux-musleabihf 目录" >&2
  exit 1
fi

arch=$(uname -m)
case "$arch" in
  armv7l|armv7*) ;;
  *) echo "[install] 警告：当前架构为 $arch（预期 armv7l），仍继续安装，请确认二进制匹配" >&2 ;;
esac

# ---------- 2. 停止旧进程 ----------
stop_old() {
  if [ -f "$RUN_DIR/BOOMRouter-daemon.pid" ]; then
    old_pid=$(cat "$RUN_DIR/BOOMRouter-daemon.pid" 2>/dev/null || true)
    if [ -n "${old_pid:-}" ] && [ -d "/proc/$old_pid" ]; then
      kill "$old_pid" 2>/dev/null || true
    fi
  fi
  for dir in /proc/[0-9]*; do
    pid=${dir#/proc/}
    [ -r "$dir/cmdline" ] || continue
    if tr '\0' ' ' < "$dir/cmdline" 2>/dev/null | grep -Fq "$BIN_DIR/BOOMRouter-daemon"; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  sleep 1
}

echo "[install] 安装目录：$BASE"
mkdir -p "$BIN_DIR" "$LOG_DIR" "$RUN_DIR"
stop_old

# ---------- 2.5 闪存空间预检 ----------
# /data 只有 128MB。旧数据库与历史日志会把闪存吃满，空间不够时 cp 会中途失败
# （"No space left on device"）并留下半截二进制 —— 这里先算好可用空间，
# 不足就明确告诉用户该删什么，不进入复制阶段。
free_kb() {
  # busybox 的 df 在设备名较长时会换行，`df -Pk` 是 POSIX 格式不会折行；
  # 取最后一行第 4 列（Available）最稳，取不到就输出空串。
  (df -Pk "$BASE" 2>/dev/null || df -k "$BASE" 2>/dev/null) | awk 'END {print $4}' | tr -dc '0-9'
}
file_kb() {
  if [ -f "$1" ]; then
    echo $(( $(wc -c < "$1") / 1024 ))
  else
    echo 0
  fi
}
daemon_kb=$(file_kb "$SRC_DIR/BOOMRouter-daemon")
cli_kb=$(file_kb "$SRC_DIR/BOOMRouter-cli")
# 二进制 + 脚本 + 配置，留 1MB 余量
need_kb=$(( daemon_kb + cli_kb + 1024 ))
free_now=$(free_kb || true)
if [ -n "${free_now:-}" ] && [ "$free_now" -lt "$need_kb" ]; then
  echo "[install] 闪存空间不足：$BASE 剩余 ${free_now}KB，本次安装需要约 ${need_kb}KB" >&2
  echo "[install] 先释放空间（任选其一，都不影响节点配置）：" >&2
  echo "[install]   1) 删旧数据库（下次启动自动重建）：" >&2
  echo "[install]      sh $BASE/br stop; rm -f $BASE/BOOMRouter.db*" >&2
  echo "[install]   2) 删旧日志：rm -f $LOG_DIR/daemon.log*" >&2
  echo "[install]   3) 删小米自己的历史日志（如果 /data/usr 占满）：" >&2
  echo "[install]      ls -lh /data/usr/log/ ; rm -f /data/usr/log/messages.*" >&2
  echo "[install] 然后重新执行 install.sh" >&2
  exit 1
fi
echo "[install] 可用空间：${free_now:-未知}KB（需要约 ${need_kb}KB）"

# ---------- 3. 复制二进制（先写临时文件再原子替换，避免 Text file busy） ----------
cp -f "$SRC_DIR/BOOMRouter-daemon" "$BIN_DIR/BOOMRouter-daemon.new"
cp -f "$SRC_DIR/BOOMRouter-cli" "$BIN_DIR/BOOMRouter-cli.new"
chmod 755 "$BIN_DIR/BOOMRouter-daemon.new" "$BIN_DIR/BOOMRouter-cli.new"
mv -f "$BIN_DIR/BOOMRouter-daemon.new" "$BIN_DIR/BOOMRouter-daemon"
mv -f "$BIN_DIR/BOOMRouter-cli.new" "$BIN_DIR/BOOMRouter-cli"

for name in ensure.sh uninstall.sh br; do
  if [ -f "$SCRIPT_DIR/$name" ]; then
    cp -f "$SCRIPT_DIR/$name" "$BASE/$name"
  fi
  chmod 755 "$BASE/$name" 2>/dev/null || true
done
if [ -f "$SCRIPT_DIR/br-china-domains.txt" ]; then
  cp -f "$SCRIPT_DIR/br-china-domains.txt" "$BASE/br-china-domains.txt"
fi
# 尽力把 br 菜单挂进 PATH（/usr 在 ramfs，重启后失效，持久入口仍是 $BASE/br）
if [ -w /usr/bin ] || mkdir -p /usr/bin 2>/dev/null; then
  ln -sf "$BASE/br" /usr/bin/br 2>/dev/null || true
fi
if [ ! -f "$BASE/ensure.sh" ]; then
  echo "[install] 缺少 ensure.sh，请从部署包中完整复制脚本后重试" >&2
  exit 1
fi
if [ -f "$SCRIPT_DIR/BOOMRouter.conf.sample" ]; then
  cp -f "$SCRIPT_DIR/BOOMRouter.conf.sample" "$BASE/BOOMRouter.conf.sample"
fi

# ---------- 4. 生成默认配置 ----------
if [ ! -f "$CONF" ]; then
  token=$( (cat /dev/urandom 2>/dev/null | head -c 16 | md5sum 2>/dev/null | cut -d' ' -f1) || true )
  if [ -z "${token:-}" ]; then
    token="br$(date +%s)$$"
  fi
  cat > "$CONF" <<EOF
# BOOMRouter 路由器配置（由安装脚本生成）
# 监听所有接口，供局域网设备作为 SOCKS5 / HTTP 代理使用
listen 0.0.0.0:10808
# 控制接口与 Web 面板，使用 api_token 保护
api 0.0.0.0:49090
api_token $token
default proxy
strategy manual
history_days 1
# 落库日志保留 10 分钟；数据库上限 16MB —— /data 只有 128MB 闪存，
# 不设上限的话落库日志会把它写满，路由器随之异常重启。
# 采样表（流量 / 测速）只保留最近一轮，体积是常数级的，不需要额外设置。
log_retention_minutes 10
max_db_mb 16
probe_target www.gstatic.com:80
probe_interval 60
probe_timeout 8
# 透明代理：若设备不支持 /dev/net/tun，守护进程会打印警告并自动跳过 TUN，
# 此时仅使用上面的本地代理端口，不影响其它功能
tun on
# 保留网段与内置中国 IP 直连（绕过大陆模式，配合 sh $BASE/br 随时切换）
rule ip:0.0.0.0/8 direct
rule ip:10.0.0.0/8 direct
rule ip:100.64.0.0/10 direct
rule ip:127.0.0.0/8 direct
rule ip:169.254.0.0/16 direct
rule ip:172.16.0.0/12 direct
rule ip:192.168.0.0/16 direct
rule ip:224.0.0.0/4 direct
rule ip:240.0.0.0/4 direct
rule geoip:cn direct
# 节点示例（替换成自己的节点链接后重启守护进程）：
# node vless://uuid@host:443?encryption=none&security=tls&sni=example.com&type=tcp#示例节点
EOF
  chmod 600 "$CONF"
  echo "china" > "$BASE/mode"
  echo "[install] 已生成配置：$CONF（默认绕过大陆模式）"
else
  echo "[install] 保留已有配置：$CONF"
fi

# ---------- 5. 注册 cron 守护 ----------
CRON_DIR=$(dirname "$CRON_FILE")
[ -d "$CRON_DIR" ] || mkdir -p "$CRON_DIR"
[ -f "$CRON_FILE" ] || : > "$CRON_FILE"
if ! grep -Fq "$BASE/ensure.sh" "$CRON_FILE"; then
  echo "$CRON_LINE" >> "$CRON_FILE"
  echo "[install] 已写入定时任务：$CRON_LINE"
else
  echo "[install] 定时任务已存在"
fi
chmod 600 "$CRON_FILE" 2>/dev/null || true

if [ -x /etc/init.d/cron ]; then
  /etc/init.d/cron restart >/dev/null 2>&1 || true
fi
if command -v crond >/dev/null 2>&1; then
  if ! (ps 2>/dev/null | grep -q '[c]rond'); then
    crond -c "$CRON_DIR" -l 8 >/dev/null 2>&1 || true
    echo "[install] 已启动 crond"
  fi
fi

# ---------- 6. 立即启动并自检 ----------
sh "$BASE/ensure.sh"
sleep 2

if [ -f "$RUN_DIR/BOOMRouter-daemon.pid" ]; then
  pid=$(cat "$RUN_DIR/BOOMRouter-daemon.pid" 2>/dev/null || true)
  if [ -n "${pid:-}" ] && [ -d "/proc/$pid" ]; then
    echo "[install] 守护进程已启动（pid $pid）"
  else
    echo "[install] 守护进程未能保持运行，请查看日志：$LOG_DIR/daemon.log" >&2
  fi
else
  echo "[install] 未生成 PID 文件，请查看日志：$LOG_DIR/daemon.log" >&2
fi

if [ -e /dev/net/tun ]; then
  echo "[install] /dev/net/tun 可用，TUN 透明代理将按配置启用"
else
  echo "[install] /dev/net/tun 不存在且 mknod 未成功：内核可能未启用 CONFIG_TUN，TUN 将自动跳过"
fi

token=$(grep -E '^api_token ' "$CONF" 2>/dev/null | head -n 1 | cut -d' ' -f2- || true)
echo "[install] 完成"
echo "[install] 管理菜单：sh $BASE/br（交互式：启停/切换节点/测速/代理模式/订阅）"
echo "[install] Web 面板：http://<路由器IP>:49090/ui?token=${token:-<未设置>}"
echo "[install] 本地代理：<路由器IP>:10808（SOCKS5 + HTTP 混合端口）"
echo "[install] 日志：$LOG_DIR/daemon.log"
echo "[install] 卸载：sh $BASE/uninstall.sh"
