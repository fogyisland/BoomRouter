#!/bin/sh
# BOOMRouter · 小米 BE6500 Pro（aarch64 + musl，MiWiFi 原厂固件）安装脚本
#
# 用法：SSH 登录路由器（root）后执行
#   sh install.sh
#
# 设计要点（借鉴 ShellCrash 面向小米小闪存 / 重启重置的架构）：
#   * 持久层 /data/other/boomingrouter：二进制、配置、域名表、脚本（低频写入，重启保留）；
#   * 运行层 /tmp/boomingrouter：PID、日志、临时文件（tmpfs，重启清空，不磨损闪存）；
#   * 自启：向 /data/auto_ssh/auto_ssh.sh 追加带延时的一次性拉起；
#   * 守护：可选的 /etc/crontabs/root 每 5 分钟调用 start.sh start（脚本幂等，不会重复启动）；
#   * 不依赖 opkg / iproute2 / ip 命令：网络配置由 BOOMRouter-daemon 内部 rtnetlink 完成，
#     TUN 设备节点缺失时尝试 mknod 创建。
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BASE=${BR_BASE:-/data/other/boomingrouter}
RUN_DIR=${BR_RUN_DIR:-/tmp/boomingrouter}
CONF="$BASE/BOOMRouter.conf"
CRON_FILE=/etc/crontabs/root
CRON_LINE="*/5 * * * * /bin/sh $BASE/start.sh start >/dev/null 2>&1"
AUTO_SSH=/data/auto_ssh/auto_ssh.sh
AUTO_SSH_LINE="(sleep 10 && /data/other/boomingrouter/start.sh start >/dev/null 2>&1) &"
AUTO_SSH_MARK="# BOOMRouter autostart"

if [ "$(id -u)" -ne 0 ]; then
  echo "[install] 请以 root 身份运行（解锁 SSH 后默认即 root）" >&2
  exit 1
fi

if [ ! -d /data ]; then
  echo "[install] 未找到 /data 分区，本脚本仅适用于小米 BE6500 Pro（MiWiFi 原厂固件）" >&2
  exit 1
fi
if [ ! -w /data ]; then
  echo "[install] /data 不可写，请检查挂载状态（mount | grep data）" >&2
  exit 1
fi
if [ ! -d /data/other ]; then
  echo "[install] 警告：/data/other 不存在，将尝试创建（请确认已开启 125.3MB 闪存空间）" >&2
  mkdir -p /data/other || {
    echo "[install] /data/other 创建失败" >&2
    exit 1
  }
fi
if [ ! -w /data/other ]; then
  echo "[install] /data/other 不可写，请检查挂载状态" >&2
  exit 1
fi

# ---------- 1. 定位 aarch64 二进制 ----------
SRC_DIR="${BR_SRC_DIR:-}"
if [ -z "$SRC_DIR" ]; then
  for candidate in \
    "$SCRIPT_DIR" \
    "$SCRIPT_DIR/../aarch64-unknown-linux-musl" \
    "$SCRIPT_DIR/aarch64-unknown-linux-musl" \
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
  echo "[install] 找不到 aarch64 产物（BOOMRouter-daemon / BOOMRouter-cli）" >&2
  echo "[install] 请使用 boomingrouter-be6500pro.tar.gz 解压后运行其中的 install.sh，" >&2
  echo "[install] 或通过 BR_SRC_DIR 指定 aarch64-unknown-linux-musl 目录" >&2
  exit 1
fi

arch=$(uname -m)
case "$arch" in
  aarch64|arm64) ;;
  *) echo "[install] 警告：当前架构为 $arch（预期 aarch64），仍继续安装，请确认二进制匹配" >&2 ;;
esac

# ---------- 2. 停止旧进程 ----------
stop_old() {
  if [ -f "$RUN_DIR/daemon.pid" ] && [ -x "$BASE/start.sh" ]; then
    sh "$BASE/start.sh" stop >/dev/null 2>&1 || true
    return 0
  fi
  if [ -f "$RUN_DIR/daemon.pid" ]; then
    old_pid=$(cat "$RUN_DIR/daemon.pid" 2>/dev/null || true)
    if [ -n "${old_pid:-}" ] && [ -d "/proc/$old_pid" ]; then
      kill "$old_pid" 2>/dev/null || true
    fi
  fi
  for dir in /proc/[0-9]*; do
    pid=${dir#/proc/}
    [ -r "$dir/cmdline" ] || continue
    if tr '\0' ' ' < "$dir/cmdline" 2>/dev/null | grep -Fq "$BASE/BOOMRouter-daemon"; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  sleep 1
}

echo "[install] 持久目录：$BASE"
echo "[install] 运行目录：$RUN_DIR"
mkdir -p "$BASE" "$RUN_DIR" "$RUN_DIR/tmp"
chmod 700 "$RUN_DIR" 2>/dev/null || true
stop_old

# ---------- 2.5 闪存空间预检 ----------
# /data/other 只有约 125MB。旧版数据库（BOOMRouter.db + -wal）与历史日志会把闪存吃满，
# 空间不够时 cp 会中途失败（"No space left on device"）并留下半截二进制 ——
# 这里先算好可用空间，不足就明确告诉用户该删什么，不进入复制阶段。
free_kb() {
  # busybox 的 df 在设备名较长时会换行，`df -Pk` 是 POSIX 格式不会折行；
  # 取最后一行第 4 列（Available）最稳，取不到就输出空串。
  (df -Pk "$BASE" 2>/dev/null || df -k "$BASE" 2>/dev/null) | awk 'END {print $4}' | tr -dc '0-9'
}
file_kb() {
  # 文件大小（KB）；文件不存在时输出 0。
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
  echo "[install]      sh $BASE/start.sh stop; rm -f $BASE/BOOMRouter.db*" >&2
  echo "[install]   2) 删旧日志：rm -f $BASE/daemon.log*" >&2
  echo "[install]   3) 删小米自己的历史日志（如果 /data/usr 占满）：" >&2
  echo "[install]      ls -lh /data/usr/log/ ; rm -f /data/usr/log/messages.*" >&2
  echo "[install] 然后重新执行 install.sh" >&2
  exit 1
fi
echo "[install] 可用空间：${free_now:-未知}KB（需要约 ${need_kb}KB）"

# ---------- 3. 复制二进制与脚本（先写临时文件再原子替换，避免 Text file busy） ----------
cp -f "$SRC_DIR/BOOMRouter-daemon" "$BASE/BOOMRouter-daemon.new"
cp -f "$SRC_DIR/BOOMRouter-cli" "$BASE/BOOMRouter-cli.new"
chmod 755 "$BASE/BOOMRouter-daemon.new" "$BASE/BOOMRouter-cli.new"
mv -f "$BASE/BOOMRouter-daemon.new" "$BASE/BOOMRouter-daemon"
mv -f "$BASE/BOOMRouter-cli.new" "$BASE/BOOMRouter-cli"

for name in start.sh ensure.sh uninstall.sh br; do
  if [ ! -f "$SCRIPT_DIR/$name" ]; then
    echo "[install] 缺少脚本 $SCRIPT_DIR/$name，请从部署包完整复制后重试" >&2
    exit 1
  fi
  cp -f "$SCRIPT_DIR/$name" "$BASE/$name"
  chmod 755 "$BASE/$name" 2>/dev/null || true
done
if [ -f "$SCRIPT_DIR/br-china-domains.txt" ]; then
  cp -f "$SCRIPT_DIR/br-china-domains.txt" "$BASE/br-china-domains.txt"
fi
if [ -f "$SCRIPT_DIR/br-local-domains.txt" ]; then
  cp -f "$SCRIPT_DIR/br-local-domains.txt" "$BASE/br-local-domains.txt"
else
  echo "[install] 警告：缺少 br-local-domains.txt，智能家居 / 本地域名直连规则将缺失" >&2
fi
if [ -f "$SCRIPT_DIR/BOOMRouter.conf.sample" ]; then
  cp -f "$SCRIPT_DIR/BOOMRouter.conf.sample" "$BASE/BOOMRouter.conf.sample"
fi
# 尽力把 br 菜单挂进 PATH（/usr 在 ramfs，重启后失效，持久入口仍是 $BASE/br）
if [ -w /usr/bin ] || mkdir -p /usr/bin 2>/dev/null; then
  ln -sf "$BASE/br" /usr/bin/br 2>/dev/null || true
fi
ln -sf "$BASE/start.sh" /usr/bin/br-start 2>/dev/null || true

# ---------- 4. 生成默认配置 ----------
if [ ! -f "$CONF" ]; then
  token=$( (cat /dev/urandom 2>/dev/null | head -c 16 | md5sum 2>/dev/null | cut -d' ' -f1) || true )
  if [ -z "${token:-}" ]; then
    token="br$(date +%s)$$"
  fi
  cat > "$CONF" <<EOF
# BOOMRouter 路由器配置（由安装脚本生成 · BE6500 Pro）
# 监听所有接口，供局域网设备作为 SOCKS5 / HTTP 代理使用
listen 0.0.0.0:10808
# 控制接口与 Web 面板，使用 api_token 保护
api 0.0.0.0:49090
api_token $token
default proxy
strategy manual
history_days 1
# 落库日志保留 10 分钟；数据库上限 16MB —— /data/other 闪存只有约 125MB，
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
# IPv6 双栈：开启后 TUN 额外接管 ::/0（并在 start.sh 里把 LAN 的 IPv6 DNS 也接管），
# 否则客户端拿到的 AAAA 会走路由器原生 IPv6 出网、绕开隧道。
ipv6 on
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

# ---------- 5. 持久化自启（/data/auto_ssh/auto_ssh.sh） ----------
if [ -d /data/auto_ssh ] || [ -f "$AUTO_SSH" ]; then
  [ -f "$AUTO_SSH" ] || : > "$AUTO_SSH"
  if ! grep -Fq "$BASE/start.sh" "$AUTO_SSH"; then
    {
      echo ""
      echo "$AUTO_SSH_MARK"
      echo "$AUTO_SSH_LINE"
    } >> "$AUTO_SSH"
    echo "[install] 已写入自启钩子：$AUTO_SSH"
  else
    echo "[install] 自启钩子已存在"
  fi
  chmod 755 "$AUTO_SSH" 2>/dev/null || true
else
  echo "[install] 未找到 $AUTO_SSH（auto_ssh 未开启？），跳过自启钩子；" >&2
  echo "[install] 可手动在 /data/auto_ssh/auto_ssh.sh 末尾加入：" >&2
  echo "[install]   $AUTO_SSH_LINE" >&2
fi

# ---------- 6. cron 看门狗（每 5 分钟幂等检查） ----------
if [ -d /etc/crontabs ] || mkdir -p /etc/crontabs 2>/dev/null; then
  [ -f "$CRON_FILE" ] || : > "$CRON_FILE"
  if ! grep -Fq "$BASE/start.sh" "$CRON_FILE"; then
    echo "$CRON_LINE" >> "$CRON_FILE"
    echo "[install] 已写入看门狗：$CRON_LINE"
  else
    echo "[install] 看门狗已存在"
  fi
  chmod 600 "$CRON_FILE" 2>/dev/null || true
  if [ -x /etc/init.d/cron ]; then
    /etc/init.d/cron restart >/dev/null 2>&1 || true
  fi
  if command -v crond >/dev/null 2>&1; then
    if ! (ps 2>/dev/null | grep -q '[c]rond'); then
      crond -c /etc/crontabs -l 8 >/dev/null 2>&1 || true
      echo "[install] 已启动 crond"
    fi
  fi
fi

# ---------- 7. 立即启动并自检 ----------
sh "$BASE/start.sh" start
sleep 2

pid=$(sh "$BASE/start.sh" status 2>/dev/null | sed -n 's/.*PID \([0-9][0-9]*\).*/\1/p' | head -n 1 || true)
if [ -n "${pid:-}" ] && [ -d "/proc/$pid" ]; then
  echo "[install] 守护进程已启动（pid $pid）"
else
  echo "[install] 守护进程未能保持运行，请查看日志：$RUN_DIR/daemon.log" >&2
fi

if [ -e /dev/net/tun ]; then
  echo "[install] /dev/net/tun 可用，TUN 透明代理将按配置启用"
else
  echo "[install] /dev/net/tun 不存在且 mknod 未成功：内核可能未启用 CONFIG_TUN，TUN 将自动跳过"
fi

token=$(grep -E '^api_token ' "$CONF" 2>/dev/null | head -n 1 | cut -d' ' -f2- || true)
echo "[install] 完成"
echo "[install] 管理菜单：sh $BASE/br（交互式：启停/切换节点/测速/代理模式/订阅）"
echo "[install] 启停脚本：sh $BASE/start.sh {start|stop|restart|status}"
echo "[install] Web 面板：http://<路由器IP>:49090/ui?token=${token:-<未设置>}"
echo "[install] 本地代理：<路由器IP>:10808（SOCKS5 + HTTP 混合端口）"
echo "[install] 日志：$RUN_DIR/daemon.log"
echo "[install] 卸载：sh $BASE/uninstall.sh"
