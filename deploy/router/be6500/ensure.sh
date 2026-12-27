#!/bin/sh
# BOOMRouter · 小米 BE6500 守护脚本
# 由 /etc/crontabs/root 每分钟调用一次（也可手动执行）：
#   * 确保 /dev/net/tun 设备节点存在（缺失时尝试 mknod）；
#   * 确保 IPv4 转发开关打开；
#   * 轮转过大的日志；
#   * BOOMRouter-daemon 不在运行时重新拉起。
set -u

BASE=/data/boomingrouter
BIN="$BASE/bin/BOOMRouter-daemon"
CONF="$BASE/BOOMRouter.conf"
PIDFILE="$BASE/run/BOOMRouter-daemon.pid"
LOG="$BASE/log/daemon.log"
MAX_LOG_BYTES=2097152

mkdir -p "$BASE/run" "$BASE/log" 2>/dev/null || true

# 1) TUN 设备节点：内核支持 CONFIG_TUN 时，即使 devtmpfs 没建也能手工创建
if [ ! -e /dev/net/tun ]; then
  mkdir -p /dev/net 2>/dev/null || true
  mknod /dev/net/tun c 10 200 2>/dev/null || true
  chmod 600 /dev/net/tun 2>/dev/null || true
fi

# 2) IPv4 / IPv6 转发（TUN 透明代理转发 LAN 流量需要）
if [ -w /proc/sys/net/ipv4/ip_forward ]; then
  echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true
fi
if [ -w /proc/sys/net/ipv6/conf/all/forwarding ]; then
  echo 1 > /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || true
fi

# 2.5) 防火墙放行（参考 ShellCrash：确保 TUN 接口 FORWARD 不被默认 DROP 拦截）
setup_firewall() {
  if ! command -v iptables >/dev/null 2>&1; then
    return 0
  fi
  if [ -e /dev/net/tun ] && grep -Eq '^[[:space:]]*tun[[:space:]]+on' "$CONF" 2>/dev/null; then
    if ! iptables -C FORWARD -i BOOMRouter -j ACCEPT 2>/dev/null; then
      iptables -I FORWARD 1 -i BOOMRouter -j ACCEPT 2>/dev/null || true
    fi
    if ! iptables -C FORWARD -o BOOMRouter -j ACCEPT 2>/dev/null; then
      iptables -I FORWARD 1 -o BOOMRouter -j ACCEPT 2>/dev/null || true
    fi
  fi
  # IPv6 双栈：配置里 ipv6 on 且内核提供 ip6tables 时放行 v6 FORWARD
  if [ -e /dev/net/tun ] &&
     grep -Eq '^[[:space:]]*ipv6[[:space:]]+on' "$CONF" 2>/dev/null &&
     command -v ip6tables >/dev/null 2>&1; then
    if ! ip6tables -C FORWARD -i BOOMRouter -j ACCEPT 2>/dev/null; then
      ip6tables -I FORWARD 1 -i BOOMRouter -j ACCEPT 2>/dev/null || true
    fi
    if ! ip6tables -C FORWARD -o BOOMRouter -j ACCEPT 2>/dev/null; then
      ip6tables -I FORWARD 1 -o BOOMRouter -j ACCEPT 2>/dev/null || true
    fi
  fi
}

# 3) 日志轮转：超过 2MB 时滚动为 daemon.log.1
if [ -f "$LOG" ]; then
  size=$(wc -c < "$LOG" 2>/dev/null || echo 0)
  if [ "${size:-0}" -gt "$MAX_LOG_BYTES" ]; then
    mv -f "$LOG" "$LOG.1" 2>/dev/null || true
  fi
fi

# 4) 查找已运行的进程（扫描 /proc，不依赖 pidof / pgrep）
find_running() {
  for dir in /proc/[0-9]*; do
    pid=${dir#/proc/}
    [ -r "$dir/cmdline" ] || continue
    if tr '\0' ' ' < "$dir/cmdline" 2>/dev/null | grep -Fq "$BIN"; then
      echo "$pid"
      return 0
    fi
  done
  return 1
}

existing=$(find_running 2>/dev/null || true)
if [ -n "$existing" ]; then
  echo "$existing" > "$PIDFILE" 2>/dev/null || true
  setup_firewall
  exit 0
fi
rm -f "$PIDFILE" 2>/dev/null || true

[ -x "$BIN" ] || exit 1
[ -f "$CONF" ] || exit 1

setup_firewall

# 5) 启动守护进程：脱离 cron 会话，输出追加到日志
cd "$BASE" || exit 1
if command -v nohup >/dev/null 2>&1; then
  nohup "$BIN" --config "$CONF" >> "$LOG" 2>&1 < /dev/null &
else
  "$BIN" --config "$CONF" >> "$LOG" 2>&1 < /dev/null &
fi
new_pid=$!
echo "$new_pid" > "$PIDFILE" 2>/dev/null || true
exit 0
