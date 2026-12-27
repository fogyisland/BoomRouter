#!/bin/sh
# BOOMRouter · 小米 BE6500 卸载脚本
# 停止进程、移除定时任务并删除 /data/boomingrouter。
set -eu

BASE=/data/boomingrouter
BIN="$BASE/bin/BOOMRouter-daemon"
CRON_FILE=/etc/crontabs/root

if [ "$(id -u)" -ne 0 ]; then
  echo "[uninstall] 请以 root 身份运行" >&2
  exit 1
fi

# 1) 先发 SIGTERM，让守护进程回滚策略路由；超时再强杀
if [ -f "$BASE/run/BOOMRouter-daemon.pid" ]; then
  pid=$(cat "$BASE/run/BOOMRouter-daemon.pid" 2>/dev/null || true)
  if [ -n "${pid:-}" ] && [ -d "/proc/$pid" ]; then
    kill "$pid" 2>/dev/null || true
  fi
fi
sleep 2
for dir in /proc/[0-9]*; do
  pid=${dir#/proc/}
  [ -r "$dir/cmdline" ] || continue
  if tr '\0' ' ' < "$dir/cmdline" 2>/dev/null | grep -Fq "$BIN"; then
    kill -9 "$pid" 2>/dev/null || true
  fi
done

# 2) 清理防火墙放行规则与 cron 守护行
if command -v iptables >/dev/null 2>&1; then
  while iptables -C FORWARD -i BOOMRouter -j ACCEPT 2>/dev/null; do
    iptables -D FORWARD -i BOOMRouter -j ACCEPT 2>/dev/null || break
  done
  while iptables -C FORWARD -o BOOMRouter -j ACCEPT 2>/dev/null; do
    iptables -D FORWARD -o BOOMRouter -j ACCEPT 2>/dev/null || break
  done
fi
if [ -f "$CRON_FILE" ]; then
  grep -Fv "$BASE/ensure.sh" "$CRON_FILE" > "$CRON_FILE.tmp" 2>/dev/null || true
  mv -f "$CRON_FILE.tmp" "$CRON_FILE" 2>/dev/null || true
fi
if [ -x /etc/init.d/cron ]; then
  /etc/init.d/cron restart >/dev/null 2>&1 || true
fi

# 3) 删除安装目录
rm -rf "$BASE"

echo "[uninstall] 已停止守护进程、移除定时任务并删除 $BASE"
echo "[uninstall] 若强杀导致策略路由残留，重启路由器即可清空（表 2022、规则 2021/2022）"
