#!/bin/sh
# BOOMRouter · 小米 BE6500 Pro 卸载脚本
# 停止进程、清理防火墙规则、移除自启钩子 / 看门狗 / 软链接，并删除持久层与运行层目录。
set -eu

BASE=${BR_BASE:-/data/other/boomingrouter}
RUN_DIR=${BR_RUN_DIR:-/tmp/boomingrouter}
AUTO_SSH=/data/auto_ssh/auto_ssh.sh
CRON_FILE=/etc/crontabs/root

if [ "$(id -u)" -ne 0 ]; then
  echo "[uninstall] 请以 root 身份运行" >&2
  exit 1
fi

# 1) 优先委托 start.sh stop（SIGTERM 让守护进程回滚 TUN 路由 / 策略路由并清理防火墙）
if [ -f "$BASE/start.sh" ]; then
  sh "$BASE/start.sh" stop >/dev/null 2>&1 || true
fi

# 2) 兜底强杀残留进程
for dir in /proc/[0-9]*; do
  pid=${dir#/proc/}
  [ -r "$dir/cmdline" ] || continue
  if tr '\0' ' ' < "$dir/cmdline" 2>/dev/null | grep -Fq "$BASE/BOOMRouter-daemon"; then
    kill -9 "$pid" 2>/dev/null || true
  fi
done

# 3) 清理防火墙放行规则与 LAN DNS 接管规则
if command -v iptables >/dev/null 2>&1; then
  for lan in br-lan br0; do
    while iptables -t nat -C PREROUTING -i "$lan" -p udp --dport 53 -j DNAT --to-destination 198.18.255.53:53 2>/dev/null; do
      iptables -t nat -D PREROUTING -i "$lan" -p udp --dport 53 -j DNAT --to-destination 198.18.255.53:53 2>/dev/null || break
    done
  done
  while iptables -C FORWARD -i BOOMRouter -j ACCEPT 2>/dev/null; do
    iptables -D FORWARD -i BOOMRouter -j ACCEPT 2>/dev/null || break
  done
  while iptables -C FORWARD -o BOOMRouter -j ACCEPT 2>/dev/null; do
    iptables -D FORWARD -o BOOMRouter -j ACCEPT 2>/dev/null || break
  done
fi
if command -v ip6tables >/dev/null 2>&1; then
  for lan in br-lan br0; do
    while ip6tables -t nat -C PREROUTING -i "$lan" -p udp --dport 53 -j DNAT --to-destination "[2001:db8::53]:53" 2>/dev/null; do
      ip6tables -t nat -D PREROUTING -i "$lan" -p udp --dport 53 -j DNAT --to-destination "[2001:db8::53]:53" 2>/dev/null || break
    done
  done
  while ip6tables -C FORWARD -i BOOMRouter -j ACCEPT 2>/dev/null; do
    ip6tables -D FORWARD -i BOOMRouter -j ACCEPT 2>/dev/null || break
  done
  while ip6tables -C FORWARD -o BOOMRouter -j ACCEPT 2>/dev/null; do
    ip6tables -D FORWARD -o BOOMRouter -j ACCEPT 2>/dev/null || break
  done
fi

# 4) 移除自启钩子（连同上一行的标记注释）
if [ -f "$AUTO_SSH" ]; then
  tmp="$AUTO_SSH.tmp.$$"
  if awk -v base="$BASE/start.sh" '
    { lines[NR] = $0 }
    END {
      for (i = 1; i <= NR; i++) {
        if (index(lines[i], base) > 0) {
          if (i > 1 && lines[i - 1] == "# BOOMRouter autostart") {
            lines[i - 1] = "__BR_DROP__"
          }
          lines[i] = "__BR_DROP__"
        }
      }
      for (i = 1; i <= NR; i++) {
        if (lines[i] != "__BR_DROP__") print lines[i]
      }
    }
  ' "$AUTO_SSH" > "$tmp" 2>/dev/null; then
    mv -f "$tmp" "$AUTO_SSH" 2>/dev/null || rm -f "$tmp"
  else
    rm -f "$tmp"
  fi
fi

# 5) 移除 cron 看门狗
if [ -f "$CRON_FILE" ]; then
  tmp="$CRON_FILE.tmp.$$"
  if awk -v base="$BASE/start.sh" 'index($0, base) == 0' "$CRON_FILE" > "$tmp" 2>/dev/null; then
    mv -f "$tmp" "$CRON_FILE" 2>/dev/null || rm -f "$tmp"
    chmod 600 "$CRON_FILE" 2>/dev/null || true
  else
    rm -f "$tmp"
  fi
fi

# 6) 移除 PATH 软链接并删除目录
rm -f /usr/bin/br /usr/bin/br-start 2>/dev/null || true
rm -rf "$BASE" "$RUN_DIR"

echo "[uninstall] 已停止并卸载 BOOMRouter（$BASE、$RUN_DIR 已删除）"
