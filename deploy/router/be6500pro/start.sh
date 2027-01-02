#!/bin/sh
# BOOMRouter · 小米 BE6500 Pro（aarch64）统一启停脚本
#
# 用法：
#   sh /data/other/boomingrouter/start.sh start|stop|restart|status
#
# 目录分层（借鉴 ShellCrash 对小米路由器小闪存 / 重启重置的处理）：
#   持久层 /data/other/boomingrouter  二进制、配置、域名表、脚本（低频写入，重启保留）
#   运行层 /tmp/boomingrouter         PID、日志、临时文件（tmpfs，重启清空，不磨损闪存）
#
# start 是幂等的：守护进程已在运行时只补齐 TUN 节点 / 转发 / 防火墙规则并轮转日志，
# 因此既能手动启动，也能被 /data/auto_ssh/auto_ssh.sh 与 crontab 看门狗反复调用。
set -u

BASE=${BR_BASE:-/data/other/boomingrouter}
RUN_DIR=${BR_RUN_DIR:-/tmp/boomingrouter}
BIN="$BASE/BOOMRouter-daemon"
CLI="$BASE/BOOMRouter-cli"
CONF="$BASE/BOOMRouter.conf"
CHINA_LIST="$BASE/br-china-domains.txt"
LOCAL_LIST="$BASE/br-local-domains.txt"
TMP_DIR="$RUN_DIR/tmp"
PID_FILE="$RUN_DIR/daemon.pid"
LOG="$RUN_DIR/daemon.log"
LOG_OLD="$RUN_DIR/daemon.log.1"
MAX_LOG_BYTES=1048576
TUN_DEV=/dev/net/tun
IFACE=BOOMRouter
# DNS 接管用的「汇」（sink）地址：落在保留段 198.18.255.53，不在 fake-ip 池
# （198.18.0.0–198.18.127.255）也不在保留网段直通表里，因此查表 2022 的默认
# 路由进入 TUN，由守护进程内置 DNS 内核按分流规则应答（境外域名走节点解析防污染）。
DNS_SINK=198.18.255.53
# IPv6 的 DNS 汇地址：必须**不在** fc00::/7（那是 LAN 直通规则 2020 查 main 的网段，
# 会绕过 TUN）；2001:db8::/32 是文档保留段，本机不会真去路由它，只用来命中表 2022。
DNS_SINK6=2001:db8::53

say() {
  echo "[start] $1"
}

# 判断配置里是否启用了某个开关（如 tun on / ipv6 on）
conf_enabled() {
  grep -Eq "^[[:space:]]*$1[[:space:]]+on([[:space:]]|$)" "$CONF" 2>/dev/null
}

# 查找正在运行的守护进程：先校验 PID 文件（cmdline 必须匹配），再扫描 /proc 兜底
find_pid() {
  if [ -f "$PID_FILE" ]; then
    pid=$(cat "$PID_FILE" 2>/dev/null || true)
    if [ -n "${pid:-}" ] && [ -d "/proc/$pid" ] && [ -r "/proc/$pid/cmdline" ]; then
      if tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -Fq "$BIN"; then
        echo "$pid"
        return 0
      fi
    fi
  fi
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

ensure_run_dir() {
  mkdir -p "$RUN_DIR" "$TMP_DIR" 2>/dev/null || true
  if [ ! -d "$RUN_DIR" ]; then
    say "无法创建运行目录 $RUN_DIR（tmpfs 不可写？）"
    return 1
  fi
  # 清掉上一次会话残留的临时文件（重启后 /tmp 本来也会清空）
  rm -f "$TMP_DIR/mode-rules.tmp" "$TMP_DIR/node-names.tmp" 2>/dev/null || true
  return 0
}

# 日志防爆：运行层在 tmpfs 上，超过 1MB 时轮转为 daemon.log.1，只保留一份。
# 用“复制后原地截断”而不是 mv：运行中的守护进程已持有日志 fd，
# mv 会让它继续往旧 inode（daemon.log.1）写，导致新的 daemon.log 永远是空的。
rotate_log() {
  [ -f "$LOG" ] || return 0
  size=$(wc -c < "$LOG" 2>/dev/null || echo 0)
  if [ "${size:-0}" -gt "$MAX_LOG_BYTES" ]; then
    if cat "$LOG" > "$LOG_OLD" 2>/dev/null; then
      : > "$LOG" 2>/dev/null || true
      say "日志超过 ${MAX_LOG_BYTES} 字节，已轮转为 $LOG_OLD"
    else
      : > "$LOG" 2>/dev/null || true
      say "日志超过 ${MAX_LOG_BYTES} 字节，轮转失败，已清空 $LOG"
    fi
  fi
}

# 仅在默认持久化路径下补齐系统级自启 / 看门狗 / 软链接，避免测试（BR_BASE 覆盖）污染宿主机
is_default_base() {
  [ "$BASE" = "/data/other/boomingrouter" ]
}

# 重启后 /etc 可能被清空：补写 /usr/bin 软链接（尽力，不阻塞启动）
ensure_links() {
  is_default_base || return 0
  [ -d /usr/bin ] && [ -w /usr/bin ] || return 0
  ln -sf "$BASE/br" /usr/bin/br 2>/dev/null || true
  ln -sf "$BASE/start.sh" /usr/bin/br-start 2>/dev/null || true
}

# 自愈：/data/auto_ssh/auto_ssh.sh 里的自启钩子若缺失则补回
ensure_autostart() {
  is_default_base || return 0
  auto_dir=/data/auto_ssh
  auto_file="$auto_dir/auto_ssh.sh"
  if [ ! -d "$auto_dir" ] && [ ! -f "$auto_file" ]; then
    return 0
  fi
  [ -f "$auto_file" ] || : > "$auto_file" 2>/dev/null || return 0
  [ -w "$auto_file" ] || return 0
  if grep -Fq "$BASE/start.sh" "$auto_file" 2>/dev/null; then
    return 0
  fi
  {
    echo ""
    echo "# BOOMRouter autostart"
    echo "(sleep 10 && $BASE/start.sh start >/dev/null 2>&1) &"
  } >> "$auto_file" 2>/dev/null || return 0
  chmod 755 "$auto_file" 2>/dev/null || true
  say "已补写自启钩子: $auto_file"
}

# 自愈：cron 看门狗行若缺失则补回，并确保 crond 在运行
ensure_cron() {
  is_default_base || return 0
  cron_dir=/etc/crontabs
  cron_file="$cron_dir/root"
  cron_line="*/5 * * * * /bin/sh $BASE/start.sh start >/dev/null 2>&1"
  if [ ! -d "$cron_dir" ]; then
    mkdir -p "$cron_dir" 2>/dev/null || return 0
  fi
  if [ -w "$cron_dir" ]; then
    [ -f "$cron_file" ] || : > "$cron_file" 2>/dev/null || true
    if [ -w "$cron_file" ] && ! grep -Fq "$BASE/start.sh" "$cron_file" 2>/dev/null; then
      echo "$cron_line" >> "$cron_file" 2>/dev/null || true
      chmod 600 "$cron_file" 2>/dev/null || true
      say "已补写 cron 看门狗: $cron_file"
      if [ -x /etc/init.d/cron ]; then
        /etc/init.d/cron restart >/dev/null 2>&1 || true
      fi
    fi
  fi
  if command -v crond >/dev/null 2>&1; then
    if ! (ps 2>/dev/null | grep -q '[c]rond'); then
      crond -c "$cron_dir" -l 8 >/dev/null 2>&1 || true
    fi
  fi
}

# TUN 设备节点：内核支持 CONFIG_TUN 时，即使 devtmpfs 没建也能手工创建
ensure_tun() {
  [ -e "$TUN_DEV" ] && return 0
  mkdir -p /dev/net 2>/dev/null || true
  mknod "$TUN_DEV" c 10 200 2>/dev/null || true
  chmod 600 "$TUN_DEV" 2>/dev/null || true
}

# IPv4 / IPv6 转发（TUN 透明代理转发 LAN 流量需要）
ensure_forward() {
  if [ -w /proc/sys/net/ipv4/ip_forward ]; then
    echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true
  fi
  if [ -w /proc/sys/net/ipv6/conf/all/forwarding ]; then
    echo 1 > /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || true
  fi
}

# 探测 LAN 桥接口：MiWiFi 原厂固件固定为 br-lan，兼容 br0
detect_lan_iface() {
  for candidate in br-lan br0; do
    if [ -d "/sys/class/net/$candidate" ]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

# TUN 策略路由是否已由守护进程写入（表 2022 命中规则存在）
tun_routing_active() {
  ip rule show 2>/dev/null | grep -q 'lookup 2022'
}

# 移除 LAN DNS 接管规则（重复执行安全）
cleanup_dns_takeover() {
  command -v iptables >/dev/null 2>&1 || return 0
  lan=$(detect_lan_iface) || return 0
  while iptables -t nat -C PREROUTING -i "$lan" -p udp --dport 53 -j DNAT --to-destination "$DNS_SINK:53" 2>/dev/null; do
    iptables -t nat -D PREROUTING -i "$lan" -p udp --dport 53 -j DNAT --to-destination "$DNS_SINK:53" 2>/dev/null || break
  done
  if command -v ip6tables >/dev/null 2>&1; then
    while ip6tables -t nat -C PREROUTING -i "$lan" -p udp --dport 53 -j DNAT --to-destination "[$DNS_SINK6]:53" 2>/dev/null; do
      ip6tables -t nat -D PREROUTING -i "$lan" -p udp --dport 53 -j DNAT --to-destination "[$DNS_SINK6]:53" 2>/dev/null || break
    done
  fi
  return 0
}

# DNS 接管：LAN 设备的 UDP/53 查询 DNAT 到汇地址，走表 2022 默认路由进入
# TUN，由内置 DNS 内核按规则选解析器解析（境外域名经节点解析，避免被运营商
# DNS 污染）。mDNS / SSDP 等组播发现不走单播 53，不受影响。
# 只有 TUN 策略路由确实生效后才写入，否则查询会被主表默认路由带出 WAN 而丢包。
#
# **IPv6 也要接管**：Windows / 手机拿到路由器下发的 IPv6 DNS（链路本地地址）后
# 会优先用它解析，那条路径不经过 IPv4 的 DNAT 规则 —— 客户端照样拿到代理域名的
# AAAA，IPv6 流量直接走路由器原生 IPv6 出网，**整个绕开隧道**（实测到 Anthropic
# 的 IPv6 出口是中国移动，而 IPv4 走的是节点）。所以 ipv6 on 时同时接管 IPv6 的 53。
setup_dns_takeover() {
  cleanup_dns_takeover
  [ -e "$TUN_DEV" ] || return 0
  conf_enabled tun || return 0
  command -v iptables >/dev/null 2>&1 || return 0
  lan=$(detect_lan_iface) || {
    say "未找到 LAN 桥接口（br-lan/br0），跳过 DNS 接管"
    return 0
  }
  if ! tun_routing_active; then
    say "TUN 策略路由尚未生效，暂不启用 DNS 接管（避免 LAN 查询丢包）"
    return 0
  fi
  if iptables -t nat -I PREROUTING 1 -i "$lan" -p udp --dport 53 -j DNAT --to-destination "$DNS_SINK:53" 2>/dev/null; then
    say "已接管 LAN DNS：$lan udp/53 → $DNS_SINK:53（经 TUN 内置 DNS 解析）"
  else
    say "警告：DNS 接管规则写入失败（iptables nat 表不可用？）"
  fi
  # IPv6 的 53 端口：仅在配置了 ipv6 on 且固件提供 ip6tables nat 表时接管。
  if conf_enabled ipv6; then
    if command -v ip6tables >/dev/null 2>&1 && \
       ip6tables -t nat -I PREROUTING 1 -i "$lan" -p udp --dport 53 -j DNAT --to-destination "[$DNS_SINK6]:53" 2>/dev/null; then
      say "已接管 LAN IPv6 DNS：$lan udp/53 → [$DNS_SINK6]:53（经 TUN 内置 DNS 解析）"
    else
      say "警告：IPv6 DNS 接管未生效（固件缺 ip6tables nat 表？）—— 客户端可能仍用 IPv6 DNS 解析，代理域名会拿到 AAAA 并绕开隧道"
    fi
  fi
  return 0
}

# 等待守护进程装好 TUN 策略路由（最多 8 秒）
wait_tun_routing() {
  tries=0
  while [ "$tries" -lt 8 ]; do
    tun_routing_active && return 0
    sleep 1
    tries=$((tries + 1))
  done
  return 1
}

# 卸载本程序写入的全部防火墙放行规则（重复执行安全，不存在规则时立刻返回）
cleanup_firewall() {
  cleanup_dns_takeover
  if command -v iptables >/dev/null 2>&1; then
    while iptables -C FORWARD -i "$IFACE" -j ACCEPT 2>/dev/null; do
      iptables -D FORWARD -i "$IFACE" -j ACCEPT 2>/dev/null || break
    done
    while iptables -C FORWARD -o "$IFACE" -j ACCEPT 2>/dev/null; do
      iptables -D FORWARD -o "$IFACE" -j ACCEPT 2>/dev/null || break
    done
  fi
  if command -v ip6tables >/dev/null 2>&1; then
    while ip6tables -C FORWARD -i "$IFACE" -j ACCEPT 2>/dev/null; do
      ip6tables -D FORWARD -i "$IFACE" -j ACCEPT 2>/dev/null || break
    done
    while ip6tables -C FORWARD -o "$IFACE" -j ACCEPT 2>/dev/null; do
      ip6tables -D FORWARD -o "$IFACE" -j ACCEPT 2>/dev/null || break
    done
  fi
}

# 先清旧规则再写入：TUN 接口 FORWARD 放行（避免默认 DROP 拦截转发流量）
setup_firewall() {
  cleanup_firewall
  [ -e "$TUN_DEV" ] || return 0
  conf_enabled tun || return 0
  if command -v iptables >/dev/null 2>&1; then
    iptables -I FORWARD 1 -i "$IFACE" -j ACCEPT 2>/dev/null || true
    iptables -I FORWARD 1 -o "$IFACE" -j ACCEPT 2>/dev/null || true
  fi
  if conf_enabled ipv6 && command -v ip6tables >/dev/null 2>&1; then
    ip6tables -I FORWARD 1 -i "$IFACE" -j ACCEPT 2>/dev/null || true
    ip6tables -I FORWARD 1 -o "$IFACE" -j ACCEPT 2>/dev/null || true
  fi
}

do_start() {
  ensure_run_dir || return 1
  rotate_log
  ensure_links
  ensure_autostart
  ensure_cron
  ensure_tun
  ensure_forward

  pid=$(find_pid || true)
  if [ -n "${pid:-}" ]; then
    echo "$pid" > "$PID_FILE" 2>/dev/null || true
    setup_firewall
    setup_dns_takeover
    say "守护进程已在运行（PID $pid）"
    return 0
  fi
  rm -f "$PID_FILE" 2>/dev/null || true

  if [ ! -x "$BIN" ]; then
    say "未找到可执行文件 $BIN；请先运行 install.sh 安装"
    return 1
  fi
  if [ ! -f "$CONF" ]; then
    say "未找到配置文件 $CONF；请先运行 install.sh 安装"
    return 1
  fi

  setup_firewall

  cd "$BASE" || {
    say "无法进入 $BASE"
    return 1
  }
  # 脱离当前会话：关闭 stdin，输出追加到运行层日志
  if command -v nohup >/dev/null 2>&1; then
    nohup "$BIN" --config "$CONF" >> "$LOG" 2>&1 < /dev/null &
  else
    "$BIN" --config "$CONF" >> "$LOG" 2>&1 < /dev/null &
  fi
  new_pid=$!
  echo "$new_pid" > "$PID_FILE" 2>/dev/null || true
  sleep 1
  if [ -d "/proc/$new_pid" ]; then
    say "已启动（PID $new_pid）"
    say "持久目录: $BASE"
    say "运行目录: $RUN_DIR"
    say "日志文件: $LOG"
    if conf_enabled tun; then
      wait_tun_routing || say "等待 TUN 策略路由超时，DNS 接管暂不启用（请查看 $LOG）"
      setup_dns_takeover
    fi
    return 0
  fi
  say "启动失败，最近日志（$LOG）："
  tail -n 15 "$LOG" 2>/dev/null || true
  rm -f "$PID_FILE" 2>/dev/null || true
  return 1
}

do_stop() {
  pid=$(find_pid || true)
  if [ -z "${pid:-}" ]; then
    cleanup_firewall
    rm -f "$PID_FILE" 2>/dev/null || true
    say "守护进程未在运行"
    return 0
  fi
  say "停止守护进程（PID $pid，先 SIGTERM 让 TUN 路由回滚）"
  cleanup_dns_takeover
  kill "$pid" 2>/dev/null || true
  waited=0
  while [ "$waited" -lt 8 ] && [ -d "/proc/$pid" ]; do
    sleep 1
    waited=$((waited + 1))
  done
  if [ -d "/proc/$pid" ]; then
    say "超时未退出，强制终止"
    kill -9 "$pid" 2>/dev/null || true
  fi
  cleanup_firewall
  rm -f "$PID_FILE" 2>/dev/null || true
  say "已停止"
}

do_restart() {
  do_stop
  sleep 1
  do_start
}

do_status() {
  pid=$(find_pid || true)
  if [ -n "${pid:-}" ]; then
    echo "BOOMRouter 运行中（PID $pid）"
  else
    echo "BOOMRouter 未运行"
  fi
  echo "持久目录: $BASE"
  echo "运行目录: $RUN_DIR"
  echo "日志文件: $LOG"
  echo "配置文件: $CONF"
}

case "${1:-}" in
  start)   do_start ;;
  stop)    do_stop ;;
  restart) do_restart ;;
  status)  do_status ;;
  *)
    echo "用法: $0 {start|stop|restart|status}" >&2
    exit 1
    ;;
esac
