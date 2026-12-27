#!/usr/bin/env bash
#
# BOOMRouter RelayServer 一键部署（Ubuntu / Debian + systemd）
#
# 用法：
#   sudo bash install.sh                            # 默认装到 /opt/boomingrouter，令牌全部随机生成
#   sudo bash install.sh --dir /www/wwwroot/br      # 指定部署目录
#   sudo bash install.sh --admin-password '强密码'   # 指定管理员初始密码（默认随机生成）
#   sudo bash install.sh --node /path/to/node       # 指定 Node（需 >= 22.5）
#   sudo bash install.sh --no-install-node          # 找不到合适 Node 时不自动安装
#   sudo bash install.sh --no-systemd               # 只铺目录与配置，不装/不起服务（调试用）
#   sudo bash install.sh --force                    # 覆盖已有配置并重新生成令牌（旧令牌失效）
#
# 跑完后只剩宝塔面板 3 步：建站点 + 反向代理、申请 SSL、放行 9443。
set -euo pipefail

# CRLF 自愈：Windows 上传/解压可能带 \r，会让 bash 报各种诡异错误。
if grep -q $'\r' "$0" 2>/dev/null; then
  echo "[install] 检测到 CRLF 行尾，转换为 LF 后重跑…"
  self_tmp="$(mktemp)"
  tr -d '\r' <"$0" >"$self_tmp"
  exec bash "$self_tmp" "$@"
fi

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="/opt/boomingrouter"
ADMIN_USER="admin"
ADMIN_PASSWORD=""
NODE_BIN=""
INSTALL_NODE=1
USE_SYSTEMD=1
FORCE=0
CONSOLE_PORT=8089
RELAY_PORT=9090
TUNNEL_PORT=9443
RELAY_DB="/var/lib/BOOMRouter-relay/relay.db"

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DEST="${2:?--dir 需要参数}"; shift 2 ;;
    --admin-password) ADMIN_PASSWORD="${2:?--admin-password 需要参数}"; shift 2 ;;
    --node) NODE_BIN="${2:?--node 需要参数}"; shift 2 ;;
    --no-install-node) INSTALL_NODE=0; shift ;;
    --no-systemd) USE_SYSTEMD=0; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) sed -n '3,14p' "$0"; exit 0 ;;
    *) echo "[install] 未知参数：$1（--help 查看用法）" >&2; exit 1 ;;
  esac
done

say() { printf '[install] %s\n' "$*"; }
die() { printf '[install] ✘ %s\n' "$*" >&2; exit 1; }

# 读取部署包里的 .env（端口与令牌的单一来源；文件不存在时全部留空）。
ENV_FILE="$SRC/.env"
env_value() {
  local key="$1" line value
  [ -f "$ENV_FILE" ] || return 0
  line="$(grep -E "^[[:space:]]*${key}[[:space:]]*=" "$ENV_FILE" | tail -n 1 || true)"
  [ -n "$line" ] || return 0
  value="${line#*=}"
  value="$(printf '%s' "$value" | sed -e 's/\r$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)$/\1/' -e "s/^'\(.*\)$/\1/")"
  printf '%s' "$value"
}

gen_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  else
    od -An -tx1 -N24 /dev/urandom | tr -d ' \n'
  fi
}

gen_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 18 | tr -d '/+=' | cut -c1-16
  else
    gen_token | cut -c1-16
  fi
}

node_ok() {
  local path="$1" version major minor
  [ -x "$path" ] || return 1
  version="$("$path" -p 'process.versions.node' 2>/dev/null || true)"
  [ -n "$version" ] || return 1
  major="${version%%.*}"
  minor="${version#*.}"
  minor="${minor%%.*}"
  if [ "$major" -gt 22 ] 2>/dev/null; then return 0; fi
  if [ "$major" -eq 22 ] 2>/dev/null && [ "$minor" -ge 5 ] 2>/dev/null; then return 0; fi
  return 1
}

find_node() {
  local candidates=() path
  if [ -n "$NODE_BIN" ]; then candidates+=("$NODE_BIN"); fi
  if command -v node >/dev/null 2>&1; then candidates+=("$(command -v node)"); fi
  for path in /www/server/nodejs/*/bin/node /usr/local/bin/node /usr/bin/node; do
    if [ -e "$path" ]; then candidates+=("$path"); fi
  done
  if [ "${#candidates[@]}" -eq 0 ]; then return 1; fi
  for path in "${candidates[@]}"; do
    if node_ok "$path"; then printf '%s\n' "$path"; return 0; fi
  done
  return 1
}

install_node() {
  say "未找到 Node >= 22.5，尝试通过 NodeSource 安装 Node 24 LTS…"
  if ! command -v curl >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y curl ca-certificates
  fi
  curl -fsSL https://deb.nodesource.com/setup_24.x | bash -
  apt-get install -y nodejs
}

conf_value() {
  awk -v key="$1" '$1 == key { print $2; exit }' "$2"
}

json_value() {
  "$NODE" -e '
const fs = require("node:fs");
const raw = fs.readFileSync(process.argv[1], "utf8").replace(/^\uFEFF/, "");
const value = JSON.parse(raw)[process.argv[2]];
process.stdout.write(value === undefined || value === null ? "" : String(value));
' "$1" "$2"
}

wait_http() {
  local url="$1" expect="$2" name="$3" unit="$4" i code=""
  for i in $(seq 1 25); do
    code="$(curl -s -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || true)"
    if [ "$code" = "$expect" ]; then
      say "✔ ${name} 就绪（HTTP ${code}）"
      return 0
    fi
    sleep 1
  done
  say "✘ ${name} 未就绪（最后一次 HTTP ${code:-无响应}）"
  say "  排查：journalctl -u ${unit} -n 60"
  return 1
}

# ---------- 0. 前置检查 ----------
if [ "$(id -u)" -ne 0 ]; then
  die "需要 root：请用 sudo bash install.sh"
fi

case "$(uname -m)" in
  x86_64 | amd64) ARCH_DIR="linux-x86_64" ;;
  aarch64 | arm64) ARCH_DIR="linux-aarch64" ;;
  armv7l | armv7) ARCH_DIR="linux-armv7" ;;
  *) die "不支持的架构：$(uname -m)（仅提供 x86_64 / aarch64 / armv7）" ;;
esac

for required in "$SRC/$ARCH_DIR/BOOMRouter-relay" "$SRC/console/server.js" "$SRC/console/config.sample.json"; do
  [ -f "$required" ] || die "部署包不完整，缺少：$required（请上传整个 RelayServer 目录）"
done
say "架构 $(uname -m) → 使用 $ARCH_DIR/BOOMRouter-relay"

# ---------- 1. Node ----------
NODE="$(find_node || true)"
if [ -z "$NODE" ]; then
  if [ "$INSTALL_NODE" -eq 1 ]; then
    install_node || die "自动安装 Node 失败"
    NODE="$(find_node || true)"
  fi
fi
[ -n "$NODE" ] || die "未找到 Node >= 22.5。宝塔「软件商店 → Node」装 22.5+/24 后重跑，或加 --node /path/to/node"
say "Node：$NODE（$("$NODE" -v)）"

# ---------- 2. 铺目录 ----------
mkdir -p "$DEST/BOOMRouter-relay" "$DEST/BOOMRouter-console" "$(dirname "$RELAY_DB")"
install -m 0755 "$SRC/$ARCH_DIR/BOOMRouter-relay" "$DEST/BOOMRouter-relay/BOOMRouter-relay"
cp -a "$SRC/console/." "$DEST/BOOMRouter-console/"
for doc in nginx.sample.conf README.md; do
  if [ -f "$SRC/$doc" ]; then cp -a "$SRC/$doc" "$DEST/$doc"; fi
done
say "已铺设 $DEST/{BOOMRouter-relay,BOOMRouter-console}"

# ---------- 3. 配置（已有则沿用，--force 才重生成） ----------
RELAY_CONF="$DEST/BOOMRouter-relay/BOOMRouter-relay.conf"
CONSOLE_CONF="$DEST/BOOMRouter-console/config.json"
# .env 里的端口与密钥优先（缺失才用默认值 / 随机生成）。
RELAY_LISTEN_ADDR="$(env_value BR_RELAY_LISTEN)"
[ -n "$RELAY_LISTEN_ADDR" ] || RELAY_LISTEN_ADDR="127.0.0.1:${RELAY_PORT}"
RELAY_TUNNEL_ADDR="$(env_value BR_RELAY_TUNNEL)"
[ -n "$RELAY_TUNNEL_ADDR" ] || RELAY_TUNNEL_ADDR="0.0.0.0:${TUNNEL_PORT}"
RELAY_CONTROL_PORT="${RELAY_LISTEN_ADDR##*:}"
ENV_AGENT_TOKEN="$(env_value BR_RELAY_AGENT_TOKEN)"
ENV_API_TOKEN="$(env_value BR_RELAY_API_TOKEN)"
ENV_TICKET_KEY="$(env_value BR_RELAY_TICKET_KEY)"
ENV_RELAY_DB="$(env_value BR_RELAY_DB)"
REUSE=0
if [ -f "$RELAY_CONF" ] && [ -f "$CONSOLE_CONF" ] && [ "$FORCE" -eq 0 ]; then
  REUSE=1
elif [ "$FORCE" -eq 1 ] || [ -f "$RELAY_CONF" ] || [ -f "$CONSOLE_CONF" ]; then
  stamp="$(date +%Y%m%d-%H%M%S)"
  for old in "$RELAY_CONF" "$CONSOLE_CONF"; do
    if [ -f "$old" ]; then cp -a "$old" "${old}.bak-${stamp}"; fi
  done
  say "已备份旧配置为 *.bak-${stamp}"
fi

if [ "$REUSE" -eq 1 ]; then
  AGENT_TOKEN="$(conf_value agent_token "$RELAY_CONF")"
  API_TOKEN="$(conf_value api_token "$RELAY_CONF")"
  TICKET_KEY="$(conf_value ticket_key "$RELAY_CONF")"
  ADMIN_USER="$(json_value "$CONSOLE_CONF" admin_username)"
  CONSOLE_PORT="$(json_value "$CONSOLE_CONF" port)"
  [ -n "$CONSOLE_PORT" ] || CONSOLE_PORT=8089
  say "沿用现有配置（令牌不变）；如需重置请加 --force"
else
  AGENT_TOKEN="${ENV_AGENT_TOKEN:-$(gen_token)}"
  API_TOKEN="${ENV_API_TOKEN:-$(gen_token)}"
  TICKET_KEY="${ENV_TICKET_KEY:-$(gen_token)}"
  RELAY_DB_PATH="${ENV_RELAY_DB:-$RELAY_DB}"
  [ -n "$ADMIN_PASSWORD" ] || ADMIN_PASSWORD="$(gen_password)"

  cat >"$RELAY_CONF" <<EOF
# 由 install.sh 生成（$(date '+%F %T')）
listen ${RELAY_LISTEN_ADDR}
tunnel ${RELAY_TUNNEL_ADDR}
agent_token ${AGENT_TOKEN}
api_token ${API_TOKEN}
ticket_key ${TICKET_KEY}
db ${RELAY_DB_PATH}
heartbeat_timeout 120
max_conns_per_agent 64
EOF

  "$NODE" -e '
const fs = require("node:fs");
const [file, relayUrl, agentToken, apiToken, adminUser, adminPassword, port] = process.argv.slice(1);
const config = {
  host: "127.0.0.1",
  port: Number(port),
  relay_url: relayUrl,
  agent_token: agentToken,
  api_token: apiToken,
  admin_username: adminUser,
  admin_password: adminPassword,
  auto_approve_tokens: false,
  force_https: false,
  db_path: "./data/console.db",
};
fs.writeFileSync(file, JSON.stringify(config, null, 2) + "\n");
' "$CONSOLE_CONF" "http://${RELAY_LISTEN_ADDR}" "$AGENT_TOKEN" "$API_TOKEN" \
    "$ADMIN_USER" "$ADMIN_PASSWORD" "$CONSOLE_PORT"

  say "已生成 BOOMRouter-relay.conf 与 console/config.json（令牌随机）"
fi
chmod 600 "$RELAY_CONF" "$CONSOLE_CONF"

# ---------- 4. 预检 ----------
if [ -f "$DEST/BOOMRouter-console/scripts/preflight.js" ]; then
  "$NODE" "$DEST/BOOMRouter-console/scripts/preflight.js" || die "预检未通过（上面已列出具体原因）"
fi

# ---------- 5. systemd ----------
CONSOLE_ENTRY="scripts/start.js"
if [ ! -f "$DEST/BOOMRouter-console/$CONSOLE_ENTRY" ]; then CONSOLE_ENTRY="server.js"; fi

if [ "$USE_SYSTEMD" -eq 1 ]; then
  # 只装一个 systemd 单元：控制台进程负责托管 BOOMRouter-relay 子进程
  # （宝塔里也只需建一个 Node 项目）。relay 的独立单元仅供手动使用，不启用，
  # 避免两个进程抢同一端口。
  cat >/etc/systemd/system/BOOMRouter-console.service <<EOF
[Unit]
Description=BOOMRouter 云端服务（Web 控制台 + 托管 BOOMRouter-relay）
After=network.target

[Service]
Type=simple
WorkingDirectory=$DEST/BOOMRouter-console
ExecStart=$NODE $DEST/BOOMRouter-console/$CONSOLE_ENTRY
Environment=BOOM_ROUTER_RELAY_BIN=$DEST/BOOMRouter-relay/BOOMRouter-relay
Environment=BOOM_ROUTER_RELAY_CONFIG=$RELAY_CONF
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now BOOMRouter-console
  say "已启动 BOOMRouter-console（内含托管的 BOOMRouter-relay 子进程）"

  if command -v curl >/dev/null 2>&1; then
    wait_http "http://127.0.0.1:${RELAY_CONTROL_PORT}/health" 200 "BOOMRouter-relay 控制面" BOOMRouter-console || true
    wait_http "http://127.0.0.1:${CONSOLE_PORT}/" 200 "Web 控制台" BOOMRouter-console || true
  else
    say "未安装 curl，跳过健康检查（可手动 curl http://127.0.0.1:${RELAY_CONTROL_PORT}/health）"
  fi
else
  say "--no-systemd：未安装/启动服务。手动启动（一个进程拉起全部服务）："
  say "  (cd $DEST/BOOMRouter-console && BOOM_ROUTER_RELAY_BIN=$DEST/BOOMRouter-relay/BOOMRouter-relay \\"
  say "     BOOM_ROUTER_RELAY_CONFIG=$RELAY_CONF $NODE $CONSOLE_ENTRY)"
fi

# ---------- 6. 交付信息 ----------
echo
echo "==================== 部署完成 ===================="
echo "部署目录      : $DEST"
echo "控制台监听    : 127.0.0.1:${CONSOLE_PORT}（仅本机，供宝塔反代）"
echo "控制面监听    : ${RELAY_LISTEN_ADDR}（仅本机）"
echo "数据面监听    : ${RELAY_TUNNEL_ADDR}（必须公网放行）"
if [ -f "$ENV_FILE" ]; then
  echo "端口来源      : .env（$ENV_FILE）"
fi
echo
echo "管理员账号    : ${ADMIN_USER}"
if [ "$REUSE" -eq 1 ]; then
  echo "管理员密码    : 沿用现有（忘记可在控制台改密，或 journalctl -u BOOMRouter-console 查首次启动日志）"
elif [ -n "$ADMIN_PASSWORD" ]; then
  echo "管理员密码    : ${ADMIN_PASSWORD}"
fi
echo "设备 pool_token: ${AGENT_TOKEN}   （= agent_token，填到设备端节点池设置）"
echo "api_token     : ${API_TOKEN}"
echo "ticket_key    : ${TICKET_KEY}"
echo
echo "剩余 3 步（宝塔面板）："
echo "  1) 网站 → 添加站点（纯静态，域名填你的）→ 站点设置 → 反向代理："
echo "       代理目录 /        → http://127.0.0.1:${CONSOLE_PORT}"
echo "       代理目录 /health  → http://127.0.0.1:${RELAY_CONTROL_PORT}   （可选）"
echo "     然后在「配置文件」里确认反代段含 proxy_set_header X-Forwarded-Proto \$scheme;"
echo "  2) 站点设置 → SSL → Let's Encrypt 一键申请，并打开「强制 HTTPS」"
echo "  3) 安全 → 系统防火墙 放行 ${TUNNEL_PORT}/tcp（云厂商安全组也要放行）"
echo
echo "配好 SSL 与反代后，把 force_https 改成 true 并重启控制台："
echo "  sed -i 's/\"force_https\": false/\"force_https\": true/' $CONSOLE_CONF && systemctl restart BOOMRouter-console"
echo
echo "日常运维："
echo "  日志   : journalctl -u BOOMRouter-console -f   /   journalctl -u BOOMRouter-relay -f"
echo "  备份   : (cd $DEST/BOOMRouter-console && $NODE backup.js --verify)   # 建议加到宝塔计划任务"
echo "  卸载   : systemctl disable --now BOOMRouter-relay BOOMRouter-console && rm -f /etc/systemd/system/br-{relay,console}.service"
echo "=================================================="
