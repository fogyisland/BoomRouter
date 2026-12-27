#!/usr/bin/env node
'use strict';
/**
 * BOOMRouter 商业化节点池管理平台（Node.js + 内置 node:sqlite，零 npm 依赖）。
 *
 * 职责：
 * 1. 托管商业化多角色 Web 网站（public/index.html）；
 * 2. 提供管理员后台与普通用户/贡献者自助工作台 API；
 * 3. 管理邀请码注册、独立 agent_token 申请与审批、月度宽带套餐、月结账期与提现工单；
 * 4. 代理转发 BOOMRouter-relay 控制面 API（agent_token / api_token 仅保存在服务端）。
 */

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const { openDatabase, nowSecs, writeAudit } = require('./db');
const {
  SESSION_TTL_SECS,
  hashPassword,
  verifyPassword,
  clientIp,
  checkRateLimit,
  recordFailure,
  clearFailures,
  createSession,
  authenticateSession,
  ensureBootstrapAdmin,
} = require('./auth');
const { notifyUser, notifyAdmins, notifyBroadcast, NOTIFY_TYPES, configureMailer } = require('./notify');
const { createMailer } = require('./mailer');

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const MAX_BODY_BYTES = 64 * 1024;

function configPathFromArgv() {
  const argv = process.argv.slice(2);
  const index = argv.indexOf('--config');
  if (index >= 0 && argv[index + 1]) {
    return path.resolve(argv[index + 1]);
  }
  return path.join(ROOT, 'config.json');
}

function loadConfig() {
  const file = configPathFromArgv();
  let raw;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (error) {
    console.error(`[console] cannot read config ${file}: ${error.message}`);
    console.error('[console] copy config.sample.json to config.json first');
    process.exit(1);
  }
  if (raw.charCodeAt(0) === 0xfeff) {
    raw = raw.slice(1);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    console.error(`[console] config ${file} is not valid JSON: ${error.message}`);
    process.exit(1);
  }

  const config = {
    relay_url: String(process.env.BR_RELAY_URL || parsed.relay_url || '').replace(/\/+$/, ''),
    agent_token: String(process.env.BR_AGENT_TOKEN || parsed.agent_token || ''),
    api_token: String(process.env.BR_API_TOKEN || parsed.api_token || ''),
    console_password: String(process.env.BR_CONSOLE_PASSWORD || parsed.console_password || ''),
    admin_username: String(process.env.BR_ADMIN_USERNAME || parsed.admin_username || 'admin'),
    admin_password: String(process.env.BR_ADMIN_PASSWORD || parsed.admin_password || ''),
    auto_approve_tokens: Boolean(parsed.auto_approve_tokens),
    // 公网部署经 nginx TLS 终结后置 true：http 请求 308 跳转 https、会话 Cookie 加 Secure。
    force_https: Boolean(process.env.BR_CONSOLE_FORCE_HTTPS || parsed.force_https),
    db_path: path.resolve(ROOT, String(parsed.db_path || './data/console.db')),
    host: String(process.env.BR_CONSOLE_HOST || parsed.host || '127.0.0.1'),
    // 端口优先级：BR_CONSOLE_PORT > PORT（宝塔 Node 项目常用）> config.json > package.json config.port > 8089。
    port: Number(
      process.env.BR_CONSOLE_PORT ||
      process.env.PORT ||
      parsed.port ||
      process.env.npm_package_config_port ||
      8089,
    ),
    // SMTP 邮件外发（可选）：缺省/缺 host 时停用，仅站内通知。
    smtp: parsed.smtp && typeof parsed.smtp === 'object' ? { ...parsed.smtp } : null,
  };

  if (!/^https?:\/\/.+/.test(config.relay_url)) {
    console.error('[console] config.relay_url must be an http(s) URL, e.g. http://127.0.0.1:9090');
    process.exit(1);
  }
  if (!config.agent_token) {
    console.error('[console] config.agent_token is required (same as BOOMRouter-relay.conf agent_token)');
    process.exit(1);
  }
  return config;
}

const config = loadConfig();
const db = openDatabase(config.db_path);
ensureBootstrapAdmin(db, config);

// SMTP 邮件外发：配置了 smtp.host 才启用；配置非法时降级为仅站内通知（不阻断启动）。
if (config.smtp && config.smtp.host) {
  try {
    configureMailer(createMailer(config.smtp));
    console.log(`[console] SMTP 邮件外发已启用: ${config.smtp.host}:${config.smtp.port || 465}`);
  } catch (error) {
    console.warn(`[console] SMTP 配置无效，邮件外发停用: ${error.message}`);
  }
} else {
  console.log('[console] 未配置 SMTP，关键通知仅站内发送');
}

const INDEX_HTML = (() => {
  try {
    return fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'), 'utf8');
  } catch (error) {
    console.error(`[console] cannot read public/index.html: ${error.message}`);
    process.exit(1);
  }
})();

function sendJson(response, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  response.end(body);
}

function sendHtml(response, html) {
  response.writeHead(200, {
    'content-type': 'text/html; charset=utf-8',
    'content-length': Buffer.byteLength(html),
    'cache-control': 'no-store',
  });
  response.end(html);
}

function readJsonBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    request.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('request body too large'), { status: 413 }));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on('end', () => {
      if (total === 0) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('invalid JSON body'), { status: 400 }));
      }
    });
    request.on('error', reject);
  });
}

async function relayFetch(relayPath, { method = 'GET', token = '', body } = {}) {
  const headers = {};
  if (token) headers.authorization = `Bearer ${token}`;
  if (body !== undefined) headers['content-type'] = 'application/json';
  let upstream;
  try {
    upstream = await fetch(`${config.relay_url}${relayPath}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(5000),
    });
  } catch (error) {
    throw Object.assign(new Error(`BOOMRouter-relay unreachable: ${error.message}`), { status: 502 });
  }
  const text = await upstream.text();
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = { error: text || `upstream HTTP ${upstream.status}` };
  }
  if (!upstream.ok) {
    throw Object.assign(
      new Error(parsed.error || `BOOMRouter-relay HTTP ${upstream.status}`),
      { status: upstream.status },
    );
  }
  return parsed;
}

/**
 * 管理端强制下线：调 BOOMRouter-relay 的 `POST /admin/kick`（幂等）。
 *
 * 用于设备令牌吊销 / 账号停用后立即切断该 agent 的中继会话；
 * BOOMRouter-relay 不可达时仅记录日志，不阻断吊销主流程。
 */
async function kickAgent(agentId, adminId, ip) {
  const id = String(agentId || '').trim();
  if (!id) return;
  try {
    await relayFetch('/admin/kick', {
      method: 'POST',
      token: config.agent_token,
      body: { agent_id: id },
    });
    writeAudit(db, adminId, 'kick_agent', `agent_id=${id}`, ip);
  } catch (error) {
    console.error(`[console] kick agent ${id} failed: ${error.message}`);
  }
}

/**
 * 周期巡检（每 5 分钟，启动时先跑一轮）：
 * 1. 到期的 active 设备 Token 置为 expired、强制下线对应 agent 并站内通知用户；
 * 2. 清理已过期的登录会话记录（过期会话本就无法通过鉴权，仅做垃圾回收）。
 */
function sweepExpired() {
  const now = nowSecs();
  try {
    const expired = db
      .prepare("SELECT * FROM agent_tokens WHERE status = 'active' AND expires_at > 0 AND expires_at <= ?")
      .all(now);
    for (const row of expired) {
      db.prepare("UPDATE agent_tokens SET status = 'expired' WHERE id = ?").run(row.id);
      notifyUser(
        db,
        row.user_id,
        'warning',
        '设备 Token 已过期',
        `设备 ${row.name}（${row.agent_id}）的接入令牌已到期，设备已下线。请联系管理员延期或重新申请。`,
        { email: true },
      );
      kickAgent(row.agent_id, 0, '');
    }
    const removedSessions = db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now);
    if (expired.length > 0 || removedSessions.changes > 0) {
      console.log(`[console] sweep: expired tokens=${expired.length}, removed sessions=${removedSessions.changes}`);
    }
  } catch (error) {
    console.error(`[console] sweep failed: ${error.message}`);
  }
}
const SWEEP_INTERVAL_MS = 5 * 60 * 1000;
setInterval(sweepExpired, SWEEP_INTERVAL_MS).unref();
sweepExpired();

function requestProto(request) {
  const forwarded = String(request.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  return forwarded || 'http';
}

function userAgentOf(request) {
  return String(request.headers['user-agent'] || '').trim();
}

function makeCookie(token, maxAgeSecs, secure = false) {
  const flags = `Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSecs}`;
  return `br_session=${encodeURIComponent(token)}; ${flags}${secure ? '; Secure' : ''}`;
}

/**
 * CSRF 防护：仅约束浏览器发起的可变更请求（/api/* 与网关的 POST/PUT/DELETE）。
 *
 * 浏览器一定携带 Sec-Fetch-Site 或 Origin 头；非浏览器客户端（BOOMRouter-daemon / BOOMRouter-cli）
 * 不携带这两个头，直接放行，不影响设备端接入。
 * - `Sec-Fetch-Site` 非 same-origin/none → 拒绝（cross-site / same-site 跨域）；
 * - `Origin` 存在且主机与请求 Host 不一致 → 拒绝。
 */
function isCrossSiteMutation(request) {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(String(request.method || '').toUpperCase())) {
    return false;
  }
  const fetchSite = String(request.headers['sec-fetch-site'] || '').toLowerCase();
  if (fetchSite && !['same-origin', 'none'].includes(fetchSite)) {
    return true;
  }
  const origin = String(request.headers.origin || '');
  if (!origin) return false;
  try {
    const originHost = new URL(origin).host;
    const targetHost = String(request.headers.host || '');
    return originHost !== targetHost;
  } catch {
    return true;
  }
}

function requireUser(request, response) {
  const user = authenticateSession(db, request);
  if (!user) {
    sendJson(response, 401, { error: '请先登录' });
    return null;
  }
  return user;
}

function requireAdmin(request, response) {
  const user = requireUser(request, response);
  if (!user) return null;
  if (user.role !== 'admin') {
    sendJson(response, 403, { error: '需要管理员权限' });
    return null;
  }
  return user;
}

function currentPeriodString() {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  return `${y}-${m}`;
}

function getSetting(db, key, fallback = '') {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
  return row ? row.value : fallback;
}

function activeSubscriptionFor(userId) {
  const now = nowSecs();
  return db
    .prepare(
      `SELECT s.*, p.name AS plan_name, p.bandwidth_mbps, p.max_conns, p.contributor_share_pct
       FROM subscriptions s
       JOIN plans p ON p.id = s.plan_id
       WHERE s.user_id = ? AND s.status = 'active' AND s.period_end > ?
       ORDER BY s.period_end DESC LIMIT 1`
    )
    .get(userId, now) || null;
}

// ---- 用户侧流量配额（套餐含量 + 超量按量扣费） ----

/** 读取用户超量计费配置。 */
function userOverageConfig(db) {
  return {
    includedGb: Math.max(0, Number(getSetting(db, 'user_included_gb', '1')) || 0),
    priceCents: Math.max(1, Number(getSetting(db, 'user_overage_price_cents_per_gb', '900')) || 900),
    enabled: getSetting(db, 'user_overage_enabled', '1') === '1',
  };
}

/** 已结算水量位：该用户最近一次超量结算推进到的累计字节数。 */
function overageWatermark(db, userId) {
  const row = db
    .prepare('SELECT COALESCE(MAX(bytes_after), 0) AS wm FROM overage_bills WHERE user_id = ?')
    .get(userId);
  return row ? Number(row.wm) || 0 : 0;
}

/** 计算一个用户的流量用量与超量预估（clientTraffic: client_id → 累计字节）。 */
function computeUserUsage(db, clientTraffic, userId) {
  const config = userOverageConfig(db);
  const bytesTotal = clientTraffic.get(`u${userId}`) || 0;
  const watermark = overageWatermark(db, userId);
  const includedBytes = Math.round(config.includedGb * 1e9);
  const allowance = watermark + includedBytes;
  const overageBytes = Math.max(0, bytesTotal - allowance);
  return {
    bytes_total: bytesTotal,
    gb_total: Number((bytesTotal / 1e9).toFixed(3)),
    included_gb: config.includedGb,
    watermark_bytes: watermark,
    overage_bytes: overageBytes,
    overage_gb: Number((overageBytes / 1e9).toFixed(3)),
    overage_estimate_cents: Math.ceil((overageBytes / 1e9) * config.priceCents),
    overage_price_cents_per_gb: config.priceCents,
    overage_enabled: config.enabled,
  };
}

/** 从 BOOMRouter-relay 拉取客户端计量快照，返回 Map（client_id → 累计字节）。 */
async function fetchClientTraffic() {
  const data = await relayFetch('/admin/clients', { token: config.agent_token });
  return new Map((data.clients || []).map((c) => [c.client_id, Number(c.bytes_total) || 0]));
}

async function routeApi(request, response, pathname, query) {
  const method = request.method;
  const ip = clientIp(request);

  // ---- 公开接口 ----
  if (method === 'GET' && pathname === '/api/health') {
    return sendJson(response, 200, { ok: true, time: nowSecs() });
  }

  if (method === 'GET' && pathname === '/api/plans') {
    const plans = db
      .prepare('SELECT * FROM plans WHERE enabled = 1 ORDER BY bandwidth_mbps ASC, price_cents ASC')
      .all();
    return sendJson(response, 200, { plans });
  }

  if (method === 'POST' && pathname === '/api/auth/login') {
    if (!checkRateLimit(ip)) {
      return sendJson(response, 429, { error: '尝试次数过多，请 5 分钟后再试' });
    }
    const body = await readJsonBody(request);
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    if (!user || !verifyPassword(password, user.password_hash)) {
      recordFailure(ip);
      return sendJson(response, 401, { error: '用户名或密码错误' });
    }
    if (user.status !== 'active') {
      return sendJson(response, 403, { error: '账号已被停用，请联系管理员' });
    }
    clearFailures(ip);
    const session = createSession(db, user.id, ip, userAgentOf(request));
    writeAudit(db, user.id, 'login', `role=${user.role}`, ip);
    return sendJson(
      response,
      200,
      {
        user: { id: user.id, username: user.username, role: user.role, balance_cents: user.balance_cents },
        token: session.token,
      },
      { 'set-cookie': makeCookie(session.token, SESSION_TTL_SECS, requestProto(request) === 'https') },
    );
  }

  if (method === 'POST' && pathname === '/api/auth/register') {
    if (!checkRateLimit(ip)) {
      return sendJson(response, 429, { error: '请求过于频繁，请稍后再试' });
    }
    if (getSetting(db, 'allow_register', '1') !== '1') {
      return sendJson(response, 403, { error: '平台当前暂未开放新用户注册' });
    }
    const body = await readJsonBody(request);
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    const inviteCode = String(body.invite_code || '').trim();

    if (!/^[a-zA-Z0-9_-]{3,24}$/.test(username)) {
      return sendJson(response, 400, { error: '用户名需为 3~24 位字母、数字、下划线或短横线' });
    }
    if (password.length < 6) {
      return sendJson(response, 400, { error: '密码长度至少 6 位' });
    }
    if (!inviteCode) {
      return sendJson(response, 400, { error: '必须填写管理员签发的注册 Token / 邀请码' });
    }

    const now = nowSecs();
    const invite = db.prepare('SELECT * FROM invite_tokens WHERE code = ?').get(inviteCode);
    if (!invite) {
      recordFailure(ip);
      return sendJson(response, 403, { error: '注册 Token 无效' });
    }
    if (invite.expires_at > 0 && invite.expires_at <= now) {
      return sendJson(response, 403, { error: '注册 Token 已过期' });
    }
    if (invite.used_count >= invite.max_uses) {
      return sendJson(response, 403, { error: '注册 Token 已达到使用上限' });
    }
    const exists = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
    if (exists) {
      return sendJson(response, 409, { error: '用户名已存在' });
    }

    db.exec('BEGIN IMMEDIATE');
    try {
      const result = db
        .prepare(
          "INSERT INTO users (username, password_hash, role, status, balance_cents, invite_code_used, created_at) VALUES (?, ?, 'user', 'active', 0, ?, ?)"
        )
        .run(username, hashPassword(password), inviteCode, now);
      db.prepare('UPDATE invite_tokens SET used_count = used_count + 1 WHERE code = ?').run(inviteCode);
      db.exec('COMMIT');

      const userId = Number(result.lastInsertRowid);
      clearFailures(ip);
      const session = createSession(db, userId, ip, userAgentOf(request));
      writeAudit(db, userId, 'register', `invite=${inviteCode}`, ip);
      notifyAdmins(db, 'info', '新用户注册', `用户 ${username} 已通过邀请令牌完成注册。`, { email: true });
      return sendJson(
        response,
        200,
        {
          user: { id: userId, username, role: 'user', balance_cents: 0 },
          token: session.token,
        },
        { 'set-cookie': makeCookie(session.token, SESSION_TTL_SECS, requestProto(request) === 'https') },
      );
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  if (method === 'POST' && pathname === '/api/auth/logout') {
    const user = authenticateSession(db, request);
    if (user) {
      db.prepare('DELETE FROM sessions WHERE token = ?').run(user.token);
    }
    return sendJson(response, 200, { ok: true }, { 'set-cookie': makeCookie('', 0, requestProto(request) === 'https') });
  }

  // ---- 登录用户自助工作台接口 ----
  if (method === 'GET' && pathname === '/api/me') {
    const user = requireUser(request, response);
    if (!user) return;
    const subscription = activeSubscriptionFor(user.id);
    const tokens = db
      .prepare('SELECT * FROM agent_tokens WHERE user_id = ? ORDER BY created_at DESC')
      .all(user.id);
    const earnings = db
      .prepare("SELECT COALESCE(SUM(net_cents), 0) AS total FROM settlements WHERE user_id = ? AND status IN ('settled', 'paid')")
      .get(user.id);
    let liveAgents = [];
    try {
      const snap = await relayFetch('/admin/agents', { token: config.agent_token });
      liveAgents = snap.agents || [];
    } catch {
      liveAgents = [];
    }
    const liveMap = new Map(liveAgents.map((a) => [a.agent_id, a]));
    const enrichedTokens = tokens.map((t) => ({ ...t, live: liveMap.get(t.agent_id) || null }));
    // 用户流量用量（relay 不可达时置空，前端显示为未知）。
    let usage = null;
    try {
      const clientTraffic = await fetchClientTraffic();
      usage = computeUserUsage(db, clientTraffic, user.id);
    } catch {
      usage = null;
    }
    const supportTickets = db
      .prepare('SELECT * FROM support_tickets WHERE user_id = ? ORDER BY id DESC LIMIT 20')
      .all(user.id);
    return sendJson(response, 200, {
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        balance_cents: user.balance_cents,
        email: user.email || '',
        created_at: user.created_at,
      },
      subscription,
      tokens: enrichedTokens,
      settled_total_cents: earnings ? earnings.total : 0,
      relay_url: config.relay_url,
      site_notice: getSetting(db, 'site_notice', ''),
      min_payout_cents: Number(getSetting(db, 'min_payout_cents', '1000')),
      usage,
      support_tickets: supportTickets,
    });
  }

  // 用户流量用量查询（套餐含量、已用、超量与预估费用）。
  if (method === 'GET' && pathname === '/api/my/usage') {
    const user = requireUser(request, response);
    if (!user) return;
    let clientTraffic;
    try {
      clientTraffic = await fetchClientTraffic();
    } catch (error) {
      return sendJson(response, 502, { error: `读取流量计量数据失败，中继不可达：${error.message}` });
    }
    return sendJson(response, 200, { usage: computeUserUsage(db, clientTraffic, user.id) });
  }

  if (method === 'POST' && pathname === '/api/auth/password') {
    const user = requireUser(request, response);
    if (!user) return;
    const body = await readJsonBody(request);
    const oldPwd = String(body.old_password || '');
    const newPwd = String(body.new_password || '');
    if (newPwd.length < 6) {
      return sendJson(response, 400, { error: '新密码至少 6 位' });
    }
    const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user.id);
    if (!row || !verifyPassword(oldPwd, row.password_hash)) {
      return sendJson(response, 403, { error: '原密码错误' });
    }
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(newPwd), user.id);
    // 密码变更后强制下线该账号的其他登录会话（保留当前会话），防止旧凭证残留。
    const revokedSessions = db
      .prepare('DELETE FROM sessions WHERE user_id = ? AND token != ?')
      .run(user.id, user.token);
    writeAudit(db, user.id, 'change_password', `revoked_sessions=${revokedSessions.changes}`, ip);
    return sendJson(response, 200, { ok: true, revoked_sessions: revokedSessions.changes });
  }

  if (method === 'POST' && pathname === '/api/my/tokens') {
    const user = requireUser(request, response);
    if (!user) return;
    const body = await readJsonBody(request);
    const name = String(body.name || '').trim() || `${user.username}-节点`;
    const platform = String(body.platform || 'windows').trim() || 'windows';
    const bandwidthMbps = Math.max(1, Math.min(1000, Number(body.bandwidth_mbps) || 10));
    const maxConns = Math.max(4, Math.min(512, Number(body.max_conns) || 32));
    const suffix = crypto.randomBytes(3).toString('hex');
    const agentId = String(body.agent_id || `${user.username}-${suffix}`)
      .trim()
      .replace(/[^a-zA-Z0-9_-]/g, '-');
    if (!agentId) {
      return sendJson(response, 400, { error: 'agent_id 不能为空' });
    }
    const dup = db.prepare('SELECT id FROM agent_tokens WHERE agent_id = ?').get(agentId);
    if (dup) {
      return sendJson(response, 409, { error: '该设备标识 agent_id 已被使用' });
    }
    const token = `br_ag_${crypto.randomBytes(12).toString('hex')}`;
    const now = nowSecs();
    const status = config.auto_approve_tokens || user.role === 'admin' ? 'active' : 'pending';
    const approvedAt = status === 'active' ? now : 0;
    // 有效期从令牌激活时起算（pending 期间仅记录天数，审批通过后生成实际到期时间）。
    const validDays = Math.max(0, Math.min(3650, Math.floor(Number(body.valid_days) || 0)));
    const expiresAt = status === 'active' && validDays > 0 ? now + validDays * 86400 : 0;
    db.prepare(
      `INSERT INTO agent_tokens (user_id, token, agent_id, name, platform, status, bandwidth_mbps, max_conns, expires_at, valid_days, created_at, approved_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(user.id, token, agentId, name, platform, status, bandwidthMbps, maxConns, expiresAt, validDays, now, approvedAt);
    writeAudit(db, user.id, 'apply_agent_token', `agent_id=${agentId},status=${status},valid_days=${validDays}`, ip);
    return sendJson(response, 200, { ok: true, agent_id: agentId, status, token, expires_at: expiresAt });
  }

  /**
   * 用户自助轮换令牌值：生成新的 br_ag_ 令牌并立即作废旧值。
   * agent_id / 配额 / 有效期均保持不变；旧会话被强制下线，客户端需改用新令牌重新接入。
   */
  if (method === 'POST' && pathname === '/api/my/tokens/rotate') {
    const user = requireUser(request, response);
    if (!user) return;
    const body = await readJsonBody(request);
    const id = Number(body.id);
    const row = db.prepare('SELECT * FROM agent_tokens WHERE id = ? AND user_id = ?').get(id, user.id);
    if (!row) {
      return sendJson(response, 404, { error: 'Token 不存在' });
    }
    if (row.status !== 'active') {
      return sendJson(response, 400, { error: '仅已激活的 Token 支持轮换（待审批请等待审核，已过期请重新申请）' });
    }
    const newToken = `br_ag_${crypto.randomBytes(12).toString('hex')}`;
    const now = nowSecs();
    db.prepare('UPDATE agent_tokens SET token = ?, rotated_at = ? WHERE id = ?').run(newToken, now, id);
    writeAudit(db, user.id, 'rotate_agent_token', `agent_id=${row.agent_id}`, ip);
    // 旧令牌立即失效：切断 relay 侧现有会话（幂等，relay 不可达不阻断轮换）。
    kickAgent(row.agent_id, user.id, ip);
    return sendJson(response, 200, { ok: true, token: newToken, agent_id: row.agent_id, rotated_at: now });
  }

  if (method === 'POST' && pathname === '/api/my/subscribe') {
    const user = requireUser(request, response);
    if (!user) return;
    const body = await readJsonBody(request);
    const planId = Number(body.plan_id);
    const plan = db.prepare('SELECT * FROM plans WHERE id = ? AND enabled = 1').get(planId);
    if (!plan) {
      return sendJson(response, 404, { error: '套餐不存在或已下架' });
    }
    const now = nowSecs();
    const periodEnd = now + 30 * 24 * 3600;
    db.exec('BEGIN IMMEDIATE');
    try {
      // 商业闭环：余额先扣后开通，防止免费开通付费套餐。
      const fresh = db.prepare('SELECT balance_cents FROM users WHERE id = ?').get(user.id);
      if (!fresh) {
        db.exec('ROLLBACK');
        return sendJson(response, 404, { error: '用户不存在' });
      }
      if (fresh.balance_cents < plan.price_cents) {
        db.exec('ROLLBACK');
        return sendJson(response, 400, {
          error: `余额不足：该套餐需 ¥${(plan.price_cents / 100).toFixed(2)}，当前余额 ¥${(fresh.balance_cents / 100).toFixed(2)}，请先充值`,
        });
      }
      db.prepare('UPDATE users SET balance_cents = balance_cents - ? WHERE id = ?').run(plan.price_cents, user.id);
      db.prepare(
        "INSERT INTO orders (user_id, plan_id, plan_name, amount_cents, status, created_at) VALUES (?, ?, ?, ?, 'paid', ?)"
      ).run(user.id, plan.id, plan.name, plan.price_cents, now);
      db.prepare("UPDATE subscriptions SET status = 'cancelled' WHERE user_id = ? AND status = 'active'").run(user.id);
      db.prepare(
        "INSERT INTO subscriptions (user_id, plan_id, status, started_at, period_end, price_cents, created_at) VALUES (?, ?, 'active', ?, ?, ?, ?)"
      ).run(user.id, plan.id, now, periodEnd, plan.price_cents, now);
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
    writeAudit(db, user.id, 'subscribe_plan', `plan=${plan.name},paid=${plan.price_cents}`, ip);
    return sendJson(response, 200, {
      ok: true,
      subscription: activeSubscriptionFor(user.id),
    });
  }

  if (method === 'POST' && pathname === '/api/my/tickets') {
    const user = requireUser(request, response);
    if (!user) return;
    if (user.role !== 'admin' && !activeSubscriptionFor(user.id)) {
      return sendJson(response, 403, { error: '请先开通有效月度宽带套餐后再自助签发票据' });
    }
    const body = await readJsonBody(request);
    if (!body.target || !String(body.target).trim()) {
      return sendJson(response, 400, { error: '请填写目标地址（如 www.gstatic.com:80）' });
    }
    const result = await relayFetch('/relay/tickets', {
      method: 'POST',
      token: config.api_token,
      body: {
        agent_id: body.agent_id ? String(body.agent_id).trim() : '',
        target: String(body.target).trim(),
        // 用户计量标签由服务端生成，relay 按标签累计该用户的转发流量。
        client: `u${user.id}`,
      },
    });
    writeAudit(db, user.id, 'issue_ticket', `target=${body.target}`, ip);
    return sendJson(response, 200, result);
  }

  if (method === 'GET' && pathname === '/api/my/settlements') {
    const user = requireUser(request, response);
    if (!user) return;
    const settlements = db
      .prepare('SELECT * FROM settlements WHERE user_id = ? ORDER BY created_at DESC LIMIT 100')
      .all(user.id);
    const payouts = db
      .prepare('SELECT * FROM payout_requests WHERE user_id = ? ORDER BY created_at DESC LIMIT 50')
      .all(user.id);
    return sendJson(response, 200, { settlements, payouts });
  }

  if (method === 'POST' && pathname === '/api/my/payouts') {
    const user = requireUser(request, response);
    if (!user) return;
    const body = await readJsonBody(request);
    const amountCents = Math.floor(Number(body.amount_cents) || 0);
    const channel = String(body.channel || '支付宝').trim();
    const account = String(body.account || '').trim();
    const minPayout = Math.max(100, Number(getSetting(db, 'min_payout_cents', '1000')));
    if (amountCents < minPayout) {
      return sendJson(response, 400, { error: `最低提现金额为 ¥${(minPayout / 100).toFixed(2)}` });
    }
    if (!account) {
      return sendJson(response, 400, { error: '请填写收款账号' });
    }
    db.exec('BEGIN IMMEDIATE');
    try {
      const fresh = db.prepare('SELECT balance_cents FROM users WHERE id = ?').get(user.id);
      if (!fresh || fresh.balance_cents < amountCents) {
        db.exec('ROLLBACK');
        return sendJson(response, 400, { error: '可提现余额不足' });
      }
      const now = nowSecs();
      db.prepare('UPDATE users SET balance_cents = balance_cents - ? WHERE id = ?').run(amountCents, user.id);
      db.prepare(
        "INSERT INTO payout_requests (user_id, amount_cents, channel, account, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'pending', ?, ?)"
      ).run(user.id, amountCents, channel, account, now, now);
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
    writeAudit(db, user.id, 'request_payout', `cents=${amountCents},channel=${channel}`, ip);
    notifyAdmins(db, 'warning', '新提现申请待审核', `用户 ${user.username} 申请提现 ¥${(amountCents / 100).toFixed(2)}（${channel}），请及时审核打款。`, { email: true });
    return sendJson(response, 200, { ok: true });
  }

  if (method === 'POST' && pathname === '/api/my/topups') {
    const user = requireUser(request, response);
    if (!user) return;
    const body = await readJsonBody(request);
    const amountCents = Math.floor(Number(body.amount_cents) || 0);
    const channel = String(body.channel || '支付宝').trim();
    const reference = String(body.reference || '').trim();
    // 充值金额限制：¥1 ~ ¥100,000，防止误操作与整数溢出。
    if (amountCents < 100 || amountCents > 10_000_000) {
      return sendJson(response, 400, { error: '充值金额须在 ¥1 ~ ¥100,000 之间' });
    }
    if (!reference) {
      return sendJson(response, 400, { error: '请填写转账凭证号（订单号/流水号后 6 位以上）' });
    }
    const pending = db
      .prepare("SELECT COUNT(*) AS cnt FROM topup_requests WHERE user_id = ? AND status = 'pending'")
      .get(user.id).cnt;
    if (pending >= 3) {
      return sendJson(response, 429, { error: '已有多个待审核充值工单，请等待管理员处理后再提交' });
    }
    const now = nowSecs();
    db.prepare(
      "INSERT INTO topup_requests (user_id, amount_cents, channel, reference, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'pending', ?, ?)"
    ).run(user.id, amountCents, channel, reference, now, now);
    writeAudit(db, user.id, 'request_topup', `cents=${amountCents},channel=${channel},ref=${reference}`, ip);
    notifyAdmins(db, 'info', '新充值工单待审核', `用户 ${user.username} 提交充值 ¥${(amountCents / 100).toFixed(2)}（${channel}，凭证 ${reference}），请核对到账。`, { email: true });
    return sendJson(response, 200, { ok: true });
  }

  if (method === 'GET' && pathname === '/api/my/topups') {
    const user = requireUser(request, response);
    if (!user) return;
    const topups = db
      .prepare('SELECT * FROM topup_requests WHERE user_id = ? ORDER BY created_at DESC LIMIT 50')
      .all(user.id);
    return sendJson(response, 200, { topups });
  }

  // ---- 登录会话自管理：查看活跃会话、下线单个会话 / 其他全部会话 ----
  if (method === 'GET' && pathname === '/api/my/sessions') {
    const user = requireUser(request, response);
    if (!user) return;
    const sessions = db
      .prepare(
        `SELECT rowid AS id, ip, user_agent, created_at, last_seen_at, expires_at,
                CASE WHEN token = ? THEN 1 ELSE 0 END AS is_current
         FROM sessions
         WHERE user_id = ? AND expires_at > ?
         ORDER BY is_current DESC, COALESCE(NULLIF(last_seen_at, 0), created_at) DESC
         LIMIT 30`
      )
      .all(user.token, user.id, nowSecs());
    return sendJson(response, 200, { sessions });
  }

  if (method === 'POST' && pathname === '/api/my/sessions/revoke') {
    const user = requireUser(request, response);
    if (!user) return;
    const body = await readJsonBody(request);
    if (body.all_others) {
      const result = db
        .prepare('DELETE FROM sessions WHERE user_id = ? AND token != ?')
        .run(user.id, user.token);
      writeAudit(db, user.id, 'revoke_sessions', `all_others=true,removed=${result.changes}`, ip);
      return sendJson(response, 200, { ok: true, removed: result.changes });
    }
    const id = Number(body.id);
    // 显式排除当前会话：不允许把自己正在使用的会话踢掉（应走退出登录）。
    const result = db
      .prepare('DELETE FROM sessions WHERE rowid = ? AND user_id = ? AND token != ?')
      .run(id, user.id, user.token);
    if (result.changes === 0) {
      return sendJson(response, 404, { error: '会话不存在，或它就是当前会话（请使用退出登录）' });
    }
    writeAudit(db, user.id, 'revoke_sessions', `session_rowid=${id}`, ip);
    return sendJson(response, 200, { ok: true, removed: result.changes });
  }

  // ---- 站内通知：拉取（游标分页）与已读 ----
  if (method === 'GET' && pathname === '/api/my/notifications') {
    const user = requireUser(request, response);
    if (!user) return;
    // 分页参数：limit（默认 30，上限 100）、before_id（游标，返回 id 更小的更早通知）。
    const limit = Math.max(1, Math.min(100, Math.floor(Number(query.get('limit')) || 30)));
    const beforeId = Math.max(0, Math.floor(Number(query.get('before_id')) || 0));
    const rows = beforeId > 0
      ? db
          .prepare('SELECT id, type, title, body, read_at, created_at FROM notifications WHERE user_id = ? AND id < ? ORDER BY id DESC LIMIT ?')
          .all(user.id, beforeId, limit + 1)
      : db
          .prepare('SELECT id, type, title, body, read_at, created_at FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT ?')
          .all(user.id, limit + 1);
    // 多取 1 条判断是否还有下一页，返回前截掉。
    const hasMore = rows.length > limit;
    const notifications = hasMore ? rows.slice(0, limit) : rows;
    const unread = db
      .prepare('SELECT COUNT(*) AS cnt FROM notifications WHERE user_id = ? AND read_at = 0')
      .get(user.id).cnt;
    return sendJson(response, 200, { notifications, unread, has_more: hasMore });
  }

  // 绑定/更新通知邮箱：需密码确认（防止会话被劫持后静默改走邮件通道）；空 email = 解绑。
  if (method === 'POST' && pathname === '/api/my/email') {
    const user = requireUser(request, response);
    if (!user) return;
    const body = await readJsonBody(request);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (email && !/^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/.test(email)) {
      return sendJson(response, 400, { error: '邮箱格式不正确' });
    }
    if (email.length > 254) {
      return sendJson(response, 400, { error: '邮箱过长' });
    }
    const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(user.id);
    if (!row || !verifyPassword(password, row.password_hash)) {
      return sendJson(response, 403, { error: '密码错误，无法更新通知邮箱' });
    }
    db.prepare('UPDATE users SET email = ? WHERE id = ?').run(email, user.id);
    writeAudit(db, user.id, 'update_email', `email=${email || '(cleared)'}`, ip);
    return sendJson(response, 200, { ok: true, email });
  }

  if (method === 'POST' && pathname === '/api/my/notifications/read') {
    const user = requireUser(request, response);
    if (!user) return;
    const body = await readJsonBody(request);
    const now = nowSecs();
    if (body.all) {
      db.prepare('UPDATE notifications SET read_at = ? WHERE user_id = ? AND read_at = 0').run(now, user.id);
    } else {
      const ids = Array.isArray(body.ids)
        ? body.ids.map(Number).filter((id) => Number.isInteger(id) && id > 0)
        : [];
      if (ids.length === 0) {
        return sendJson(response, 400, { error: '请提供 ids 数组或 all=true' });
      }
      const markRead = db.prepare(
        'UPDATE notifications SET read_at = ? WHERE user_id = ? AND id = ? AND read_at = 0'
      );
      for (const id of ids) {
        markRead.run(now, user.id, id);
      }
    }
    return sendJson(response, 200, { ok: true });
  }

  if (method === 'POST' && pathname === '/api/my/support') {
    const user = requireUser(request, response);
    if (!user) return;
    const body = await readJsonBody(request);
    const subject = String(body.subject || '').trim();
    const message = String(body.message || '').trim();
    if (!subject || !message) {
      return sendJson(response, 400, { error: '请填写工单标题与问题描述' });
    }
    const now = nowSecs();
    db.prepare(
      "INSERT INTO support_tickets (user_id, subject, message, status, created_at, updated_at) VALUES (?, ?, ?, 'open', ?, ?)"
    ).run(user.id, subject, message, now, now);
    writeAudit(db, user.id, 'create_support_ticket', subject, ip);
    notifyAdmins(db, 'warning', '收到新客服工单', `用户 ${user.username} 提交工单「${subject}」，请及时回复。`, { email: true });
    return sendJson(response, 200, { ok: true });
  }

  // ---- 管理员后台接口 ----
  if (method === 'GET' && pathname === '/api/admin/overview') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const usersCount = db.prepare('SELECT COUNT(*) AS cnt FROM users').get().cnt;
    const activeSubs = db.prepare("SELECT COUNT(*) AS cnt, COALESCE(SUM(price_cents), 0) AS rev FROM subscriptions WHERE status = 'active' AND period_end > ?").get(nowSecs());
    // 营收口径（现金制）：真实现金到账 = 充值审核通过的金额合计。
    // 订阅扣费与超量扣费只是余额消耗（消费流水），若同时计入会造成重复计算
    // （例如充值 ¥100 后订阅 ¥99，现金营收应为 ¥100 而非 ¥199）。
    const cashIn = db.prepare("SELECT COALESCE(SUM(amount_cents), 0) AS rev FROM orders WHERE status = 'topup'").get().rev;
    const consumption =
      db.prepare("SELECT COALESCE(SUM(amount_cents), 0) AS rev FROM orders WHERE status = 'paid'").get().rev +
      db.prepare("SELECT COALESCE(SUM(amount_cents), 0) AS rev FROM overage_bills WHERE status = 'charged'").get().rev;
    const totalSettled = db.prepare("SELECT COALESCE(SUM(net_cents), 0) AS total FROM settlements WHERE status IN ('settled','paid')").get().total;
    const pendingTokens = db.prepare("SELECT COUNT(*) AS cnt FROM agent_tokens WHERE status = 'pending'").get().cnt;
    const pendingPayouts = db.prepare("SELECT COUNT(*) AS cnt FROM payout_requests WHERE status = 'pending'").get().cnt;
    const pendingTopups = db.prepare("SELECT COUNT(*) AS cnt FROM topup_requests WHERE status = 'pending'").get().cnt;
    const openSupport = db.prepare("SELECT COUNT(*) AS cnt FROM support_tickets WHERE status = 'open'").get().cnt;
    let relay = { agents: [], tunnel: '—', heartbeat_timeout_secs: 0, now: nowSecs(), offline: false };
    try {
      relay = await relayFetch('/admin/agents', { token: config.agent_token });
    } catch (error) {
      relay.offline = true;
      relay.error = error.message;
    }
    return sendJson(response, 200, {
      kpis: {
        users: usersCount,
        active_subscriptions: activeSubs.cnt,
        monthly_revenue_cents: activeSubs.rev,
        gross_revenue_cents: cashIn,
        consumption_cents: consumption,
        total_settled_cents: totalSettled,
        platform_profit_cents: cashIn - totalSettled,
        pending_tokens: pendingTokens,
        pending_payouts: pendingPayouts,
        pending_topups: pendingTopups,
        open_support: openSupport,
      },
      relay,
      current_period: currentPeriodString(),
    });
  }

  if (method === 'GET' && pathname === '/api/admin/invites') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const invites = db.prepare('SELECT * FROM invite_tokens ORDER BY created_at DESC LIMIT 100').all();
    return sendJson(response, 200, { invites });
  }

  if (method === 'POST' && pathname === '/api/admin/invites') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const maxUses = Math.max(1, Math.min(1000, Number(body.max_uses) || 1));
    const days = Math.max(0, Math.min(365, Number(body.valid_days) || 30));
    const note = String(body.note || '').trim();
    const code = `INV-${crypto.randomBytes(3).toString('hex').toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const now = nowSecs();
    const expiresAt = days > 0 ? now + days * 86400 : 0;
    db.prepare(
      'INSERT INTO invite_tokens (code, created_by, max_uses, used_count, expires_at, note, created_at) VALUES (?, ?, ?, 0, ?, ?, ?)'
    ).run(code, admin.id, maxUses, expiresAt, note, now);
    writeAudit(db, admin.id, 'create_invite', `code=${code},max_uses=${maxUses}`, ip);
    return sendJson(response, 200, { ok: true, code });
  }

  if (method === 'POST' && pathname === '/api/admin/invites/revoke') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const code = String(body.code || '').trim();
    db.prepare('DELETE FROM invite_tokens WHERE code = ?').run(code);
    writeAudit(db, admin.id, 'revoke_invite', `code=${code}`, ip);
    return sendJson(response, 200, { ok: true });
  }

  if (method === 'GET' && pathname === '/api/admin/users') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const users = db
      .prepare('SELECT id, username, role, status, balance_cents, invite_code_used, created_at FROM users ORDER BY id DESC LIMIT 200')
      .all();
    return sendJson(response, 200, { users });
  }

  if (method === 'POST' && pathname === '/api/admin/users/toggle') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const userId = Number(body.user_id);
    if (userId === admin.id) {
      return sendJson(response, 400, { error: '不能停用当前管理员自己' });
    }
    const target = db.prepare('SELECT status FROM users WHERE id = ?').get(userId);
    if (!target) return sendJson(response, 404, { error: '用户不存在' });
    const next = target.status === 'active' ? 'disabled' : 'active';
    db.prepare('UPDATE users SET status = ? WHERE id = ?').run(next, userId);
    // 停用账号时同步下线其全部在线 agent（重新启用账号不会自动恢复注册），
    // 并立即清除其全部登录会话，保证停用即刻生效。
    if (next === 'disabled') {
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
      const agents = db
        .prepare("SELECT DISTINCT agent_id FROM agent_tokens WHERE user_id = ? AND agent_id != ''")
        .all(userId);
      for (const item of agents) {
        await kickAgent(item.agent_id, admin.id, ip);
      }
    }
    writeAudit(db, admin.id, 'toggle_user', `user_id=${userId},status=${next}`, ip);
    return sendJson(response, 200, { ok: true, status: next });
  }

  if (method === 'GET' && pathname === '/api/admin/tokens') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const tokens = db
      .prepare(
        `SELECT t.*, u.username
         FROM agent_tokens t
         JOIN users u ON u.id = t.user_id
         ORDER BY CASE t.status WHEN 'pending' THEN 0 WHEN 'active' THEN 1 ELSE 2 END, t.created_at DESC`
      )
      .all();
    return sendJson(response, 200, { tokens });
  }

  if (method === 'POST' && pathname === '/api/admin/tokens/approve') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const id = Number(body.id);
    const row = db.prepare('SELECT * FROM agent_tokens WHERE id = ?').get(id);
    if (!row) return sendJson(response, 404, { error: '申请记录不存在' });
    if (row.status === 'active') return sendJson(response, 400, { error: '该 Token 已处于激活状态' });
    if (row.status === 'revoked') return sendJson(response, 400, { error: '已吊销的 Token 不可审批，请让用户重新申请' });
    const now = nowSecs();
    // 审批时可覆盖用户申请时选择的有效期（缺省沿用申请值，0 = 长期有效）。
    const validDays = body.valid_days === undefined
      ? Math.max(0, Number(row.valid_days) || 0)
      : Math.max(0, Math.min(3650, Math.floor(Number(body.valid_days) || 0)));
    const expiresAt = validDays > 0 ? now + validDays * 86400 : 0;
    db.prepare("UPDATE agent_tokens SET status = 'active', approved_at = ?, valid_days = ?, expires_at = ? WHERE id = ?")
      .run(now, validDays, expiresAt, id);
    notifyUser(
      db,
      row.user_id,
      'success',
      '设备 Token 审核通过',
      `设备 ${row.name}（${row.agent_id}）已激活${expiresAt ? `，有效期至 ${new Date(expiresAt * 1000).toLocaleDateString()}` : '，长期有效'}。请在客户端填入令牌完成接入。`,
      { email: true },
    );
    writeAudit(db, admin.id, 'approve_token', `agent_id=${row.agent_id},valid_days=${validDays}`, ip);
    return sendJson(response, 200, { ok: true });
  }

  if (method === 'POST' && pathname === '/api/admin/tokens/revoke') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const id = Number(body.id);
    const note = String(body.note || '').trim();
    const row = db.prepare('SELECT * FROM agent_tokens WHERE id = ?').get(id);
    if (!row) return sendJson(response, 404, { error: 'Token 不存在' });
    if (row.status === 'revoked') return sendJson(response, 400, { error: '该 Token 已被吊销' });
    const wasPending = row.status === 'pending';
    db.prepare("UPDATE agent_tokens SET status = 'revoked' WHERE id = ?").run(id);
    // 吊销后立即切断 BOOMRouter-relay 侧会话（幂等，失败仅记录，不影响吊销结果）。
    await kickAgent(row.agent_id, admin.id, ip);
    notifyUser(
      db,
      row.user_id,
      wasPending ? 'warning' : 'danger',
      wasPending ? '设备 Token 申请被拒绝' : '设备 Token 已被吊销',
      wasPending
        ? `设备 ${row.name}（${row.agent_id}）的接入申请未通过审批${note ? `：${note}` : ''}。`
        : `设备 ${row.name}（${row.agent_id}）已被管理员下线，如需继续使用请重新申请。`,
      { email: true },
    );
    writeAudit(db, admin.id, 'revoke_token', `agent_id=${row.agent_id},pending=${wasPending}`, ip);
    return sendJson(response, 200, { ok: true });
  }

  /**
   * 设置/调整设备 Token 有效期：
   * - pending：仅记录天数，实际到期时间在审批通过时起算；
   * - active：从当前时间起算新的到期时间；
   * - expired：延期并恢复激活（重新上线需设备以令牌重连）。
   */
  if (method === 'POST' && pathname === '/api/admin/tokens/expiry') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const id = Number(body.id);
    const row = db.prepare('SELECT * FROM agent_tokens WHERE id = ?').get(id);
    if (!row) return sendJson(response, 404, { error: 'Token 不存在' });
    if (row.status === 'revoked') return sendJson(response, 400, { error: '已吊销的 Token 无需设置有效期' });
    const validDays = Math.max(0, Math.min(3650, Math.floor(Number(body.valid_days) || 0)));
    const now = nowSecs();
    // 「已过期」以到期时间实判为准（巡检最长 5 分钟才改写状态，窗口期内同样视为过期）。
    const isExpired = row.status === 'expired' || (row.expires_at > 0 && row.expires_at <= now);
    let expiresAt = 0;
    let reactivated = false;
    if (row.status === 'pending') {
      expiresAt = 0;
    } else if (validDays > 0) {
      expiresAt = now + validDays * 86400;
    }
    if (isExpired) {
      // 已过期令牌设置新有效期即恢复激活。
      db.prepare("UPDATE agent_tokens SET status = 'active', valid_days = ?, expires_at = ? WHERE id = ?")
        .run(validDays, expiresAt, id);
      reactivated = true;
      notifyUser(
        db,
        row.user_id,
        'success',
        '设备 Token 已延期并恢复激活',
        `设备 ${row.name}（${row.agent_id}）的有效期已调整，设备可重新接入。`,
        { email: true },
      );
    } else {
      db.prepare('UPDATE agent_tokens SET valid_days = ?, expires_at = ? WHERE id = ?').run(validDays, expiresAt, id);
    }
    writeAudit(db, admin.id, 'set_token_expiry', `agent_id=${row.agent_id},valid_days=${validDays},reactivated=${reactivated}`, ip);
    return sendJson(response, 200, { ok: true, expires_at: expiresAt, reactivated });
  }

  if (method === 'GET' && pathname === '/api/admin/plans') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const plans = db.prepare('SELECT * FROM plans ORDER BY bandwidth_mbps ASC, id ASC').all();
    return sendJson(response, 200, { plans });
  }

  if (method === 'POST' && pathname === '/api/admin/plans') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const name = String(body.name || '').trim();
    const bandwidth = Math.max(1, Number(body.bandwidth_mbps) || 10);
    const maxConns = Math.max(1, Number(body.max_conns) || 32);
    const priceCents = Math.max(0, Math.floor(Number(body.price_cents) || 0));
    const sharePct = Math.max(0, Math.min(100, Math.floor(Number(body.contributor_share_pct) ?? 70)));
    if (!name) return sendJson(response, 400, { error: '套餐名称不能为空' });

    if (body.id) {
      const enabled = body.enabled === undefined ? 1 : (body.enabled ? 1 : 0);
      db.prepare(
        'UPDATE plans SET name = ?, bandwidth_mbps = ?, max_conns = ?, price_cents = ?, contributor_share_pct = ?, enabled = ? WHERE id = ?'
      ).run(name, bandwidth, maxConns, priceCents, sharePct, enabled, Number(body.id));
    } else {
      db.prepare(
        'INSERT INTO plans (name, bandwidth_mbps, max_conns, daily_quota_mb, price_cents, contributor_share_pct, enabled, created_at) VALUES (?, ?, ?, 0, ?, ?, 1, ?)'
      ).run(name, bandwidth, maxConns, priceCents, sharePct, nowSecs());
    }
    writeAudit(db, admin.id, 'save_plan', `name=${name},bw=${bandwidth}M,price=${priceCents}`, ip);
    return sendJson(response, 200, { ok: true });
  }

  if (method === 'GET' && pathname === '/api/admin/settlements') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const settlements = db
      .prepare(
        `SELECT s.*, u.username
         FROM settlements s
         JOIN users u ON u.id = s.user_id
         ORDER BY s.created_at DESC LIMIT 200`
      )
      .all();
    const payouts = db
      .prepare(
        `SELECT p.*, u.username
         FROM payout_requests p
         JOIN users u ON u.id = p.user_id
         ORDER BY CASE p.status WHEN 'pending' THEN 0 ELSE 1 END, p.created_at DESC LIMIT 100`
      )
      .all();
    return sendJson(response, 200, { settlements, payouts });
  }

  if (method === 'POST' && pathname === '/api/admin/settlements/run') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const period = String(body.period || currentPeriodString()).trim();
    if (!/^\d{4}-\d{2}$/.test(period)) {
      return sendJson(response, 400, { error: '账期格式须为 YYYY-MM（例如 2026-12）' });
    }
    const activeTokens = db
      .prepare("SELECT * FROM agent_tokens WHERE status = 'active'")
      .all();
    const plans = db.prepare('SELECT * FROM plans WHERE enabled = 1 ORDER BY bandwidth_mbps ASC').all();
    const settlementMode = getSetting(db, 'settlement_mode', 'tier') === 'metered' ? 'metered' : 'tier';
    const meteredPricePerGb = Math.max(1, Number(getSetting(db, 'metered_price_cents_per_gb', '500')));
    const defaultSharePct = Math.max(0, Math.min(100, Number(getSetting(db, 'default_share_pct', '70'))));
    const overageConfig = userOverageConfig(db);
    const now = nowSecs();
    let created = 0;

    // 计量模式：从 BOOMRouter-relay 拉取每 agent 的累计转发字节（/admin/agents 的 bytes_total）。
    let trafficByAgent = null;
    if (settlementMode === 'metered') {
      let relayData;
      try {
        relayData = await relayFetch('/admin/agents', { token: config.agent_token });
      } catch (error) {
        return sendJson(response, 502, { error: `计量结算需要读取 BOOMRouter-relay 流量数据，但中继不可达：${error.message}` });
      }
      trafficByAgent = new Map((relayData.agents || []).map((a) => [a.agent_id, Number(a.bytes_total) || 0]));
    }

    // 用户超量计费：同样依赖 BOOMRouter-relay 的客户端计量快照。
    let clientTraffic = null;
    if (overageConfig.enabled) {
      try {
        clientTraffic = await fetchClientTraffic();
      } catch (error) {
        return sendJson(response, 502, { error: `用户超量计费需要读取 BOOMRouter-relay 客户端计量数据，但中继不可达：${error.message}` });
      }
    }
    let overageBilled = 0;
    const overageSkipped = [];
    // 站内通知用聚合：user_id -> { count, net }（月结入账）；user_id -> overageCents（超量扣费）。
    const settledByUser = new Map();
    const overageByUser = new Map();

    db.exec('BEGIN IMMEDIATE');
    try {
      for (const tok of activeTokens) {
        const dup = db
          .prepare('SELECT id FROM settlements WHERE period = ? AND agent_id = ?')
          .get(period, tok.agent_id);
        if (dup) continue;
        // 匹配最接近当前带宽档位的套餐价格与分成比例，未匹配到则按 10M 基准换算。
        const matched =
          plans.find((p) => p.bandwidth_mbps >= tok.bandwidth_mbps) ||
          plans[plans.length - 1] || { name: '10M 基准', bandwidth_mbps: 10, price_cents: 2900, contributor_share_pct: defaultSharePct };
        let grossCents;
        let planName;
        let note;
        if (settlementMode === 'metered') {
          // 计量模式：按真实转发流量计价（每 GB 计价单价来自平台设置），无流量不计入。
          const bytes = trafficByAgent.get(tok.agent_id) || 0;
          const gb = bytes / 1e9;
          if (gb < 0.001) continue;
          grossCents = Math.floor(gb * meteredPricePerGb);
          planName = '计量结算';
          note = `按实际流量 ${gb.toFixed(3)} GB × ${(meteredPricePerGb / 100).toFixed(2)} 元/GB 核算`;
        } else {
          // 档位模式：按带宽档位折算（原行为，保留兼容）。
          grossCents = Math.round(
            (matched.price_cents / Math.max(1, matched.bandwidth_mbps)) * tok.bandwidth_mbps
          );
          planName = matched.name;
          note = '月结周期自动核算入账';
        }
        const netCents = Math.round((grossCents * matched.contributor_share_pct) / 100);
        db.prepare(
          `INSERT INTO settlements (period, user_id, agent_id, plan_name, bandwidth_mbps, gross_cents, share_pct, net_cents, status, note, created_at, settled_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'settled', ?, ?, ?)`
        ).run(
          period,
          tok.user_id,
          tok.agent_id,
          planName,
          tok.bandwidth_mbps,
          grossCents,
          matched.contributor_share_pct,
          netCents,
          note,
          now,
          now,
        );
        db.prepare('UPDATE users SET balance_cents = balance_cents + ? WHERE id = ?').run(netCents, tok.user_id);
        const agg = settledByUser.get(tok.user_id) || { count: 0, net: 0 };
        agg.count += 1;
        agg.net += netCents;
        settledByUser.set(tok.user_id, agg);
        created += 1;
      }

      // 用户侧超量扣费：每个有效订阅用户，套餐含量之外的字节按量从余额扣除并计入营收。
      if (overageConfig.enabled && clientTraffic) {
        const includedBytes = Math.round(overageConfig.includedGb * 1e9);
        const activeSubUsers = db
          .prepare("SELECT DISTINCT user_id FROM subscriptions WHERE status = 'active' AND period_end > ?")
          .all(now);
        for (const { user_id } of activeSubUsers) {
          const dup = db
            .prepare('SELECT id FROM overage_bills WHERE user_id = ? AND period = ?')
            .get(user_id, period);
          if (dup) continue;
          const bytesTotal = clientTraffic.get(`u${user_id}`) || 0;
          const watermark = overageWatermark(db, user_id);
          const allowance = watermark + includedBytes;
          const overageBytes = Math.max(0, bytesTotal - allowance);
          const amountCents = Math.ceil((overageBytes / 1e9) * overageConfig.priceCents);
          const fresh = db.prepare('SELECT balance_cents FROM users WHERE id = ?').get(user_id);
          const balance = fresh ? Number(fresh.balance_cents) || 0 : 0;
          if (amountCents > 0 && balance < amountCents) {
            // 余额不足：本轮跳过，不推进水量位，下次结算会自动补扣。
            overageSkipped.push({ user_id, amount_cents: amountCents, balance_cents: balance });
            continue;
          }
          const bytesAfter = allowance + overageBytes;
          const note =
            overageBytes === 0
              ? '套餐内流量，无超量费用（水量位照常推进）'
              : `超量 ${(overageBytes / 1e9).toFixed(3)} GB × ${(overageConfig.priceCents / 100).toFixed(2)} 元/GB`;
          db.prepare('UPDATE users SET balance_cents = balance_cents - ? WHERE id = ?').run(amountCents, user_id);
          db.prepare(
            `INSERT INTO overage_bills (user_id, period, included_bytes, bytes_before, bytes_after, overage_bytes, amount_cents, status, note, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, 'charged', ?, ?)`
          ).run(user_id, period, includedBytes, watermark, bytesAfter, overageBytes, amountCents, note, now);
          overageBilled += 1;
          overageByUser.set(user_id, (overageByUser.get(user_id) || 0) + amountCents);
        }
      }
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
    // 结算入账 / 超量扣费合并为一条站内通知（仅在事务提交成功后发送）。
    for (const [userId, agg] of settledByUser) {
      const overageCents = overageByUser.get(userId) || 0;
      const parts = [`账期 ${period} 月结入账 ¥${(agg.net / 100).toFixed(2)}（${agg.count} 台设备）`];
      if (overageCents > 0) parts.push(`超量扣费 ¥${(overageCents / 100).toFixed(2)}`);
      notifyUser(db, userId, 'success', '月度结算已完成', `${parts.join('，')}。收益已计入可提现余额。`, { email: true });
    }
    writeAudit(db, admin.id, 'run_settlement', `period=${period},mode=${settlementMode},created=${created},overage_billed=${overageBilled},overage_skipped=${overageSkipped.length}`, ip);
    return sendJson(response, 200, {
      ok: true,
      period,
      created,
      mode: settlementMode,
      overage_billed: overageBilled,
      overage_skipped: overageSkipped,
      overage_enabled: overageConfig.enabled,
    });
  }

  if (method === 'POST' && pathname === '/api/admin/payouts/handle') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const id = Number(body.id);
    const action = String(body.action || '').trim(); // 'paid' | 'rejected'
    const note = String(body.note || '').trim();
    if (!['paid', 'rejected'].includes(action)) {
      return sendJson(response, 400, { error: 'action 仅支持 paid 或 rejected' });
    }
    const req = db.prepare('SELECT * FROM payout_requests WHERE id = ?').get(id);
    if (!req || req.status !== 'pending') {
      return sendJson(response, 404, { error: '提现工单不存在或已处理' });
    }
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('UPDATE payout_requests SET status = ?, admin_note = ?, updated_at = ? WHERE id = ?')
        .run(action, note, nowSecs(), id);
      if (action === 'rejected') {
        db.prepare('UPDATE users SET balance_cents = balance_cents + ? WHERE id = ?')
          .run(req.amount_cents, req.user_id);
      }
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
    writeAudit(db, admin.id, 'handle_payout', `id=${id},action=${action}`, ip);
    notifyUser(
      db,
      req.user_id,
      action === 'paid' ? 'success' : 'warning',
      action === 'paid' ? '提现已打款' : '提现申请被驳回',
      action === 'paid'
        ? `¥${(req.amount_cents / 100).toFixed(2)} 已通过 ${req.channel} 打款${note ? `：${note}` : ''}。`
        : `提现 ¥${(req.amount_cents / 100).toFixed(2)} 未通过审核，金额已退回可提现余额${note ? `：${note}` : ''}。`,
      { email: true },
    );
    return sendJson(response, 200, { ok: true });
  }

  if (method === 'GET' && pathname === '/api/admin/topups') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const topups = db
      .prepare(
        `SELECT t.*, u.username
         FROM topup_requests t
         JOIN users u ON u.id = t.user_id
         ORDER BY CASE t.status WHEN 'pending' THEN 0 ELSE 1 END, t.created_at DESC LIMIT 100`
      )
      .all();
    return sendJson(response, 200, { topups });
  }

  if (method === 'POST' && pathname === '/api/admin/topups/review') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const id = Number(body.id);
    const action = String(body.action || '').trim(); // 'approved' | 'rejected'
    const note = String(body.note || '').trim();
    if (!['approved', 'rejected'].includes(action)) {
      return sendJson(response, 400, { error: 'action 仅支持 approved 或 rejected' });
    }
    const req = db.prepare('SELECT * FROM topup_requests WHERE id = ?').get(id);
    if (!req || req.status !== 'pending') {
      return sendJson(response, 404, { error: '充值工单不存在或已处理' });
    }
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('UPDATE topup_requests SET status = ?, admin_note = ?, reviewed_at = ?, updated_at = ? WHERE id = ?')
        .run(action, note, nowSecs(), nowSecs(), id);
      if (action === 'approved') {
        // 只有管理员确认到账后余额才增加（充值即营收）。
        db.prepare('UPDATE users SET balance_cents = balance_cents + ? WHERE id = ?')
          .run(req.amount_cents, req.user_id);
        db.prepare(
          "INSERT INTO orders (user_id, plan_id, plan_name, amount_cents, status, created_at) VALUES (?, 0, ?, ?, 'topup', ?)"
        ).run(req.user_id, `充值（${req.channel}）`, req.amount_cents, nowSecs());
      }
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
    writeAudit(db, admin.id, 'handle_topup', `id=${id},action=${action},cents=${req.amount_cents}`, ip);
    notifyUser(
      db,
      req.user_id,
      action === 'approved' ? 'success' : 'warning',
      action === 'approved' ? '充值已到账' : '充值申请被驳回',
      action === 'approved'
        ? `充值 ¥${(req.amount_cents / 100).toFixed(2)}（${req.channel}）已确认到账，余额已更新。`
        : `充值凭证 ${req.reference} 未能确认到账${note ? `：${note}` : ''}。如有疑问请提交工单。`,
      { email: true },
    );
    return sendJson(response, 200, { ok: true });
  }

  if (method === 'GET' && pathname === '/api/admin/audits') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const logs = db
      .prepare(
        `SELECT a.*, u.username
         FROM audit_logs a
         LEFT JOIN users u ON u.id = a.user_id
         ORDER BY a.id DESC LIMIT 80`
      )
      .all();
    return sendJson(response, 200, { logs });
  }

  if (method === 'POST' && pathname === '/api/admin/users/balance') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const userId = Number(body.user_id);
    const deltaCents = Math.round(Number(body.delta_cents) || 0);
    const reason = String(body.reason || '管理员调账').trim();
    if (!deltaCents) return sendJson(response, 400, { error: '调账金额不能为 0' });
    const target = db.prepare('SELECT id, balance_cents FROM users WHERE id = ?').get(userId);
    if (!target) return sendJson(response, 404, { error: '用户不存在' });
    const nextBalance = Math.max(0, target.balance_cents + deltaCents);
    db.prepare('UPDATE users SET balance_cents = ? WHERE id = ?').run(nextBalance, userId);
    writeAudit(db, admin.id, 'adjust_balance', `user_id=${userId},delta=${deltaCents},reason=${reason}`, ip);
    notifyUser(
      db,
      userId,
      deltaCents > 0 ? 'success' : 'warning',
      '账户余额已调整',
      `管理员${deltaCents > 0 ? '入账' : '扣减'} ¥${Math.abs(deltaCents / 100).toFixed(2)}（原因：${reason}），当前余额 ¥${(nextBalance / 100).toFixed(2)}。`,
      { email: true },
    );
    return sendJson(response, 200, { ok: true, balance_cents: nextBalance });
  }

  if (method === 'GET' && pathname === '/api/admin/orders') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const orders = db
      .prepare(
        `SELECT s.*, u.username, p.name AS plan_name, p.bandwidth_mbps
         FROM subscriptions s
         JOIN users u ON u.id = s.user_id
         JOIN plans p ON p.id = s.plan_id
         ORDER BY s.id DESC LIMIT 150`
      )
      .all();
    return sendJson(response, 200, { orders });
  }

  if (method === 'POST' && pathname === '/api/admin/orders/action') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const id = Number(body.id);
    const action = String(body.action || '');
    const sub = db.prepare('SELECT * FROM subscriptions WHERE id = ?').get(id);
    if (!sub) return sendJson(response, 404, { error: '订单不存在' });
    if (action === 'extend') {
      const base = Math.max(nowSecs(), sub.period_end);
      db.prepare("UPDATE subscriptions SET status = 'active', period_end = ? WHERE id = ?").run(base + 30 * 86400, id);
    } else if (action === 'cancel') {
      db.prepare("UPDATE subscriptions SET status = 'cancelled' WHERE id = ?").run(id);
    } else {
      return sendJson(response, 400, { error: '不支持的操作' });
    }
    writeAudit(db, admin.id, 'order_action', `id=${id},action=${action}`, ip);
    return sendJson(response, 200, { ok: true });
  }

  if (method === 'POST' && pathname === '/api/admin/plans/toggle') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const id = Number(body.id);
    const row = db.prepare('SELECT enabled FROM plans WHERE id = ?').get(id);
    if (!row) return sendJson(response, 404, { error: '套餐不存在' });
    const next = row.enabled ? 0 : 1;
    db.prepare('UPDATE plans SET enabled = ? WHERE id = ?').run(next, id);
    writeAudit(db, admin.id, 'toggle_plan', `id=${id},enabled=${next}`, ip);
    return sendJson(response, 200, { ok: true, enabled: next });
  }

  if (method === 'GET' && pathname === '/api/admin/support') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const tickets = db
      .prepare(
        `SELECT t.*, u.username
         FROM support_tickets t
         JOIN users u ON u.id = t.user_id
         ORDER BY CASE t.status WHEN 'open' THEN 0 ELSE 1 END, t.id DESC LIMIT 100`
      )
      .all();
    return sendJson(response, 200, { tickets });
  }

  if (method === 'POST' && pathname === '/api/admin/support/reply') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const id = Number(body.id);
    const reply = String(body.reply || '').trim();
    const status = body.close ? 'closed' : 'replied';
    if (!reply) return sendJson(response, 400, { error: '回复内容不能为空' });
    db.prepare('UPDATE support_tickets SET admin_reply = ?, status = ?, updated_at = ? WHERE id = ?')
      .run(reply, status, nowSecs(), id);
    const ticket = db.prepare('SELECT user_id, subject FROM support_tickets WHERE id = ?').get(id);
    if (ticket) {
      notifyUser(db, ticket.user_id, 'info', '工单已回复', `您的工单「${ticket.subject}」有新回复，请前往工作台查看。`, { email: true });
    }
    writeAudit(db, admin.id, 'reply_support', `id=${id},status=${status}`, ip);
    return sendJson(response, 200, { ok: true });
  }

  if (method === 'GET' && pathname === '/api/admin/settings') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const rows = db.prepare('SELECT key, value FROM settings').all();
    const out = {};
    for (const r of rows) out[r.key] = r.value;
    return sendJson(response, 200, { settings: out });
  }

  if (method === 'POST' && pathname === '/api/admin/settings') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const upsert = db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
    for (const key of ['site_notice', 'min_payout_cents', 'default_share_pct', 'allow_register']) {
      if (body[key] !== undefined) upsert.run(key, String(body[key]));
    }
    // 结算模式与计量单价：metered 模式按真实流量计价，tier 保留原带宽档位折算。
    if (body.settlement_mode !== undefined) {
      const mode = String(body.settlement_mode).trim();
      if (!['tier', 'metered'].includes(mode)) {
        return sendJson(response, 400, { error: 'settlement_mode 仅支持 tier 或 metered' });
      }
      upsert.run('settlement_mode', mode);
    }
    if (body.metered_price_cents_per_gb !== undefined) {
      const price = Math.floor(Number(body.metered_price_cents_per_gb) || 0);
      if (price < 1 || price > 1_000_000) {
        return sendJson(response, 400, { error: '计量单价须在 0.01 ~ 10,000 元/GB 之间' });
      }
      upsert.run('metered_price_cents_per_gb', String(price));
    }
    // 用户侧配额：套餐含量（GB，支持小数）、超量单价、超量计费开关。
    if (body.user_included_gb !== undefined) {
      const gb = Number(body.user_included_gb);
      if (!Number.isFinite(gb) || gb < 0 || gb > 100_000) {
        return sendJson(response, 400, { error: '套餐含量须在 0 ~ 100,000 GB 之间' });
      }
      upsert.run('user_included_gb', String(gb));
    }
    if (body.user_overage_price_cents_per_gb !== undefined) {
      const price = Math.floor(Number(body.user_overage_price_cents_per_gb) || 0);
      if (price < 1 || price > 1_000_000) {
        return sendJson(response, 400, { error: '用户超量单价须在 0.01 ~ 10,000 元/GB 之间' });
      }
      upsert.run('user_overage_price_cents_per_gb', String(price));
    }
    if (body.user_overage_enabled !== undefined) {
      upsert.run('user_overage_enabled', body.user_overage_enabled === '0' || body.user_overage_enabled === 0 ? '0' : '1');
    }
    writeAudit(db, admin.id, 'update_settings', JSON.stringify(body), ip);
    return sendJson(response, 200, { ok: true });
  }

  /** 站内通知广播：发送给单个用户（按 user_id）或全体活跃用户（all=true）。 */
  if (method === 'POST' && pathname === '/api/admin/notify') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const title = String(body.title || '').trim();
    const text = String(body.body || '').trim();
    if (!title) return sendJson(response, 400, { error: '通知标题不能为空' });
    const type = NOTIFY_TYPES.includes(body.type) ? body.type : 'info';
    let sent = 0;
    if (body.all) {
      notifyBroadcast(db, type, title, text);
      sent = db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE status = 'active'").get().cnt;
    } else {
      const userId = Number(body.user_id);
      const target = db.prepare('SELECT id FROM users WHERE id = ?').get(userId);
      if (!target) return sendJson(response, 404, { error: '目标用户不存在' });
      notifyUser(db, userId, type, title, text, { email: true });
      sent = 1;
    }
    writeAudit(db, admin.id, 'send_notification', `type=${type},sent=${sent},title=${title}`, ip);
    return sendJson(response, 200, { ok: true, sent });
  }

  // ---- 管理员：任意用户登录会话管理（查看 + 强制下线） ----
  if (method === 'GET' && pathname === '/api/admin/sessions') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const sessions = db
      .prepare(
        `SELECT s.token, s.user_id, u.username, s.ip, s.user_agent, s.last_seen_at, s.created_at, s.expires_at
         FROM sessions s JOIN users u ON u.id = s.user_id
         ORDER BY s.last_seen_at DESC, s.created_at DESC LIMIT 200`
      )
      .all();
    return sendJson(response, 200, { sessions, current: admin.token });
  }

  if (method === 'POST' && pathname === '/api/admin/sessions/revoke') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    const token = String(body.token || '').trim();
    if (!token) return sendJson(response, 400, { error: '缺少会话 token' });
    if (token === admin.token) {
      return sendJson(response, 400, { error: '不能下线当前登录会话（请使用退出登录）' });
    }
    const row = db
      .prepare('SELECT s.token, u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?')
      .get(token);
    if (!row) return sendJson(response, 404, { error: '会话不存在或已过期' });
    const result = db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    writeAudit(db, admin.id, 'admin_revoke_session', `username=${row.username},removed=${result.changes}`, ip);
    return sendJson(response, 200, { ok: true, removed: result.changes, username: row.username });
  }

  // ---- 管理员：全站广播触达统计（聚合列表；带 broadcast_id 时返回用户级明细） ----
  if (method === 'GET' && pathname === '/api/admin/broadcasts') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const broadcastId = String(query.get('broadcast_id') || '').trim();
    if (broadcastId) {
      const detail = db
        .prepare(
          `SELECT n.id, n.title, n.type, n.read_at, n.created_at, n.user_id, u.username
           FROM notifications n JOIN users u ON u.id = n.user_id
           WHERE n.broadcast_id = ? ORDER BY n.created_at DESC, n.id DESC LIMIT 500`
        )
        .all(broadcastId);
      return sendJson(response, 200, { broadcast_id: broadcastId, detail });
    }
    const broadcasts = db
      .prepare(
        `SELECT broadcast_id, MAX(title) AS title, MAX(type) AS type, MAX(created_at) AS created_at,
                COUNT(*) AS total, SUM(CASE WHEN read_at > 0 THEN 1 ELSE 0 END) AS read_count
         FROM notifications WHERE broadcast_id != '' GROUP BY broadcast_id
         ORDER BY created_at DESC LIMIT 100`
      )
      .all();
    return sendJson(response, 200, { broadcasts });
  }

  // ---- 兼容旧版 /api/agents /api/register /api/ticket（限管理员调用） ----
  if (method === 'GET' && pathname === '/api/agents') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const data = await relayFetch('/admin/agents', { token: config.agent_token });
    return sendJson(response, 200, data);
  }

  if (method === 'POST' && pathname === '/api/register') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    if (!body.agent_id || !String(body.agent_id).trim()) {
      return sendJson(response, 400, { error: 'missing agent_id' });
    }
    const result = await relayFetch('/agents/register', {
      method: 'POST',
      token: config.agent_token,
      body: {
        agent_id: String(body.agent_id).trim(),
        name: String(body.name || body.agent_id).trim(),
        platform: String(body.platform || 'unknown').trim(),
        wifi: true,
      },
    });
    return sendJson(response, 200, result);
  }

  if (method === 'POST' && pathname === '/api/ticket') {
    const admin = requireAdmin(request, response);
    if (!admin) return;
    const body = await readJsonBody(request);
    if (!body.target || !String(body.target).trim()) {
      return sendJson(response, 400, { error: 'missing target' });
    }
    const result = await relayFetch('/relay/tickets', {
      method: 'POST',
      token: config.api_token,
      body: {
        agent_id: body.agent_id ? String(body.agent_id).trim() : '',
        target: String(body.target).trim(),
        client: `u${admin.id}`,
      },
    });
    return sendJson(response, 200, result);
  }

  return sendJson(response, 404, { error: 'not found' });
}

function bearerFrom(request) {
  const auth = String(request.headers.authorization || '');
  if (!auth.toLowerCase().startsWith('bearer ')) return '';
  return auth.slice(7).trim();
}

function resolveDeviceToken(bearer) {
  if (!bearer) return { error: 'missing bearer token', status: 401 };
  const row = db
    .prepare(
      `SELECT t.*, u.status AS user_status, u.role AS user_role
       FROM agent_tokens t
       JOIN users u ON u.id = t.user_id
       WHERE t.token = ?`
    )
    .get(bearer);
  if (row) {
    if (row.user_status !== 'active') return { error: '账号已被停用', status: 403 };
    if (row.status === 'pending') return { error: '设备 Token 正在等待管理员审批', status: 403 };
    if (row.status === 'expired') return { error: '设备 Token 已过期，请重新申请或联系管理员延期', status: 403 };
    if (row.status !== 'active') return { error: '设备 Token 已被吊销', status: 403 };
    // 双保险：巡检周期内的真空期（最长 5 分钟）同样拒绝过期令牌接入。
    if (row.expires_at > 0 && row.expires_at <= nowSecs()) {
      return { error: '设备 Token 已过期，请重新申请或联系管理员延期', status: 403 };
    }
    return { tokenRow: row, isMaster: false };
  }
  if (bearer === config.agent_token) {
    return { tokenRow: null, isMaster: true };
  }
  return { error: 'invalid agent token', status: 401 };
}

/** 云端节点接入与票据网关：供 BOOMRouter-daemon / BOOMRouter-desktop 直接使用独立设备 Token 或用户订阅接入。 */
async function routeGateway(request, response, pathname) {
  const method = request.method;
  const ip = clientIp(request);
  const bearer = bearerFrom(request);

  if (method === 'POST' && pathname === '/agents/register') {
    const auth = resolveDeviceToken(bearer);
    if (auth.error) return sendJson(response, auth.status, { error: auth.error });
    const body = await readJsonBody(request);
    if (auth.tokenRow) {
      body.agent_id = auth.tokenRow.agent_id;
      body.name = body.name || auth.tokenRow.name;
      body.max_bandwidth_kbps = auth.tokenRow.bandwidth_mbps * 1024;
      body.max_conns = auth.tokenRow.max_conns;
      writeAudit(db, auth.tokenRow.user_id, 'agent_register', `agent_id=${auth.tokenRow.agent_id}`, ip);
    }
    const result = await relayFetch('/agents/register', {
      method: 'POST',
      token: config.agent_token,
      body,
    });
    return sendJson(response, 200, result);
  }

  if (method === 'POST' && (pathname === '/agents/heartbeat' || pathname === '/agents/deregister')) {
    const body = await readJsonBody(request);
    // 心跳与注销在 BOOMRouter-daemon 中优先传 session_token（非 master），直接按原 Authorization 透传；
    // 若传的是 br_ag_... 独立令牌，则校验后替换为主令牌并锁定 agent_id。
    let forwardToken = bearer;
    if (bearer.startsWith('br_ag_')) {
      const auth = resolveDeviceToken(bearer);
      if (auth.error) return sendJson(response, auth.status, { error: auth.error });
      if (auth.tokenRow) body.agent_id = auth.tokenRow.agent_id;
      forwardToken = config.agent_token;
    }
    const result = await relayFetch(pathname, {
      method: 'POST',
      token: forwardToken,
      body,
    });
    return sendJson(response, 200, result);
  }

  if (method === 'GET' && pathname === '/relay/nodes') {
    const auth = resolveDeviceToken(bearer);
    if (auth.error) {
      const sessionUser = authenticateSession(db, request);
      if (!sessionUser) return sendJson(response, auth.status, { error: auth.error });
    }
    const result = await relayFetch('/relay/nodes', { token: config.api_token });
    return sendJson(response, 200, result);
  }

  if (method === 'POST' && pathname === '/relay/tickets') {
    const auth = resolveDeviceToken(bearer);
    const sessionUser = authenticateSession(db, request);
    if (auth.error && !sessionUser) {
      return sendJson(response, auth.status, { error: auth.error });
    }
    if (auth.tokenRow && auth.tokenRow.user_role !== 'admin' && !activeSubscriptionFor(auth.tokenRow.user_id)) {
      return sendJson(response, 403, { error: '所属账号尚未开通有效月度宽带套餐，无法签发票据' });
    }
    if (sessionUser && sessionUser.role !== 'admin' && !activeSubscriptionFor(sessionUser.id)) {
      return sendJson(response, 403, { error: '请先开通有效月度宽带套餐后再签发票据' });
    }
    const body = await readJsonBody(request);
    // 设备令牌 / 会话两种身份都归到用户标签上，请求体里的 client 字段一律覆盖，防止冒用。
    const tagUserId = auth.tokenRow ? auth.tokenRow.user_id : (sessionUser ? sessionUser.id : null);
    if (tagUserId !== null) {
      body.client = `u${tagUserId}`;
    }
    const result = await relayFetch('/relay/tickets', {
      method: 'POST',
      token: config.api_token,
      body,
    });
    return sendJson(response, 200, result);
  }

  return sendJson(response, 404, { error: 'not found' });
}

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url || '/', 'http://localhost');
  const pathname = url.pathname;
  try {
    // HTTPS 强制：公网部署（force_https=true）时 http 请求 GET 308 跳 https，其余方法直接拒绝。
    if (config.force_https && requestProto(request) === 'http') {
      const host = String(request.headers.host || '');
      if (host) {
        const location = `https://${host}${pathname}${url.search}`;
        response.writeHead(308, { location });
        response.end();
        return;
      }
      return sendJson(response, 400, { error: 'HTTPS required' });
    }
    // CSRF 防护：浏览器发起的跨站可变更请求一律拒绝（非浏览器客户端不携带相应头，不受影响）。
    if (isCrossSiteMutation(request)) {
      return sendJson(response, 403, { error: 'cross-site request rejected' });
    }
    if (pathname.startsWith('/api/')) {
      await routeApi(request, response, pathname, url.searchParams);
      return;
    }
    if (pathname.startsWith('/agents/') || pathname.startsWith('/relay/')) {
      await routeGateway(request, response, pathname);
      return;
    }
    if (request.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      sendHtml(response, INDEX_HTML);
      return;
    }
    sendJson(response, 404, { error: 'not found' });
  } catch (error) {
    const status = Number.isInteger(error.status) ? error.status : 500;
    sendJson(response, status, { error: error.message || 'internal error' });
  }
});

server.listen(config.port, config.host, () => {
  console.log(`[console] BOOMRouter-relay: ${config.relay_url}`);
  console.log(`[console] listening on http://${config.host}:${config.port}`);
  console.log(`[console] sqlite db: ${config.db_path}`);
});
