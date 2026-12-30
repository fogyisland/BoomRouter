'use strict';
/**
 * 身份认证、密码哈希（scrypt）、Session 管理与 IP 防爆破限流。
 */

const crypto = require('node:crypto');
const { nowSecs } = require('./db');

const SESSION_TTL_SECS = 7 * 24 * 3600;
const RATE_WINDOW_MS = 5 * 60 * 1000;
const RATE_MAX_FAILS = 10;

const loginFailures = new Map();

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const actual = crypto.scryptSync(String(password), salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function clientIp(request) {
  // 只有当部署在可信反向代理之后（显式设置 BR_TRUST_PROXY=1/true）才采信
  // X-Forwarded-For；否则任意客户端都能伪造该头绕过登录防爆破限流。
  const trustProxy = process.env.BR_TRUST_PROXY === '1' || process.env.BR_TRUST_PROXY === 'true';
  if (trustProxy) {
    const xff = request.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      return xff.split(',')[0].trim();
    }
  }
  return request.socket?.remoteAddress || 'unknown';
}

function checkRateLimit(ip) {
  const now = Date.now();
  const entry = loginFailures.get(ip);
  if (!entry) return true;
  if (now - entry.firstAt > RATE_WINDOW_MS) {
    loginFailures.delete(ip);
    return true;
  }
  return entry.count < RATE_MAX_FAILS;
}

function recordFailure(ip) {
  const now = Date.now();
  const entry = loginFailures.get(ip);
  if (!entry || now - entry.firstAt > RATE_WINDOW_MS) {
    loginFailures.set(ip, { count: 1, firstAt: now });
  } else {
    entry.count += 1;
  }
}

function clearFailures(ip) {
  loginFailures.delete(ip);
}

function createSession(db, userId, ip, userAgent = '') {
  const token = crypto.randomBytes(32).toString('hex');
  const now = nowSecs();
  const expiresAt = now + SESSION_TTL_SECS;
  db.prepare(
    'INSERT INTO sessions (token, user_id, expires_at, ip, last_seen_at, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
  ).run(token, userId, expiresAt, ip, now, String(userAgent || '').slice(0, 200), now);
  return { token, expiresAt };
}

function parseCookies(header) {
  const out = {};
  if (!header || typeof header !== 'string') return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    out[key] = decodeURIComponent(val);
  }
  return out;
}

function extractSessionToken(request) {
  const headerToken = request.headers['x-session-token'];
  if (typeof headerToken === 'string' && headerToken.trim()) {
    return headerToken.trim();
  }
  const cookies = parseCookies(request.headers.cookie);
  return cookies.br_session || '';
}

function authenticateSession(db, request) {
  const token = extractSessionToken(request);
  if (!token) return null;
  const now = nowSecs();
  const row = db
    .prepare(
      `SELECT u.id, u.username, u.role, u.status, u.balance_cents, u.email, u.created_at, s.expires_at, s.last_seen_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token = ?`
    )
    .get(token);
  if (!row) return null;
  if (row.expires_at <= now || row.status !== 'active') {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    return null;
  }
  // 最近活跃时间节流写入：≥60s 才更新一次，避免高频 API 轮询放大 SQLite 写压力。
  if (now - (Number(row.last_seen_at) || 0) >= 60) {
    db.prepare('UPDATE sessions SET last_seen_at = ? WHERE token = ?').run(now, token);
  }
  return {
    id: row.id,
    username: row.username,
    role: row.role,
    status: row.status,
    balance_cents: row.balance_cents,
    email: row.email || '',
    created_at: row.created_at,
    token,
  };
}

function ensureBootstrapAdmin(db, config) {
  const admin = db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get();
  if (admin) return;
  const username = config.admin_username || 'admin';
  let password = config.admin_password || config.console_password || '';
  let generated = false;
  if (!password) {
    password = crypto.randomBytes(9).toString('base64url');
    generated = true;
  }
  db.prepare(
    "INSERT INTO users (username, password_hash, role, status, balance_cents, created_at) VALUES (?, ?, 'admin', 'active', 0, ?)"
  ).run(username, hashPassword(password), nowSecs());
  if (generated) {
    console.log(`[console] 首次初始化管理员账号: ${username} / 临时密码: ${password} (请登录后及时修改或写入 config.json)`);
  } else {
    console.log(`[console] 已初始化管理员账号: ${username}`);
  }
}

module.exports = {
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
};
