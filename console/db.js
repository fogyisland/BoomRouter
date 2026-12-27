'use strict';
/**
 * SQLite 持久化层（基于 Node.js 内置 node:sqlite，零外部依赖）。
 */

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

function nowSecs() {
  return Math.floor(Date.now() / 1000);
}

function openDatabase(dbPath) {
  const dir = path.dirname(dbPath);
  fs.mkdirSync(dir, { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      status TEXT NOT NULL DEFAULT 'active',
      balance_cents INTEGER NOT NULL DEFAULT 0,
      invite_code_used TEXT DEFAULT '',
      -- 通知邮箱：关键通知（审批/结算/提现/工单回复）的邮件外发地址；空 = 仅站内通知。
      email TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS invite_tokens (
      code TEXT PRIMARY KEY,
      created_by INTEGER NOT NULL,
      max_uses INTEGER NOT NULL DEFAULT 1,
      used_count INTEGER NOT NULL DEFAULT 0,
      expires_at INTEGER NOT NULL DEFAULT 0,
      note TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      ip TEXT NOT NULL DEFAULT '',
      -- 会话管理：最近活跃时间（节流写入，≥60s 才更新一次）与登录设备标识。
      last_seen_at INTEGER NOT NULL DEFAULT 0,
      user_agent TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS plans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      bandwidth_mbps INTEGER NOT NULL,
      max_conns INTEGER NOT NULL DEFAULT 32,
      daily_quota_mb INTEGER NOT NULL DEFAULT 0,
      price_cents INTEGER NOT NULL,
      contributor_share_pct INTEGER NOT NULL DEFAULT 70,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL
    );

    -- 设备令牌生命周期：
    -- expires_at  实际到期时间（0 = 长期有效；pending 阶段为 0，审批时按 valid_days 起算）
    -- valid_days  申请/审批时选择的有效期天数（0 = 长期）
    -- rotated_at  最近一次轮换令牌值的时间
    CREATE TABLE IF NOT EXISTS agent_tokens (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      token TEXT NOT NULL UNIQUE,
      agent_id TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      platform TEXT NOT NULL DEFAULT 'windows',
      status TEXT NOT NULL DEFAULT 'pending',
      bandwidth_mbps INTEGER NOT NULL DEFAULT 10,
      max_conns INTEGER NOT NULL DEFAULT 32,
      expires_at INTEGER NOT NULL DEFAULT 0,
      valid_days INTEGER NOT NULL DEFAULT 0,
      rotated_at INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      approved_at INTEGER NOT NULL DEFAULT 0,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS subscriptions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      plan_id INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      started_at INTEGER NOT NULL,
      period_end INTEGER NOT NULL,
      price_cents INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (plan_id) REFERENCES plans(id)
    );

    CREATE TABLE IF NOT EXISTS settlements (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      period TEXT NOT NULL,
      user_id INTEGER NOT NULL,
      agent_id TEXT NOT NULL DEFAULT '',
      plan_name TEXT NOT NULL DEFAULT '',
      bandwidth_mbps INTEGER NOT NULL DEFAULT 0,
      gross_cents INTEGER NOT NULL DEFAULT 0,
      share_pct INTEGER NOT NULL DEFAULT 70,
      net_cents INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'pending',
      note TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      settled_at INTEGER NOT NULL DEFAULT 0,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS payout_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      amount_cents INTEGER NOT NULL,
      channel TEXT NOT NULL,
      account TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      admin_note TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      plan_id INTEGER NOT NULL,
      plan_name TEXT NOT NULL DEFAULT '',
      amount_cents INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'paid',
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS topup_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      amount_cents INTEGER NOT NULL,
      channel TEXT NOT NULL DEFAULT '',
      reference TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      admin_note TEXT NOT NULL DEFAULT '',
      reviewed_at INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    -- 用户侧超量流量账单：套餐含 X GB，超出部分按量扣费。
    -- bytes_after 为已结算水量位（下期起算点），UNIQUE(user_id, period) 保证同账期不重复扣费。
    CREATE TABLE IF NOT EXISTS overage_bills (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      period TEXT NOT NULL,
      included_bytes INTEGER NOT NULL DEFAULT 0,
      bytes_before INTEGER NOT NULL DEFAULT 0,
      bytes_after INTEGER NOT NULL DEFAULT 0,
      overage_bytes INTEGER NOT NULL DEFAULT 0,
      amount_cents INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'charged',
      note TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      UNIQUE (user_id, period),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER DEFAULT 0,
      action TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      ip TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS support_tickets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      subject TEXT NOT NULL,
      message TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      admin_reply TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    -- 站内通知：按用户落库（广播由服务端扇出为每用户一行，读写状态天然隔离）。
    CREATE TABLE IF NOT EXISTS notifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      type TEXT NOT NULL DEFAULT 'info',
      title TEXT NOT NULL,
      body TEXT NOT NULL DEFAULT '',
      read_at INTEGER NOT NULL DEFAULT 0,
      -- 全站广播触达追踪：同一次广播的所有行共享一个 broadcast_id（非广播为空串）。
      broadcast_id TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications (user_id, read_at, id);
  `);

  // 旧库平滑迁移：已存在的数据库不会重跑 CREATE TABLE，按需补列（幂等）。
  ensureColumns(db, 'agent_tokens', [
    ['expires_at', "INTEGER NOT NULL DEFAULT 0"],
    ['valid_days', "INTEGER NOT NULL DEFAULT 0"],
    ['rotated_at', "INTEGER NOT NULL DEFAULT 0"],
  ]);
  ensureColumns(db, 'sessions', [
    ['last_seen_at', "INTEGER NOT NULL DEFAULT 0"],
    ['user_agent', "TEXT NOT NULL DEFAULT ''"],
  ]);
  ensureColumns(db, 'users', [
    ['email', "TEXT NOT NULL DEFAULT ''"],
  ]);
  ensureColumns(db, 'notifications', [
    ['broadcast_id', "TEXT NOT NULL DEFAULT ''"],
  ]);

  seedDefaultPlans(db);
  seedDefaultSettings(db);
  return db;
}

/**
 * 为既有表补齐缺失列（ALTER TABLE ADD COLUMN），已有列则跳过。
 * 仅接受代码内写死的表名与列定义，不存在注入面。
 */
function ensureColumns(db, table, columns) {
  const existing = new Set(
    db.prepare(`PRAGMA table_info(${table})`).all().map((column) => column.name),
  );
  for (const [name, ddl] of columns) {
    if (!existing.has(name)) {
      db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${ddl}`);
    }
  }
}

function seedDefaultSettings(db) {
  const ins = db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)');
  ins.run('site_notice', '欢迎使用 BoomingRouter Cloud！请先开通月度宽带套餐或申请贡献者设备 Token。');
  ins.run('min_payout_cents', '1000');
  ins.run('default_share_pct', '70');
  ins.run('allow_register', '1');
  // 用户侧流量配额：套餐含量与超量单价（¥9/GB 收入口径）。
  ins.run('user_included_gb', '1');
  ins.run('user_overage_price_cents_per_gb', '900');
  ins.run('user_overage_enabled', '1');
}

function seedDefaultPlans(db) {
  const row = db.prepare('SELECT COUNT(*) AS cnt FROM plans').get();
  if (row && row.cnt > 0) return;
  const now = nowSecs();
  const insert = db.prepare(`
    INSERT INTO plans (name, bandwidth_mbps, max_conns, daily_quota_mb, price_cents, contributor_share_pct, enabled, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 1, ?)
  `);
  insert.run('入门 10M 月付', 10, 32, 0, 2900, 70, now);
  insert.run('标准 50M 月付', 50, 64, 0, 9900, 70, now);
  insert.run('旗舰 100M 月付', 100, 128, 0, 17900, 75, now);
}

function writeAudit(db, userId, action, detail, ip) {
  db.prepare(
    'INSERT INTO audit_logs (user_id, action, detail, ip, created_at) VALUES (?, ?, ?, ?, ?)'
  ).run(userId || 0, action, String(detail || ''), String(ip || ''), nowSecs());
}

module.exports = { openDatabase, nowSecs, writeAudit };
