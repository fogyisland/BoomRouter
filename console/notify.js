'use strict';
/**
 * 站内通知落库助手（零依赖）。
 *
 * 通知只写库，不做推送：前端通过 GET /api/my/notifications 拉取（30s 轮询），
 * 广播由服务端扇出为每用户一行，各用户的已读状态天然隔离。
 *
 * 邮件外发：调用方通过 `{ email: true }` 显式指定「关键通知」（审批结果、
 * 结算/提现/充值/调账、工单回复、管理员定向消息、管理员待办）。落库成功后
 * 若该用户绑定了通知邮箱则异步发送；发送失败仅记录告警，不阻断业务主流程。
 * 广播（notifyBroadcast）一律不发邮件，防止扇出风暴。
 */

const crypto = require('node:crypto');
const { nowSecs } = require('./db');

const MAX_TITLE_CHARS = 120;
const MAX_BODY_CHARS = 500;
const NOTIFY_TYPES = ['info', 'success', 'warning', 'danger'];

/** 当前进程的邮件发送器（server.js 启动时通过 configureMailer 注入；null = 停用）。 */
let activeMailer = null;

/** 注入邮件发送器（createMailer 实例）；传 null/undefined 表示停用外发。 */
function configureMailer(mailer) {
  activeMailer = mailer || null;
}

/** 组装邮件正文（纯文本）。 */
function buildEmailBody(title, body) {
  const lines = [`【BoomingRouter 云平台】${title}`];
  if (body) lines.push('', body);
  lines.push('', '—— 本邮件由系统自动发送，详情请登录控制台查看，请勿直接回复。');
  return lines.join('\n');
}

/**
 * 关键通知的邮件外发（fire-and-forget）：
 * - 用户未绑定邮箱时静默跳过；
 * - 查库/发送的任何失败仅 console.warn，不影响通知落库与业务响应。
 */
function deliverEmail(mailer, db, userId, title, body) {
  let recipient = '';
  try {
    const row = db.prepare('SELECT email FROM users WHERE id = ?').get(Number(userId));
    recipient = row ? String(row.email || '').trim() : '';
  } catch (error) {
    console.warn(`[notify] 查询通知邮箱失败(user=${userId}): ${error.message}`);
    return;
  }
  if (!recipient) return;
  mailer
    .send(recipient, title, buildEmailBody(title, body))
    .catch((error) => console.warn(`[notify] 邮件外发失败(${recipient}): ${error.message}`));
}

function insertNotification(db, userId, type, title, body, options = {}) {
  const safeTitle = String(title || '').trim().slice(0, MAX_TITLE_CHARS);
  if (!safeTitle) return;
  const safeType = NOTIFY_TYPES.includes(type) ? type : 'info';
  const safeBody = String(body || '').trim().slice(0, MAX_BODY_CHARS);
  const broadcastId = String(options.broadcastId || '').slice(0, 64);
  db.prepare(
    'INSERT INTO notifications (user_id, type, title, body, read_at, broadcast_id, created_at) VALUES (?, ?, ?, ?, 0, ?, ?)'
  ).run(Number(userId) || 0, safeType, safeTitle, safeBody, broadcastId, nowSecs());
  if (options.email && activeMailer) {
    deliverEmail(activeMailer, db, userId, safeTitle, safeBody);
  }
}

/** 给单个用户发通知；userId 非法时静默跳过（不阻断业务主流程）。 */
function notifyUser(db, userId, type, title, body = '', options = {}) {
  const id = Number(userId);
  if (!Number.isInteger(id) || id <= 0) return;
  insertNotification(db, id, type, title, body, options);
}

/** 通知全部活跃管理员（用于用户侧新工单 / 新充值 / 新提现等待办提醒）。 */
function notifyAdmins(db, type, title, body = '', options = {}) {
  const admins = db
    .prepare("SELECT id FROM users WHERE role = 'admin' AND status = 'active'")
    .all();
  for (const admin of admins) {
    insertNotification(db, admin.id, type, title, body, options);
  }
}

/** 全站广播：扇出到所有活跃用户（小型租户规模下可接受；避免 user_id=0 的共享已读态问题）。
 * 同一次广播共享 broadcast_id，供管理端统计触达情况（已读 / 未读 / 触达明细）。 */
function notifyBroadcast(db, type, title, body = '') {
  const broadcastId = `bc_${nowSecs()}_${crypto.randomBytes(4).toString('hex')}`;
  const users = db.prepare("SELECT id FROM users WHERE status = 'active'").all();
  for (const user of users) {
    insertNotification(db, user.id, type, title, body, { broadcastId });
  }
  return broadcastId;
}

module.exports = { notifyUser, notifyAdmins, notifyBroadcast, NOTIFY_TYPES, configureMailer };
