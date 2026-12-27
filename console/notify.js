'use strict';
/**
 * 站内通知落库助手（零依赖）。
 *
 * 通知只写库，不做推送：前端通过 GET /api/my/notifications 拉取（30s 轮询），
 * 广播由服务端扇出为每用户一行，各用户的已读状态天然隔离。
 */

const { nowSecs } = require('./db');

const MAX_TITLE_CHARS = 120;
const MAX_BODY_CHARS = 500;
const NOTIFY_TYPES = ['info', 'success', 'warning', 'danger'];

function insertNotification(db, userId, type, title, body) {
  const safeTitle = String(title || '').trim().slice(0, MAX_TITLE_CHARS);
  if (!safeTitle) return;
  const safeType = NOTIFY_TYPES.includes(type) ? type : 'info';
  const safeBody = String(body || '').trim().slice(0, MAX_BODY_CHARS);
  db.prepare(
    'INSERT INTO notifications (user_id, type, title, body, read_at, created_at) VALUES (?, ?, ?, ?, 0, ?)'
  ).run(Number(userId) || 0, safeType, safeTitle, safeBody, nowSecs());
}

/** 给单个用户发通知；userId 非法时静默跳过（不阻断业务主流程）。 */
function notifyUser(db, userId, type, title, body = '') {
  const id = Number(userId);
  if (!Number.isInteger(id) || id <= 0) return;
  insertNotification(db, id, type, title, body);
}

/** 通知全部活跃管理员（用于用户侧新工单 / 新充值 / 新提现等待办提醒）。 */
function notifyAdmins(db, type, title, body = '') {
  const admins = db
    .prepare("SELECT id FROM users WHERE role = 'admin' AND status = 'active'")
    .all();
  for (const admin of admins) {
    insertNotification(db, admin.id, type, title, body);
  }
}

/** 全站广播：扇出到所有活跃用户（小型租户规模下可接受；避免 user_id=0 的共享已读态问题）。 */
function notifyBroadcast(db, type, title, body = '') {
  const users = db.prepare("SELECT id FROM users WHERE status = 'active'").all();
  for (const user of users) {
    insertNotification(db, user.id, type, title, body);
  }
}

module.exports = { notifyUser, notifyAdmins, notifyBroadcast, NOTIFY_TYPES };
