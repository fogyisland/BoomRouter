#!/usr/bin/env node
'use strict';
/**
 * Console 数据备份脚本（零依赖，跨平台 Windows / Linux / macOS）。
 *
 * 原理：对运行中的 SQLite（WAL 模式）执行 `VACUUM INTO`，在线生成一个已合并
 * WAL、结构紧凑的一致性快照，不阻塞业务读写；config.json 一并留档。
 *
 * 用法：
 *   node backup.js [--config path/to/config.json] [--dir path/to/backups] [--keep 14]
 *
 * 定时任务示例：
 *   Linux crontab：
 *     17 3 * * * cd /opt/br-console && node backup.js >> backup.log 2>&1
 *   Windows 计划任务（管理员 PowerShell）：
 *     schtasks /Create /TN "BRConsoleBackup" /SC DAILY /ST 03:17 /TR "node C:\br-console\backup.js"
 */

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const ROOT = __dirname;

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    if (!key.startsWith('--')) continue;
    const value = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : '';
    out[key.slice(2)] = value;
    if (value) i += 1;
  }
  return out;
}

/** 与 server.js 相同的配置解析口径，只取备份所需的 db_path。 */
function resolveDbPath(configFile) {
  let raw;
  try {
    raw = fs.readFileSync(configFile, 'utf8');
  } catch (error) {
    console.error(`[backup] cannot read config ${configFile}: ${error.message}`);
    process.exit(1);
  }
  if (raw.charCodeAt(0) === 0xfeff) raw = raw.slice(1);
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    console.error(`[backup] config ${configFile} is not valid JSON: ${error.message}`);
    process.exit(1);
  }
  return path.resolve(ROOT, String(parsed.db_path || './data/console.db'));
}

function timestampName(now) {
  const pad = (value) => String(value).padStart(2, '0');
  return (
    `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}` +
    `-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`
  );
}

/** 仅清理本脚本命名的快照（console-*.db 与 config-*.json），各自保留最近 keep 份。 */
function pruneOldBackups(backupDir, keep) {
  for (const pattern of [/^console-\d{8}-\d{6}\.db$/, /^config-\d{8}-\d{6}\.json$/]) {
    const entries = fs
      .readdirSync(backupDir)
      .filter((name) => pattern.test(name))
      .sort()
      .reverse();
    for (const name of entries.slice(keep)) {
      fs.rmSync(path.join(backupDir, name), { force: true });
      console.log(`[backup] pruned old snapshot: ${name}`);
    }
  }
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const configFile = args.config ? path.resolve(args.config) : path.join(ROOT, 'config.json');
  const dbPath = resolveDbPath(configFile);
  if (!fs.existsSync(dbPath)) {
    console.error(`[backup] database not found: ${dbPath}`);
    process.exit(1);
  }
  const keep = Math.max(1, Math.min(365, Math.floor(Number(args.keep) || 14)));
  const backupDir = args.dir ? path.resolve(args.dir) : path.join(ROOT, 'data', 'backups');
  fs.mkdirSync(backupDir, { recursive: true });

  const stamp = timestampName(new Date());
  const snapshotPath = path.join(backupDir, `console-${stamp}.db`);
  const db = new DatabaseSync(dbPath);
  try {
    // 并发安全：等待服务端正在写入的事务（最长 10s）；VACUUM INTO 本身不阻塞业务读写。
    db.exec('PRAGMA busy_timeout = 10000');
    // 目标路径转 POSIX 风格并转义单引号，避免 Windows 反斜杠 / 特殊路径破坏 SQL 字面量。
    const targetSql = snapshotPath.replace(/\\/g, '/').replace(/'/g, "''");
    db.exec(`VACUUM INTO '${targetSql}'`);
  } finally {
    db.close();
  }
  const snapshotBytes = fs.statSync(snapshotPath).size;
  if (snapshotBytes <= 0) {
    console.error(`[backup] snapshot file is empty, aborting: ${snapshotPath}`);
    process.exit(1);
  }

  // config.json 一并留档（含 relay 令牌等机密，请控制备份目录访问权限）。
  let configBytes = 0;
  if (fs.existsSync(configFile)) {
    const configSnapshot = path.join(backupDir, `config-${stamp}.json`);
    fs.copyFileSync(configFile, configSnapshot);
    configBytes = fs.statSync(configSnapshot).size;
  }

  pruneOldBackups(backupDir, keep);
  console.log(
    `[backup] ok: ${snapshotPath} (${(snapshotBytes / 1024).toFixed(1)} KB)` +
      `${configBytes ? `, config snapshot ${(configBytes / 1024).toFixed(1)} KB` : ''}, keep=${keep}, dir=${backupDir}`,
  );
}

try {
  main();
} catch (error) {
  console.error(`[backup] failed: ${error.message}`);
  process.exit(1);
}
