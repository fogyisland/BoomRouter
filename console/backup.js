#!/usr/bin/env node
'use strict';
/**
 * Console 数据备份 / 校验 / 远端同步脚本（零依赖，跨平台 Windows / Linux / macOS）。
 *
 * 备份原理：对运行中的 SQLite（WAL 模式）执行 `VACUUM INTO`，在线生成一个已合并
 * WAL、结构紧凑的一致性快照，不阻塞业务读写；config.json 一并留档。
 *
 * 用法：
 *   node backup.js [--config path/to/config.json] [--dir path/to/backups] [--keep 14]
 *                  [--remote rclone-target]
 *   node backup.js --verify [--snapshot path/to/console-*.db] [--dir path/to/backups]
 *
 * 可选项：
 *   --remote  备份完成后用 rclone 把快照与 config 副本上传到远端（对象存储 / SFTP 等，
 *             如 "b2:BOOMRouter-console-backup"）。也可在 config.json 里配置 backup.remote。
 *             要求本机已安装 rclone 并完成远程配置（rclone config）；任一文件上传
 *             失败都会以非零码退出，便于定时任务告警。
 *   --verify  恢复演练：把指定快照（缺省取备份目录内最新）复制到临时目录，模拟真实
 *             恢复动作，随后做完整性校验（PRAGMA integrity_check）、关键表存在性、
 *             管理员账号存在性检查，并输出各表行数摘要；结束后清理临时目录。
 *
 * 定时任务示例：
 *   Linux crontab：
 *     17 3 * * * cd /opt/BOOMRouter-console && node backup.js --verify >> backup.log 2>&1
 *   Windows 计划任务（管理员 PowerShell）：
 *     schtasks /Create /TN "BRConsoleBackup" /SC DAILY /ST 03:17 /TR "node C:\BOOMRouter-console\backup.js --verify"
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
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

/** 读取并解析 config.json（BOM 容错）；只读不写，缺省字段不报错。 */
function loadParsedConfig(configFile) {
  let raw;
  try {
    raw = fs.readFileSync(configFile, 'utf8');
  } catch (error) {
    console.error(`[backup] cannot read config ${configFile}: ${error.message}`);
    process.exit(1);
  }
  if (raw.charCodeAt(0) === 0xfeff) raw = raw.slice(1);
  try {
    return JSON.parse(raw);
  } catch (error) {
    console.error(`[backup] config ${configFile} is not valid JSON: ${error.message}`);
    process.exit(1);
  }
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

/** 取备份目录内最新的数据库快照（供 --verify 缺省使用）。 */
function latestSnapshot(backupDir) {
  const entries = fs
    .readdirSync(backupDir)
    .filter((name) => /^console-\d{8}-\d{6}\.db$/.test(name))
    .sort()
    .reverse();
  if (entries.length === 0) {
    console.error(`[backup] no snapshot found in ${backupDir}; run a backup first`);
    process.exit(1);
  }
  return path.join(backupDir, entries[0]);
}

/**
 * 恢复演练 + 自动校验：
 * 1. 复制快照到临时演练目录（等价于真实恢复动作：WAL 已合并的单文件即可直接服务）；
 * 2. PRAGMA integrity_check 全量校验页面结构；
 * 3. 必需表存在性 + 管理员账号存在性断言；
 * 4. 输出各业务表行数摘要；
 * 5. 清理临时目录（保留原始快照不动）。
 */
function runRestoreDrill(snapshotPath) {
  if (!fs.existsSync(snapshotPath)) {
    console.error(`[backup] snapshot not found: ${snapshotPath}`);
    process.exit(1);
  }
  const drillDir = fs.mkdtempSync(path.join(os.tmpdir(), 'br-restore-drill-'));
  const restoredPath = path.join(drillDir, 'console.db');
  try {
    console.log(`[backup] drill: restoring ${path.basename(snapshotPath)} -> ${restoredPath}`);
    fs.copyFileSync(snapshotPath, restoredPath);
    const restoredBytes = fs.statSync(restoredPath).size;
    if (restoredBytes <= 0) {
      throw new Error('恢复产物为空文件');
    }

    const db = new DatabaseSync(restoredPath, { readOnly: false });
    let tableSummary = [];
    try {
      const integrity = db.prepare('PRAGMA integrity_check').get();
      const integrityOk = integrity && integrity.integrity_check === 'ok';
      console.log(`[backup] drill: integrity_check = ${integrityOk ? 'ok' : JSON.stringify(integrity)}`);
      if (!integrityOk) {
        throw new Error('integrity_check 未通过，快照已损坏');
      }

      const tableNames = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .all()
        .map((row) => row.name);
      const requiredTables = ['users', 'sessions', 'agent_tokens', 'notifications', 'settings'];
      const missing = requiredTables.filter((name) => !tableNames.includes(name));
      if (missing.length > 0) {
        throw new Error(`缺少必需表: ${missing.join(', ')}`);
      }
      const adminRow = db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND status = 'active'").get();
      if (!adminRow || adminRow.cnt < 1) {
        throw new Error('恢复库中没有任何可用管理员账号');
      }
      tableSummary = tableNames.map((name) => {
        const row = db.prepare(`SELECT COUNT(*) AS cnt FROM "${name.replace(/"/g, '""')}"`).get();
        return [name, row.cnt];
      });
    } finally {
      db.close();
    }

    console.log('[backup] drill: table row summary');
    for (const [name, count] of tableSummary) {
      console.log(`[backup]   ${name.padEnd(18)} ${count}`);
    }
    console.log(
      `[backup] drill OK: 恢复校验通过 (${(restoredBytes / 1024).toFixed(1)} KB, ` +
        `${tableSummary.length} tables, 管理员账号存在)`,
    );
  } catch (error) {
    console.error(`[backup] drill FAILED: ${error.message}`);
    process.exitCode = 1;
  } finally {
    fs.rmSync(drillDir, { recursive: true, force: true });
  }
}

/**
 * rclone 上传单个文件；rclone 未安装或上传失败都返回 false（不抛异常）。
 * 使用 copyto 保证远端文件名与本地快照时间戳一致，避免覆盖远端基名文件。
 */
function uploadWithRclone(localFile, remoteTarget) {
  const probe = spawnSync('rclone', ['version'], { encoding: 'utf8', shell: false });
  if (probe.error || probe.status !== 0) {
    console.error('[backup] rclone not available (install from https://rclone.org and run `rclone config`)');
    return false;
  }
  console.log(`[backup] rclone: uploading ${path.basename(localFile)} -> ${remoteTarget}`);
  const result = spawnSync('rclone', ['copyto', localFile, remoteTarget], {
    encoding: 'utf8',
    shell: false,
    timeout: 10 * 60 * 1000,
  });
  if (result.error || result.status !== 0) {
    const detail = result.error ? result.error.message : String(result.stderr || '').trim();
    console.error(`[backup] rclone upload failed: ${detail || `exit ${result.status}`}`);
    return false;
  }
  return true;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const configFile = args.config ? path.resolve(args.config) : path.join(ROOT, 'config.json');
  const parsed = loadParsedConfig(configFile);
  const dbPath = path.resolve(ROOT, String(parsed.db_path || './data/console.db'));
  const backupDir = args.dir ? path.resolve(args.dir) : path.join(ROOT, 'data', 'backups');
  const remoteTarget = String(args.remote || (parsed.backup && parsed.backup.remote) || '').trim().replace(/\/+$/, '');

  // 恢复演练模式：只校验，不产生新快照。
  if (args.verify !== undefined) {
    const snapshotPath = args.snapshot
      ? path.resolve(args.snapshot)
      : latestSnapshot(backupDir);
    // 只允许恢复备份目录内的快照，防止通过 --snapshot 指向任意文件。
    const relative = path.relative(backupDir, snapshotPath);
    if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
      console.error(`[backup] snapshot must be inside ${backupDir}: ${snapshotPath}`);
      process.exit(1);
    }
    runRestoreDrill(snapshotPath);
    if (process.exitCode) process.exit(process.exitCode);
    return;
  }

  if (!fs.existsSync(dbPath)) {
    console.error(`[backup] database not found: ${dbPath}`);
    process.exit(1);
  }
  const keep = Math.max(1, Math.min(365, Math.floor(Number(args.keep) || 14)));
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

  // config.json 一并留档（含 relay 令牌等机密，请控制备份目录与远端桶的访问权限）。
  let configSnapshot = '';
  if (fs.existsSync(configFile)) {
    configSnapshot = path.join(backupDir, `config-${stamp}.json`);
    fs.copyFileSync(configFile, configSnapshot);
  }

  pruneOldBackups(backupDir, keep);
  console.log(
    `[backup] ok: ${snapshotPath} (${(snapshotBytes / 1024).toFixed(1)} KB)` +
      `${configSnapshot ? `, config snapshot ${path.basename(configSnapshot)}` : ''}, keep=${keep}, dir=${backupDir}`,
  );

  // 远端同步：db 与 config 副本各自上传；显式要求远端备份时任一失败即退出非零，便于定时任务告警。
  if (remoteTarget) {
    let remoteOk = true;
    remoteOk = uploadWithRclone(snapshotPath, `${remoteTarget}/${path.basename(snapshotPath)}`) && remoteOk;
    if (configSnapshot) {
      remoteOk = uploadWithRclone(configSnapshot, `${remoteTarget}/${path.basename(configSnapshot)}`) && remoteOk;
    }
    if (!remoteOk) {
      console.error('[backup] remote upload incomplete; local snapshot is kept');
      process.exit(1);
    }
    console.log(`[backup] remote sync ok: ${remoteTarget}`);
  }
}

try {
  main();
} catch (error) {
  console.error(`[backup] failed: ${error.message}`);
  process.exit(1);
}
