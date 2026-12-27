'use strict';
/**
 * 部署预检（npm run build）。
 *
 * 硬失败（退出码 1）：Node 版本不足、node:sqlite 不可用且无法靠 flag 启用、数据目录不可写、
 *                     config.json 里 relay_url / agent_token 仍是占位值。
 * 仅告警（退出码 0）：config.json 缺失、api_token / admin_password / smtp 未配置、force_https 提示。
 * --soft：任何情况都返回 0（供 postinstall 使用，避免 npm install 被预检卡住）。
 */

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const soft = process.argv.includes('--soft');
const problems = [];
const warnings = [];

function readConfig() {
  const configPath = path.join(ROOT, 'config.json');
  if (!fs.existsSync(configPath)) return null;
  const raw = fs.readFileSync(configPath, 'utf8').replace(/^\uFEFF/, '');
  return JSON.parse(raw);
}

function isPlaceholder(value) {
  return typeof value !== 'string' || value.trim() === '' || value.includes('请替换为');
}

function checkNode() {
  const [major, minor] = process.versions.node
    .split('.')
    .map((part) => Number.parseInt(part, 10));
  const versionOk = major > 22 || (major === 22 && minor >= 5);
  if (!versionOk) {
    problems.push(
      `Node.js v${process.versions.node} 过低：需要 >= 22.5（依赖内置 node:sqlite）。` +
        '请在宝塔 Node 项目里切换到 Node 22.5+ / 23.4+ / 24。'
    );
    return;
  }
  let sqliteAvailable = true;
  try {
    require('node:sqlite');
  } catch (error) {
    sqliteAvailable = false;
  }
  if (sqliteAvailable) return;
  const flagFree = major > 23 || (major === 23 && minor >= 4);
  if (flagFree) {
    problems.push('node:sqlite 加载失败（该 Node 版本本应免 flag），请检查 Node 安装完整性。');
  } else {
    warnings.push(
      `当前 Node v${process.versions.node} 需要 --experimental-sqlite；` +
        'npm start / 启动文件 scripts/start.js 会自动带 flag 启动，无需手动配置。'
    );
  }
}

function checkConfig() {
  let config;
  try {
    config = readConfig();
  } catch (error) {
    problems.push(`config.json 不是合法 JSON：${error.message}`);
    return;
  }
  if (!config) {
    warnings.push(
      '缺少 config.json：执行 cp config.sample.json config.json 后填写 ' +
        'relay_url / agent_token / api_token / admin_password。'
    );
    return;
  }

  if (!/^https?:\/\/.+/.test(String(config.relay_url || ''))) {
    problems.push('config.json 的 relay_url 必须是 http(s) URL，例如 http://127.0.0.1:9090。');
  }
  if (isPlaceholder(config.agent_token)) {
    problems.push('config.json 的 agent_token 仍是占位值（必须与 BOOMRouter-relay.conf 的 agent_token 一致）。');
  }
  if (isPlaceholder(config.api_token)) {
    warnings.push(
      'config.json 的 api_token 未配置：BOOMRouter-relay 对 /relay/nodes、/relay/tickets 的鉴权将只依赖 console 网关；' +
        '公网部署建议设置并与 BOOMRouter-relay.conf 保持一致。'
    );
  }
  if (isPlaceholder(config.admin_password) && isPlaceholder(config.console_password)) {
    warnings.push(
      '未配置 admin_password：首次启动会随机生成临时管理员密码并打印到日志（宝塔「进程守护 / Node 项目」日志里查看）。'
    );
  }
  if (config.smtp && typeof config.smtp === 'object' && isPlaceholder(config.smtp.host)) {
    warnings.push(
      'config.json 的 smtp.host 仍是占位值：没有真实 SMTP 就删掉整个 smtp 块，' +
        '否则关键通知会尝试外发并失败（仅告警，不影响业务）。'
    );
  }
  if (config.force_https) {
    warnings.push(
      'force_https=true：反向代理必须转发 X-Forwarded-Proto，否则 GET 会 308 循环、' +
        'POST（登录 / 设备注册）返回 400 HTTPS required。'
    );
  }
}

function checkDataDir() {
  let dbPath = './data/console.db';
  try {
    const config = readConfig();
    if (config && typeof config.db_path === 'string' && config.db_path.trim()) {
      dbPath = config.db_path;
    }
  } catch (error) {
    return; // 由 checkConfig 报告
  }
  const dir = path.dirname(path.resolve(ROOT, dbPath));
  try {
    fs.mkdirSync(dir, { recursive: true });
    fs.accessSync(dir, fs.constants.W_OK);
  } catch (error) {
    problems.push(
      `数据目录不可写：${dir}（${error.message}）。` +
        `宝塔若以 www 用户运行，请执行 chown -R www:www ${ROOT}。`
    );
  }
}

try {
  checkNode();
  checkConfig();
  checkDataDir();
} catch (error) {
  problems.push(`预检自身异常：${error.message}`);
}

console.log('[preflight] BOOMRouter console 部署预检');
console.log(`[preflight] Node v${process.versions.node}，项目目录 ${ROOT}`);
for (const warning of warnings) console.log(`[preflight] 提示: ${warning}`);
for (const problem of problems) console.error(`[preflight] 错误: ${problem}`);

if (problems.length > 0) {
  console.error(
    `[preflight] 未通过：${problems.length} 个错误。${soft ? '（postinstall 模式，忽略并继续）' : ''}`
  );
  process.exit(soft ? 0 : 1);
}
console.log('[preflight] 通过：可启动（npm start，或把宝塔启动文件设为 scripts/start.js）。');
