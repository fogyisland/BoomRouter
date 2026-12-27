'use strict';
/**
 * 控制台唯一启动入口（宝塔 / systemd 只需拉起这一个进程）：
 *
 * 1. 抹平 Node 版本差异：
 *    - Node >= 23.4：内置 node:sqlite 免 flag，直接加载 server.js；
 *    - Node 22.5 ~ 23.3：自动带 --experimental-sqlite 重启子进程；
 *    - Node < 22.5：给出可读报错并退出（不再抛 "Cannot find module 'node:sqlite'"）。
 * 2. 托管 BOOMRouter-relay 子进程（可选）：
 *    - 启动器：BOOM_ROUTER_RELAY_BIN（可执行文件）+ BOOM_ROUTER_RELAY_CONFIG（配置文件）；
 *      两者都缺省时按「控制台同目录 / 上级目录」探测 BOOMRouter-relay[.exe] 与同名 .conf。
 *    - relay 的 stdout/stderr 原样转发到本进程（面板日志里两边都能看到）；
 *    - 本进程退出时自动结束 relay 子进程。
 *    - 找不到 relay 时不报错（可另行用 systemd 独立托管 relay）。
 *
 * 参数原样透传（--config 等）：server.js 用 process.argv.slice(2) 解析，不受包装影响。
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const CONSOLE_DIR = path.resolve(__dirname, '..');
const RESPAWN_FLAG = 'BR_CONSOLE_SQLITE_RESPAWN';

function hasSqlite() {
  try {
    require('node:sqlite');
    return true;
  } catch (error) {
    return false;
  }
}

function nodeParts() {
  const [major, minor] = process.versions.node
    .split('.')
    .map((part) => Number.parseInt(part, 10));
  return { major, minor };
}

function supportsSqliteFlag() {
  const { major, minor } = nodeParts();
  return major > 22 || (major === 22 && minor >= 5);
}

function fail(message) {
  console.error(`[console] ${message}`);
  process.exit(1);
}

function exists(filePath) {
  try {
    return fs.existsSync(filePath);
  } catch (error) {
    return false;
  }
}

/** 定位 relay 可执行文件：环境变量优先，其次控制台同目录 / 上级目录。 */
function resolveRelayBinary() {
  const candidates = [];
  if (process.env.BOOM_ROUTER_RELAY_BIN) {
    candidates.push(process.env.BOOM_ROUTER_RELAY_BIN);
  }
  const names = process.platform === 'win32' ? ['BOOMRouter-relay.exe'] : ['BOOMRouter-relay'];
  for (const dir of [CONSOLE_DIR, path.join(CONSOLE_DIR, '..')]) {
    for (const name of names) {
      candidates.push(path.join(dir, name));
    }
  }
  return candidates.find((candidate) => exists(candidate)) || null;
}

/** 定位 relay 配置文件：环境变量优先，其次与可执行文件同名 / 控制台同目录。 */
function resolveRelayConfig(binaryPath) {
  const candidates = [];
  if (process.env.BOOM_ROUTER_RELAY_CONFIG) {
    candidates.push(process.env.BOOM_ROUTER_RELAY_CONFIG);
  }
  const stem = path.basename(binaryPath).replace(/\.exe$/i, '');
  for (const dir of [path.dirname(binaryPath), CONSOLE_DIR, path.join(CONSOLE_DIR, '..')]) {
    candidates.push(path.join(dir, `${stem}.conf`));
  }
  return candidates.find((candidate) => exists(candidate)) || null;
}

/** 拉起 relay 子进程并转发其日志；返回子进程句柄。 */
function startRelay(binaryPath, configPath) {
  console.log(`[console] 托管 BOOMRouter-relay：${binaryPath} --config ${configPath}`);
  const child = spawn(binaryPath, ['--config', configPath], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const forward = (chunk) => {
    for (const line of chunk.toString().split(/\r?\n/)) {
      if (line.trim()) {
        console.log(`[relay] ${line}`);
      }
    }
  };
  child.stdout.on('data', forward);
  child.stderr.on('data', forward);
  child.on('error', (error) => {
    console.error(`[console] 启动 BOOMRouter-relay 失败：${error.message}`);
  });
  child.on('exit', (code, signal) => {
    console.log(`[relay] 已退出（code=${code} signal=${signal}）`);
  });
  return child;
}

/** 启动 relay 托管（仅在最终进程里做一次，避免 flag 重启时重复拉起）。 */
function startRelaySupervisor() {
  const binaryPath = resolveRelayBinary();
  if (!binaryPath) {
    console.log('[console] 未找到 BOOMRouter-relay 可执行文件，跳过托管（可另行用 systemd 独立托管）');
    return;
  }
  const configPath = resolveRelayConfig(binaryPath);
  if (!configPath) {
    console.log('[console] 未找到 BOOMRouter-relay 配置文件，跳过托管（可用 BOOM_ROUTER_RELAY_CONFIG 指定）');
    return;
  }
  const child = startRelay(binaryPath, configPath);
  const stop = () => {
    if (!child.killed) {
      child.kill();
    }
  };
  process.on('exit', stop);
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(signal, () => {
      stop();
      process.exit(0);
    });
  }
}

function main() {
  if (hasSqlite()) {
    startRelaySupervisor();
    require('../server.js');
    return;
  }
  const version = `v${process.versions.node}`;
  if (!supportsSqliteFlag()) {
    fail(
      `需要 Node.js >= 22.5（当前 ${version}）：内置 node:sqlite 不可用。` +
        '请在宝塔 Node 项目里把 Node 版本切到 22.5+ / 23.4+ / 24 后重试。'
    );
  }
  if (process.env[RESPAWN_FLAG] === '1') {
    fail(`Node ${version} 带 --experimental-sqlite 仍无法加载 node:sqlite，请升级到 Node 23.4+ / 24。`);
  }
  console.log(`[console] Node ${version} 需要 --experimental-sqlite，正在带 flag 重启…`);
  const child = spawn(process.execPath, ['--experimental-sqlite', ...process.argv.slice(1)], {
    stdio: 'inherit',
    env: { ...process.env, [RESPAWN_FLAG]: '1' },
  });
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(signal, () => {
      if (!child.killed) {
        child.kill(signal);
      }
    });
  }
  child.on('error', (error) => fail(`无法启动子进程：${error.message}`));
  child.on('exit', (code, signal) => {
    if (signal) {
      console.log(`[console] 子进程被信号 ${signal} 终止`);
      process.exit(1);
    }
    process.exit(code === null ? 1 : code);
  });
}

main();
