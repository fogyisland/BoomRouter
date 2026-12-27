'use strict';
/**
 * 启动包装器：抹平 Node 版本差异，让 npm start / 宝塔 Node 项目 / 直接 node 都能跑。
 *
 * - Node >= 23.4：内置 node:sqlite 免 flag，直接加载 server.js。
 * - Node 22.5 ~ 23.3：需要 --experimental-sqlite，自动带 flag 重启子进程。
 * - Node < 22.5：给出可读报错并退出（不再抛 "Cannot find module 'node:sqlite'" 堆栈）。
 *
 * 参数原样透传（--config 等）：server.js 用 process.argv.slice(2) 解析，不受包装影响。
 */

const { spawn } = require('node:child_process');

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

function main() {
  if (hasSqlite()) {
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
      if (!child.killed) child.kill(signal);
    });
  }
  child.on('error', (error) => fail(`无法启动子进程：${error.message}`));
  child.on('exit', (code, signal) => {
    if (signal) {
      console.log(`[console] 子进程被信号 ${signal} 终止`);
      process.exit(1);
      return;
    }
    process.exit(code === null ? 1 : code);
  });
}

main();
