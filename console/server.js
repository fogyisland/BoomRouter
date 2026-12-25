#!/usr/bin/env node
'use strict';
/**
 * BoomingRouter 节点池 Web 控制台（零 npm 依赖，Node >= 18）。
 *
 * 部署在云端，与 br-relay 同机或内网互通：
 *   浏览器 ──HTTP──> 本服务(默认 :8088) ──HTTP──> br-relay 控制面(默认 :9090)
 *
 * 职责：
 * 1. 托管注册/管理页面（public/index.html）；
 * 2. 代理 br-relay API，agent_token 只保存在本服务端，浏览器不接触令牌；
 * 3. 可选控制台口令（config.console_password），页面通过 x-console-password 头提交。
 *
 * 启动：node server.js [--config config.json]
 * 配置：config.json（参考 config.sample.json），环境变量可逐项覆盖。
 */

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');

/** 解析命令行 --config 参数。 */
function configPathFromArgv() {
  const argv = process.argv.slice(2);
  const index = argv.indexOf('--config');
  if (index >= 0 && argv[index + 1]) {
    return path.resolve(argv[index + 1]);
  }
  return path.join(ROOT, 'config.json');
}

/** 读取并校验配置；非法配置直接退出（拒绝静默使用默认凭据）。 */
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
  // Windows 记事本/PowerShell 写出的 UTF-8 带 BOM，JSON.parse 不认，先剥离。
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
    // br-relay 控制面地址（浏览器不直接访问它）。
    relay_url: String(process.env.BR_RELAY_URL || parsed.relay_url || '').replace(/\/+$/, ''),
    // agent 注册令牌（= br-relay.conf 的 agent_token），只在本进程内存。
    agent_token: String(process.env.BR_AGENT_TOKEN || parsed.agent_token || ''),
    // 客户端接口令牌（= br-relay.conf 的 api_token，可为空）。
    api_token: String(process.env.BR_API_TOKEN || parsed.api_token || ''),
    // 控制台访问口令；未设置时页面无鉴权（仅建议本机调试使用）。
    console_password: String(process.env.BR_CONSOLE_PASSWORD || parsed.console_password || ''),
    // 监听地址与端口；端口优先级：环境变量 > config.json > package.json
    // 的 npm_package_config_port（npm start 注入）> 默认 8089。
    host: String(process.env.BR_CONSOLE_HOST || parsed.host || '0.0.0.0'),
    port: Number(
      process.env.BR_CONSOLE_PORT ||
      parsed.port ||
      process.env.npm_package_config_port ||
      8089,
    ),
  };

  if (!/^https?:\/\/.+/.test(config.relay_url)) {
    console.error('[console] config.relay_url must be an http(s) URL, e.g. http://127.0.0.1:9090');
    process.exit(1);
  }
  if (!config.agent_token) {
    console.error('[console] config.agent_token is required (same as br-relay.conf agent_token)');
    process.exit(1);
  }
  if (!config.console_password && config.host !== '127.0.0.1' && config.host !== 'localhost') {
    console.warn('[console] WARNING: console_password is empty while binding a public address;');
    console.warn('[console] anyone reaching this port can view the pool and issue tickets.');
  }
  return config;
}

const config = loadConfig();

/** 页面资源按启动时的内容缓存（页面更新需重启服务）。 */
const INDEX_HTML = (() => {
  try {
    return fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'), 'utf8');
  } catch (error) {
    console.error(`[console] cannot read public/index.html: ${error.message}`);
    process.exit(1);
  }
})();

/** 恒定时间字符串比较。 */
function timingSafeEqualStrings(left, right) {
  const a = Buffer.from(left, 'utf8');
  const b = Buffer.from(right, 'utf8');
  if (a.length !== b.length) {
    // 长度不同也走一次比较，避免通过耗时差异探测口令长度。
    crypto.timingSafeEqual(a, a);
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

/** 校验控制台口令。 */
function isAuthorized(request) {
  if (!config.console_password) {
    return true;
  }
  const provided = String(request.headers['x-console-password'] || '');
  return provided.length > 0 && timingSafeEqualStrings(provided, config.console_password);
}

/** 调用 br-relay 控制面 API。 */
async function relayRequest(method, apiPath, { token, body } = {}) {
  const headers = { accept: 'application/json' };
  if (token) {
    headers.authorization = `Bearer ${token}`;
  }
  if (body !== undefined) {
    headers['content-type'] = 'application/json';
  }
  let response;
  try {
    response = await fetch(config.relay_url + apiPath, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(10_000),
    });
  } catch (error) {
    return { status: 502, text: JSON.stringify({ error: `relay unreachable: ${error.message}` }) };
  }
  const text = await response.text();
  return { status: response.status, text };
}

/** 输出 JSON 响应。 */
function sendJson(response, status, payload) {
  const body = JSON.stringify(payload);
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  response.end(body);
}

/** 输出纯文本错误（含状态码）。 */
function sendText(response, status, message) {
  response.writeHead(status, { 'content-type': 'text/plain; charset=utf-8' });
  response.end(message);
}

/** 读取并解析 JSON 请求体（上限 64 KB）。 */
function readJsonBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    request.on('data', (chunk) => {
      size += chunk.length;
      if (size > 64 * 1024) {
        reject(new Error('request body is too large'));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      if (!text) {
        reject(new Error('request body is empty'));
        return;
      }
      try {
        resolve(JSON.parse(text));
      } catch (error) {
        reject(new Error(`request body is not valid JSON: ${error.message}`));
      }
    });
    request.on('error', (error) => reject(error));
  });
}

/** 处理一条请求。 */
async function handle(request, response) {
  const method = (request.method || 'GET').toUpperCase();
  const url = new URL(request.url, `http://${request.headers.host || 'localhost'}`);
  const route = url.pathname;

  // 页面本身不鉴权（无任何密钥信息），登录框在页面内完成口令校验；
  // 所有 /api/* 端点要求口令（如已配置）。
  if (method === 'GET' && (route === '/' || route === '/index.html')) {
    response.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
    });
    response.end(INDEX_HTML);
    return;
  }

  if (!isAuthorized(request)) {
    sendJson(response, 401, { error: 'invalid console password' });
    return;
  }

  if (method === 'GET' && route === '/api/agents') {
    const relay = await relayRequest('GET', '/admin/agents', { token: config.agent_token });
    sendJson(response, relay.status, safeParse(relay.text));
    return;
  }

  if (method === 'GET' && route === '/api/nodes') {
    const relay = await relayRequest('GET', '/relay/nodes', {
      token: config.api_token || undefined,
    });
    sendJson(response, relay.status, safeParse(relay.text));
    return;
  }

  if (method === 'POST' && route === '/api/register') {
    // 手动注册：把页面上登记的设备写进注册表，返回 session_token 供设备配置。
    let payload;
    try {
      payload = await readJsonBody(request);
    } catch (error) {
      sendJson(response, 400, { error: error.message });
      return;
    }
    const body = {
      agent_id: String(payload.agent_id || '').trim(),
      name: String(payload.name || '').trim(),
      platform: String(payload.platform || 'unknown').trim(),
      // 页面登记即视为设备已连 WiFi（br-relay 强制 wifi=true 才接受注册）。
      wifi: payload.wifi === undefined ? true : Boolean(payload.wifi),
    };
    const relay = await relayRequest('POST', '/agents/register', {
      token: config.agent_token,
      body,
    });
    sendJson(response, relay.status, safeParse(relay.text));
    return;
  }

  if (method === 'POST' && route === '/api/ticket') {
    let payload;
    try {
      payload = await readJsonBody(request);
    } catch (error) {
      sendJson(response, 400, { error: error.message });
      return;
    }
    const body = {
      agent_id: String(payload.agent_id || '').trim(),
      target: String(payload.target || '').trim(),
    };
    const relay = await relayRequest('POST', '/relay/tickets', {
      token: config.api_token || undefined,
      body,
    });
    sendJson(response, relay.status, safeParse(relay.text));
    return;
  }

  sendJson(response, 404, { error: 'unknown endpoint' });
}

/** 把中继响应转成 JSON 对象；非 JSON 时包一层保留原文。 */
function safeParse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return { error: 'relay returned a non-JSON response', raw: text.slice(0, 500) };
  }
}

const server = http.createServer((request, response) => {
  handle(request, response).catch((error) => {
    console.error(`[console] ${request.method} ${request.url} failed: ${error.message}`);
    if (!response.headersSent) {
      sendJson(response, 500, { error: 'internal console error' });
    } else {
      response.end();
    }
  });
});

server.listen(config.port, config.host, () => {
  console.log(`[console] br-relay: ${config.relay_url}`);
  console.log(`[console] listening on http://${config.host}:${config.port}`);
  console.log(
    `[console] password protection: ${config.console_password ? 'enabled' : 'DISABLED'}`,
  );
});

server.on('error', (error) => {
  console.error(`[console] server error: ${error.message}`);
  process.exit(1);
});
