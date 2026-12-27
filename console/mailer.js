'use strict';
/**
 * 零依赖 SMTP 客户端：用于把关键站内通知（审批结果、充值/提现结果、工单回复等）外发邮件。
 *
 * 设计要点：
 * - 仅支持 LOGIN 认证；端口 465 直连 TLS（secure=true），其余端口尝试 STARTTLS 升级；
 *   STARTTLS 不可用且未显式 allow_plain=true 时拒绝发送（避免明文凭据泄露）。
 * - 服务器证书不校验 CA（自托管 SMTP 常用自签证书），仅加密传输。
 * - 同一进程内串行发送（队列），防止通知风暴打爆 SMTP 服务器；单封超时 15s。
 * - 所有失败通过 reject 传出，由调用方（notify.js）吞掉并 console.warn，不阻断站内通知落库。
 */

const net = require('node:net');
const tls = require('node:tls');

const CONNECT_TIMEOUT_MS = 15000;
const EHLO_DOMAIN = 'boomingrouter-console';
/** 服务器愿意接受的正响应码。 */
const COMMAND_CODES = {
  greeting: 220,
  ehlo: 250,
  starttls: 220,
  auth_user: 334,
  auth_pass: 235,
  mail_from: 250,
  rcpt_to: 250,
  data: 354,
  dot: 250,
  quit: 221,
};

/** 校验并规范化 SMTP 配置；非法时抛出带业务上下文的错误。 */
function normalizeConfig(config) {
  const source = config && typeof config === 'object' ? config : {};
  const host = String(source.host || '').trim();
  if (!host) throw new Error('SMTP 配置缺少 host');
  const port = Math.floor(Number(source.port));
  if (!Number.isInteger(port) || port <= 0 || port > 65535) throw new Error('SMTP 配置的 port 非法');
  const from = String(source.from || '').trim().toLowerCase();
  if (!/^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/.test(from)) throw new Error('SMTP 配置的 from 非法');
  const user = String(source.user || '').trim();
  const pass = String(source.pass || '');
  if (Boolean(user) !== Boolean(pass)) throw new Error('SMTP 配置的 user/pass 必须成对出现');
  return {
    host,
    port,
    secure: Boolean(source.secure) || port === 465,
    user,
    pass,
    from,
    allow_plain: Boolean(source.allow_plain),
  };
}

/** RFC 2047 B 编码：UTF-8 头部值（Subject / 显示名）。 */
function encodeHeader(value) {
  return `=?UTF-8?B?${Buffer.from(String(value), 'utf8').toString('base64')}?=`;
}

/** 组装 MIME 邮件；正文 base64 编码（避免点转义与编码问题）。 */
function buildMessage(from, to, subject, text) {
  const bodyBase64 = Buffer.from(String(text || ''), 'utf8').toString('base64');
  const body = bodyBase64.replace(/(.{76})/g, '$1\r\n');
  return [
    `From: ${encodeHeader('BoomingRouter Cloud')} <${from}>`,
    `To: <${to}>`,
    `Subject: ${encodeHeader(subject)}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${Date.now()}.${Math.random().toString(36).slice(2, 10)}@${EHLO_DOMAIN}>`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    body,
    '',
  ].join('\r\n');
}

/** 建立到 SMTP 服务器的连接（465 直连 TLS，其余明文等待 STARTTLS）。 */
function connect(config) {
  return new Promise((resolve, reject) => {
    const socket = config.secure
      ? tls.connect({ host: config.host, port: config.port, rejectUnauthorized: false, servername: config.host })
      : net.connect({ host: config.host, port: config.port });
    socket.setTimeout(CONNECT_TIMEOUT_MS);
    const fail = (error) => {
      socket.destroy();
      reject(new Error(`SMTP 连接失败(${config.host}:${config.port}): ${error.message}`));
    };
    socket.once('error', fail);
    socket.once('timeout', () => fail(new Error(`连接超时(${CONNECT_TIMEOUT_MS}ms)`)));
    socket.once(config.secure ? 'secureConnect' : 'connect', () => {
      socket.off('error', fail);
      resolve(socket);
    });
  });
}

/** 单连接上的命令-响应会话；readReply 处理多行响应（250-xxx 续行）。 */
class SmtpSession {
  constructor(socket) {
    this.socket = socket;
    this.buffer = '';
    this.pending = [];
    this.closed = false;
    socket.setEncoding('utf8');
    socket.on('data', (chunk) => this.#onData(chunk));
    socket.once('error', (error) => this.#fail(new Error(`SMTP 连接错误: ${error.message}`)));
    socket.once('close', () => {
      this.closed = true;
      this.#fail(new Error('SMTP 连接被服务器关闭'));
    });
    socket.once('timeout', () => this.#fail(new Error('SMTP 响应超时')));
  }

  #fail(error) {
    const waiters = this.pending;
    this.pending = [];
    for (const waiter of waiters) waiter.reject(error);
  }

  #onData(chunk) {
    this.buffer += chunk;
    // 一条完整回复以「行首为三位数字码且第四字符不是 '-'」的行结束。
    for (;;) {
      const lineEnd = this.buffer.indexOf('\r\n');
      if (lineEnd < 0) return;
      const line = this.buffer.slice(0, lineEnd);
      this.buffer = this.buffer.slice(lineEnd + 2);
      const waiter = this.pending[0];
      if (!waiter) return; // 多余数据（QUIT 后服务器关闭等）直接丢弃
      waiter.lines.push(line);
      const isFinal = line.length < 4 || line[3] !== '-';
      if (isFinal) {
        this.pending.shift();
        waiter.resolve({ code: Number(line.slice(0, 3)), lines: waiter.lines });
      }
    }
  }

  readReply() {
    if (this.closed) return Promise.reject(new Error('SMTP 连接已关闭'));
    return new Promise((resolve, reject) => {
      this.pending.push({ lines: [], resolve, reject });
    });
  }

  async command(line, expectedCode) {
    if (this.closed) throw new Error('SMTP 连接已关闭');
    await new Promise((resolve, reject) => {
      this.socket.write(`${line}\r\n`, (error) => (error ? reject(error) : resolve()));
    });
    const reply = await this.readReply();
    if (reply.code !== expectedCode) {
      throw new Error(`SMTP 命令被拒绝(${reply.code}): ${reply.lines.join(' / ').slice(0, 200)}`);
    }
    return reply;
  }

  async ehlo() {
    const reply = await this.command(`EHLO ${EHLO_DOMAIN}`, COMMAND_CODES.ehlo);
    return reply.lines
      .slice(1)
      .map((line) => line.slice(4).trim().toUpperCase());
  }

  async upgradeTls(config) {
    // 升级后重建会话对象（旧 socket 事件绑定作废；tls.connect 复用底层 TCP socket）。
    const plain = this.socket;
    plain.removeAllListeners('data');
    plain.removeAllListeners('error');
    plain.removeAllListeners('close');
    plain.removeAllListeners('timeout');
    plain.setEncoding('binary');
    const secureSocket = tls.connect({
      socket: plain,
      rejectUnauthorized: false,
      servername: config.host,
    });
    secureSocket.setTimeout(CONNECT_TIMEOUT_MS);
    this.socket = secureSocket;
    this.buffer = '';
    this.pending = [];
    this.closed = false;
    secureSocket.setEncoding('utf8');
    secureSocket.on('data', (chunk) => this.#onData(chunk));
    secureSocket.once('error', (error) => this.#fail(new Error(`SMTP TLS 连接错误: ${error.message}`)));
    secureSocket.once('close', () => {
      this.closed = true;
      this.#fail(new Error('SMTP TLS 连接被服务器关闭'));
    });
    secureSocket.once('timeout', () => this.#fail(new Error('SMTP TLS 响应超时')));
    await new Promise((resolve, reject) => {
      secureSocket.once('secureConnect', resolve);
      secureSocket.once('error', reject);
    });
    await this.ehlo();
  }

  destroy() {
    this.closed = true;
    this.socket.destroy();
    this.#fail(new Error('SMTP 会话已销毁'));
  }
}

/** 执行一次完整发送；抛出的错误均为带上下文的 message。 */
async function deliver(config, to, subject, text) {
  const session = new SmtpSession(await connect(config));
  try {
    const greeting = await session.readReply();
    if (greeting.code !== COMMAND_CODES.greeting) {
      throw new Error(`SMTP 服务器欢迎语异常(${greeting.code})`);
    }
    const capabilities = await session.ehlo();
    if (!config.secure) {
      if (capabilities.includes('STARTTLS')) {
        await session.command('STARTTLS', COMMAND_CODES.starttls);
        await session.upgradeTls(config);
      } else if (!config.allow_plain) {
        throw new Error('SMTP 服务器不支持 STARTTLS（如需明文发送请设置 smtp.allow_plain=true）');
      }
    }
    if (config.user) {
      await session.command('AUTH LOGIN', COMMAND_CODES.auth_user);
      await session.command(Buffer.from(config.user, 'utf8').toString('base64'), COMMAND_CODES.auth_user);
      await session.command(Buffer.from(config.pass, 'utf8').toString('base64'), COMMAND_CODES.auth_pass);
    }
    await session.command(`MAIL FROM:<${config.from}>`, COMMAND_CODES.mail_from);
    await session.command(`RCPT TO:<${to}>`, COMMAND_CODES.rcpt_to);
    await session.command('DATA', COMMAND_CODES.data);
    // DATA 结束符：单独一行 '.'（正文 base64 编码不含行首点，无需 dot-stuffing）。
    await session.command(`${buildMessage(config.from, to, subject, text)}\r\n.`, COMMAND_CODES.dot);
    // QUIT 失败不影响发送结果（消息已提交）。
    try {
      await session.command('QUIT', COMMAND_CODES.quit);
    } catch {
      // 忽略
    }
  } finally {
    session.destroy();
  }
}

/**
 * 创建串行发送器：`send(to, subject, text)` 返回 Promise。
 * 串行化避免高通知量时的并发连接；单次失败不影响队列后续任务。
 */
function createMailer(config) {
  const normalized = normalizeConfig(config);
  let queue = Promise.resolve();
  return {
    from: normalized.from,
    send(to, subject, text) {
      const target = String(to || '').trim().toLowerCase();
      if (!/^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/.test(target)) {
        return Promise.reject(new Error(`收件人邮箱非法: ${JSON.stringify(String(to || ''))}`));
      }
      const run = queue.then(() => deliver(normalized, target, String(subject || ''), String(text || '')));
      queue = run.then(
        () => undefined,
        () => undefined,
      );
      return run;
    },
  };
}

module.exports = { createMailer };
