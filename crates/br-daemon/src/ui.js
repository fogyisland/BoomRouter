/* BOOMRouter 控制台脚本：无外部依赖，按可见性调度轮询，增量渲染日志与图表。 */
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const MAX_LOGS = 1200;
  const SAMPLE_WINDOW = 60;
  const VIEW_META = {
    overview: ['总览', '运行状态与实时流量'],
    nodes: ['节点', '选择、测速与订阅'],
    rules: ['规则', '分流规则与节点选择（内置 AI 规则 / 用户规则）'],
    connections: ['活跃连接', '实时 TCP 连接与流量'],
    logs: ['日志', '内存环形缓冲实时日志'],
    settings: ['设置', '系统集成与配置维护'],
    help: ['使用帮助', '连接架构图解、导入方式与全协议示例'],
    about: ['关于', '项目介绍与支持作者'],
  };
  // Android 壳层注入的原生桥（桌面浏览器里不存在）。
  const ANDROID_BRIDGE = (typeof BoomingAndroid !== 'undefined') ? BoomingAndroid : null;
  const state = {
    view: 'overview',
    token: '',
    platform: '',
    status: null,
    stats: null,
    nodesMeta: null,
    nodesKey: '',
    subscriptionsKey: '',
    sortBySpeed: false,
    connectionsKey: '',
    connections: [],
    logs: [],
    logSeq: 0,
    logFilterKey: '',
    traffic: [],
    seeded: false,
    lastSampleAt: 0,
    chartPending: false,
    infoKey: '',
    sysproxy: null,
    listen: null,
    bypass: [],
    processRules: [],
    /// 规则页数据：`GET /rules` 的结果（用户规则 + 内置 AI 规则 + 开关）。
    rulesData: null,
    /// 正在编辑的规则：`{kind: 'user'|'ai', index}`；null 表示没有在编辑。
    ruleEditing: null,
    profiles: [],
    currentProfile: '',
    regionProbe: null,
    regionKey: '',
    regionMeta: null,
    pool: null,
    poolFormTouched: false,
    startedAt: 0,
  };

  // ---------- 基础工具 ----------
  function fmtBytes(n) {
    if (n === undefined || n === null || Number.isNaN(Number(n))) return '-';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let value = Number(n), idx = 0;
    while (value >= 1024 && idx < units.length - 1) { value /= 1024; idx++; }
    return value.toFixed(idx === 0 ? 0 : 1) + ' ' + units[idx];
  }
  function fmtRate(n) { return fmtBytes(n) + '/s'; }
  function fmtDuration(ms) {
    if (ms < 1000) return Math.max(0, Math.round(ms)) + ' ms';
    const s = ms / 1000;
    if (s < 60) return s.toFixed(1) + ' s';
    const m = Math.floor(s / 60), rest = Math.floor(s % 60);
    if (m < 60) return m + ' 分 ' + rest + ' 秒';
    const h = Math.floor(m / 60);
    return h + ' 小时 ' + (m % 60) + ' 分';
  }
  function fmtUptime(sec) {
    const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
    if (d) return d + ' 天 ' + h + ' 小时';
    if (h) return h + ' 小时 ' + m + ' 分';
    return m + ' 分 ' + Math.floor(sec % 60) + ' 秒';
  }
  function niceMax(value) {
    if (value <= 1) return 1;
    const exp = Math.pow(10, Math.floor(Math.log10(value)));
    const base = value / exp;
    const step = base <= 1 ? 1 : base <= 2 ? 2 : base <= 5 ? 5 : 10;
    return step * exp;
  }
  function hexToRgba(color, alpha) {
    const match = /^#([0-9a-f]{6})$/i.exec(String(color).trim());
    if (!match) return 'rgba(76, 141, 255, ' + alpha + ')';
    const num = parseInt(match[1], 16);
    return 'rgba(' + ((num >> 16) & 255) + ',' + ((num >> 8) & 255) + ',' + (num & 255) + ',' + alpha + ')';
  }

  let toastTimer = 0;
  function toast(message, isError) {
    const el = $('toast');
    el.textContent = message;
    el.className = 'show' + (isError ? ' error' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.className = ''; }, 2800);
  }

  // ---------- 接口访问 ----------
  function showTokenBar() {
    const bar = $('token-bar');
    if (!bar.classList.contains('show')) {
      bar.classList.add('show');
      $('token-input').focus();
    }
  }

  async function api(path, options) {
    const opts = options || {};
    const headers = Object.assign({}, opts.headers || {});
    if (state.token) headers.Authorization = 'Bearer ' + state.token;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeout || 10000);
    let resp;
    try {
      resp = await fetch(path, {
        method: opts.method || 'GET',
        headers,
        body: opts.body,
        signal: controller.signal,
        cache: 'no-store',
      });
    } catch (error) {
      if (error && error.name === 'AbortError') throw new Error('请求超时：' + path);
      throw new Error('网络错误：' + (error && error.message ? error.message : error));
    } finally {
      clearTimeout(timer);
    }
    if (resp.status === 401) {
      showTokenBar();
      throw new Error('需要访问令牌');
    }
    const text = await resp.text();
    let data;
    try { data = text ? JSON.parse(text) : {}; } catch (error) { data = { raw: text }; }
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    return data;
  }

  // ---------- 轮询调度 ----------
  const tasks = [
    { name: 'status', interval: 3000, run: loadStatus },
    { name: 'stats', interval: 1000, run: loadStats },
    { name: 'nodes', interval: 5000, run: loadNodes, views: ['nodes', 'rules'] },
    { name: 'rules', interval: 8000, run: loadRules, views: ['rules'] },
    { name: 'connections', interval: 1500, run: loadConnections, views: ['connections'] },
    { name: 'logs', interval: 1000, run: loadLogs, views: ['logs', 'overview'] },
    { name: 'region-probe', interval: 8000, run: loadRegionProbe, views: ['nodes', 'overview'] },
    { name: 'integration', interval: 6000, run: loadIntegration, views: ['settings'] },
    { name: 'settings', interval: 6000, run: loadSettings, views: ['settings'] },
    { name: 'pool', interval: 5000, run: loadPool, views: ['settings'] },
  ];
  for (const task of tasks) { task.last = 0; task.busy = false; task.failed = false; }

  function tick(force) {
    if (document.hidden) return;
    const now = performance.now();
    for (const task of tasks) {
      if (task.views && !task.views.includes(state.view)) continue;
      if (task.busy) continue;
      if (!force && now - task.last < task.interval) continue;
      task.last = now;
      task.busy = true;
      Promise.resolve()
        .then(task.run)
        .then(() => { task.failed = false; })
        .catch((error) => {
          if (task.name === 'status' && !task.failed) {
            $('health-dot').className = 'dot bad';
            $('side-status').textContent = error.message;
          } else if (task.name === 'nodes' && !state.nodesMeta) {
            const tbody = $('nodes-body');
            if (tbody) tbody.textContent = '';
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 8;
            td.className = 'empty';
            td.textContent = '加载节点失败：' + error.message;
            tr.appendChild(td);
            if (tbody) tbody.appendChild(tr);
          } else if (task.name === 'connections' && !state.connections.length) {
            const tbody = $('conns-body');
            if (tbody) tbody.textContent = '';
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 8;
            td.className = 'empty';
            td.textContent = '加载连接失败：' + error.message;
            tr.appendChild(td);
            if (tbody) tbody.appendChild(tr);
          }
          task.failed = true;
        })
        .finally(() => { task.busy = false; });
    }
  }

  // ---------- 状态与统计 ----------
  const MODE_LABELS = { direct: '直连', rules: '规则分流', global: '全局代理', geo: '非国内' };

  async function loadStatus() {
    const data = await api('/status');
    state.status = data;
    state.startedAt = Date.now() - Number(data.uptime_secs || 0) * 1000;
    const versionText = 'v' + data.version;
    $('version').textContent = versionText;
    const aboutVersion = $('about-version');
    if (aboutVersion) aboutVersion.textContent = versionText;
    $('health-dot').className = 'dot ok';
    $('side-status').textContent = '运行中';
    $('pill-strategy').textContent = data.strategy === 'auto' ? '自动选路' : '手动选路';
    $('pill-strategy').className = 'pill accent';
    $('pill-listen').textContent = '监听 ' + data.listen;
    $('card-node').textContent = data.effective || '(未选择)';
    $('card-strategy').textContent = (MODE_LABELS[data.mode] || '规则分流') + ' · '
      + (data.strategy === 'auto' ? '自动选路' : '手动选路')
      + ' · 配置：' + (data.selected || '无');
    $('card-counts').textContent = data.nodes + ' / ' + data.rules;
    $('card-gen').textContent = '配置代次 ' + data.generation;
    $('config-info').textContent = '配置：' + data.config + ' · 测速目标 ' + data.probe_target + ' · 订阅间隔 ' + data.sub_interval + 's';
    const dbSize = $('db-size-state');
    if (dbSize) dbSize.textContent = '当前占用 ' + fmtBytes(data.db_bytes);
    renderSettingsInfo(data);
    applyPlatform();
    updateUptime();
  }

  function renderSettingsInfo(data) {
    const rows = [
      ['版本', data.version],
      ['配置文件', data.config],
      ['监听地址', data.listen],
      ['控制接口', data.api],
      ['选择策略', data.strategy],
      ['选中节点', data.selected || '(无)'],
      ['生效节点', data.effective || '(无)'],
      ['节点 / 规则', data.nodes + ' / ' + data.rules],
      ['默认动作', data.default],
      ['配置代次', data.generation],
      ['运行时长', fmtUptime(data.uptime_secs)],
      ['历史数据库', data.db || '(已禁用)'],
      ['数据库体积', fmtBytes(data.db_bytes)],
      ['保留天数', data.history_days],
      ['日志保留时长', (data.log_retention_minutes || 0) + ' 分钟'],
      ['数据库上限', data.max_db_mb ? data.max_db_mb + ' MB' : '不限制'],
      ['测速目标', data.probe_target],
      ['测速间隔 / 超时', data.probe_interval + 's / ' + data.probe_timeout + 's'],
      ['订阅间隔', data.sub_interval + 's'],
      ['订阅地址', data.subscription || '(未配置)'],
      ['接口令牌', data.api_token ? '已启用' : '未启用'],
    ];
    const key = JSON.stringify(rows);
    if (key === state.infoKey) return;
    state.infoKey = key;
    const dl = $('settings-info');
    const frag = document.createDocumentFragment();
    for (const [label, value] of rows) {
      const row = document.createElement('div');
      const dt = document.createElement('dt'); dt.textContent = label;
      const dd = document.createElement('dd'); dd.textContent = String(value == null ? '-' : value);
      row.append(dt, dd);
      frag.appendChild(row);
    }
    dl.replaceChildren(frag);
  }

  function updateUptime() {
    if (!state.startedAt) return;
    $('side-uptime').textContent = '已运行 ' + fmtUptime(Math.floor((Date.now() - state.startedAt) / 1000));
  }

  // ---------- 平台适配（手机 / 平板 / 桌面共用同一套面板）----------

  /** 按运行平台隐藏不适用的设置项（Windows 专属的系统代理、自启、快捷方式等）。 */
  function applyPlatform() {
    const platform = (state.status && state.status.platform) || '';
    state.platform = platform;
    const isWindows = platform === 'windows';
    for (const element of document.querySelectorAll('[data-win-only]')) {
      element.hidden = !isWindows;
    }
    // Android 的 TUN 由系统 VPN 接口接管，不显示 TUN 开关。
    for (const element of document.querySelectorAll('[data-not-android]')) {
      element.hidden = platform === 'android';
    }
    // 分应用代理是 Android 的 VpnService 能力（白名单 / 排除名单）。
    for (const element of document.querySelectorAll('[data-android-only]')) {
      element.hidden = platform !== 'android';
    }
    const vpnPanel = $('panel-vpn');
    if (vpnPanel) vpnPanel.hidden = !ANDROID_BRIDGE;
    const vpnButton = $('btn-vpn');
    if (vpnButton) vpnButton.hidden = !ANDROID_BRIDGE;
    if (ANDROID_BRIDGE) refreshVpnState();
  }

  /** 分应用代理：读取已安装应用并渲染列表。 */
  function renderAppRules() {
    const list = $('app-list');
    if (!list || !ANDROID_BRIDGE) return;
    let entries = [];
    try {
      entries = JSON.parse(ANDROID_BRIDGE.listApps() || '[]');
    } catch (failure) {
      entries = [];
    }
    const filter = (($('app-filter') || {}).value || '').trim().toLowerCase();
    const matched = entries.filter((entry) => {
      if (!filter) return true;
      return (
        String(entry.label || '').toLowerCase().includes(filter) ||
        String(entry.package || '').toLowerCase().includes(filter)
      );
    });
    const directCount = entries.filter((entry) => entry.mode === 'direct').length;
    const proxyCount = entries.filter((entry) => entry.mode === 'proxy').length;
    const summary = $('app-summary');
    if (summary) {
      summary.textContent =
        '共 ' + entries.length + ' 个应用 · 直连 ' + directCount + ' · 强制走代理 ' + proxyCount;
    }
    list.innerHTML = '';
    const limit = 60;
    for (const entry of matched.slice(0, limit)) {
      const row = document.createElement('div');
      row.className = 'app-row';
      const name = document.createElement('div');
      name.className = 'app-name';
      name.textContent = entry.label || entry.package;
      name.title = entry.package;
      row.appendChild(name);
      const seg = document.createElement('div');
      seg.className = 'seg';
      for (const option of [
        { value: 'default', label: '默认' },
        { value: 'direct', label: '直连' },
        { value: 'proxy', label: '代理' },
      ]) {
        const button = document.createElement('button');
        button.type = 'button';
        button.textContent = option.label;
        if (entry.mode === option.value) button.classList.add('active');
        button.addEventListener('click', () => {
          try {
            ANDROID_BRIDGE.setAppMode(entry.package, option.value);
            toast((entry.label || entry.package) + ' → ' + option.label);
          } catch (failure) {
            toast('保存失败：' + failure, true);
          }
          renderAppRules();
        });
        seg.appendChild(button);
      }
      row.appendChild(seg);
      list.appendChild(row);
    }
    if (matched.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'app-empty';
      empty.textContent = entries.length === 0 ? '没有可设置的应用。' : '没有匹配的应用。';
      list.appendChild(empty);
    } else if (matched.length > limit) {
      const more = document.createElement('div');
      more.className = 'app-empty';
      more.textContent = '仅显示前 ' + limit + ' 个（共 ' + matched.length + ' 个），用筛选框缩小范围。';
      list.appendChild(more);
    }
  }

  /** 读取 Android 壳层的 VPN 状态并刷新界面文案。 */
  function refreshVpnState() {
    if (!ANDROID_BRIDGE) return;
    let running = false;
    let error = '';
    try {
      running = !!ANDROID_BRIDGE.isRunning();
      error = ANDROID_BRIDGE.lastError() || '';
    } catch (failure) {
      return;
    }
    const toggle = $('btn-vpn-toggle');
    if (toggle) {
      toggle.textContent = running ? '断开' : '连接';
      toggle.classList.toggle('primary', !running);
      toggle.classList.toggle('danger', running);
    }
    const topButton = $('btn-vpn');
    if (topButton) {
      topButton.textContent = running ? '代理已连接' : '连接代理';
      topButton.classList.toggle('on', running);
    }
    const stateText = $('vpn-state');
    if (stateText) {
      const api = (state.status && state.status.api) || '127.0.0.1:9090';
      stateText.textContent = running
        ? '运行中 · 本地代理 127.0.0.1:10808 · 面板 ' + api
        : (error ? '未连接 · 上次失败：' + error : '未连接 · 点击「连接」启动代理隧道');
    }
  }

  // ---------- 基础配置（结构化表单，替代手写配置文件）----------

  function setInputValue(id, value) {
    const input = $(id);
    if (!input || document.activeElement === input) return;
    input.value = value == null ? '' : String(value);
  }

  /** 用 /config 的快照回填基础配置表单。 */
  function renderBasicConfig(config) {
    if (!config) return;
    setInputValue('cfg-listen', config.listen);
    setInputValue('cfg-api', config.api);
    setInputValue('cfg-dns', (config.dns_servers || []).join(','));
    setInputValue('cfg-dns-domestic', (config.dns_domestic || []).join(','));
    setInputValue('cfg-log-retention', config.log_retention_minutes);
    setInputValue('cfg-max-db-mb', config.max_db_mb);
    for (const button of document.querySelectorAll('#cfg-strategy button')) {
      button.classList.toggle('active', button.dataset.value === config.strategy);
    }
    for (const button of document.querySelectorAll('#cfg-tun button')) {
      button.classList.toggle('active', (button.dataset.value === 'on') === !!config.tun);
    }
    for (const button of document.querySelectorAll('#cfg-mode button')) {
      button.classList.toggle('active', button.dataset.value === (config.mode || 'rules'));
    }
    for (const button of document.querySelectorAll('#cfg-dns-proxy button')) {
      button.classList.toggle('active', button.dataset.value === (config.dns_proxy || 'auto'));
    }
    for (const button of document.querySelectorAll('#cfg-egress-family button')) {
      button.classList.toggle('active', button.dataset.value === (config.egress_family || 'auto'));
    }
  }

  /** 保存基础配置：监听地址热生效，其余字段写盘（必要时提示重启）。 */
  async function saveBasicConfig() {
    const listen = (($('cfg-listen') || {}).value || '').trim();
    const apiAddress = (($('cfg-api') || {}).value || '').trim();
    const dns = (($('cfg-dns') || {}).value || '').trim();
    const dnsDomestic = (($('cfg-dns-domestic') || {}).value || '').trim();
    let restart = false;
    if (listen) {
      await api('/listen/set?address=' + encodeURIComponent(listen), { method: 'POST' });
    }
    const fields = [];
    if (apiAddress) fields.push(['api', apiAddress]);
    // 空值也发：清空后回退内置默认。
    fields.push(['dns', dns]);
    fields.push(['dns_domestic', dnsDomestic]);
    const strategyButton = document.querySelector('#cfg-strategy button.active');
    if (strategyButton) fields.push(['strategy', strategyButton.dataset.value]);
    const tunButton = document.querySelector('#cfg-tun button.active');
    if (tunButton) fields.push(['tun', tunButton.dataset.value]);
    for (const [key, value] of fields) {
      const result = await api(
        '/config/set?key=' + encodeURIComponent(key) + '&value=' + encodeURIComponent(value),
        { method: 'POST' },
      );
      if (result && result.restart_required) restart = true;
    }
    toast(restart ? '已保存（部分字段需重启守护进程生效）' : '已保存');
    await Promise.all([loadStatus(), loadSettings()]);
  }

  /** 保存存储设置：日志保留时长（分钟）与数据库体积上限（MB）。 */
  async function saveStorageSettings() {
    const minutes = (($('cfg-log-retention') || {}).value || '').trim();
    const maxMb = (($('cfg-max-db-mb') || {}).value || '').trim();
    if (minutes === '' || maxMb === '') {
      toast('请填写日志保留时长与数据库上限（不限制就填 0）', true);
      return;
    }
    const fields = [
      ['log_retention_minutes', minutes],
      ['max_db_mb', maxMb],
    ];
    for (const [key, value] of fields) {
      // 失败会抛异常，由 runAction 统一提示。
      await api(
        '/config/set?key=' + encodeURIComponent(key) + '&value=' + encodeURIComponent(value),
        { method: 'POST' },
      );
    }
    toast('已保存存储设置');
    await Promise.all([loadStatus(), loadSettings()]);
  }

  // ---------- 原始配置编辑器 ----------

  async function loadRawConfig() {
    const data = await api('/config/raw');
    const box = $('raw-text');
    if (box && document.activeElement !== box) box.value = data.text || '';
    const path = $('raw-path');
    if (path) path.textContent = data.path || '';
  }

  async function loadStats() {
    const data = await api('/stats');
    state.stats = data;
    $('card-up-rate').textContent = fmtRate(data.up_rate);
    $('card-down-rate').textContent = fmtRate(data.down_rate);
    $('card-up-total').textContent = '累计 ' + fmtBytes(data.up);
    $('card-down-total').textContent = '累计 ' + fmtBytes(data.down);
    $('card-conns').textContent = String(data.conns_active);
    $('card-conns-total').textContent = '累计 ' + data.conns_total + ' 个连接';
    $('legend-up').textContent = fmtRate(data.up_rate);
    $('legend-down').textContent = fmtRate(data.down_rate);
    pushSample(data.up_rate, data.down_rate);
  }

  // ---------- 流量图 ----------
  function pushSample(up, down) {
    const now = Date.now();
    if (now - state.lastSampleAt < 900) return;
    state.lastSampleAt = now;
    state.traffic.push({ up: Number(up) || 0, down: Number(down) || 0 });
    while (state.traffic.length > SAMPLE_WINDOW) state.traffic.shift();
    scheduleChart();
  }

  async function seedTraffic() {
    if (state.seeded) return;
    state.seeded = true;
    try {
      const now = Math.floor(Date.now() / 1000);
      const data = await api('/history/traffic?since_secs=' + (now - (SAMPLE_WINDOW - 1)) + '&until_secs=' + now + '&limit=' + SAMPLE_WINDOW);
      const samples = data.samples || [];
      if (!samples.length || state.traffic.length > 4) return;
      // 采样表只保留最近一轮，库里最多只有最新一秒那一条。
      // 只放真实存在的采样点，缺失的秒不再补 0（否则图上会出现一大段假的 0）；
      // 点数少于窗口时按右对齐绘制，随后由实时样本逐秒补齐。
      state.traffic = samples
        .map((row) => ({
          up: Number(row.up) || 0,
          down: Number(row.down) || 0,
          ts: Number(row.ts) || 0,
        }))
        .sort((a, b) => a.ts - b.ts)
        .map((row) => ({ up: row.up, down: row.down }));
      scheduleChart();
    } catch (error) {
      // 历史库可能被禁用，实时样本继续工作即可。
      console.debug('seed traffic skipped:', error.message);
    }
  }

  function scheduleChart() {
    if (state.chartPending) return;
    state.chartPending = true;
    requestAnimationFrame(() => {
      state.chartPending = false;
      drawTraffic();
    });
  }

  function drawTraffic() {
    const canvas = $('traffic-canvas');
    if (!canvas || canvas.clientWidth === 0 || canvas.clientHeight === 0) return;
    const dpr = window.devicePixelRatio || 1;
    const width = canvas.clientWidth, height = canvas.clientHeight;
    const pixelW = Math.round(width * dpr), pixelH = Math.round(height * dpr);
    if (canvas.width !== pixelW || canvas.height !== pixelH) {
      canvas.width = pixelW;
      canvas.height = pixelH;
    }
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const css = getComputedStyle(document.documentElement);
    const colUp = css.getPropertyValue('--up').trim() || '#4c8dff';
    const colDown = css.getPropertyValue('--down').trim() || '#3fb950';
    const colGrid = css.getPropertyValue('--border').trim() || '#1f2937';
    const colText = css.getPropertyValue('--muted').trim() || '#8b98a9';
    ctx.clearRect(0, 0, width, height);
    const pad = { l: 58, r: 10, t: 10, b: 20 };
    const chartW = Math.max(1, width - pad.l - pad.r), chartH = Math.max(1, height - pad.t - pad.b);
    const data = state.traffic;
    let peak = 1;
    for (const sample of data) peak = Math.max(peak, sample.up, sample.down);
    const max = niceMax(peak);
    ctx.font = '11px ' + (getComputedStyle(document.body).fontFamily || 'sans-serif');
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (chartH * i) / 4;
      ctx.strokeStyle = colGrid;
      ctx.beginPath();
      ctx.moveTo(pad.l, Math.round(y) + 0.5);
      ctx.lineTo(width - pad.r, Math.round(y) + 0.5);
      ctx.stroke();
      ctx.fillStyle = colText;
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';
      ctx.fillText(fmtRate(Math.round((max * (4 - i)) / 4)), pad.l - 6, y);
    }
    const offset = SAMPLE_WINDOW - data.length;
    const xAt = (index) => pad.l + (chartW * index) / (SAMPLE_WINDOW - 1);
    const yAt = (value) => pad.t + chartH - (chartH * Math.min(value, max)) / max;
    if (data.length) {
      for (const series of [{ key: 'up', color: colUp }, { key: 'down', color: colDown }]) {
        const firstX = xAt(offset), lastX = xAt(offset + data.length - 1);
        ctx.beginPath();
        data.forEach((sample, index) => {
          const x = xAt(offset + index), y = yAt(sample[series.key]);
          if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        });
        ctx.save();
        const gradient = ctx.createLinearGradient(0, pad.t, 0, pad.t + chartH);
        gradient.addColorStop(0, hexToRgba(series.color, 0.26));
        gradient.addColorStop(1, hexToRgba(series.color, 0));
        ctx.lineTo(lastX, pad.t + chartH);
        ctx.lineTo(firstX, pad.t + chartH);
        ctx.closePath();
        ctx.fillStyle = gradient;
        ctx.fill();
        ctx.restore();
        ctx.beginPath();
        data.forEach((sample, index) => {
          const x = xAt(offset + index), y = yAt(sample[series.key]);
          if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        });
        ctx.strokeStyle = series.color;
        ctx.lineWidth = 1.6;
        ctx.lineJoin = 'round';
        ctx.stroke();
      }
    }
    ctx.fillStyle = colText;
    ctx.textBaseline = 'top';
    ctx.textAlign = 'left';
    ctx.fillText('-60s', pad.l, pad.t + chartH + 5);
    ctx.textAlign = 'right';
    ctx.fillText('现在', width - pad.r, pad.t + chartH + 5);
  }

  // ---------- 规则页 ----------
  /// 读取规则列表（`GET /rules`：用户规则 + 内置 AI 规则 + 开关）。
  async function loadRules() {
    const data = await api('/rules');
    state.rulesData = data;
    renderRules();
    renderRuleNodeOptions();
  }

  /// 刷新规则页的节点下拉选项（选用节点列表里的全部节点名，支持按输入筛选）。
  function renderRuleNodeOptions() {
    const select = $('rule-node-select');
    if (!select) return;
    const filter = (($('rule-node-filter') || {}).value || '').trim().toLowerCase();
    const nodes = (state.nodesMeta && state.nodesMeta.nodes) || [];
    const visible = filter
      ? nodes.filter((node) => node.name.toLowerCase().includes(filter))
      : nodes;
    const key = visible.map((node) => node.name).join('\n');
    if (select.dataset.optionsKey === key) return;
    select.dataset.optionsKey = key;
    const keep = select.value;
    while (select.options.length > 2) select.remove(2);
    for (const node of visible) {
      const option = document.createElement('option');
      option.value = 'node:' + node.name;
      option.textContent = '固定：' + node.name;
      select.appendChild(option);
    }
    select.value = keep;
    if (select.value !== keep) select.value = '';
  }

  /// 把一条规则文本解析成原始四段（matcher / action / family / node）。
  function parseRuleParts(text) {
    const parts = String(text || '').trim().split(/\s+/);
    const matcher = parts[0] || '';
    const action = parts[1] || 'proxy';
    let family = 'auto';
    let node = '';
    for (let i = 2; i < parts.length; i += 1) {
      if (parts[i].startsWith('node:')) {
        node = parts.slice(i).join(' ');
        break;
      }
      if (['auto', 'ipv4', 'ipv6'].includes(parts[i])) family = parts[i];
    }
    return { matcher, action, family, node };
  }

  /// 把一条规则文本拆成「匹配 / 动作 / 出口 / 节点」四段用于展示。
  function splitRuleText(text) {
    const parts = parseRuleParts(text);
    const family = parts.family === 'auto' ? '自动' : parts.family.toUpperCase();
    let node = '当前节点';
    if (parts.node === 'node:auto') node = '自动（可用最快）';
    else if (parts.node.startsWith('node:')) node = parts.node.slice(5);
    return { matcher: parts.matcher, action: parts.action, family, node };
  }

  /// 按规则四段拼出规则文本。
  function composeRuleText(matcher, action, family, node) {
    let text = String(matcher || '').trim() + ' ' + (action || 'proxy');
    if (family && family !== 'auto') text += ' ' + family;
    if (node) text += ' ' + node;
    return text;
  }

  /// 构造编辑行的节点下拉（选项与「添加规则」表单一致，带输入筛选）。
  function buildRuleNodeSelect(selected) {
    const wrap = document.createElement('div');
    wrap.className = 'rule-node-picker';
    const filter = document.createElement('input');
    filter.type = 'text';
    filter.placeholder = '筛选节点…';
    filter.autocomplete = 'off';
    const select = document.createElement('select');
    select.setAttribute('aria-label', '节点选择器');
    for (const [value, label] of [
      ['', '跟随全局当前节点'],
      ['node:auto', '自动挑可用最快节点'],
    ]) {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = label;
      select.appendChild(option);
    }
    const allNodes = (state.nodesMeta && state.nodesMeta.nodes) || [];
    const renderOptions = () => {
      const needle = (filter.value || '').trim().toLowerCase();
      const keep = select.value;
      while (select.options.length > 2) select.remove(2);
      for (const node of allNodes) {
        if (needle && !node.name.toLowerCase().includes(needle)) continue;
        const option = document.createElement('option');
        option.value = 'node:' + node.name;
        option.textContent = '固定：' + node.name;
        select.appendChild(option);
      }
      select.value = keep;
      if (select.value !== keep) select.value = '';
    };
    filter.addEventListener('input', renderOptions);
    wrap.appendChild(filter);
    wrap.appendChild(select);
    // 保存时读回下拉的当前值（与原来的 select 用法兼容）。
    Object.defineProperty(wrap, 'value', {
      get: () => select.value,
      set: (value) => {
        if (select.value !== value) select.value = value;
      },
    });
    renderOptions();
    select.value = selected || '';
    if (select.value !== (selected || '')) select.value = '';
    return wrap;
  }

  /// 构造「修改」行：匹配 / 动作 / 出口 / 节点 四个可编辑控件 + 保存 / 取消。
  function buildRuleEditRow(text, kind, index) {
    const parts = parseRuleParts(text);
    const tr = document.createElement('tr');
    tr.className = 'rule-edit';
    const matcherInput = document.createElement('input');
    matcherInput.type = 'text';
    matcherInput.value = parts.matcher;
    matcherInput.placeholder = '匹配条件';
    const actionSelect = document.createElement('select');
    for (const [value, label] of [['proxy', 'proxy'], ['direct', 'direct'], ['block', 'block']]) {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = label;
      actionSelect.appendChild(option);
    }
    actionSelect.value = parts.action;
    const familySelect = document.createElement('select');
    for (const [value, label] of [['auto', '自动'], ['ipv4', 'IPv4'], ['ipv6', 'IPv6']]) {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = label;
      familySelect.appendChild(option);
    }
    familySelect.value = parts.family;
    const nodeSelect = buildRuleNodeSelect(parts.node);

    tr.appendChild(cell(String(index + 1), '', '#'));
    for (const [control, label] of [
      [matcherInput, '匹配'],
      [actionSelect, '动作'],
      [familySelect, '出口'],
      [nodeSelect, '节点'],
    ]) {
      const td = document.createElement('td');
      td.dataset.label = label;
      td.appendChild(control);
      tr.appendChild(td);
    }
    const actions = document.createElement('td');
    const save = document.createElement('button');
    save.type = 'button';
    save.className = 'primary';
    save.textContent = '保存';
    save.dataset.action = 'rule-edit-save';
    save.dataset.kind = kind;
    save.dataset.index = String(index);
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.textContent = '取消';
    cancel.dataset.action = 'rule-edit-cancel';
    actions.appendChild(save);
    actions.appendChild(cancel);
    tr.appendChild(actions);
    // 保存时读回四个控件的当前值（挂在行上，供点击处理取用）。
    tr.ruleControls = { matcherInput, actionSelect, familySelect, nodeSelect };
    return tr;
  }

  /// 规则表的「修改 / 删除」按钮列。
  function buildRuleActionCell(kind, index) {
    const td = document.createElement('td');
    const edit = document.createElement('button');
    edit.type = 'button';
    edit.textContent = '修改';
    edit.dataset.action = 'rule-edit';
    edit.dataset.kind = kind;
    edit.dataset.index = String(index);
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'danger';
    remove.textContent = '删除';
    remove.dataset.action = kind === 'ai' ? 'ai-rule-remove' : 'rule-remove';
    remove.dataset.index = String(index);
    td.appendChild(edit);
    td.appendChild(remove);
    return td;
  }

  function renderRules() {
    const data = state.rulesData;
    if (!data) return;
    const toggle = $('ai-rules-toggle');
    if (toggle) toggle.checked = !!data.ai_rules;
    const rules = data.rules || [];
    const countEl = $('rules-count');
    if (countEl) countEl.textContent = '用户规则 ' + rules.length + ' 条 · 内置 AI 规则 ' +
      ((data.builtin_ai_rules || []).length) + ' 条（' + (data.ai_rules ? '已启用' : '默认关闭，未启用') + '）';
    const body = $('rules-body');
    if (body) {
      body.replaceChildren();
      if (!rules.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 6;
        td.className = 'empty';
        td.textContent = '暂无用户规则';
        tr.appendChild(td);
        body.appendChild(tr);
      }
      rules.forEach((text, index) => {
        const editing = state.ruleEditing && state.ruleEditing.kind === 'user'
          && state.ruleEditing.index === index;
        if (editing) {
          body.appendChild(buildRuleEditRow(text, 'user', index));
          return;
        }
        const row = splitRuleText(text);
        const tr = document.createElement('tr');
        for (const [value, label] of [
          [String(index + 1), '#'],
          [row.matcher, '匹配'],
          [row.action, '动作'],
          [row.family, '出口'],
          [row.node, '节点'],
        ]) {
          const td = cell(value, '', label);
          if (label === '匹配') td.title = text;
          tr.appendChild(td);
        }
        tr.appendChild(buildRuleActionCell('user', index));
        body.appendChild(tr);
      });
    }
    const builtinBody = $('builtin-rules-body');
    if (builtinBody) {
      builtinBody.replaceChildren();
      const builtin = data.builtin_ai_rules || [];
      if (!builtin.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 6;
        td.className = 'empty';
        td.textContent = '没有内置 AI 规则';
        tr.appendChild(td);
        builtinBody.appendChild(tr);
      }
      builtin.forEach((text, index) => {
        const editing = state.ruleEditing && state.ruleEditing.kind === 'ai'
          && state.ruleEditing.index === index;
        if (editing) {
          builtinBody.appendChild(buildRuleEditRow(text, 'ai', index));
          return;
        }
        const row = splitRuleText(text);
        const tr = document.createElement('tr');
        for (const [value, label] of [
          [String(index + 1), '#'],
          [row.matcher, '匹配'],
          [row.action, '动作'],
          [row.family, '出口'],
          [row.node, '节点'],
        ]) {
          tr.appendChild(cell(value, '', label, text));
        }
        tr.appendChild(buildRuleActionCell('ai', index));
        builtinBody.appendChild(tr);
      });
    }
  }

  async function addRule() {
    const matcher = (($('rule-matcher-input') || {}).value || '').trim();
    if (!matcher) { toast('请输入匹配条件（如 domain:claude.ai）'); return; }
    const action = ($('rule-action-select') || {}).value || 'proxy';
    const family = ($('rule-family-select') || {}).value || 'auto';
    const node = ($('rule-node-select') || {}).value || '';
    const text = composeRuleText(matcher, action, family, node);
    await api('/rules/add?text=' + encodeURIComponent(text), { method: 'POST' });
    $('rule-matcher-input').value = '';
    toast('规则已添加：' + text);
    await loadRules();
  }

  async function removeRule(index) {
    await api('/rules/remove?index=' + encodeURIComponent(String(index + 1)), { method: 'POST' });
    toast('规则已删除');
    await loadRules();
  }

  /// 进入某条规则的编辑态（用户规则 kind='user' / 内置 AI 规则 kind='ai'）。
  function beginRuleEdit(kind, index) {
    state.ruleEditing = { kind, index };
    renderRules();
  }

  function cancelRuleEdit() {
    state.ruleEditing = null;
    renderRules();
  }

  /// 保存编辑中的规则：按四个控件当前值拼出规则文本并调用对应接口。
  async function saveRuleEdit(button) {
    const kind = button.dataset.kind === 'ai' ? 'ai' : 'user';
    const index = Number(button.dataset.index);
    const row = button.closest('tr');
    const controls = row && row.ruleControls;
    if (!controls) return;
    const matcher = (controls.matcherInput.value || '').trim();
    if (!matcher) { toast('请输入匹配条件（如 domain:claude.ai）', true); return; }
    const text = composeRuleText(
      matcher,
      controls.actionSelect.value,
      controls.familySelect.value,
      controls.nodeSelect.value,
    );
    const prefix = kind === 'ai' ? '/rules/ai/update' : '/rules/update';
    await api(prefix + '?index=' + encodeURIComponent(String(index + 1)) +
      '&text=' + encodeURIComponent(text), { method: 'POST' });
    state.ruleEditing = null;
    toast('规则已修改：' + text);
    await loadRules();
  }

  /// 删除一条内置 AI 规则。
  async function removeAiRule(index) {
    await api('/rules/ai/remove?index=' + encodeURIComponent(String(index + 1)), { method: 'POST' });
    toast('内置 AI 规则已删除');
    await loadRules();
  }

  async function toggleAiRules(enabled) {
    await api('/config/set?key=ai_rules&value=' + (enabled ? 'on' : 'off'), { method: 'POST' });
    toast(enabled ? '已启用内置 AI 规则' : '已关闭内置 AI 规则');
    await loadRules();
  }

  // ---------- 节点 ----------
  // AI 服务地区评估结果（GET /probe/region）：逐节点模拟连接后得到的
  // 「出口地区 + Gemini/Antigravity/ChatGPT/Claude/Grok 可用性」，只展示不再重算。
  // 结果保留一小时（`updated_at` + `ttl_secs`），过期后后台任务会自动重新评估。
  async function loadRegionProbe() {
    const data = await api('/probe/region');
    const list = (data && data.nodes) || [];
    const map = {};
    for (const item of list) {
      if (item && item.node) map[item.node] = item;
    }
    const updatedAt = Number(data && data.updated_at) || 0;
    const ttl = Number(data && data.ttl_secs) || 0;
    const meta = { updatedAt, ttl };
    const key = JSON.stringify(map) + '|' + updatedAt;
    if (key === state.regionKey) return;
    state.regionKey = key;
    state.regionProbe = map;
    state.regionMeta = meta;
    renderGeminiCard();
    state.nodesKey = '';
    renderNodes();
  }

  /// 把评估时间显示成「x 分钟前」，用于卡片副标题。
  function formatRegionAge(updatedAt, ttl) {
    if (!updatedAt) return '尚未评估';
    const age = Math.max(0, Math.floor(Date.now() / 1000) - updatedAt);
    if (age < 60) return '刚刚评估';
    if (age < 3600) return Math.floor(age / 60) + ' 分钟前评估';
    const hours = Math.floor(age / 3600);
    if (ttl > 0 && age > ttl) return hours + ' 小时前评估（已过期，稍后自动重评）';
    return hours + ' 小时前评估';
  }

  // AI 服务评估汇总（总览卡片）：Gemini/AG 与 ChatGPT/Claude/Grok 一起展示可用节点数。
  // 同一节点的 IPv4 / IPv6 出口常在不同地区，卡片里把两族分开计数。
  function renderGeminiCard() {
    const el = $('card-gemini');
    const sub = $('card-gemini-sub');
    if (!el) return;
    const list = Object.values(state.regionProbe || {});
    if (!list.length) {
      el.textContent = '未评估';
      if (sub) sub.textContent = '逐节点模拟连接 · 含地区判定';
      return;
    }
    const total = list.length;
    const gemini = list.filter((info) => info.gemini).length;
    const antigravity = list.filter((info) => info.antigravity).length;
    const chatgpt = list.filter((info) => info.chatgpt).length;
    const claude = list.filter((info) => info.claude).length;
    const grok = list.filter((info) => info.grok).length;
    el.textContent = 'Gemini ' + gemini + '/' + total + ' · AG ' + antigravity + '/' + total;
    const v6List = list.filter((info) => info.v6);
    let line = '已评估 ' + total + ' 个节点 · ChatGPT ' + chatgpt + '/' + total +
      ' · Claude ' + claude + '/' + total + ' · Grok ' + grok + '/' + total;
    if (v6List.length) {
      const v6gemini = v6List.filter((info) => info.v6.gemini).length;
      const v6ag = v6List.filter((info) => info.v6.antigravity).length;
      const v6claude = v6List.filter((info) => info.v6.claude).length;
      line += ' ｜ IPv6 出口 ' + v6List.length + ' 个：Gemini ' + v6gemini + '/' + v6List.length +
        ' · AG ' + v6ag + '/' + v6List.length + ' · Claude ' + v6claude + '/' + v6List.length;
    } else {
      line += ' ｜ 无 IPv6 出口';
    }
    const diff = list.filter((info) => info.family_diff).length;
    if (diff) line += ' · 两族结论不同 ' + diff + ' 个节点';
    if (state.regionMeta) {
      line += ' · ' + formatRegionAge(state.regionMeta.updatedAt, state.regionMeta.ttl);
    }
    if (sub) sub.textContent = line;
  }

  // 节点行的 Gemini / Antigravity 地区评估单元格（含悬停说明）。
  // 单元格文本：G✓ A✓ 地区码（G=Gemini，A=Antigravity，✓ 可用 / ✗ 不可用）。
  // 同一节点的 IPv4 / IPv6 出口常在不同地区（结论也会不同），v6 存在且与 v4
  // 不一致时追加一段 `| v6 G✓ A✗ JP`，一眼能看出两族结论差异。
  function geminiCell(node) {
    const info = state.regionProbe && state.regionProbe[node.name];
    if (!info) {
      return { text: '-', title: '尚未评估：点击「AI 可用性评估」逐节点模拟连接判定' };
    }
    const mark = (ok) => (ok ? '✓' : '✗');
    const region = info.region || '??';
    const v4 = 'G' + mark(info.gemini) + ' A' + mark(info.antigravity) + ' ' + region;
    const v6 = info.v6;
    let text = v4;
    let title =
      'IPv4 出口 ' + region +
      ' · Gemini ' + (info.gemini ? '可用' : '不可用') +
      ' · Antigravity ' + (info.antigravity ? '可用' : '不可用');
    if (v6) {
      const v6region = v6.region || '??';
      const v6text = 'G' + mark(v6.gemini) + ' A' + mark(v6.antigravity) + ' ' + v6region;
      title += ' ｜ IPv6 出口 ' + v6region +
        ' · Gemini ' + (v6.gemini ? '可用' : '不可用') +
        ' · Antigravity ' + (v6.antigravity ? '可用' : '不可用');
      if (info.family_diff) text = v4 + ' | v6 ' + v6text;
    } else {
      title += ' ｜ 无 IPv6 出口';
    }
    if (info.detail) title += ' · ' + info.detail;
    return { text, title };
  }

  // ChatGPT / Claude / Grok 单元格：✓ 可用 / ✗ 不可用，悬停看判定依据。
  // 两族结论不同时写成 `v4/v6`（如 `✓/✗` = IPv4 可用、IPv6 不可用）。
  function serviceCell(node, key, label) {
    const info = state.regionProbe && state.regionProbe[node.name];
    if (!info) {
      return { text: '-', title: '尚未评估：点击「AI 可用性评估」逐节点模拟连接判定' };
    }
    const ok = !!info[key];
    const region = info.region || '??';
    const mark = (value) => (value ? '✓' : '✗');
    let text = mark(ok);
    let title = 'IPv4 出口 ' + region + ' · ' + label + ' ' + (ok ? '可用' : '不可用');
    const v6 = info.v6;
    if (v6) {
      const v6region = v6.region || '??';
      title += ' ｜ IPv6 出口 ' + v6region + ' · ' + label + ' ' + (v6[key] ? '可用' : '不可用');
      // 只有该服务在两族上结论不同时才写成 `✓/✗`（v4/v6）；相同就只写一个符号。
      if (!!v6[key] !== ok) text = mark(ok) + '/' + mark(!!v6[key]);
    } else {
      title += ' ｜ 无 IPv6 出口';
    }
    if (info.detail) title += ' · ' + info.detail;
    return { text, title };
  }

  async function loadNodes() {
    const data = await api('/nodes');
    state.nodesMeta = data;
    renderNodes();
    // 规则页的节点下拉选项依赖节点名列表。
    renderRuleNodeOptions();
    // 订阅来源列表（节点页的「订阅管理」）。
    try {
      const subs = await api('/subscriptions');
      renderSubscriptions(subs);
    } catch (error) {
      /* 老版本 daemon 没有该端点时静默降级 */
    }
  }

  /** 删除一个订阅来源。 */
  async function removeSubscription(url) {
    if (!url) return;
    await api('/subscriptions/remove?url=' + encodeURIComponent(url), { method: 'POST' });
    state.subscriptionsKey = '';
    toast('已删除订阅');
    await loadNodes();
  }

  /** 渲染订阅来源列表。 */
  function renderSubscriptions(data) {
    const list = $('subscription-list');
    if (!list) return;
    const items = (data && data.subscriptions) || [];
    const key = JSON.stringify(items);
    if (key === state.subscriptionsKey) return;
    state.subscriptionsKey = key;
    list.replaceChildren();
    if (!items.length) {
      const empty = document.createElement('li');
      empty.textContent = '暂无订阅，可在下面粘贴订阅地址';
      list.appendChild(empty);
      return;
    }
    for (const item of items) {
      const row = document.createElement('li');
      const label = document.createElement('code');
      label.textContent = item.url + '（' + (item.nodes || 0) + ' 个节点）';
      row.appendChild(label);
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'danger';
      remove.textContent = '删除';
      remove.dataset.action = 'sub-remove';
      remove.dataset.url = item.url;
      row.appendChild(remove);
      list.appendChild(row);
    }
  }

  function cell(text, className, label, title) {
    const td = document.createElement('td');
    if (className) td.className = className;
    if (label) td.dataset.label = label;
    if (title) td.title = title;
    td.textContent = text;
    return td;
  }

  function speedCompare(a, b) {
    const rank = (n) => {
      if (n.ok && n.latency_ms != null) return [0, Number(n.latency_ms)];
      if (n.ok) return [1, Number.MAX_SAFE_INTEGER];
      return [2, Number.MAX_SAFE_INTEGER];
    };
    const [ra, la] = rank(a);
    const [rb, lb] = rank(b);
    return ra !== rb ? ra - rb : la - lb;
  }

  function renderNodes() {
    const meta = state.nodesMeta;
    if (!meta) return;
    const filter = ($('node-filter').value || '').trim().toLowerCase();
    const key = JSON.stringify(meta) + '|' + filter + '|' + state.sortBySpeed;
    if (key === state.nodesKey) return;
    state.nodesKey = key;
    for (const btn of document.querySelectorAll('#strategy-seg button')) {
      btn.classList.toggle('active', btn.dataset.strategy === meta.strategy);
    }
    const sortBtn = $('btn-sort-speed');
    if (sortBtn) sortBtn.classList.toggle('active', state.sortBySpeed);
    const body = $('nodes-body');
    const allNodes = meta.nodes || [];
    const onlineCount = allNodes.filter((n) => n.ok).length;
    const nodes = allNodes.filter((node) => {
      if (!filter) return true;
      return (node.name + ' ' + node.server + ' ' + (node.protocol || '') + ' ' + node.transport + ' ' + node.security + ' ' + (node.flow || ''))
        .toLowerCase().includes(filter);
    });
    if (state.sortBySpeed) nodes.sort(speedCompare);
    const countEl = $('node-count');
    if (countEl) {
      countEl.textContent = filter
        ? `显示 ${nodes.length} / ${allNodes.length}（在线 ${onlineCount}）`
        : `共 ${allNodes.length} 个（在线 ${onlineCount}）`;
    }
    if (!nodes.length) {
      const tr = document.createElement('tr');
      const td = cell(allNodes.length ? '没有匹配的节点' : '尚未配置节点', 'empty');
      td.colSpan = 12;
      tr.appendChild(td);
      body.replaceChildren(tr);
      return;
    }
    const frag = document.createDocumentFragment();
    for (const node of nodes) {
      const tr = document.createElement('tr');
      if (node.effective) tr.className = 'current';
      const gemini = geminiCell(node);
      const chatgpt = serviceCell(node, 'chatgpt', 'ChatGPT');
      const claude = serviceCell(node, 'claude', 'Claude');
      const grok = serviceCell(node, 'grok', 'Grok');
      tr.append(
        cell(node.name + (node.effective ? ' ★' : ''), '', '名称'),
        cell(node.server + ':' + node.port, 'mono', '地址'),
        cell((node.protocol || '-') + ' / ' + node.transport + ' / ' + node.security + (node.flow ? ' / ' + node.flow : ''), 'mono proto', '协议'),
        cell(node.latency_ms != null ? Number(node.latency_ms).toFixed(1) + ' ms' : '-', 'num', '延迟'),
        cell(gemini.text, 'num', 'Gemini / AG', gemini.title),
        cell(chatgpt.text, 'num', 'ChatGPT', chatgpt.title),
        cell(claude.text, 'num', 'Claude', claude.title),
        cell(grok.text, 'num', 'Grok', grok.title),
      );
      const statusTd = document.createElement('td');
      statusTd.dataset.label = '状态';
      const pill = document.createElement('span');
      if (node.ok) {
        pill.className = 'pill ok'; pill.textContent = '正常';
      } else if (node.fail_streak > 0 || node.last_error) {
        pill.className = 'pill bad'; pill.textContent = '异常';
      } else {
        pill.className = 'pill'; pill.textContent = '未知';
      }
      statusTd.appendChild(pill);
      tr.append(statusTd, cell(node.last_error || '-', 'err', '错误'));
      // 出口地址族：按节点覆盖（自动 = 跟随全局设置）。
      const egressTd = document.createElement('td');
      egressTd.dataset.label = '出口';
      const egressSel = document.createElement('select');
      egressSel.className = 'egress-select';
      egressSel.title = '该节点的出站地址族：自动 = 跟随全局设置；IPv6 = 流量从节点的 IPv6 出口出去（出口 IP 的地区随之改变）';
      for (const [value, label] of [['auto', '自动'], ['ipv4', 'IPv4'], ['ipv6', 'IPv6']]) {
        const option = document.createElement('option');
        option.value = value;
        option.textContent = label;
        if (value === (node.egress_set || 'auto')) option.selected = true;
        egressSel.appendChild(option);
      }
      egressSel.dataset.nodeEgress = node.name;
      egressTd.appendChild(egressSel);
      tr.appendChild(egressTd);
      const actionTd = document.createElement('td');
      actionTd.className = 'actions-cell';
      const wrap = document.createElement('div');
      wrap.className = 'node-actions';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = node.effective ? '当前' : '切换';
      btn.dataset.select = node.name;
      btn.disabled = !!node.effective && meta.strategy === 'manual';
      const del = document.createElement('button');
      del.type = 'button';
      del.className = 'danger';
      del.textContent = '删除';
      del.dataset.removeNode = node.name;
      wrap.append(btn, del);
      actionTd.appendChild(wrap);
      tr.appendChild(actionTd);
      frag.appendChild(tr);
    }
    body.replaceChildren(frag);
  }

  // ---------- 活跃连接 ----------
  async function loadConnections() {
    const data = await api('/connections');
    state.connections = data.connections || [];
    renderConnections();
  }

  function renderConnections() {
    const filter = ($('conn-filter').value || '').trim().toLowerCase();
    const key = JSON.stringify(state.connections) + '|' + filter;
    if (key === state.connectionsKey) return;
    state.connectionsKey = key;
    const rows = state.connections.filter((item) => {
      if (!filter) return true;
      return (item.target + ' ' + item.action + ' ' + item.route + ' ' + (item.process || '')).toLowerCase().includes(filter);
    });
    $('conn-count').textContent = rows.length + ' / ' + state.connections.length + ' 条连接';
    const body = $('conns-body');
    if (!rows.length) {
      const tr = document.createElement('tr');
      const td = cell(state.connections.length ? '没有匹配的连接' : '当前没有活跃连接', 'empty');
      td.colSpan = 8;
      tr.appendChild(td);
      body.replaceChildren(tr);
      return;
    }
    const frag = document.createDocumentFragment();
    for (const item of rows) {
      const tr = document.createElement('tr');
      tr.append(
        cell('#' + item.id, 'mono', '#'),
        cell(item.target, 'mono', '目标'),
        cell(item.action, '', '动作'),
        cell(item.route, '', '路由'),
        cell(item.process || '-', '', '进程'),
        cell(fmtDuration(item.duration_ms || 0), 'num', '时长'),
        cell(fmtBytes(item.up), 'num', '上传'),
        cell(fmtBytes(item.down), 'num', '下载'),
      );
      frag.appendChild(tr);
    }
    body.replaceChildren(frag);
  }

  // ---------- 日志 ----------
  /** 日志时间：优先按**浏览器时区**换算纪元毫秒（远端面板看到的也是本地时间）；
   *  没有纪元毫秒时退回接口给的本地时间串。 */
  function formatLogTime(record) {
    if (record.time_ms != null) {
      const date = new Date(Number(record.time_ms));
      if (!isNaN(date.getTime())) {
        const pad = (value, size) => String(value).padStart(size || 2, '0');
        return date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate())
          + ' ' + pad(date.getHours()) + ':' + pad(date.getMinutes()) + ':' + pad(date.getSeconds())
          + '.' + pad(date.getMilliseconds(), 3);
      }
    }
    return record.time || '';
  }

  function logLine(record) {
    const line = document.createElement('div');
    line.className = 'log-line';
    const time = document.createElement('span');
    time.className = 't';
    time.textContent = formatLogTime(record);
    const level = document.createElement('span');
    level.className = 'lv lv-' + record.level;
    level.textContent = record.level;
    const target = document.createElement('span');
    target.className = 'tg';
    target.textContent = record.target;
    const message = document.createElement('span');
    message.textContent = record.message;
    line.append(time, level, target, message);
    return line;
  }

  function matchesLog(record, level, needle) {
    if (level && record.level !== level) return false;
    if (needle) {
      const haystack = (record.target + ' ' + record.message).toLowerCase();
      if (!haystack.includes(needle)) return false;
    }
    return true;
  }

  async function loadLogs() {
    if (!$('log-live').checked) return;
    const data = await api('/logs?since=' + state.logSeq + '&limit=500');
    const records = data.records || [];
    if (!records.length) return;
    for (const record of records) {
      if (record.seq > state.logSeq) state.logSeq = record.seq;
    }
    appendLogs(records);
  }

  function appendLogs(records) {
    const level = $('log-level').value;
    const needle = ($('log-filter').value || '').trim().toLowerCase();
    const container = $('logs');
    const frag = document.createDocumentFragment();
    for (const record of records) {
      state.logs.push(record);
      if (matchesLog(record, level, needle)) frag.appendChild(logLine(record));
    }
    if (state.logs.length > MAX_LOGS) state.logs.splice(0, state.logs.length - MAX_LOGS);
    if (frag.childNodes.length) {
      const follow = $('log-follow').checked;
      const nearBottom = container.scrollHeight - container.scrollTop - container.clientHeight < 80;
      container.appendChild(frag);
      while (container.childNodes.length > MAX_LOGS) container.removeChild(container.firstChild);
      if (follow && nearBottom) container.scrollTop = container.scrollHeight;
    }
    renderMiniLogs();
    $('log-count').textContent = state.logs.length + ' 条 · seq ' + state.logSeq;
  }

  function renderLogsAll() {
    const level = $('log-level').value;
    const needle = ($('log-filter').value || '').trim().toLowerCase();
    const container = $('logs');
    const frag = document.createDocumentFragment();
    for (const record of state.logs) {
      if (matchesLog(record, level, needle)) frag.appendChild(logLine(record));
    }
    container.replaceChildren(frag);
    if ($('log-follow').checked) container.scrollTop = container.scrollHeight;
    state.logFilterKey = level + '|' + needle;
  }

  function renderMiniLogs() {
    const box = $('mini-logs');
    const recent = state.logs.slice(-8);
    const frag = document.createDocumentFragment();
    for (const record of recent) frag.appendChild(logLine(record));
    if (!recent.length) {
      const empty = document.createElement('div');
      empty.className = 'muted';
      empty.textContent = '暂无日志';
      frag.appendChild(empty);
    }
    box.replaceChildren(frag);
    box.scrollTop = box.scrollHeight;
  }

  // ---------- 系统集成 ----------
  async function setProxyMode(mode) {
    if (mode === 'off') {
      await api('/system-proxy/disable', { method: 'POST' });
    } else {
      await api('/system-proxy/enable?mode=' + mode, { method: 'POST' });
    }
    const labels = { off: '直连', pac: 'PAC', geo: '非国内（GEO）', global: '全局' };
    toast('系统代理已切换：' + (labels[mode] || mode));
    state.sysproxy = null;
    await loadIntegration();
  }

  async function loadIntegration() {
    const results = await Promise.allSettled([
      api('/system-proxy'),
      api('/autostart'),
      api('/proxy-bypass'),
      api('/listen'),
    ]);
    if (results[0].status === 'fulfilled') {
      state.sysproxy = results[0].value;
      const modeText = { off: '直连', pac: 'PAC', geo: '非国内（GEO）', global: '全局' };
      const mode = state.sysproxy.mode || (state.sysproxy.enabled ? 'global' : 'off');
      $('sysproxy-state').textContent = modeText[mode] + ' · ' + (state.sysproxy.enabled
        ? '已启用 · ' + (state.sysproxy.server || state.sysproxy.pac_url || '')
        : '未启用');
      for (const btn of document.querySelectorAll('#sysproxy-seg button')) {
        btn.classList.toggle('active', btn.dataset.mode === mode);
      }
    } else {
      $('sysproxy-state').textContent = '读取失败：' + results[0].reason.message;
    }
    if (results[1].status === 'fulfilled') {
      $('autostart-state').textContent = results[1].value.enabled
        ? '已启用 · ' + (results[1].value.command || '')
        : '未启用';
    } else {
      $('autostart-state').textContent = '读取失败：' + results[1].reason.message;
    }
    // 例外规则（老版本 daemon 无此端点时静默降级）。
    if (results[2].status === 'fulfilled') {
      state.bypass = results[2].value.bypass || [];
      renderBypassList();
    }
    if (results[3] && results[3].status === 'fulfilled') {
      state.listen = results[3].value;
      const lanEl = $('lan-state');
      const lanBtn = $('btn-lan-toggle');
      if (lanEl) {
        const addrs = (state.listen.addresses || []).map((ip) => ip + ':' + state.listen.port).join('、');
        lanEl.textContent = state.listen.lan_open
          ? '已对局域网开放 · ' + (addrs || state.listen.listen) + (state.listen.firewall ? '（防火墙已放行）' : '（需放行入站端口）')
          : '仅本机可用 · ' + state.listen.listen;
      }
      if (lanBtn) {
        lanBtn.textContent = state.listen.lan_open ? '关闭共享' : '开启共享';
        lanBtn.classList.toggle('active', !!state.listen.lan_open);
      }
    }
  }

  // ---------- 例外规则 ----------
  /// HTML 转义（条目来自配置文件，防止注入）。
  function escapeHtml(text) {
    return String(text)
      .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
  }

  function renderBypassList() {
    const list = $('bypass-list');
    if (!list) return;
    const items = state.bypass || [];
    if (!items.length) {
      list.innerHTML = '<li class="muted">暂无例外条目</li>';
      return;
    }
    list.innerHTML = items
      .map((entry, index) =>
        '<li><code>' + escapeHtml(entry) + '</code>' +
        '<button type="button" data-action="bypass-remove" data-index="' + index + '">删除</button></li>')
      .join('');
  }

  async function addBypassEntry() {
    const input = $('bypass-input');
    const entry = (input.value || '').trim();
    if (!entry) { toast('请输入域名或 ip: 网段'); return; }
    state.bypass = state.bypass || [];
    if (state.bypass.includes(entry.toLowerCase())) { toast('该条目已存在'); input.value = ''; return; }
    state.bypass.push(entry.toLowerCase());
    input.value = '';
    renderBypassList();
  }

  async function saveBypass() {
    const items = state.bypass || [];
    await api('/proxy-bypass/set?items=' + encodeURIComponent(items.join(',')), { method: 'POST' });
    toast('例外规则已保存（' + items.length + ' 条）');
    await loadIntegration();
  }

  async function removeBypassEntry(index) {
    state.bypass = (state.bypass || []).filter((_, i) => i !== index);
    renderBypassList();
  }

  // ---------- 应用规则（按进程分流） ----------
  function renderProcessList() {
    const list = $('process-list');
    if (!list) return;
    const items = state.processRules || [];
    if (!items.length) {
      list.innerHTML = '<li class="muted">暂无进程规则</li>';
      return;
    }
    list.innerHTML = items
      .map((entry, index) =>
        '<li><code>' + escapeHtml(entry.process) + '</code><span class="muted">' +
        escapeHtml(entry.action) + '</span>' +
        '<button type="button" data-action="process-remove" data-index="' + index + '">删除</button></li>')
      .join('');
  }

  function addProcessRule() {
    const input = $('process-input');
    const text = (input.value || '').trim().toLowerCase();
    if (!text) { toast('请输入 进程名:动作'); return; }
    const parts = text.split(':');
    if (parts.length !== 2 || !parts[0] || !parts[1]) { toast('格式应为 进程名:动作'); return; }
    state.processRules = state.processRules || [];
    if (state.processRules.some((item) => item.process === parts[0])) {
      toast('该进程规则已存在');
      input.value = '';
      return;
    }
    state.processRules.push({ process: parts[0], action: parts[1] });
    input.value = '';
    renderProcessList();
  }

  async function saveProcessRules() {
    const items = state.processRules || [];
    const query = items.map((item) => item.process + ':' + item.action).join(',');
    await api('/config/process-rules?items=' + encodeURIComponent(query), { method: 'POST' });
    toast('应用规则已保存（' + items.length + ' 条）');
    await loadSettings();
  }

  function removeProcessRule(index) {
    state.processRules = (state.processRules || []).filter((_, i) => i !== index);
    renderProcessList();
  }

  // ---------- 配置档案 ----------
  function renderProfileList() {
    const list = $('profile-list');
    if (!list) return;
    const profiles = state.profiles || [];
    const current = state.currentProfile || '';
    $('profile-state').textContent = current ? ('当前：' + current) : '当前：默认配置';
    if (!profiles.length) {
      list.innerHTML = '<li class="muted">尚无档案，先「另存为」当前配置</li>';
      return;
    }
    list.innerHTML = profiles
      .map((name) =>
        '<li><code>' + escapeHtml(name) + '</code>' +
        '<button type="button" data-action="profile-switch" data-name="' + escapeHtml(name) + '">切换</button></li>')
      .join('');
  }

  async function switchProfile(name) {
    await api('/profile/switch?name=' + encodeURIComponent(name), { method: 'POST' });
    toast('已切换到配置：' + name);
    await loadSettings();
  }

  async function profileSave() {
    const input = $('profile-input');
    const name = (input.value || '').trim();
    if (!name) { toast('请输入档案名'); return; }
    await api('/profile/save?name=' + encodeURIComponent(name), { method: 'POST' });
    input.value = '';
    toast('已保存配置档案：' + name);
    await loadSettings();
  }

  async function profileCreate() {
    const input = $('profile-input');
    const name = (input.value || '').trim();
    if (!name) { toast('请输入档案名'); return; }
    await api('/profile/create?name=' + encodeURIComponent(name), { method: 'POST' });
    input.value = '';
    toast('已新建配置档案：' + name);
    await loadSettings();
  }

  // ---------- 探测参数 ----------
  async function saveProbeSettings() {
    const target = ($('probe-target-input').value || '').trim();
    const subscription = ($('subscription-input').value || '').trim();
    if (target) {
      await api('/config/set?key=probe_target&value=' + encodeURIComponent(target), { method: 'POST' });
    }
    await api('/config/set?key=subscription&value=' + encodeURIComponent(subscription), { method: 'POST' });
    toast('探测参数已保存');
    await loadSettings();
  }

  async function loadSettings() {
    const results = await Promise.allSettled([api('/config'), api('/profiles')]);
    if (results[0].status === 'fulfilled') {
      const config = results[0].value;
      state.processRules = config.process_rules || [];
      state.profiles = config.profiles || [];
      state.currentProfile = config.current_profile || '';
      $('probe-state').textContent = '探测目标：' + (config.probe_target || '-') +
        ' · 间隔：' + (config.probe_interval || 0) + 's';
      const targetInput = $('probe-target-input');
      if (targetInput && document.activeElement !== targetInput) {
        targetInput.value = config.probe_target || '';
      }
      const subInput = $('subscription-input');
      if (subInput && document.activeElement !== subInput) {
        subInput.value = config.subscription || '';
      }
      renderProcessList();
      renderBasicConfig(config);
    }
    if (results[1].status === 'fulfilled') {
      state.profiles = results[1].value.profiles || state.profiles || [];
      state.currentProfile = results[1].value.current || state.currentProfile || '';
    }
    renderProfileList();
    // 分应用代理（Android 专属）。
    renderAppRules();
  }

  // ---------- 节点池（跳板） ----------
  const POOL_RISK_TEXT = [
    '高风险提示：启用后，本机会在连接 WiFi 时注册为公开的跳板节点，别人可以通过你的出口访问网络。',
    '',
    '风险：',
    '· 出口不可信：对方能看到使用者的目标域名、SNI 与流量特征；',
    '· 稳定性差：家庭宽带可能随时断线、出口 IP 变化；',
    '· 连带风险：他人借你的出口可能触发运营商风控、封 IP 或投诉；',
    '· 仅在 WiFi 下注册，并且不会开放家庭 / 公司内网访问。',
    '',
    '建议：长期稳定使用请选择通用机场（商业节点），跳板仅作应急补充。',
    '',
    '确认启用？',
  ].join('\n');

  async function loadPool() {
    const data = await api('/pool');
    state.pool = data;
    const fatalText = {
      unauthorized: '已停用：设备令牌无效或已在平台轮换，请到控制台复制最新令牌',
      forbidden: '已停用：设备被平台拒绝接入，请查看控制台站内通知（待审批/已过期/已吊销）',
    }[data.last_error_kind] || '已停用：令牌或权限被拒绝，请检查设备令牌';
    const stateText = {
      disabled: '未启用',
      idle: '已启用 · 等待注册',
      active: data.draining ? '已注册 · 云端要求停止接收新连接' : '已注册为跳板节点',
      fatal: fatalText,
    }[data.state] || data.state;
    $('pool-state').textContent = stateText + (data.enabled ? '' : '（总开关关闭）');
    const wifiText = {
      connected: '已连接 WiFi',
      disconnected: '未连接 WiFi（不会注册）',
      unknown: '无法判定（不会注册）',
    }[data.wifi] || data.wifi;
    $('pool-wifi').textContent = wifiText;
    $('pool-agent').textContent = data.agent_id ? '节点标识 ' + data.agent_id : '节点标识未生成';
    const policy = [];
    if (data.max_bandwidth_kbps) policy.push('带宽上限 ' + data.max_bandwidth_kbps + ' kbps');
    if (data.max_conns) policy.push('并发上限 ' + data.max_conns);
    if (data.daily_quota_mb) policy.push('日流量上限 ' + data.daily_quota_mb + ' MB');
    if (data.blocked_ports && data.blocked_ports.length) policy.push('禁用端口 ' + data.blocked_ports.join(','));
    if (data.heartbeat_interval_secs) policy.push('心跳 ' + data.heartbeat_interval_secs + 's');
    $('pool-policy').textContent = policy.length ? policy.join(' · ') : '云端尚未下发限流策略';
    $('pool-error').textContent = data.last_error ? ('最近错误：' + data.last_error) : '';
    if (!state.poolFormTouched) {
      $('pool-url').value = state.status && state.status.pool_url ? state.status.pool_url : '';
      $('pool-name').value = state.status && state.status.pool_name ? state.status.pool_name : '';
    }
  }

  async function savePoolSettings() {
    const params = new URLSearchParams();
    const url = $('pool-url').value.trim();
    const token = $('pool-token').value.trim();
    const name = $('pool-name').value.trim();
    if (url) params.set('url', url);
    if (token) params.set('token', token);
    if (name) params.set('name', name);
    if (!params.toString()) {
      toast('没有需要保存的改动', true);
      return;
    }
    await api('/pool/settings?' + params.toString(), { method: 'POST' });
    $('pool-token').value = '';
    state.poolFormTouched = false;
    toast('节点池设置已保存');
    await Promise.all([loadPool(), loadStatus()]);
  }

  async function enablePool() {
    const url = state.status && state.status.pool_url ? String(state.status.pool_url).trim() : '';
    if (!url) {
      toast('请先填写云端地址与设备令牌并保存设置，再启用节点池', true);
      $('pool-url').focus();
      return;
    }
    if (!window.confirm(POOL_RISK_TEXT)) return;
    await api('/pool/enable?ack=1', { method: 'POST' });
    toast('已启用：连接 WiFi 时将注册为跳板节点');
    await Promise.all([loadPool(), loadStatus()]);
  }

  async function disablePool() {
    await api('/pool/disable', { method: 'POST' });
    toast('已停用节点池');
    await Promise.all([loadPool(), loadStatus()]);
  }

  // ---------- 视图与交互 ----------
  function switchView(view) {
    if (!VIEW_META[view] || state.view === view) return;
    state.view = view;
    for (const btn of document.querySelectorAll('#nav button')) {
      btn.classList.toggle('active', btn.dataset.view === view);
    }
    for (const section of document.querySelectorAll('.view')) {
      section.classList.toggle('active', section.id === 'view-' + view);
    }
    $('view-title').textContent = VIEW_META[view][0];
    $('view-sub').textContent = VIEW_META[view][1];
    state.nodesKey = '';
    state.connectionsKey = '';
    tick(true);
    if (view === 'overview') scheduleChart();
    // 规则页需要规则列表与节点名（节点下拉选项）。
    if (view === 'rules') {
      loadRules().catch((error) => toast(error.message, true));
    }
    // 设置页需要配置与档案数据。
    if (view === 'settings') {
      loadIntegration().catch((error) => toast(error.message, true));
      loadSettings().catch((error) => toast(error.message, true));
    }
  }

  function toggleTheme() {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = next;
    localStorage.setItem('br_theme', next);
    scheduleChart();
  }

  function setBusy(action, busy) {
    for (const btn of document.querySelectorAll('[data-action="' + action + '"]')) {
      btn.disabled = busy;
    }
  }

  async function setStrategy(value) {
    await api('/strategy?value=' + encodeURIComponent(value), { method: 'POST' });
    toast('选择策略已切换为 ' + (value === 'auto' ? '自动' : '手动'));
    state.nodesKey = '';
    await Promise.all([loadNodes(), loadStatus()]);
  }

  async function selectNode(name) {
    await api('/select?name=' + encodeURIComponent(name), { method: 'POST' });
    toast('已切换到节点：' + name);
    state.nodesKey = '';
    await Promise.all([loadNodes(), loadStatus()]);
  }

  async function removeNode(name) {
    if (!window.confirm('确定删除节点「' + name + '」？')) return;
    await api('/nodes/remove?name=' + encodeURIComponent(name), { method: 'POST' });
    toast('已删除节点：' + name);
    state.nodesKey = '';
    await Promise.all([loadNodes(), loadStatus()]);
  }

  // 设置某个节点的出站地址族（自动 = 跟随全局设置）。
  async function setNodeEgress(name, family) {
    const labels = { auto: '自动', ipv4: 'IPv4', ipv6: 'IPv6' };
    try {
      await api(
        '/config/set?key=node_egress&value=' + encodeURIComponent(family + ' ' + name),
        { method: 'POST' },
      );
      toast(`${name}：出口地址族 → ${labels[family] || family}`);
    } catch (error) {
      toast('设置出口地址族失败：' + (error && error.message ? error.message : error), true);
    }
    state.nodesKey = '';
    await loadNodes();
  }

  const ACTIONS = {
    async probe() {
      const result = await api('/probe', { method: 'POST', timeout: 60000 });
      toast('测速完成：' + result.probed + ' 个节点');
      state.nodesKey = '';
      await Promise.all([loadNodes(), loadStatus()]);
    },
    async 'sub-update'() {
      const result = await api('/subscription/update', { method: 'POST', timeout: 120000 });
      toast('订阅已更新：' + result.nodes + ' 个节点' + (result.from_cache ? '（来自缓存）' : ''));
      state.nodesKey = '';
      state.subscriptionsKey = '';
      await Promise.all([loadNodes(), loadStatus()]);
    },
    async 'sub-add'() {
      const input = $('subscription-url-input');
      const url = (input ? input.value : '').trim();
      if (!url) { toast('请输入订阅地址', true); return; }
      await api('/subscriptions/add?url=' + encodeURIComponent(url), { method: 'POST' });
      if (input) input.value = '';
      state.subscriptionsKey = '';
      toast('已添加订阅');
      await loadNodes();
    },
    async 'probe-gemini'() {
      setBusy('probe-gemini', true);
      try {
        // 逐节点模拟连接：真实 HTTPS 访问 Gemini / Antigravity / ChatGPT / Claude / Grok，
        // 识别「地区不支持」页面与 API 地区拦截（200 也不代表会话可用）。
        const result = await api('/probe/region', { method: 'POST', timeout: 300000 });
        toast(
          'AI 可用性评估完成：Gemini ' + result.gemini + ' · AG ' + result.antigravity +
          ' · ChatGPT ' + result.chatgpt + ' · Claude ' + result.claude +
          ' · Grok ' + result.grok + ' / ' + result.nodes + ' 个节点可用'
        );
        state.regionKey = '';
        await loadRegionProbe();
      } finally {
        setBusy('probe-gemini', false);
      }
    },
    async reload() {
      const result = await api('/reload', { method: 'POST' });
      toast('配置已重载：' + result.nodes + ' 个节点 / ' + result.rules + ' 条规则');
      state.nodesKey = '';
      state.infoKey = '';
      await Promise.all([loadNodes(), loadStatus()]);
    },
    async prune() {
      const result = await api('/prune', { method: 'POST' });
      toast('已清理过期历史：' + result.pruned + ' 条');
    },
    async 'clear-history'() {
      if (!window.confirm('确定清空全部历史记录（流量、测速、历史日志）？此操作不可恢复。')) return;
      const result = await api('/history/clear', { method: 'POST' });
      toast('历史已清空：流量 ' + result.traffic + ' / 测速 ' + result.latency + ' / 日志 ' + result.logs);
    },
    async shutdown() {
      if (!window.confirm('确定停止守护进程？代理将立即中断。')) return;
      await api('/shutdown', { method: 'POST' });
      toast('守护进程正在退出');
    },
    async restart() {
      if (!window.confirm('确定重启核心？重启期间网络会中断数秒，完成后页面会自动恢复。')) return;
      try {
        await api('/restart', { method: 'POST' });
      } catch (error) {
        toast(error.message || String(error), true);
        return;
      }
      toast('正在重启核心，等待重新连接…');
      const deadline = Date.now() + 45000;
      let recovered = false;
      while (Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 1500));
        try {
          await api('/status', { timeout: 2500 });
          recovered = true;
          break;
        } catch (error) {
          console.debug('restart probe pending:', error && error.message ? error.message : error);
        }
      }
      if (!recovered) {
        toast('等待核心重启超时，请检查日志或运行 start.sh status', true);
        return;
      }
      toast('核心已重启并重新连接');
      state.nodesKey = '';
      state.infoKey = '';
      await Promise.all([loadNodes(), loadStatus()]);
    },
    async 'pool-enable'() {
      await enablePool();
    },
    async 'pool-disable'() {
      await disablePool();
    },
    async 'pool-save'() {
      await savePoolSettings();
    },
    async shortcut() {
      const result = await api('/shortcut', { method: 'POST' });
      toast('已创建快捷方式：' + result.created);
    },
    async 'sysproxy-direct'() {
      await setProxyMode('off');
    },
    async 'sysproxy-pac'() {
      await setProxyMode('pac');
    },
    async 'sysproxy-geo'() {
      await setProxyMode('geo');
    },
    async 'sysproxy-global'() {
      await setProxyMode('global');
    },
    async 'sysproxy-toggle'() {
      if (!state.sysproxy) await loadIntegration();
      const enabled = !!(state.sysproxy && state.sysproxy.enabled);
      await api(enabled ? '/system-proxy/disable' : '/system-proxy/enable', { method: 'POST' });
      toast(enabled ? '系统代理已停用' : '系统代理已启用');
      await loadIntegration();
    },
    async 'autostart-enable'() {
      await api('/autostart/enable', { method: 'POST' });
      toast('开机自启已启用');
      await loadIntegration();
    },
    async 'autostart-disable'() {
      await api('/autostart/disable', { method: 'POST' });
      toast('开机自启已停用');
      await loadIntegration();
    },
    async 'log-clear'() {
      state.logs = [];
      $('logs').replaceChildren();
      renderMiniLogs();
      $('log-count').textContent = '0 条 · seq ' + state.logSeq;
    },
    async 'bypass-add'() {
      await addBypassEntry();
    },
    async 'rule-add'() {
      await addRule();
    },
    async 'bypass-save'() {
      await saveBypass();
    },
    async 'process-add'() {
      addProcessRule();
    },
    async 'process-save'() {
      await saveProcessRules();
    },
    async 'profile-save'() {
      await profileSave();
    },
    async 'profile-create'() {
      await profileCreate();
    },
    async 'probe-save'() {
      await saveProbeSettings();
    },
    async 'node-add'() {
      const input = $('node-uri-input');
      const uri = (input ? input.value : '').trim();
      if (!uri) { toast('请输入节点链接', true); return; }
      const result = await api('/nodes/add?uri=' + encodeURIComponent(uri), { method: 'POST' });
      if (input) input.value = '';
      toast('已添加节点：' + (result.name || '成功'));
      state.nodesKey = '';
      await Promise.all([loadNodes(), loadStatus()]);
    },
    async 'node-import'() {
      const input = $('node-import-input');
      const body = (input ? input.value : '').trim();
      if (!body) { toast('请粘贴节点内容', true); return; }
      const result = await api('/nodes/import', { method: 'POST', body });
      if (input) input.value = '';
      const skipped = (result.skipped || []).length;
      toast(`导入完成：新增 ${result.added || 0} 个` + (skipped ? `，跳过 ${skipped} 条` : ''));
      state.nodesKey = '';
      await Promise.all([loadNodes(), loadStatus()]);
    },
    async 'lan-toggle'() {
      if (!state.listen) await loadIntegration();
      const port = (state.listen && state.listen.port) || 10808;
      const open = !!(state.listen && state.listen.lan_open);
      const nextAddr = (open ? '127.0.0.1:' : '0.0.0.0:') + port;
      const result = await api('/listen/set?address=' + encodeURIComponent(nextAddr) + '&lan=' + (open ? '0' : '1'), { method: 'POST' });
      toast(open ? '已关闭局域网共享（仅本机可用）' : '已开启局域网共享：' + (result.listen || nextAddr));
      await Promise.all([loadIntegration(), loadStatus()]);
    },
    async 'vpn-toggle'() {
      if (!ANDROID_BRIDGE) {
        toast('当前环境不支持 VPN 控制（桌面端请用系统代理或 TUN）', true);
        return;
      }
      let running = false;
      try { running = !!ANDROID_BRIDGE.isRunning(); } catch (failure) { running = false; }
      if (running) {
        ANDROID_BRIDGE.stopVpn();
        toast('正在断开代理…');
      } else {
        ANDROID_BRIDGE.startVpn();
        toast('正在启动代理隧道…（首次会弹出系统授权）');
      }
      setTimeout(refreshVpnState, 800);
    },
    async 'cfg-save'() {
      await saveBasicConfig();
    },
    async 'log-save'() {
      await saveStorageSettings();
    },
    async 'cfg-strategy'() {
      // 由按钮自身的 active 状态决定目标值（在点击处理里切换）。
      const button = document.querySelector('#cfg-strategy button.active');
      if (!button) return;
      await api('/strategy?value=' + encodeURIComponent(button.dataset.value), { method: 'POST' });
      toast('选路策略：' + (button.dataset.value === 'auto' ? '自动' : '手动'));
      await Promise.all([loadStatus(), loadSettings()]);
    },
    async 'cfg-tun'() {
      const button = document.querySelector('#cfg-tun button.active');
      if (!button) return;
      const result = await api(
        '/config/set?key=tun&value=' + encodeURIComponent(button.dataset.value),
        { method: 'POST' },
      );
      toast(result && result.restart_required ? 'TUN 已写入配置，重启守护进程后生效' : 'TUN 设置已保存');
      await loadSettings();
    },
    async 'cfg-mode'() {
      const button = document.querySelector('#cfg-mode button.active');
      if (!button) return;
      const labels = { direct: '直连', rules: '规则分流', global: '全局代理', geo: '非国内' };
      const result = await api(
        '/config/set?key=mode&value=' + encodeURIComponent(button.dataset.value),
        { method: 'POST' },
      );
      const mode = (result && result.mode) || button.dataset.value;
      toast('代理模式：' + (labels[mode] || mode));
      await Promise.all([loadStatus(), loadSettings()]);
    },
    async 'cfg-dns-proxy'() {
      const button = document.querySelector('#cfg-dns-proxy button.active');
      if (!button) return;
      const labels = { auto: '自动', on: '走代理', off: '直连' };
      const result = await api(
        '/config/set?key=dns_proxy&value=' + encodeURIComponent(button.dataset.value),
        { method: 'POST' },
      );
      const mode = (result && result.dns_proxy) || button.dataset.value;
      toast('DNS 查询：' + (labels[mode] || mode));
      await loadSettings();
    },
    async 'cfg-egress-family'() {
      const button = document.querySelector('#cfg-egress-family button.active');
      if (!button) return;
      const labels = { auto: '自动', ipv4: 'IPv4', ipv6: 'IPv6' };
      const result = await api(
        '/config/set?key=egress_family&value=' + encodeURIComponent(button.dataset.value),
        { method: 'POST' },
      );
      const family = (result && result.egress_family) || button.dataset.value;
      toast('出口地址族：' + (labels[family] || family));
      await loadSettings();
    },
    async 'raw-toggle'() {
      const editor = $('raw-editor');
      if (!editor) return;
      const open = editor.hidden;
      editor.hidden = !open;
      const button = document.querySelector('[data-action="raw-toggle"]');
      if (button) button.textContent = open ? '收起' : '展开编辑';
      if (open) await loadRawConfig();
    },
    async 'raw-reload'() {
      await loadRawConfig();
      toast('已重新读取配置文件');
    },
    async 'raw-save'() {
      const text = (($('raw-text') || {}).value || '');
      if (!text.trim()) {
        toast('配置内容为空，未保存', true);
        return;
      }
      if (!window.confirm('保存会覆盖配置文件并立即重载，确定继续？')) return;
      const result = await api('/config/raw', { method: 'POST', body: text });
      toast('已保存并重载：' + (result.nodes || 0) + ' 个节点 / ' + (result.rules || 0) + ' 条规则');
      await Promise.all([loadStatus(), loadSettings()]);
    },
  };

  async function runAction(name, button) {
    const handler = ACTIONS[name];
    if (!handler) { toast('未知操作：' + name, true); return; }
    if (button) button.disabled = true;
    try {
      await handler();
    } catch (error) {
      toast(error.message || String(error), true);
    } finally {
      if (button) button.disabled = false;
    }
  }

  async function withButtonLock(button, fn) {
    if (!button || button.disabled) return;
    button.disabled = true;
    try {
      await fn();
    } catch (error) {
      toast(error.message || String(error), true);
    } finally {
      button.disabled = false;
    }
  }

  let logFilterTimer = 0;
  function bindEvents() {
    document.addEventListener('click', (event) => {
      const button = event.target.closest('button');
      if (!button) return;
      if (button.dataset.view) { switchView(button.dataset.view); return; }
      if (button.dataset.goto) { switchView(button.dataset.goto); return; }
      if (button.dataset.strategy) {
        withButtonLock(button, () => setStrategy(button.dataset.strategy));
        return;
      }
      if (button.dataset.select) {
        withButtonLock(button, () => selectNode(button.dataset.select));
        return;
      }
      if (button.dataset.removeNode) {
        withButtonLock(button, () => removeNode(button.dataset.removeNode));
        return;
      }
      if (button.dataset.copyTarget) {
        const target = $(button.dataset.copyTarget);
        if (target) {
          const text = target.textContent || '';
          const copiedText = target.tagName === 'CODE' ? '已复制示例到剪贴板' : '已复制到剪贴板';
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(
              () => toast(copiedText),
              () => toast('复制失败，请手动选中复制', true),
            );
          } else {
            toast('当前环境不支持自动复制，请手动选中', true);
          }
        }
        return;
      }
      if (button.dataset.action === 'bypass-remove') {
        withButtonLock(button, () => removeBypassEntry(Number(button.dataset.index)));
        return;
      }
      if (button.dataset.action === 'rule-remove') {
        withButtonLock(button, () => removeRule(Number(button.dataset.index)));
        return;
      }
      if (button.dataset.action === 'ai-rule-remove') {
        withButtonLock(button, () => removeAiRule(Number(button.dataset.index)));
        return;
      }
      if (button.dataset.action === 'rule-edit') {
        beginRuleEdit(button.dataset.kind === 'ai' ? 'ai' : 'user', Number(button.dataset.index));
        return;
      }
      if (button.dataset.action === 'rule-edit-save') {
        withButtonLock(button, () => saveRuleEdit(button));
        return;
      }
      if (button.dataset.action === 'rule-edit-cancel') {
        cancelRuleEdit();
        return;
      }
      if (button.dataset.action === 'sub-remove') {
        withButtonLock(button, () => removeSubscription(button.dataset.url || ''));
        return;
      }
      if (button.dataset.action === 'process-remove') {
        removeProcessRule(Number(button.dataset.index));
        return;
      }
      if (button.dataset.action === 'profile-switch') {
        withButtonLock(button, () => switchProfile(button.dataset.name));
        return;
      }
      if (button.dataset.action === 'cfg-strategy' || button.dataset.action === 'cfg-tun'
        || button.dataset.action === 'cfg-mode' || button.dataset.action === 'cfg-dns-proxy'
        || button.dataset.action === 'cfg-egress-family') {
        // 分段控件：先切换高亮，再执行动作（动作读取高亮项作为目标值）。
        const group = button.parentElement;
        if (group) {
          for (const sibling of group.querySelectorAll('button')) {
            sibling.classList.toggle('active', sibling === button);
          }
        }
        runAction(button.dataset.action, button);
        return;
      }
      if (button.dataset.action) { runAction(button.dataset.action, button); }
    });

    $('btn-refresh').addEventListener('click', () => { tick(true); toast('已刷新'); });
    $('btn-theme').addEventListener('click', toggleTheme);
    $('btn-token').addEventListener('click', () => {
      state.token = $('token-input').value.trim();
      if (state.token) localStorage.setItem('br_token', state.token);
      else localStorage.removeItem('br_token');
      $('token-bar').classList.remove('show');
      $('token-input').value = '';
      toast('令牌已保存');
      tick(true);
      loadDonateQr();
    });
    $('token-input').addEventListener('keydown', (event) => {
      if (event.key === 'Enter') $('btn-token').click();
    });
    for (const [inputId, actionName] of [
      ['bypass-input', 'bypass-add'],
      ['process-input', 'process-add'],
      ['profile-input', 'profile-save'],
      ['node-uri-input', 'node-add'],
      ['rule-matcher-input', 'rule-add'],
    ]) {
      const el = $(inputId);
      if (el) {
        el.addEventListener('keydown', (event) => {
          if (event.key === 'Enter') {
            event.preventDefault();
            const btn = document.querySelector(`[data-action="${actionName}"]`);
            if (btn) btn.click();
          }
        });
      }
    }

    $('node-filter').addEventListener('input', renderNodes);
    // 规则页的节点下拉筛选：输入即过滤选项（输入框为空时恢复全部节点）。
    const ruleNodeFilter = $('rule-node-filter');
    if (ruleNodeFilter) {
      ruleNodeFilter.addEventListener('input', renderRuleNodeOptions);
    }
  const appFilter = $('app-filter');
  if (appFilter) appFilter.addEventListener('input', renderAppRules);
    const sortBtn = $('btn-sort-speed');
    if (sortBtn) {
      sortBtn.addEventListener('click', () => {
        state.sortBySpeed = !state.sortBySpeed;
        renderNodes();
      });
    }
    $('conn-filter').addEventListener('input', renderConnections);
    for (const id of ['pool-url', 'pool-token', 'pool-name']) {
      $(id).addEventListener('input', () => { state.poolFormTouched = true; });
    }
    $('log-level').addEventListener('change', renderLogsAll);
    $('log-filter').addEventListener('input', () => {
      clearTimeout(logFilterTimer);
      logFilterTimer = setTimeout(renderLogsAll, 150);
    });
    $('log-live').addEventListener('change', () => { if ($('log-live').checked) tick(true); });
    // 节点表里的「出口地址族」下拉：改动即热生效（只影响该节点）。
    document.addEventListener('change', (event) => {
      const select = event.target.closest('select[data-node-egress]');
      if (select) {
        setNodeEgress(select.dataset.nodeEgress, select.value);
        return;
      }
      const aiToggle = event.target.closest('#ai-rules-toggle');
      if (aiToggle) toggleAiRules(aiToggle.checked);
    });

    document.addEventListener('keydown', (event) => {
      const tag = (event.target && event.target.tagName) || '';
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || event.ctrlKey || event.metaKey || event.altKey) return;
      const views = ['overview', 'nodes', 'rules', 'connections', 'logs', 'settings', 'help', 'about'];
      if (event.key >= '1' && event.key <= views.length) { switchView(views[Number(event.key) - 1]); return; }
      if (event.key === 't' || event.key === 'T') { toggleTheme(); return; }
      if (event.key === 'r' || event.key === 'R') { tick(true); toast('已刷新'); return; }
      if (event.key === '/') {
        const input = document.querySelector('.view.active input');
        if (input) { event.preventDefault(); input.focus(); }
      }
    });

    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) tick(true);
    });
    if (window.ResizeObserver) {
      new ResizeObserver(scheduleChart).observe(document.querySelector('.chart-wrap'));
    } else {
      window.addEventListener('resize', scheduleChart);
    }
  }

  // ---------- 赞赏收款码 ----------
  // 收款码在守护进程里只以密文保存，接口需要令牌；这里带 Authorization 头取回 PNG，
  // 再用 blob URL 交给 <img>。不把地址写进 HTML，否则会绕过令牌直接暴露图片。
  async function loadDonateQr() {
    const img = $('donate-qr');
    const hint = $('donate-qr-hint');
    if (!img || !hint) return;
    const headers = {};
    if (state.token) headers.Authorization = 'Bearer ' + state.token;
    try {
      const resp = await fetch('/ui/wechat-pay.png', { headers, cache: 'no-store' });
      if (resp.status === 401) {
        hint.textContent = '需要访问令牌：请在上方输入 api_token 后重试。';
        return;
      }
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const previous = img.dataset.objectUrl;
      img.dataset.objectUrl = url;
      img.src = url;
      if (previous) URL.revokeObjectURL(previous);
      hint.textContent = '微信扫一扫左侧收款码';
    } catch (error) {
      hint.textContent = '收款码加载失败：' + (error && error.message ? error.message : error);
    }
  }

  function init() {
    const savedTheme = localStorage.getItem('br_theme');
    if (savedTheme === 'light' || savedTheme === 'dark') document.documentElement.dataset.theme = savedTheme;
    // 支持通过 /ui?token=xxx 直接带入访问令牌（桌面端内嵌面板、路由器面板链接），
    // 写入 localStorage 后把 token 从地址栏移除，避免留在浏览器历史里
    const params = new URLSearchParams(window.location.search);
    const queryToken = (params.get('token') || '').trim();
    if (queryToken) {
      state.token = queryToken;
      localStorage.setItem('br_token', queryToken);
      params.delete('token');
      const rest = params.toString();
      const clean = window.location.pathname + (rest ? '?' + rest : '') + window.location.hash;
      if (window.history && window.history.replaceState) window.history.replaceState(null, '', clean);
    } else {
      state.token = localStorage.getItem('br_token') || '';
    }
    bindEvents();
    renderMiniLogs();
    loadDonateQr();
    tick(true);
    seedTraffic();
    setInterval(() => tick(false), 1000);
    setInterval(() => { if (!document.hidden) updateUptime(); }, 1000);
    // Android 壳层：轮询 VPN 隧道状态（启停、系统授权都发生在原生侧）。
    if (ANDROID_BRIDGE) {
      refreshVpnState();
      setInterval(() => { if (!document.hidden) refreshVpnState(); }, 1000);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
