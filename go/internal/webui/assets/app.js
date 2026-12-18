'use strict';

/* 心之壁新入口：后端 API 是唯一事实来源，页面只消费 normalized view model。 */
const CN = {
  wall: { process: '进程墙', file: '文件墙', network: '网络墙', credentials: '凭据墙', signal: '信号墙' },
  wallState: { guarded: '守住', volatile: '被试探', breached: '真断开', silent: '无证据' },
  blindspot: { observation_incomplete: '观测不全', permission_insufficient: '权限不足', collection_uncovered: '采集未覆盖' },
  evidenceState: { confirmed: '已确认', reachable: '当前可达', passive: '被动线索', unknown: '证据不足', warning: '待复核', broken: '已破坏/不成立' },
  findingState: { info: '被动线索', low: '被动线索', medium: '待复核', high: '待复核', critical: '已破坏/不成立' },
  severity: { info: '信息', low: '低危', medium: '中危', high: '高危', critical: '严重' },
  type: { event: '事件', finding: '告警', incident: '攻击链', collector: '采集通道', blindspot: '盲区' },
  collector: { process: '进程', network: '网络', session: '会话', persistence: '持久化', integrity: '完整性', baseline: '基线', logstream: '日志流', privileged: '特权事件', authlog: '认证日志', fileless: '无文件' },
  collectorMode: { poll: '轮询', stream: '流式' }
};
/* BlindspotInquiry 的四种原因与证据状态：只做展示标签，值本身来自 /api/answer。 */
const CardUI = {
  inquiryLabel: { permission_denied: '权限不足', collection_missing: '采集缺失', timeout: '采集超时', unchanged: '窗口无变化' },
  inquirySymbol: { permission_denied: '⊘', collection_missing: '∅', timeout: '◷', unchanged: '◌' },
  evidenceStateLabel: { blocked: '被权限阻断', missing: '没有采集覆盖', timed_out: '采集超时', zero_signal: '零信号（不是守住）' },
  evidenceStateSymbol: { blocked: '⊘', missing: '∅', timed_out: '◷', zero_signal: '○' }
};
const S = {
  view: 'inquiry',
  state: 'booting',
  overview: null,
  views: null,
  barrier: null,
  card: null,
  selftest: null,
  items: [],
  visibleItems: [],
  filter: '',
  evidenceFocus: '',
  selectedId: null,
  selectedTrigger: null,
  sources: { overview: 'unknown', views: 'unknown', barrier: 'unknown' },
  lastAnnouncement: ''
};
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
const esc = value => String(value == null ? '' : value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const text = value => String(value == null ? '' : value);
const hasValue = value => value !== undefined && value !== null && value !== '';
const unknown = (value, label = '未知') => hasValue(value) ? text(value) : label;
// lsof 会把进程名里的非打印字节写成 \xHH 文本（不是我们编的），非法 UTF-8 还会带 U+FFFD。
// 这里只做显示层清洗：解码不了的主体降级成「未知进程」，不假装知道了它叫什么。
const readableName = value => text(value).replace(/\\x[0-9a-fA-F]{2}/g, '').replace(/\uFFFD/g, '').trim();
function cleanLabel(value) {
  const raw = text(value);
  const cleaned = readableName(raw);
  if (cleaned === raw) return raw;
  const parts = cleaned.split('→');
  if (parts.length === 2 && !parts[0].replace(/[\p{L}\p{N}]/gu, '')) return `未知进程 → ${parts[1].trim()}`;
  return cleaned || '未知名称';
}
const safeArray = value => Array.isArray(value) ? value : [];
const fmtTime = value => {
  if (!hasValue(value)) return '未提供时间';
  const d = typeof value === 'number' ? new Date(value * 1000) : new Date(value);
  if (Number.isNaN(d.getTime())) return '时间不可读';
  return d.toLocaleString('zh-CN', { hour12: false });
};
const formatCount = value => hasValue(value) && Number.isFinite(Number(value)) ? Number(value).toLocaleString('zh-CN') : '未知';
const countCopy = (items, sourceState = 'unknown') => {
  if (sourceState !== 'ready') return '未知';
  return Array.isArray(items) && items.length ? `${formatCount(items.length)} 条` : '空列表';
};
const knownWallKeys = ['process', 'file', 'network', 'credentials', 'signal'];
const evidenceDisplayLimit = 50;
const evidenceItems = items => safeArray(items).slice(0, evidenceDisplayLimit);
const wallLabel = key => CN.wall[key] || (key ? '未命名墙' : '未知墙');
function wallKeyFromText(value) {
  const source = text(value).toLowerCase();
  if (/(network|net\.|connection|socket|dns|网络|连接)/.test(source)) return 'network';
  if (/(process|proc\.|exec|execution|进程|执行)/.test(source)) return 'process';
  if (/(file|persist|integrity|fileless|文件|持久化|完整性)/.test(source)) return 'file';
  if (/(cred|auth|session|priv|login|credential|凭据|认证|登录)/.test(source)) return 'credentials';
  if (/(signal|log|audit|telemetry|canary|detection|信号|日志|审计|遥测|诱饵|检测)/.test(source)) return 'signal';
  return null;
}
function eventWallKey(event) { return wallKeyFromText(`${event?.kind || ''} ${event?.source || ''}`); }
function findingWallKey(finding) {
  const tags = Array.isArray(finding?.tags) ? finding.tags.join(' ') : text(finding?.tags);
  return wallKeyFromText(`${finding?.rule_id || ''} ${finding?.name || ''} ${tags}`);
}
function collectorWallKey(collector) { return wallKeyFromText(collector?.name || ''); }
function recordsForWall(wall) {
  const key = text(wall?.key || wall?.kind).toLowerCase();
  return S.items.filter(item => item.wallKey === key && item.category !== 'blindspot').slice(0, 8);
}
const sourceLabel = source => {
  const labels = { process: '进程采集', network: '网络采集', integrity: '完整性采集', persistence: '持久化采集', selftest: '自检记录', authlog: '认证日志', logstream: '日志流', privileged: '特权采集', telemetry: '遥测采集', canary: '诱饵信号' };
  const value = text(source);
  return labels[value] || (value && !/^[a-z0-9_.:/-]+$/i.test(value) ? value : '来源未提供');
};
const kindLabel = kind => {
  const labels = { 'process.start': '进程启动', 'process.exec': '进程执行', 'file.write': '文件写入', 'file.read': '文件读取', 'integrity.change': '完整性变更', 'persistence.add': '持久化变更', 'net.connect': '网络连接', 'network.connection': '网络连接', 'auth.login': '认证登录', 'canary.trip': '诱饵触发', 'check_ok': '检查记录' };
  const value = text(kind);
  return labels[value] || (value && !/^[a-z0-9_.:/-]+$/i.test(value) ? value : '事件记录');
};
// 平台与检测强度：同一套结论在不同平台覆盖的取证面不同（Windows 有 ETW/注册表，
// macOS 需要 root + Full Disk Access 才有 EndpointSecurity，Linux 走 auditd/eBPF）。
// 这里只做「照实显示」：通道不可用就按未知/盲区展示，不折算成守住，也不弱化差异。
const PLATFORM_LABEL = { darwin: 'macOS', linux: 'Linux', windows: 'Windows', freebsd: 'FreeBSD' };
const platformLabel = value => PLATFORM_LABEL[text(value).toLowerCase()] || (hasValue(value) ? text(value) : '未知平台');
function collectorStrength() {
  const rows = safeArray(S.overview?.collectors);
  const available = rows.filter(r => r.available).length;
  const probed = rows.filter(r => r.probed).length;
  return { rows, available, probed, total: rows.length };
}
const severityLabel = severity => CN.severity[text(severity)] || '信息';
const findingStateFor = severity => ({ critical: 'broken', high: 'warning', medium: 'warning', low: 'passive', info: 'passive' }[text(severity)] || 'unknown');
const wallStateLabel = state => CN.wallState[state] || '未知';
const evidenceState = state => CN.evidenceState[state] || CN.findingState[state] || '证据不足';
const stateClass = state => ['confirmed', 'reachable', 'passive', 'unknown', 'warning', 'broken'].includes(state) ? state : 'unknown';
const announce = message => {
  if (!message || message === S.lastAnnouncement) return;
  S.lastAnnouncement = message;
  const region = $('#live-region');
  if (region) region.textContent = message;
};
function toast(message, kind = 'normal') {
  const node = document.createElement('div');
  node.className = `toast-message ${kind}`;
  node.textContent = message;
  $('#toast').appendChild(node);
  setTimeout(() => node.remove(), 3600);
}

async function API(path, options = {}) {
  const opts = { ...options, headers: { 'X-Requested-With': 'atfield', ...(options.headers || {}) } };
  if (opts.body && typeof opts.body !== 'string') {
    opts.body = JSON.stringify(opts.body);
    opts.headers['Content-Type'] = 'application/json';
  }
  const response = await fetch(path, opts);
  const contentType = response.headers.get('content-type') || '';
  if (!contentType.includes('json')) {
    const body = await response.text();
    if (response.status === 401) {
      showLogin('登录状态已失效');
      throw new Error('未登录');
    }
    if (!response.ok) throw new Error(body.slice(0, 240) || `HTTP ${response.status}`);
    return body;
  }
  const data = await response.json();
  if (response.status === 401) {
    showLogin(data.hint || '请登录');
    throw new Error(data.error || '未登录');
  }
  if (!response.ok || data.ok === false) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

/* 适配器：所有组件只读这里产生的 EvidenceItem，不读原始 API 响应。 */
const Adapter = {
  async load() {
    const result = await Promise.allSettled([
      API('/api/overview'),
      API(`/api/views?limit=${evidenceDisplayLimit}`),
      API('/api/barrier'),
      API('/api/answer')
    ]);
    const [overview, views, barrier, answer] = result;
    const failures = result.filter(x => x.status === 'rejected').map(x => x.reason?.message || '来源不可读');
    if (overview.status === 'rejected' && views.status === 'rejected' && barrier.status === 'rejected') {
      return { state: 'error', overview: null, views: null, barrier: null, card: null, items: [], error: failures.join('；') };
    }
  const o = overview.status === 'fulfilled' ? overview.value : null;
    const v = views.status === 'fulfilled' ? views.value : null;
    const b = barrier.status === 'fulfilled' ? barrier.value : null;
    const card = answer.status === 'fulfilled' ? (answer.value?.card || null) : null;
    const items = buildItems(o, v, b);
    return { state: failures.length ? 'degraded' : (items.length ? 'ready' : 'empty'), overview: o, views: v, barrier: b, card, items, error: failures.join('；') };
  },
  select(itemId) { return S.items.find(item => item.id === itemId) || null; },
  filter(query) {
    const q = text(query).trim().toLowerCase();
    S.filter = text(query);
    S.visibleItems = q ? S.items.filter(item => `${item.label} ${item.summary} ${item.source} ${item.detail}`.toLowerCase().includes(q)) : S.items.slice();
    return S.visibleItems;
  },
  async openRaw(itemId) {
    const item = this.select(itemId);
    if (!item || !item.rawRef) return { ok: false, reason: '该条记录没有可用原始引用，仍标记为未复核。' };
    if (item.rawRef.startsWith('event:')) {
      const event = await API(`/api/event?eid=${encodeURIComponent(item.rawRef.slice(6))}`);
      return { ok: true, value: event.event || event };
    }
    return { ok: false, reason: `原始引用 ${item.rawRef} 没有对应的只读详情端点。` };
  },
  async perform(actionId, context) {
    if (actionId === 'export-report') {
      // 2026-12-03 起有真端点：/api/report.md 返回答复卡 Markdown，
      // 路径与 Python 版一致，老脚本与书签不用改。
      return { ok: true, receipt: '正在打开答复卡导出（/api/report.md）', url: '/api/report.md' };
    }
    if (actionId === 'selftest') {
      // 只读 Probe，不落库、不改任何状态；结果留在 S.selftest 供答复卡页展示。
      const result = await API('/api/selftest', { method: 'POST' });
      S.selftest = result;
      const total = Number(result?.total || 0);
      const available = Number(result?.available || 0);
      return { ok: true, receipt: `通道自检完成：${available}/${total} 可用` };
    }
    return { ok: false, receipt: `未执行动作：${context?.reason || '该动作没有已声明的只读后端映射。'}` };
  }
};

function buildItems(overview, views, barrier) {
  const items = [];
  const add = (record) => items.push({
    id: record.id,
    category: record.category || 'record',
    wallKey: knownWallKeys.includes(record.wallKey) ? record.wallKey : null,
    label: record.label || '未命名记录',
    state: stateClass(record.state),
    summary: record.summary || '没有可读摘要',
    source: record.source || '来源未提供',
    observedAt: hasValue(record.observedAt) ? record.observedAt : null,
    rawRef: hasValue(record.rawRef) ? record.rawRef : null,
    detail: hasValue(record.detail) ? record.detail : null,
    actions: safeArray(record.actions)
  });
  safeArray(views?.findings).forEach((finding, index) => {
    const severity = text(finding.severity);
    const event = finding.event || {};
    const eventID = event.eid || finding.event_id;
    const findingKey = findingWallKey(finding);
    add({
      category: 'finding', wallKey: findingKey,
      id: `finding:${finding.fid || finding.rule_id || index}`,
      label: finding.name || finding.rule_id || '告警记录',
      state: findingStateFor(severity),
      summary: finding.detail || finding.last_detail || `规则 ${finding.rule_id ? '已命中' : '未提供'}`,
      source: sourceLabel(event.source || '视图 /api/views.findings'),
      observedAt: finding.last_ts || finding.ts,
      rawRef: eventID ? `event:${eventID}` : null,
      detail: finding.detail || finding.last_detail || finding.advice || null,
      actions: [{ id: 'open-raw', label: '打开原始记录', kind: 'open_raw', enabled: Boolean(eventID), disabledReason: '缺少事件引用，无法安全跳转原始记录' }]
    });
  });
  safeArray(views?.events).forEach((event, index) => add({
    category: 'event', wallKey: eventWallKey(event),
    id: `event:${event.eid || index}`,
    label: kindLabel(event.kind),
    state: text(event.severity) === 'critical' ? 'broken' : text(event.severity) === 'high' ? 'warning' : 'passive',
    summary: event.text || event.process || event.path || '事件记录没有摘要',
    source: sourceLabel(event.source),
    observedAt: event.ts,
    rawRef: event.eid ? `event:${event.eid}` : null,
    detail: event.text || event.cmdline || event.path || null,
    actions: [{ id: 'open-raw', label: '打开原始记录', kind: 'open_raw', enabled: Boolean(event.eid), disabledReason: '缺少事件引用，无法安全跳转原始记录' }]
  }));
  safeArray(views?.incidents).forEach((incident, index) => add({
    category: 'incident', wallKey: null,
    id: `incident:${incident.iid || index}`,
    label: incident.title || '关联事件',
    state: text(incident.severity) === 'critical' ? 'broken' : text(incident.severity) === 'high' ? 'warning' : 'passive',
    summary: incident.summary || '关联记录没有摘要', source: '事件视图 /api/views.incidents', observedAt: incident.last_seen || incident.first_seen,
    rawRef: null, detail: incident.advice || null,
    actions: [{ id: 'open-raw', label: '未提供原始引用', kind: 'open_raw', enabled: false, disabledReason: 'Go 关联记录当前没有原始事件引用' }]
  }));
  safeArray(barrier?.blindspots).forEach((blindspot, index) => add({
    category: 'blindspot', wallKey: blindspot.wall || null,
    id: `blindspot:${blindspot.wall || index}:${blindspot.type || 'unknown'}`,
    label: `${wallLabel(blindspot.wall)} · ${CN.blindspot[blindspot.type] || '未知'}`,
    state: 'unknown', summary: blindspot.reason || '证据不足，未复核', source: '盲区 /api/barrier',
    observedAt: null, rawRef: null, detail: '盲区是一等对象。缺少原始引用时不创建伪链接。',
    actions: [{ id: 'open-raw', label: '原始记录不可用', kind: 'open_raw', enabled: false, disabledReason: '盲区没有原始记录引用' }]
  }));
  safeArray(overview?.collectors).forEach((collector, index) => add({
    category: 'collector', wallKey: collectorWallKey(collector),
    id: `collector:${collector.name || index}`,
    label: CN.collector[collector.name] || collector.name || '采集通道',
    state: collector.probed && collector.available && !collector.errors ? 'reachable' : 'unknown',
    summary: collector.available ? '通道可达；不代表该墙已经守住' : (collector.reason || '采集通道不可用，证据不足'),
    source: '/api/overview.collectors', observedAt: collector.last_ts || null, rawRef: null,
    detail: collector.last_error || collector.reason || null,
    actions: [{ id: 'open-raw', label: '没有原始记录', kind: 'open_raw', enabled: false, disabledReason: '采集器状态没有原始事件引用' }]
  }));
  return items;
}

function renderStateBadge(state) {
  const key = stateClass(state);
  return `<span class="state-badge" data-state="${key}"><span class="state-symbol" aria-hidden="true"></span>${esc(evidenceState(key))}</span>`;
}
function renderWallState(state) {
  const key = state === 'guarded' ? 'confirmed' : state === 'breached' ? 'broken' : state === 'volatile' ? 'warning' : 'unknown';
  return `<span class="state-badge" data-state="${key}"><span class="state-symbol" aria-hidden="true"></span>${esc(wallStateLabel(state))}</span>`;
}
function cardEvidenceItems(barrier) {
  return safeArray(barrier?.evidence).slice(0, evidenceDisplayLimit).map((evidence, index) => {
    const eventID = hasValue(evidence.event_id) ? text(evidence.event_id) : '';
    const source = evidence.source_file ? `${evidence.source_file}${Number(evidence.source_line) > 0 ? `:${evidence.source_line}` : ''}` : '来源未提供';
    return {
      id: `card-evidence:${eventID || evidence.ref || index}`,
      category: 'evidence',
      wallKey: text(evidence.wall),
      label: wallLabel(evidence.wall),
      state: 'warning',
      summary: evidence.what || '答题卡证据没有摘要',
      source,
      observedAt: evidence.at,
      rawRef: eventID ? `event:${eventID}` : null,
      detail: evidence.what || null,
      actions: []
    };
  });
}
function renderCardEvidence(barrier) {
  const items = cardEvidenceItems(barrier);
  return items.length ? renderEvidenceList(items) : emptyState('当前没有可引用证据', '服务端答题卡没有返回可回溯证据。');
}
function wallConclusionCopy(conclusion) {
  return conclusion === '不能说守住' ? '至少一堵墙返回真断开；先沿证据行确认关联记录与影响范围。' : conclusion === '能说守住' ? '五堵墙均由 /api/barrier 返回守住；结论仅适用于当前采集窗口。' : conclusion === '证据不足' ? '当前存在无证据、被试探或未返回的边界；不能把未知读成守住。' : '服务端没有返回可读结论。';
}
function wallRecords(wall) {
  const records = recordsForWall(wall);
  return records.length ? panel('关联记录', renderEvidenceList(records), 'wall-records') : '<p class="muted-copy wall-no-record">当前没有与这堵墙可关联的既有记录；没有关联不等于没有问题。</p>';
}
function actionButton(action, itemId) {
  if (!action || action.enabled === false) return `<button class="button small" type="button" disabled title="${esc(action?.disabledReason || '不可用')}">${esc(action?.label || '不可用')}</button>`;
  return `<button class="button small" type="button" data-item-action="${esc(action.id)}" data-item-id="${esc(itemId)}">${esc(action.label || '查看')}</button>`;
}
function evidenceLine(item, extraClass = '') {
  const raw = item.rawRef ? `<button class="raw-link" type="button" data-open-item="${esc(item.id)}">查看原始记录</button>` : '<span class="unreviewed">未复核</span>';
  const rowState = item.state === 'unknown' ? 'insufficient' : stateClass(item.state);
  return `<article class="evidence-line ${extraClass}" data-state="${rowState}" data-item-id="${esc(item.id)}" tabindex="0">
    <div class="evidence-main"><div class="evidence-label">${esc(cleanLabel(item.label))}</div><div class="evidence-summary">${esc(cleanLabel(item.summary))}</div></div>
    <div class="evidence-meta"><span>${renderStateBadge(item.state)}</span><span class="evidence-source" title="证据来源：${esc(item.source)}"><span class="source-label">来源</span>${esc(item.source)}</span><time class="num">${esc(fmtTime(item.observedAt))}</time>${raw}</div>
  </article>`;
}
function sectionHeading(kicker, title, copy = '') {
  return `<div class="section-heading"><p class="eyebrow">${esc(kicker)}</p><h1>${esc(title)}</h1>${copy ? `<p>${esc(copy)}</p>` : ''}</div>`;
}
function panel(title, content, className = '') {
  return `<section class="panel ${className}"><div class="panel-heading"><h2>${esc(title)}</h2></div>${content}</section>`;
}
function emptyState(title, copy) { return `<div class="state-panel empty-state" data-state="empty"><h2>${esc(title)}</h2><p>${esc(copy)}</p></div>`; }
function degradedState(copy) { return `<div class="state-panel degraded-state"><p class="state-kicker">降级 / 未知</p><h2>来源没有完整返回</h2><p>${esc(copy)}</p><button class="button primary" type="button" data-action="refresh">重新读取</button></div>`; }

function nextSteps(barrier) {
  const walls = safeArray(barrier?.barriers);
  const blind = safeArray(barrier?.blindspots);
  const steps = [];
  blind.forEach(item => {
    const wall = wallLabel(item.wall);
    const type = CN.blindspot[item.type] || '未知';
    steps.push(`${wall}（${type}）：${item.reason || '补齐当前观测并重新读取'}`);
  });
  walls.forEach(wall => {
    if (wall.state === 'breached') steps.push(`${wall.cn || wallLabel(wall.key)}：先查看关联证据，确认真断开范围。`);
    else if (wall.state === 'volatile') steps.push(`${wall.cn || wallLabel(wall.key)}：复核被试探记录，不把波动当作守住。`);
    else if (wall.state === 'silent') steps.push(`${wall.cn || wallLabel(wall.key)}：当前无证据，补齐观测窗口。`);
  });
  return steps.length ? steps : ['当前没有可从答题卡推导的下一步；保留这次回执并在新窗口重新读取。'];
}
function sourceStatusLabel(state) {
  return ({ ready: '已返回', degraded: '部分返回', unknown: '未返回' })[state] || '未返回';
}
function renderSourceState(name, state) {
  return `<span class="source-state source-${esc(state)}">${esc(name)}：${esc(sourceStatusLabel(state))}</span>`;
}
function sourceMetrics(items) {
  const rows = safeArray(items).filter(item => item.category !== 'blindspot');
  const sourceNames = Array.from(new Set(rows.map(item => text(item.source).trim()).filter(source => source && source !== '来源未提供')));
  const traceable = rows.filter(item => Boolean(item.rawRef)).length;
  const unreviewed = rows.filter(item => !item.rawRef || item.state === 'unknown').length;
  const blindspots = Array.from(new Set(safeArray(S.barrier?.blindspots).map(item => `${item.wall || ''}|${item.type || ''}|${item.reason || ''}`))).filter(Boolean).length;
  return { sourceNames, traceable, unreviewed, blindspots };
}
function renderProvenanceStrip(items) {
  const metrics = sourceMetrics(items);
  const sources = metrics.sourceNames.length ? metrics.sourceNames.slice(0, 2).map(source => `<span class="provenance-source">${esc(source)}</span>`).join('') : '<span class="provenance-source">来源未返回</span>';
  const extraSources = metrics.sourceNames.length > 2 ? `<span class="provenance-source">等 ${formatCount(metrics.sourceNames.length)} 路</span>` : '';
  return `<section class="provenance-strip" aria-label="证据来源分离">
    <button class="provenance-tile" type="button" data-provenance-view="evidence" title="打开证据链：${esc(metrics.sourceNames.join(' · ') || '来源未返回')}">
      <span class="provenance-label">证据来源</span><strong class="provenance-value">${metrics.sourceNames.length ? `${formatCount(metrics.sourceNames.length)} 路` : '未知'}</strong><span class="provenance-sources">${sources}${extraSources}</span>
    </button>
    <button class="provenance-tile" type="button" data-provenance-view="evidence" data-provenance-focus="traceable" title="打开可回溯证据">
      <span class="provenance-label">可回溯对象</span><strong class="provenance-value">${formatCount(metrics.traceable)}</strong><span class="provenance-sources">有原始引用，可继续核对</span>
    </button>
    <button class="provenance-tile" type="button" data-provenance-view="evidence" data-provenance-focus="unreviewed" title="打开未复核对象">
      <span class="provenance-label">未复核对象</span><strong class="provenance-value">${formatCount(metrics.unreviewed)}</strong><span class="provenance-sources">没有把缺引用读成安全</span>
    </button>
    <button class="provenance-tile" type="button" data-provenance-view="blindspots" title="打开盲区清单">
      <span class="provenance-label">登记盲区</span><strong class="provenance-value">${formatCount(metrics.blindspots)}</strong><span class="provenance-sources">查看缺口与补证路径</span>
    </button>
  </section>`;
}

/* 答复卡：Web 是入口（2026-12-03 哥哥定），所以第一屏就是这张可带走的卡。
   数据只来自 /api/answer —— 与 CLI `atfieldd --answer` 同一个构建器，
   终端与浏览器读到的必须是一张卡；barrier 只作为降级回退。 */
function renderSelfTestPanel() {
  const st = S.selftest;
  if (!st) return '';
  const rows = safeArray(st.collectors);
  const available = Number(st.available ?? rows.filter(r => r.available).length);
  const total = Number(st.total ?? rows.length);
  return panel(`通道自检 · ${available}/${total} 可用`,
    `<div class="selftest-list">${rows.map(r => `<div class="selftest-row" data-state="${r.available ? 'confirmed' : 'unknown'}"><strong>${esc(CN.collector[r.name] || r.name)}</strong><span class="selftest-mode">${esc(CN.collectorMode[r.mode] || r.mode || '未知模式')} / ${esc(r.interval || '—')} · <code>${esc(r.name)}</code></span>${renderStateBadge(r.available ? 'confirmed' : 'unknown')}${r.available ? '' : `<p>${esc(r.reason || '采集器没有给出不可用原因')}</p>`}</div>`).join('')}</div>
     <p class="muted-copy">自检是只读 Probe：不落库、不改任何状态。不可用的通道在答复卡里按盲区计，不折算成守住。</p>`,
    'selftest-panel');
}
/* 平台差异面板：Windows / macOS / Linux 的检测强度不同，界面必须照实显示。
   数据只来自 /api/overview.collectors（run 时真实探测结果），没有就写未知。 */
function renderPlatformBlock() {
  const st = collectorStrength();
  const platform = platformLabel(S.card?.platform || S.overview?.platform || S.barrier?.platform);
  if (!st.total) {
    return panel('检测强度 · 按平台不同',
      `<p class="muted-copy">来源没有返回采集通道画像，当前检测强度未知；不要把未知读成全覆盖。</p>`,
      'platform-panel');
  }
  const rows = st.rows.map(r => {
    const key = r.available ? 'confirmed' : 'unknown';
    const mode = `${CN.collectorMode[r.mode] || r.mode || '未知模式'} / ${r.interval || '—'} · ${r.name || '未命名通道'}`;
    return `<div class="strength-row" data-state="${key}"><strong>${esc(CN.collector[r.name] || r.name || '采集通道')}</strong><span class="strength-mode">${esc(mode)}</span>${renderStateBadge(key)}${r.available ? '' : `<p>${esc(r.reason || r.last_error || '采集器没有给出不可用原因')}</p>`}</div>`;
  }).join('');
  return panel(`检测强度 · ${st.available}/${st.total} 通道可用`,
    `<p class="muted-copy">平台 <strong>${esc(platform)}</strong>：同一句结论在不同系统上的取证面不同（Windows 走 ETW/注册表，macOS 需 root 与完全磁盘访问才有 EndpointSecurity，Linux 走 auditd/eBPF）。不可用的通道按盲区计，不折算成守住。</p><div class="strength-list">${rows}</div>`,
    'platform-panel');
}
function renderCardView(card) {
  const walls = safeArray(card.walls);
  const conclusion = hasValue(card.conclusion) ? text(card.conclusion) : '证据不足';
  const sentence = hasValue(card.sentence) ? text(card.sentence) : wallConclusionCopy(conclusion);
  const summary = card.evidence_summary || {};
  const total = Number(summary.total || safeArray(card.evidence).length);
  const undisplayed = Number(summary.undisplayed || 0);
  const steps = safeArray(card.next_steps);
  const blind = safeArray(card.blindspots);
  const inquiries = safeArray(card.blindspot_inquiries);
  return `${sectionHeading('01 / 答复卡', '本机入侵自检', '五类攻击面各扫一遍：谁在跑、文件动没动、有没有外连、凭据有没有被动、信号是否异常。下面是结论、证据，以及还不知道的部分。')}
    <div class="answer-card"><div><p class="eyebrow">结论</p><h2>${esc(conclusion)}</h2><p>${esc(sentence)}</p></div><div class="answer-meta"><span><em>问诊号</em><code>${esc(unknown(card.inquiry_id))}</code></span><span><em>主机</em><code>${esc(unknown(card.host))}</code></span><span><em>平台</em><code>${esc(platformLabel(card.platform))}</code></span><span><em>生成</em><code>${esc(fmtTime(card.generated_at))}</code></span></div></div>
    ${renderProvenanceStrip(S.items)}
    ${walls.length ? `<div class="wall-strip">${walls.map(w => `<button type="button" class="wall-chip" data-wall-goto="${esc(w.kind)}"><span class="wall-index">${esc(wallLabel(w.kind).slice(0, 1))}</span><span>${esc(wallLabel(w.kind))}</span>${renderWallState(w.state)}</button>`).join('')}</div>` : emptyState('五堵墙还没有返回', '没有墙状态就是没有证据，不是安全；等 /api/answer 返回五堵墙后再判读。')}
    ${renderPlatformBlock()}
    <div class="card-actions"><a class="button primary" href="/api/report.md">导出这张卡（Markdown）</a><button class="button quiet" type="button" data-action="selftest">跑一次通道自检</button></div>
    ${renderSelfTestPanel()}
    ${panel(`证据（${total} 条${undisplayed > 0 ? `，界面展示 ${total - undisplayed} 条` : ''}）`, cardEvidenceItems(card).length ? renderEvidenceList(cardEvidenceItems(card)) : emptyState('没有可引用证据', '服务端答复卡没有返回可回溯证据；空证据不等于没有问题。'), 'evidence-preview')}
    ${panel(`盲区问询（${inquiries.length} 条）`, renderInquiryList(inquiries), 'blindspot-inquiry-preview')}
    ${panel('盲区', renderBlindspotList(blind), 'blindspot-preview')}
    ${panel('下一步', `<ol class="next-steps">${steps.length ? steps.map(step => `<li>${esc(step)}</li>`).join('') : '<li>服务端答复卡没有返回下一步。</li>'}</ol>`, 'next-panel')}`;
}
function renderInquiryFallback() {
  const o = S.overview || {};
  const b = S.barrier || {};
  const walls = safeArray(b.barriers);
  const conclusion = hasValue(b.conclusion) ? text(b.conclusion) : '证据不足';
  const sentence = hasValue(b.sentence) ? text(b.sentence) : wallConclusionCopy(conclusion);
  const steps = safeArray(b.next_steps);
  return `${sectionHeading('01 / 答复卡', '本机入侵自检', '答复卡端点不可读，当前展示的是 /api/barrier 的历史口径；不要把它当成完整答复。')}
    ${panel('答复卡来源不可读', 'GET /api/answer 没有返回。下面这张卡由 /api/barrier 派生，缺少问诊号与证据总账。', 'degraded-note')}
    ${renderProvenanceStrip(S.items)}
    <div class="answer-card"><div><p class="eyebrow">当前窗口结论</p><h2>${esc(conclusion)}</h2><p>${esc(sentence)}</p></div><div class="answer-meta"><span>主机：${esc(unknown(b.host || o.host, '未知'))}</span><span>平台：${esc(unknown(b.platform || o.platform, '未知'))}</span><span>生成：${esc(fmtTime(b.generated_at || o.now))}</span></div></div>
    ${walls.length ? `<div class="wall-strip">${walls.map(w => `<button type="button" class="wall-chip" data-wall-goto="${esc(w.key || w.kind)}"><span class="wall-index">${esc((w.cn || wallLabel(w.key || w.kind)).slice(0, 1))}</span><span>${esc(w.cn || wallLabel(w.key || w.kind))}</span>${renderWallState(w.state)}</button>`).join('')}</div>` : emptyState('五堵墙还没有返回', '没有静态成功数据可代替真实接口。')}
    ${panel('下一步', `<ol class="next-steps">${steps.length ? steps.map(step => `<li>${esc(step)}</li>`).join('') : '<li>服务端答题卡没有返回下一步。</li>'}</ol>`, 'next-panel')}
    ${panel('答题卡证据', renderCardEvidence(b), 'evidence-preview')}`;
}
function renderInquiry() {
  return S.card ? renderCardView(S.card) : renderInquiryFallback();
}
function renderBarrier() {
  const b = S.barrier || {};
  const walls = safeArray(b.barriers);
  const blind = safeArray(b.blindspots);
  const nodes = walls.length ? walls.map((wall, index) => `<button class="wall-node wall-state-${esc(['guarded', 'volatile', 'breached', 'silent'].includes(wall.state) ? wall.state : 'silent')}" type="button" data-wall-goto="${esc(wall.key || wall.kind)}"><span class="wall-node-index">0${index + 1}</span><strong>${esc(wall.cn || wallLabel(wall.key || wall.kind))}</strong>${renderWallState(wall.state)}<small>${esc(wall.desc || '没有可读解释')}</small></button>`).join('') : emptyState('没有墙状态', '接口没有返回 barriers，状态保留为未知。');
  const reading = walls.length ? `<div class="wall-table">${walls.map(w => `<div class="wall-row" id="wall-${esc(w.key || w.kind)}"><div><strong>${esc(w.cn || wallLabel(w.key || w.kind))}</strong><p>${esc(w.desc || '没有可读解释')}</p>${wallRecords(w)}</div>${renderWallState(w.state)}</div>`).join('')}</div>` : emptyState('没有墙面记录', '不可把空列表解释为没有问题。');
  return `${sectionHeading('02 / 心之壁', '五堵墙', '进程、文件、网络、凭据、信号五条边界，每条只说自己看到的那部分；断边与缺口用文字写明，不用整块底色伪装。')}
    <div class="barrier-map" aria-label="五堵墙状态图"><div class="wall-nodes">${nodes}</div></div>
    ${panel('墙面判读', reading, 'wall-reading')}
    ${panel('盲区行', renderBlindspotList(blind), 'blindspot-preview')}`;
}
function evidenceFocusLabel(focus) {
  return ({ traceable: '仅看可回溯对象（有原始引用）', unreviewed: '仅看未复核对象（缺原始引用或状态未知）' })[focus] || '';
}
function focusedEvidenceItems(items) {
  const focus = S.evidenceFocus;
  if (!focus) return items;
  return items.filter(item => focus === 'traceable' ? Boolean(item.rawRef) : (!item.rawRef || item.state === 'unknown'));
}
function renderEvidence() {
  const visible = focusedEvidenceItems(S.visibleItems);
  const focus = evidenceFocusLabel(S.evidenceFocus);
  const focusNote = focus ? `<span class="focus-note">${esc(focus)}<button class="button small" type="button" data-action="clear-focus">显示全部</button></span>` : '';
  return `${sectionHeading('03 / 证据', '证据链', '每条都能点到一行原始记录：状态、摘要、来源、时间、原始入口分开写；缺原始入口就是未复核。')}
    <div class="filter-bar"><label for="evidence-search">筛选当前证据</label><input id="evidence-search" type="search" placeholder="搜索摘要、来源或引用" value="${esc(S.filter)}"><span class="result-count">${visible.length} 条可读对象</span>${focusNote}<button class="button small" type="button" data-action="clear-filter">清空</button></div>
    ${visible.length ? panel('证据行', renderEvidenceList(visible), 'evidence-panel') : emptyState(focus ? '当前焦点没有对象' : (S.filter ? '没有匹配记录' : '没有记录/没有材料'), focus ? '切回全部证据，或清空筛选；空列表不代表安全。' : (S.filter ? '换一个筛选词；没有把空列表解释为安全。' : '当前来源没有可展示的证据条目。'))}`;
}
function renderBlindspots() {
  const blind = safeArray(S.barrier?.blindspots);
  const inquiries = safeArray(S.card?.blindspot_inquiries);
  // 盲区类条目在上面的面板已列过；原因文字与上面完全相同的也不重复列（同一段报错不写两遍）。
  const blindReasons = new Set(blind.map(b => readableName(b.reason || '')));
  const unknownItems = S.items.filter(item => item.state === 'unknown'
    && item.category !== 'blindspot'
    && !blindReasons.has(readableName(item.summary || '')));
  return `${sectionHeading('04 / 盲区', '盲区', '权限不足、采集没覆盖、采集超时、窗口无变化都列在这里，不折算成 0，也不折算成守住。')}
    ${panel(`盲区问询（${inquiries.length} 条）`, renderInquiryList(inquiries), 'blindspot-inquiry-panel')}
    ${panel(`采集与判定缺口（${blind.length} 条）`, blind.length ? renderBlindspotList(blind) : emptyState('没有登记缺口', '没有登记不等于覆盖完整；请对照通道自检结果。'), 'blindspot-panel')}
    ${panel('缺原始引用的条目', unknownItems.length ? renderEvidenceList(unknownItems) : emptyState('没有新增缺引用的条目', '上面列的缺口不重复计；这不是安全结论，请以当前回执的覆盖范围为准。'), 'unknown-panel')}`;
}
function renderReceipt() {
  const b = S.barrier || {};
  const o = S.overview || {};
  const evidence = S.items.filter(item => item.state !== 'unknown');
  const blind = safeArray(b.blindspots);
  const conclusion = S.card?.conclusion || (safeArray(b.barriers).some(w => w.state === 'breached') ? '不能说守住' : safeArray(b.barriers).length === 5 && safeArray(b.barriers).every(w => w.state === 'guarded') ? '能说守住' : '证据不足');
  return `${sectionHeading('05 / 回执', '回执', '这张卡能被谁引用、能证明到哪一步：已验证、有材料待核、未复核三种分开记。')}
    <div class="receipt-head"><div><p class="eyebrow">答复卡</p><h2>${esc(conclusion)}</h2></div><a class="button primary" href="/api/report.md">导出答复卡</a></div>
    ${panel('总材料', `<div class="receipt-stats"><div><strong>${formatCount(S.items.length)}</strong><span>条证据（去重归一后）</span></div><div><strong>${formatCount(evidence.length)}</strong><span>有材料待核</span></div><div><strong>${formatCount(blind.length)}</strong><span>条登记缺口</span></div></div>`, 'receipt-panel')}
    ${panel('待补材料', blind.length ? renderBlindspotList(blind) : '<p class="muted-copy">当前没有登记盲区。没有登记不等于所有能力已覆盖。</p>', 'receipt-panel')}
    ${panel('未复核 · 不可读', `<p class="muted-copy">${unknownItemsCopy(S.items)}</p>`, 'receipt-panel')}
    ${panel('验证元数据', `<dl class="receipt-meta"><div><dt>主机</dt><dd>${esc(unknown(o.host))}</dd></div><div><dt>版本</dt><dd>${esc(unknown(o.version))}</dd></div><div><dt>平台 / 强度</dt><dd><span class="num">${esc(platformLabel(S.card?.platform || o.platform || b.platform))}</span> · <span class="num">${collectorStrength().available}/${collectorStrength().total}</span> 通道可用（不同平台覆盖不同）</dd></div><div><dt>窗口</dt><dd>${esc(fmtTime(b.generated_at || o.now))}</dd></div><div><dt>来源</dt><dd>/api/overview · /api/views · /api/barrier</dd></div></dl>`, 'receipt-panel')}
    ${panel('下一步', `<ol class="next-steps">${safeArray(b.next_steps).length ? safeArray(b.next_steps).map(step => `<li>${esc(step)}</li>`).join('') : '<li>保留当前回执，并在同一窗口复核盲区。</li>'}</ol>`, 'receipt-panel')}`;
}
function renderLegacy() {
  return `${sectionHeading('兼容入口', '兼容端点', '原有端点都在，且都能直接调用：答复卡 JSON、Markdown 导出、通道自检、审计链。每个动作都指向已注册的后端端点。')}
    ${panel('只读端点', `<dl class="receipt-meta">
      <div><dt>答复卡 JSON</dt><dd><a href="/api/answer">GET /api/answer</a></dd></div>
      <div><dt>答复卡 Markdown</dt><dd><a href="/api/report.md">GET /api/report.md</a></dd></div>
      <div><dt>通道自检</dt><dd><code>POST /api/selftest</code></dd></div>
      <div><dt>审计链</dt><dd><a href="/api/audit">GET /api/audit</a> · <a href="/api/audit/verify">校验</a></dd></div>
      <div><dt>实时流</dt><dd><code>GET /api/stream</code></dd></div>
    </dl><p class="muted-copy">自检是只读 Probe；审计校验只读审计日志。封禁类写操作（/api/firewall/*）仍按原有权限与执行层边界保留。</p>`, 'legacy-panel')}`;
}
function renderBlindspotList(list) {
  const seen = new Set();
  const unique = list.filter((b) => {
    const key = `${b.wall || ''}|${b.type || ''}|${b.reason || ''}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  list = unique;
  const content = list.length ? `<div class="blindspot-list">${list.map((b) => `<article class="blindspot-row"><span class="blindspot-marker" aria-hidden="true">?</span><div><strong>${esc(wallLabel(b.wall))} · ${esc(CN.blindspot[b.type] || '未知')}</strong><p>${esc(b.reason || '原因未提供')}</p></div><span class="state-badge" data-state="unknown"><span class="state-symbol" aria-hidden="true"></span>证据不足</span></article>`).join('')}</div>` : emptyState('没有登记盲区', '没有登记不代表没有未知；请查看采集通道状态与回执。');
  return `<section class="blindspot-section" data-blindspot>${content}</section>`;
}
/* BlindspotInquiry：把静默原因规范化为 reason / impact / next_probe / evidence_state。
   数据只来自 /api/answer 的 card.blindspot_inquiries（与 CLI --answer 同一构建器），
   首屏以可展开证据段呈现，零信号不会被写成守住。 */
function renderInquiryList(list) {
  const rows = safeArray(list);
  if (!rows.length) return emptyState('没有盲区问询', '没有问询不代表全部覆盖；请对照通道自检与当前回执。');
  const content = rows.map(inquiry => {
    const reason = text(inquiry.reason);
    const state = text(inquiry.evidence_state);
    const reasonLabel = CardUI.inquiryLabel[reason] || reason || '未知原因';
    const reasonSymbol = CardUI.inquirySymbol[reason] || '·';
    const stateLabel = CardUI.evidenceStateLabel[state] || state || '未知证据状态';
    const stateSymbol = CardUI.evidenceStateSymbol[state] || '?';
    const collector = hasValue(inquiry.collector) ? ` · <code>${esc(inquiry.collector)}</code>` : '';
    return `<details class="inquiry-item" data-blindspot-inquiry data-reason="${esc(reason)}" data-evidence-state="${esc(state)}">
      <summary><span class="inquiry-title"><strong>${esc(wallLabel(inquiry.wall))}</strong> · <span class="inquiry-reason">${esc(reasonSymbol)} ${esc(inquiry.reason)} · ${esc(reasonLabel)}</span>${collector}</span><span class="inquiry-state" data-state="${esc(state)}"><span class="state-symbol" aria-hidden="true"></span>${esc(stateSymbol)} ${esc(stateLabel)}<code>${esc(state)}</code></span></summary>
      <div class="inquiry-body">
        <p class="inquiry-field"><span>影响</span><span class="inquiry-impact">${esc(inquiry.impact || '影响未提供')}</span></p>
        <p class="inquiry-field"><span>下一步探测</span><span class="inquiry-next">${esc(inquiry.next_probe || '下一步探测未提供')}</span></p>
      </div>
    </details>`;
  }).join('');
  return `<section class="blindspot-section" data-blindspot>${content}</section>`;
}
function renderEvidenceList(list) { return `<div class="evidence-list">${list.map(item => evidenceLine(item)).join('')}</div>`; }
function unknownItemsCopy(items) {
  const count = items.filter(item => item.state === 'unknown').length;
  return count ? `当前有 ${count} 个对象没有足够证据或原始引用。缺少 rawRef 的条目统一标记为未复核。` : '当前没有可读的未知对象；这不是“全部已验证”的声明。';
}

function renderView(view) {
  S.view = view || S.view;
  $$('.nav-link').forEach(link => link.classList.toggle('active', link.dataset.view === S.view));
  let html;
  if (S.state === 'booting') html = '<div class="state-panel booting"><span class="spinner" aria-hidden="true"></span><h1>正在读取本机证据</h1><p>来源：/api/overview、/api/views、/api/barrier</p></div>';
  else if (S.state === 'error') html = degradedState(S.error || '接口不可达。');
  else if (S.state === 'degraded') html = `${degradedState(S.error || '部分来源不可读。')}<div class="degraded-content">${renderViewContent(S.view)}</div>`;
  else html = renderViewContent(S.view);
  $('#root').innerHTML = html;
  $('#root').setAttribute('aria-busy', 'false');
  announce(`${viewLabel(S.view)}已加载，${S.state === 'degraded' ? '当前为降级状态' : '保留未知与下一步'}`);
}
function renderViewContent(view) {
  if (view === 'barrier') return renderBarrier();
  if (view === 'evidence') return renderEvidence();
  if (view === 'blindspots') return renderBlindspots();
  if (view === 'receipt') return renderReceipt();
  if (view === 'legacy') return renderLegacy();
  return renderInquiry();
}
function viewLabel(view) { return ({ inquiry: '问诊', barrier: '心之壁', evidence: '证据', blindspots: '盲区', receipt: '回执', legacy: '原有能力' })[view] || '页面'; }
function scrollToWall(key) {
  location.hash = 'barrier';
  renderView('barrier');
  requestAnimationFrame(() => {
    const node = document.querySelector(`#wall-${CSS.escape(key)}`);
    if (node) { node.scrollIntoView({ behavior: 'smooth', block: 'center' }); node.classList.add('focus-pulse'); setTimeout(() => node.classList.remove('focus-pulse'), 1200); }
  });
}
function openDetail(itemId, trigger) {
  const item = Adapter.select(itemId);
  if (!item) return;
  S.selectedId = itemId; S.selectedTrigger = trigger || document.activeElement;
  $('#detail-title').textContent = item.label;
  $('#detail-content').innerHTML = `<div class="detail-stack"><div><p class="eyebrow">身份</p><h3>${esc(item.label)}</h3><p>${esc(item.summary)}</p></div><div><p class="eyebrow">原始记录 / 引用</p><p class="evidence-mono">${esc(item.rawRef || '未提供；未复核')}</p></div><div><p class="eyebrow">状态</p>${renderStateBadge(item.state)}<p>${esc(item.detail || '没有额外解释。')}</p></div><div><p class="eyebrow">解释</p><p>AI 或规则解释只能说明已存在的证据对象，不创建证据，也不替换来源。</p></div><div class="detail-actions">${item.actions.map(action => actionButton(action, item.id)).join('')}</div></div>`;
  $('#detail-drawer').hidden = false;
  $('#detail-close').focus();
  announce(`已打开 ${item.label} 的证据详情`);
}
function closeDetail() {
  $('#detail-drawer').hidden = true;
  if (S.selectedTrigger && typeof S.selectedTrigger.focus === 'function') S.selectedTrigger.focus();
  S.selectedTrigger = null;
}

function bindEvents() {
  $('#nav').addEventListener('click', event => {
    const link = event.target.closest('[data-view]');
    if (!link) return;
    event.preventDefault();
    const view = link.dataset.view;
    location.hash = view;
    renderView(view);
  });
  window.addEventListener('hashchange', () => {
    const view = (location.hash || '#inquiry').slice(1);
    if (['inquiry', 'barrier', 'evidence', 'blindspots', 'receipt', 'legacy'].includes(view)) renderView(view);
  });
  $('#btn-refresh').addEventListener('click', () => loadData(true));
  $('#btn-selftest').addEventListener('click', () => perform('selftest'));
  $('#detail-close').addEventListener('click', closeDetail);
  document.addEventListener('keydown', event => { if (event.key === 'Escape' && !$('#detail-drawer').hidden) closeDetail(); });
  document.addEventListener('click', event => {
    const open = event.target.closest('[data-open-item]');
    if (open) { openDetail(open.dataset.openItem, open); return; }
    const line = event.target.closest('.evidence-line');
    if (line && !event.target.closest('button')) { openDetail(line.dataset.itemId, line); return; }
    const wall = event.target.closest('[data-wall-goto]');
    if (wall) { scrollToWall(wall.dataset.wallGoto); return; }
    const provenance = event.target.closest('[data-provenance-view]');
    if (provenance) { S.evidenceFocus = provenance.dataset.provenanceFocus || ''; location.hash = provenance.dataset.provenanceView; renderView(provenance.dataset.provenanceView); return; }
    const action = event.target.closest('[data-action]');
    if (action) {
      if (action.dataset.action === 'refresh') loadData(true);
      else if (action.dataset.action === 'clear-filter') { S.filter = ''; S.evidenceFocus = ''; Adapter.filter(''); renderView('evidence'); }
      else if (action.dataset.action === 'clear-focus') { S.evidenceFocus = ''; renderView('evidence'); }
      else perform(action.dataset.action);
    }
    const itemAction = event.target.closest('[data-item-action]');
    if (itemAction && itemAction.dataset.itemAction === 'open-raw') openRaw(itemAction.dataset.itemId, itemAction);
  });
  document.addEventListener('input', event => {
    if (event.target.id !== 'evidence-search') return;
    Adapter.filter(event.target.value);
    renderView('evidence');
    const input = $('#evidence-search');
    if (input) { input.focus(); input.setSelectionRange(input.value.length, input.value.length); }
  });
  $('#theme-picker').addEventListener('click', event => {
    const button = event.target.closest('[data-theme]');
    if (button) applyTheme(button.dataset.theme);
  });
}
async function openRaw(itemId, trigger) {
  try {
    const result = await Adapter.openRaw(itemId);
    if (!result.ok) { openDetail(itemId, trigger); toast(result.reason, 'warning'); return; }
    openDetail(itemId, trigger);
    $('#detail-content').insertAdjacentHTML('beforeend', `<pre class="raw-record">${esc(JSON.stringify(result.value, null, 2))}</pre>`);
    announce('已打开原始记录');
  } catch (error) { toast(error.message || '原始记录不可读', 'warning'); }
}
async function perform(actionId) {
  try {
    const result = await Adapter.perform(actionId, {});
    toast(result.receipt, result.ok ? 'normal' : 'warning');
    announce(result.receipt);
    if (result.url) { window.open(result.url, '_blank', 'noopener'); return; }
    if (actionId === 'selftest') renderView(S.view);
  } catch (error) { toast(error.message || '动作失败', 'warning'); announce('动作失败：' + (error.message || '未知原因')); }
}
function applyTheme(theme) {
  const selected = theme === 'light' ? 'light' : 'dark';
  document.documentElement.dataset.theme = selected;
  $$('#theme-picker [data-theme]').forEach(button => button.setAttribute('aria-pressed', String(button.dataset.theme === selected)));
  try { localStorage.setItem('atfield.glass.theme', selected); } catch (e) {}
}
async function loadVersion() {
  try {
    const version = await API('/api/version');
    if (version?.version) { $('#build').textContent = `版本 ${version.version}`; $('#build').hidden = false; }
  } catch (e) { /* 版本缺失不制造成功文案 */ }
}
async function loadData(announceRefresh = false) {
  S.state = 'booting';
  renderView(S.view);
  const result = await Adapter.load();
  S.state = result.state; S.error = result.error; S.overview = result.overview; S.views = result.views; S.barrier = result.barrier; S.card = result.card; S.items = result.items; S.visibleItems = S.filter ? Adapter.filter(S.filter) : S.items.slice();
  $('#connection-dot').className = `status-dot ${S.state === 'ready' || S.state === 'empty' ? 'live' : 'degraded'}`;
  $('#connection-text').textContent = S.state === 'ready' ? '来源已读取' : S.state === 'empty' ? '来源为空' : '来源降级 / 未知';
  $('#host').textContent = unknown(S.overview?.host, '主机来源未提供');
  const st = collectorStrength();
  const platformChip = $('#platform-chip');
  if (platformChip) platformChip.textContent = `平台 ${platformLabel(S.card?.platform || S.overview?.platform || S.barrier?.platform)}`;
  const strengthChip = $('#strength-chip');
  if (strengthChip) {
    strengthChip.textContent = st.total ? `检测强度 ${st.available}/${st.total} 通道` : '检测强度 未读';
    // 状态色只用于「未知」这一处（虚线）；全部可用时回落到中性 token，不抢强调色。
    strengthChip.className = st.total && st.available === st.total ? 'chip' : 'chip chip--unknown';
  }
  renderView(S.view);
  if (announceRefresh) announce(S.state === 'ready' ? '已重新读取真实 API' : `真实 API 返回 ${S.state} 状态`);
}
function showLogin(message) {
  const login = $('#login');
  if (login) login.hidden = false;
  const error = $('#login-err');
  if (error) error.textContent = message || '';
  const user = $('#login-user');
  if (user) user.focus();
}
function hideLogin() { $('#login').hidden = true; }
async function loadMe() {
  try { const me = await API('/api/auth/me'); hideLogin(); return Boolean(me); } catch (error) { if (error.message === '未登录') return false; return true; }
}
function initTheme() {
  let theme = 'dark';
  try { const saved = localStorage.getItem('atfield.glass.theme'); if (saved === 'light' || saved === 'dark') theme = saved; } catch (e) {}
  applyTheme(theme);
}
const loginForm = $('#login-form');
if (loginForm) loginForm.addEventListener('submit', event => {
  event.preventDefault();
  $('#login-err').textContent = 'Go Web UI 保留原有登录边界；当前静态入口没有新增登录路由。';
});
window.addEventListener('DOMContentLoaded', async () => {
  initTheme(); bindEvents(); await loadMe(); await loadVersion();
  const initial = (location.hash || '#inquiry').slice(1);
  S.view = ['inquiry', 'barrier', 'evidence', 'blindspots', 'receipt', 'legacy'].includes(initial) ? initial : 'inquiry';
  await loadData();
});
