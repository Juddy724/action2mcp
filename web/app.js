'use strict';
const $ = (s, el = document) => el.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let STATUS = {};
let ROUTE = '';
let renderEpoch = 0;

async function api(method, path, body) {
  const opt = { method, headers: {} };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = typeof body === 'string' ? body : JSON.stringify(body); }
  const r = await fetch(path, opt);
  const t = await r.text();
  let j; try { j = t ? JSON.parse(t) : {}; } catch { j = { error: t }; }
  if (!r.ok) { const e = new Error(j.error || ('HTTP ' + r.status)); e.status = r.status; throw e; }
  return j;
}
function toast(msg, ms = 2600) { const t = $('#toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove('show'), ms); }
function openModal(html) {
  const body = $('#modal-body');
  body.innerHTML = html;
  $('#modal').classList.remove('hidden');
  mountPageLists(body);
}
function closeModal() { $('#modal').classList.add('hidden'); $('#modal-body').innerHTML = ''; }
function methodBadge(m) { return `<span class="badge m-${esc(m)}">${esc(m)}</span>`; }
function shortURL(u) { try { const x = new URL(u); return x.pathname + x.search; } catch { return u; } }
function hostOf(u) { try { return new URL(u).host; } catch { return ''; } }
function applyDefaultScheme(raw) {
  const s = String(raw || '').trim();
  if (!s || s.includes('://')) return s;
  const auth = s.split(/[/?#]/)[0];
  let scheme = 'https://';
  try {
    const u = new URL('http://' + auth);
    const h = (u.hostname || '').replace(/\.$/, '').toLowerCase();
    const port = u.port || '';
    const isLocal = h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local');
    const m4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    let isPrivIP = false;
    if (m4) {
      const [a, b] = [Number(m4[1]), Number(m4[2])];
      isPrivIP = a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
    } else if (h === '[::1]' || h === '::1') {
      isPrivIP = true;
    }
    if (isLocal || isPrivIP || (port && port !== '443')) scheme = 'http://';
  } catch {}
  return scheme + s;
}
function fmtSize(n) { if (!n) return '-'; if (n < 1024) return n + ' B'; return (n / 1024).toFixed(1) + ' KB'; }
function pretty(s) { if (!s) return ''; try { return JSON.stringify(JSON.parse(s), null, 2); } catch { return s; } }

const PAGE_SIZES = [25, 50, 100];
const listPages = new Map();
const mountedListDraws = new WeakMap();

function listPage(key) {
  if (!listPages.has(key)) listPages.set(key, { page: 1, pageSize: PAGE_SIZES[0] });
  return listPages.get(key);
}

function listURL(path, key, filters = {}) {
  const state = listPage(key);
  const query = new URLSearchParams({ ...filters, page: state.page, page_size: state.pageSize });
  return path + '?' + query;
}

function sliceList(items, key) {
  const { page, pageSize } = listPage(key);
  const last = Math.max(1, Math.ceil(items.length / pageSize));
  const current = Math.min(page, last);
  const start = (current - 1) * pageSize;
  return { items: items.slice(start, start + pageSize), total: items.length, page: current, page_size: pageSize };
}

function listPager(key, data, label, redraw = () => render(true)) {
  const state = listPage(key);
  state.page = data.page;
  state.pageSize = data.page_size;
  state.last = Math.max(1, Math.ceil(data.total / data.page_size));
  state.redraw = redraw;
  const start = (data.page - 1) * data.page_size + 1;
  const range = data.total ? `第 ${start}–${Math.min(start + data.page_size - 1, data.total)} 条，共 ${data.total} 条` : '共 0 条';
  return `<div class="list-pager" data-list-pager="${esc(key)}" role="group" aria-label="${esc(label)}分页">
    <span class="list-range" aria-live="polite">${range}</span>
    <div class="list-pager-controls">
      <label>每页 <select data-page-size aria-label="每页条数">${PAGE_SIZES.map(size => `<option value="${size}" ${size === state.pageSize ? 'selected' : ''}>${size}</option>`).join('')}</select> 条</label>
      <button type="button" class="sm" data-page-step="-1" ${state.page <= 1 ? 'disabled' : ''}>上一页</button>
      <label>第 <input type="number" data-page-number aria-label="页码" min="1" max="${state.last}" value="${state.page}" ${state.last === 1 ? 'disabled' : ''}> / ${state.last} 页</label>
      <button type="button" class="sm" data-page-step="1" ${state.page >= state.last ? 'disabled' : ''}>下一页</button>
    </div>
  </div>`;
}

async function changeListPage(control) {
  const pager = control.closest('[data-list-pager]');
  const state = listPages.get(pager?.dataset.listPager);
  if (!state || state.loading) return;
  const previous = state.page;
  const previousSize = state.pageSize;
  if (control.hasAttribute('data-page-size')) {
    state.pageSize = Number(control.value);
    state.page = 1;
  } else {
    const number = control.hasAttribute('data-page-number')
      ? Math.trunc(Number(control.value)) || 1
      : state.page + Number(control.dataset.pageStep);
    state.page = Math.max(1, Math.min(number, state.last));
    if (control.hasAttribute('data-page-number')) control.value = state.page;
  }
  if (state.page === previous && state.pageSize === previousSize) return;
  state.loading = true;
  pager.setAttribute('aria-busy', 'true');
  try {
    await (mountedListDraws.get(pager) || state.redraw)();
  } catch (e) {
    state.page = previous;
    state.pageSize = previousSize;
    if (control.isConnected && control.hasAttribute('data-page-size')) control.value = previousSize;
    if (control.isConnected && control.hasAttribute('data-page-number')) control.value = previous;
    toast('分页加载失败：' + e.message, 5000);
  } finally {
    state.loading = false;
    pager.removeAttribute('aria-busy');
  }
}

document.addEventListener('click', event => {
  const control = event.target.closest('[data-page-step]');
  if (control) changeListPage(control);
});
document.addEventListener('change', event => {
  if (event.target.matches('[data-page-size],[data-page-number]')) changeListPage(event.target);
});
document.addEventListener('keydown', event => {
  if (event.key === 'Enter' && event.target.matches('[data-page-number]')) {
    event.preventDefault();
    event.target.blur();
  }
});

// Keep form rows mounted so edits and selections on other pages are still
// included when the existing form is saved.
function mountListPaging(list, key, label, matches = () => true) {
  const anchor = list.matches('tbody') ? list.closest('table') : list;
  let footer = anchor.nextElementSibling;
  if (footer?.dataset.listFooter !== key) {
    footer = document.createElement('div');
    footer.dataset.listFooter = key;
    anchor.after(footer);
  }
  function draw() {
    if (!list.isConnected) return;
    const rows = [...list.children];
    const page = sliceList(rows.filter(matches), key);
    const visible = new Set(page.items);
    for (const row of rows) {
      row.dataset.listRow = '';
      row.hidden = !visible.has(row);
    }
    footer.innerHTML = listPager(key, page, label);
    mountedListDraws.set(footer.firstElementChild, draw);
    footer.hidden = page.total <= PAGE_SIZES[0];
  }
  mountedListDraws.set(list, draw);
  draw();
}

function mountPageLists(root) {
  for (const list of root.querySelectorAll('[data-page-list]')) {
    mountListPaging(list, list.dataset.pageList, list.dataset.label);
  }
}

// ---------- status bar ----------
async function refreshStatus() {
  try { STATUS = await api('GET', '/api/status'); } catch { $('#statusbar').innerHTML = '<span class="pill">服务未连接</span>'; return; }
  const s = STATUS;
  let h = '';
  if (s.recording) {
    h = `<span class="pill recording"><span class="dot"></span>录制中「${esc(s.recording_name)}」· 已捕获 ${s.captured} 个请求 · ${s.recording_secs}s</span><button class="rec" onclick="stopRec()">■ 结束录制</button>`;
  } else {
    h = s.mcp_mode === 'flat'
      ? `<span class="pill">AI 当前可见 <b style="margin:0 3px">${s.exposed_tools}</b> 个工具</span>`
      : `<span class="pill" title="阶梯模式：AI 先看到 4 个入口工具，再按需加载流程包">阶梯模式 · <b style="margin:0 3px">${s.enabled_packs}</b> 个流程包 / ${s.exposed_tools} 个工具可加载</span>`;
  }
  $('#statusbar').innerHTML = h;
  const upBtn = $('#update-btn');
  if (upBtn) {
    if (s.update && s.update.available && s.update.latest_version) {
      const label = `⬆ 发现新版本 v${s.update.latest_version}`;
      if (upBtn.textContent !== label) upBtn.textContent = label;
      upBtn.hidden = false;
    } else {
      upBtn.hidden = true;
    }
  }
  if (!s.recording && s.last_stop && refreshStatus._lastStopID !== undefined && s.last_stop.recording_id !== refreshStatus._lastStopID) {
    showRecordingStopped(s.last_stop);
    if (ROUTE.startsWith('recordings')) render();
  }
  if (s.recording && ROUTE === 'recordings') { const el = $('#live-count'); if (el) el.textContent = s.captured; }
  if (refreshStatus._lastStopID === undefined) refreshStatus._lastStopID = s.last_stop?.recording_id || 0;
}
setInterval(refreshStatus, 1500);

function showRecordingStopped(info) {
  if (refreshStatus._lastStopID === info.recording_id) return;
  refreshStatus._lastStopID = info.recording_id;
  const login = info.login_detection;
  const notice = login?.detected || login?.action === 'error' ? login : null;
  if (notice) REC_STATE.loginResults[info.recording_id] = notice;
  toast(`录制已结束：捕获 ${info.count} 个请求，${info.useful} 个可能有用${notice ? '。' + notice.message : ''}`, notice ? 6500 : 2600);
}

async function startRec() {
  const name = $('#rec-name').value.trim();
  const url = $('#rec-url').value.trim();
  if (!name) { toast('请先给这次录制起个名字，比如「查询客户」'); $('#rec-name').focus(); return; }
  const b = $('#rec-btn'); b.disabled = true; b.textContent = '正在打开浏览器…';
  try {
    await api('POST', '/api/recordings/start', { name, url });
    localStorage.setItem('a2m_last_url', url);
    toast('已打开专用浏览器，请在里面操作。完成后点击页面右下角「结束录制」');
    await refreshStatus(); render();
  } catch (e) { toast('开始录制失败：' + e.message, 5000); b.disabled = false; b.textContent = '● 开始录制'; }
}
async function stopRec() {
  try { const r = await api('POST', '/api/recordings/stop', { reason: 'console' }); showRecordingStopped(r); await refreshStatus(); location.hash = '#/recordings/' + r.recording_id; render(); }
  catch (e) { toast(e.message); }
}
async function openLogin() {
  const url = prompt('要登录的网站地址（可留空）', localStorage.getItem('a2m_last_url') || '');
  if (url === null) return;
  try { await api('POST', '/api/browser/open', { url }); toast('已打开专用浏览器，登录完成后可以直接关闭窗口'); } catch (e) { toast(e.message, 5000); }
}

// ---------- router ----------
async function render(keepPageOnError = false) {
  const epoch = ++renderEpoch;
  const h = location.hash.replace(/^#\/?/, '') || 'recordings';
  ROUTE = h;
  const top = h.split('/')[0];
  const links = document.querySelectorAll('.console-sidebar a');
  const activeLink = [...links].find(a => a.dataset.nav === top) || links[0];
  links.forEach(a => {
    a.classList.toggle('active', a === activeLink);
    if (a === activeLink) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
  $('#console-location').textContent = h.startsWith('recordings/')
    ? '录制 / 录制详情'
    : activeLink.textContent.trim();
  const app = $('#app');
  try {
    if (h === 'recordings') await pageRecordings(app, epoch);
    else if (h.startsWith('recordings/')) await pageRecording(app, +h.split('/')[1], epoch);
    else if (h === 'tools') await pageTools(app, epoch);
    else if (h === 'approvals') await pageApprovals(app, epoch);
    else if (h === 'packs') await pagePacks(app, epoch);
    else if (h === 'settings') await pageSettings(app, epoch);
    else if (h === 'sites') await pageSites(app, epoch);
    else if (h === 'vault') await pageVault(app, epoch);
    else if (h === 'middleware' || h === 'middleware/audit') await pageMiddleware(app, epoch, h === 'middleware/audit');
    else await pageRecordings(app, epoch);
  } catch (e) {
    if (keepPageOnError === true) throw e;
    if (epoch === renderEpoch) app.innerHTML = `<div class="card notice">加载失败：${esc(e.message)}</div>`;
  }
}
window.addEventListener('hashchange', render);

function scrollToInspector(inspector) {
  if (getComputedStyle(inspector).position !== 'sticky') inspector.scrollIntoView({ block: 'start' });
}

// ---------- approvals ----------
const APPROVAL_TITLE = document.title;
const APPROVAL_SECRET_UNCHANGED = '******（未改动）';
const APPROVAL_STATUS_LABELS = { pending: '待审批', approved: '已通过', edited: '修改后通过', rejected: '已拒绝', timeout: '已超时', cancelled: '已取消' };
const APPROVALS = { pending: [], sessions: new Map(), polling: false, listEpoch: 0, soundEnabled: false, audio: null };
try { APPROVALS.soundEnabled = localStorage.getItem('a2m_approval_sound') === '1'; } catch { }

function updateApprovalSoundButton() {
  const btn = $('#approval-sound');
  if (!btn) return;
  btn.textContent = APPROVALS.soundEnabled ? '提示音已启用 · 试听' : '启用提示音';
  btn.setAttribute('aria-pressed', String(APPROVALS.soundEnabled));
}
function approvalAudioContext() {
  const Audio = window.AudioContext || window.webkitAudioContext;
  if (Audio && !APPROVALS.audio) APPROVALS.audio = new Audio();
  return APPROVALS.audio;
}
async function enableApprovalSound() {
  try {
    const ctx = approvalAudioContext();
    if (!ctx) { toast('当前浏览器不支持提示音'); return; }
    await ctx.resume();
    APPROVALS.soundEnabled = true;
    try { localStorage.setItem('a2m_approval_sound', '1'); } catch { }
    updateApprovalSoundButton();
    playApprovalSound();
  } catch { toast('提示音未能启用，请再次点击重试'); }
}
function playApprovalSound() {
  if (!APPROVALS.soundEnabled) return;
  try {
    const ctx = approvalAudioContext();
    if (!ctx || ctx.state !== 'running') return;
    const tone = ctx.createOscillator(), volume = ctx.createGain(), start = ctx.currentTime;
    tone.type = 'sine'; tone.frequency.setValueAtTime(880, start);
    volume.gain.setValueAtTime(0, start); volume.gain.linearRampToValueAtTime(0.16, start + 0.02); volume.gain.exponentialRampToValueAtTime(0.001, start + 0.24);
    tone.connect(volume); volume.connect(ctx.destination); tone.start(start); tone.stop(start + 0.25);
    tone.onended = () => { tone.disconnect(); volume.disconnect(); };
  } catch { }
}
// A remembered preference still needs a gesture to unlock audio in some browsers.
document.addEventListener('click', () => {
  if (APPROVALS.soundEnabled) {
    try { const ctx = approvalAudioContext(); if (ctx?.state === 'suspended') ctx.resume().catch(() => {}); } catch { }
  }
});
function updateApprovalBanner() {
  const count = APPROVALS.pending.length;
  const banner = $('#approval-banner');
  if (banner) banner.hidden = count === 0;
  const countEl = $('#approval-count');
  if (countEl) countEl.textContent = `有 ${count} 个调用等待审批`;
  document.title = count ? `(${count}) 待审批 · ${APPROVAL_TITLE}` : APPROVAL_TITLE;
  const navLabel = $('#approval-nav-label');
  if (navLabel) navLabel.textContent = count ? `审批中心 (${count})` : '审批中心';
  const badge = $('#approval-pending-badge');
  if (badge) {
    badge.hidden = count === 0;
    badge.textContent = `${count} 条待审批`;
  }
}
function cleanupApprovalSession(id) {
  const numId = Number(id);
  const sess = APPROVALS.sessions.get(numId);
  if (sess) {
    clearTimeout(sess.previewTimer);
    APPROVALS.sessions.delete(numId);
  }
}
async function refreshApprovals(forceHistory = false) {
  if (APPROVALS.polling) return;
  APPROVALS.polling = true;
  const epoch = APPROVALS.listEpoch;
  try {
    const rows = await api('POST', '/api/approvals/list', { status: 'pending' });
    // A decision may finish while this list request is in flight.
    if (epoch !== APPROVALS.listEpoch) return;
    const oldIDs = new Set(APPROVALS.pending.map(p => String(p.id)));
    const newIDs = new Set(rows.map(p => String(p.id)));
    const added = rows.some(p => !oldIDs.has(String(p.id)));
    const removed = [...oldIDs].filter(id => !newIDs.has(id));
    APPROVALS.pending = rows;
    updateApprovalBanner();
    if (added) playApprovalSound();
    for (const id of removed) {
      const sess = APPROVALS.sessions.get(Number(id));
      if (sess && !sess.deciding && ROUTE === 'approvals') {
        toast(`审批 #${id} 已在其他地方结束或已过期`);
      }
      cleanupApprovalSession(Number(id));
    }
    if (ROUTE === 'approvals') {
      syncPendingApprovalsDOM();
      if (removed.length > 0 || forceHistory) {
        await refreshApprovalHistory();
      }
    }
  } catch { /* Server outages must not interrupt work or produce repeated toasts. */ }
  finally { APPROVALS.polling = false; }
}
function openApprovalList() {
  if (location.hash !== '#/approvals') {
    location.hash = '#/approvals';
    return;
  }
  const sec = $('#approval-pending-section');
  if (sec) sec.scrollIntoView({ behavior: 'smooth', block: 'start' });
}
const openApprovalModal = openApprovalList;

function resolveApprovalSession(idOrSession) {
  if (!idOrSession) return null;
  if (typeof idOrSession === 'object' && idOrSession.item) return idOrSession;
  return APPROVALS.sessions.get(Number(idOrSession)) || null;
}
function approvalPreviewText(preview) {
  const p = preview || {};
  const headers = Object.entries(p.headers || {}).map(([k, v]) => k + ': ' + v).join('\n');
  return `${p.method || ''} ${p.url || ''}\n\n请求头\n${headers || '（无）'}\n\n请求体\n${p.body || '（空）'}`;
}
function approvalParamsDirty(session) { return session.fields.some((field, i) => field.value !== session.initial[i]); }
function collectApprovalArgs(session) {
  const args = Object.create(null);
  session.params.forEach((p, i) => {
    // Untouched fields retain the original value on the server, including masks.
    if (session.fields[i].value !== session.initial[i]) args[p.name] = session.fields[i].value;
  });
  return args;
}
function buildPendingApprovalCard(item) {
  const id = Number(item.id);
  const params = item.params || [];
  const initial = params.map(p => p.secret ? APPROVAL_SECRET_UNCHANGED : Object.hasOwn(item.args_display || {}, p.name) ? String(item.args_display[p.name] ?? '') : '');
  const session = { item, params, initial, fields: [], revision: 0, previewRevision: 0, previewRequest: 0, previewHash: item.preview_hash, previewLoading: false, previewError: '', deciding: false };
  APPROVALS.sessions.set(id, session);

  const card = document.createElement('details');
  card.className = 'approval-pending-card';
  card.dataset.approvalId = String(id);
  card.open = true;
  card.innerHTML = `
    <summary class="approval-pending-summary">
      <span class="pill approval-status-pending">待审批 #${esc(id)}</span>
      <b class="approval-pending-title">${esc(item.title || item.tool)}</b>
      <span class="mono small muted">${esc(item.tool)}</span>
      <span class="muted small approval-summary-meta">调用方：${esc(item.client || '未知调用方')} · ${esc(item.ts)}</span>
    </summary>
    <div class="approval-pending-body" id="approval-content-${id}">
      <div class="approval-explanation ${item.explanation ? '' : 'approval-explanation-empty'}">
        <div class="approval-section-label">AI 操作解释说明与影响分析</div>
        <div class="approval-explanation-text">${item.explanation ? esc(item.explanation) : '<span class="muted">AI 未提供操作解释说明</span>'}</div>
      </div>
      <div class="approval-section-label">调用参数</div>
      <div class="approval-params" data-page-list="approval-params-${id}" data-label="调用参数">${params.map((p, i) => `<label for="approval-arg-${id}-${i}"><span class="mono">${esc(p.name)}</span>${p.required ? ' *' : ''} <span class="muted small">${esc(p.type)}</span>
        ${p.description ? `<span class="muted small approval-param-hint">${esc(p.description)}</span>` : ''}
        ${p.secret ? `<input id="approval-arg-${id}-${i}" class="approval-arg" type="password" autocomplete="new-password" spellcheck="false"><span class="muted small approval-param-hint">保留 ${esc(APPROVAL_SECRET_UNCHANGED)} 沿用原值；输入新值可替换。</span>` : `<textarea id="approval-arg-${id}-${i}" class="approval-arg" rows="2" spellcheck="false"></textarea>${p.default ? `<span class="muted small approval-param-hint">未传入时使用默认值：${esc(p.default)}</span>` : ''}`}</label>`).join('') || '<div class="muted small">这个工具没有业务参数</div>'}</div>
      <details class="approval-preview-details" id="approval-preview-details-${id}">
        <summary class="approval-preview-summary">请求预览（<span class="mono">${esc(item.preview?.method || '')} ${esc(shortURL(item.preview?.url || ''))}</span>）</summary>
        <div class="approval-preview-box">
          <div class="row approval-preview-heading"><span id="approval-preview-state-${id}" class="small muted grow" role="status"></span><button type="button" id="approval-refresh-${id}" class="sm" onclick="refreshApprovalPreview(${id})">刷新预览</button></div>
          <pre id="approval-preview-${id}"></pre>
        </div>
      </details>
      <label for="approval-feedback-${id}" class="approval-feedback-label">告诉 AI 的意见（拒绝时必填）</label>
      <textarea id="approval-feedback-${id}" class="approval-feedback-input" rows="2" placeholder="例如：请先核对参数，再重新调用"></textarea>
      <div class="row approval-actions">
        <button type="button" id="approval-approve-${id}" class="pri" onclick="decideApproval(${id}, 'approve')">通过</button>
        <button type="button" id="approval-edit-${id}" class="pri" onclick="decideApproval(${id}, 'edit')">修改后通过</button>
        <button type="button" id="approval-reject-${id}" class="danger" onclick="decideApproval(${id}, 'reject')">拒绝并告诉 AI</button>
        <span id="approval-action-hint-${id}" class="muted small"></span>
      </div>
    </div>`;

  session.fields = params.map((p, i) => {
    const field = card.querySelector(`#approval-arg-${id}-${i}`);
    field.value = initial[i];
    // Textareas normalize line endings; untouched values still use the snapshot.
    initial[i] = field.value;
    field.addEventListener('input', () => approvalParamsChanged(session));
    if (p.secret) field.addEventListener('focus', () => { if (field.value === APPROVAL_SECRET_UNCHANGED) field.select(); });
    return field;
  });
  const previewEl = card.querySelector(`#approval-preview-${id}`);
  if (previewEl) previewEl.textContent = approvalPreviewText(item.preview);
  return { card, session };
}
function syncPendingApprovalsDOM() {
  const listEl = $('#approval-pending-list');
  if (!listEl) return;
  updateApprovalBanner();
  const page = sliceList(APPROVALS.pending, 'approval-pending');
  const pager = $('#approval-pending-pager');
  const signature = `${page.page}/${page.page_size}/${page.total}`;
  if (pager.dataset.pageSignature !== signature) {
    pager.innerHTML = listPager('approval-pending', page, '待审批列表', syncPendingApprovalsDOM);
    pager.dataset.pageSignature = signature;
  }
  if (APPROVALS.pending.length === 0) {
    for (const id of [...APPROVALS.sessions.keys()]) cleanupApprovalSession(id);
    listEl.innerHTML = '<div class="empty approval-pending-empty">当前没有待审批的调用</div>';
    return;
  }
  listEl.querySelector('.approval-pending-empty')?.remove();
  const activeIDs = new Set(APPROVALS.pending.map(p => Number(p.id)));
  const visibleIDs = new Set(page.items.map(p => Number(p.id)));
  for (const el of [...listEl.querySelectorAll('.approval-pending-card[data-approval-id]')]) {
    const elId = Number(el.dataset.approvalId);
    if (!activeIDs.has(elId)) {
      cleanupApprovalSession(elId);
      el.remove();
    } else {
      el.hidden = !visibleIDs.has(elId);
    }
  }
  let next = listEl.firstElementChild;
  for (const item of page.items) {
    const id = Number(item.id);
    const existingCard = listEl.querySelector(`.approval-pending-card[data-approval-id="${id}"]`);
    if (existingCard && APPROVALS.sessions.has(id)) {
      APPROVALS.sessions.get(id).item.nonce = item.nonce;
      if (existingCard !== next) listEl.insertBefore(existingCard, next);
      next = existingCard.nextElementSibling;
      continue;
    }
    const { card, session } = buildPendingApprovalCard(item);
    listEl.insertBefore(card, next);
    mountPageLists(card);
    updateApprovalControls(session);
    if (!session.previewHash) refreshApprovalPreview(session);
  }
}
function updateApprovalControls(idOrSession) {
  const session = resolveApprovalSession(idOrSession);
  if (!session || APPROVALS.sessions.get(Number(session.item.id)) !== session) return;
  const id = Number(session.item.id);
  const changed = approvalParamsDirty(session), busy = session.deciding;
  const ready = session.previewRevision === session.revision && !!session.previewHash;
  session.fields.forEach(field => { field.disabled = busy; });
  const fb = $(`#approval-feedback-${id}`);
  if (fb) fb.disabled = busy;
  const btnApprove = $(`#approval-approve-${id}`);
  if (btnApprove) btnApprove.disabled = busy || changed || session.previewLoading;
  const btnEdit = $(`#approval-edit-${id}`);
  if (btnEdit) btnEdit.disabled = busy || !changed || session.previewLoading;
  const btnReject = $(`#approval-reject-${id}`);
  if (btnReject) btnReject.disabled = busy;
  const btnRefresh = $(`#approval-refresh-${id}`);
  if (btnRefresh) btnRefresh.disabled = busy || session.previewLoading;
  const content = $(`#approval-content-${id}`);
  if (content) content.setAttribute('aria-busy', String(busy));
  const preview = $(`#approval-preview-${id}`);
  if (preview) {
    preview.classList.toggle('stale', !ready);
    preview.setAttribute('aria-busy', String(session.previewLoading));
  }
  const state = $(`#approval-preview-state-${id}`);
  if (state) {
    state.className = 'small grow ' + (session.previewError ? 'st-bad' : 'muted');
    state.textContent = session.previewError || (ready ? '以下是当前参数的请求预览。' : '预览尚未更新，请等待或点击“刷新预览”。');
  }
  const hint = $(`#approval-action-hint-${id}`);
  if (hint) {
    hint.textContent = busy ? '正在提交审批决定…' : changed ? '参数已修改，请核对预览后点击“修改后通过”。' : '“通过”将执行本次调用的原始参数。';
  }
}
function approvalParamsChanged(idOrSession) {
  const session = resolveApprovalSession(idOrSession);
  if (!session || APPROVALS.sessions.get(Number(session.item.id)) !== session) return;
  const id = Number(session.item.id);
  const details = $(`#approval-preview-details-${id}`);
  if (details) details.open = true;
  session.revision++; session.previewLoading = false; session.previewError = '';
  clearTimeout(session.previewTimer);
  session.previewTimer = setTimeout(() => refreshApprovalPreview(session), 300);
  updateApprovalControls(session);
}
async function refreshApprovalPreview(idOrSession) {
  const session = resolveApprovalSession(idOrSession);
  if (!session || APPROVALS.sessions.get(Number(session.item.id)) !== session) return false;
  const id = Number(session.item.id);
  clearTimeout(session.previewTimer);
  const revision = session.revision, request = ++session.previewRequest;
  session.previewLoading = true; session.previewError = '';
  updateApprovalControls(session);
  const current = () => APPROVALS.sessions.get(id) === session && session.revision === revision && session.previewRequest === request;
  try {
    const result = await api('POST', `/api/approvals/${encodeURIComponent(id)}/preview`, { args: collectApprovalArgs(session), nonce: session.item.nonce });
    if (!current()) return false;
    const previewEl = $(`#approval-preview-${id}`);
    if (previewEl) previewEl.textContent = approvalPreviewText(result.preview);
    session.previewHash = result.preview_hash; session.previewRevision = revision; session.previewLoading = false;
    updateApprovalControls(session);
    return true;
  } catch (e) {
    if (!current()) return false;
    session.previewLoading = false; session.previewHash = '';
    toast('预览失败：' + e.message, 5000);
    if (e.status === 409 || e.status === 404) { forgetApproval(id); refreshApprovals(true); }
    else { session.previewError = e.message; updateApprovalControls(session); refreshApprovals(); }
    return false;
  }
}
function forgetApproval(id) {
  const numId = Number(id);
  APPROVALS.listEpoch++;
  APPROVALS.pending = APPROVALS.pending.filter(p => Number(p.id) !== numId);
  cleanupApprovalSession(numId);
  updateApprovalBanner();
  if (ROUTE === 'approvals') {
    syncPendingApprovalsDOM();
  }
}
async function decideApproval(idOrAction, maybeAction) {
  let id = idOrAction, action = maybeAction;
  if (maybeAction === undefined) {
    action = idOrAction;
    id = APPROVALS.pending[0]?.id;
  }
  const session = resolveApprovalSession(id);
  if (!session || session.deciding) return;
  const numId = Number(session.item.id);
  const fbEl = $(`#approval-feedback-${numId}`);
  const feedback = fbEl ? fbEl.value.trim() : '', changed = approvalParamsDirty(session);
  if (action === 'reject' && !feedback) { toast('拒绝时请填写告诉 AI 的意见'); fbEl?.focus(); return; }
  if (action === 'approve' && changed) { toast('参数已修改，请点击“修改后通过”'); return; }
  if (action === 'edit' && !changed) return;
  if (action !== 'reject' && (session.previewRevision !== session.revision || !session.previewHash)) {
    const details = $(`#approval-preview-details-${numId}`);
    if (details) details.open = true;
    if (await refreshApprovalPreview(session)) toast('请求预览已更新，请核对后再次确认', 5000);
    return;
  }
  session.deciding = true;
  clearTimeout(session.previewTimer);
  updateApprovalControls(session);
  try {
    await api('POST', `/api/approvals/${encodeURIComponent(numId)}/decide`, { action, args: collectApprovalArgs(session), feedback, nonce: session.item.nonce, preview_hash: session.previewHash || '' });
    toast(action === 'reject' ? '已拒绝，意见已交给 AI' : action === 'edit' ? '已修改参数并通过审批，已移入审批记录' : '已通过审批，已移入审批记录');
    forgetApproval(numId);
    await refreshApprovalHistory();
    refreshApprovals();
    if (action !== 'reject') {
      setTimeout(() => { if (ROUTE === 'approvals') refreshApprovalHistory(); }, 1200);
    }
  } catch (e) {
    if (APPROVALS.sessions.get(numId) !== session) return;
    toast(e.message, 5000);
    if (e.status === 409 && e.message.includes('预览已过期')) {
      session.previewHash = ''; session.previewRevision = -1;
      const details = $(`#approval-preview-details-${numId}`);
      if (details) details.open = true;
      if (await refreshApprovalPreview(session)) toast('预览已过期，已刷新，请核对后再次确认', 5000);
    } else if (e.status === 409 || e.status === 404) { forgetApproval(numId); refreshApprovals(true); }
    else refreshApprovals(true);
  } finally {
    if (APPROVALS.sessions.get(numId) === session) {
      session.deciding = false;
      if (!APPROVALS.pending.some(p => Number(p.id) === numId)) {
        toast('当前审批已在其他地方结束或已过期');
        forgetApproval(numId);
        refreshApprovalHistory();
      } else {
        updateApprovalControls(session);
      }
    }
  }
}
function renderApprovalHistoryHTML(rows) {
  const historyRows = (rows || []).filter(item => item.status !== 'pending');
  if (!historyRows.length) return '<div class="empty">还没有已处理的审批记录</div>';
  return `<div tabindex="0" role="region" aria-labelledby="approval-history-heading" class="approval-history-scroll"><table class="approval-history"><thead><tr><th scope="col">时间</th><th scope="col">工具 / 调用方</th><th scope="col">操作说明与影响</th><th scope="col">状态</th><th scope="col">意见</th><th scope="col">最终参数（脱敏）</th><th scope="col">执行结果</th></tr></thead><tbody>${historyRows.map(item => {
    const known = Object.hasOwn(APPROVAL_STATUS_LABELS, item.status);
    const args = item.final_args_display || item.args_display || {};
    return `<tr><td class="small approval-time">${esc(item.ts)}${item.decided_at ? `<div class="muted small">决定于 ${esc(item.decided_at)}</div>` : ''}</td>
      <td><b class="mono">${esc(item.tool)}</b><div>${esc(item.title)}</div><div class="muted small">${esc(item.client)}</div></td>
      <td class="approval-wrap">${item.explanation ? esc(item.explanation) : '<span class="muted">—</span>'}</td>
      <td><span class="pill ${known ? 'approval-status-' + esc(item.status) : ''}">${esc(known ? APPROVAL_STATUS_LABELS[item.status] : item.status)}</span></td>
      <td class="approval-wrap">${esc(item.feedback || '—')}</td><td><pre>${esc(JSON.stringify(args, null, 2))}</pre></td>${approvalResultCell(item)}</tr>`;
  }).join('')}</tbody></table></div>`;
}
let approvalHistoryEpoch = 0;
async function refreshApprovalHistory(showError = false) {
  const container = $('#approval-history-container');
  if (!container) return;
  const epoch = ++approvalHistoryEpoch;
  try {
    const page = await api('POST', listURL('/api/approvals/list', 'approval-history'), { status: 'history' });
    if (container.isConnected && epoch === approvalHistoryEpoch) container.innerHTML = renderApprovalHistoryPage(page);
  } catch (e) {
    if (showError) throw e;
  }
}
function renderApprovalHistoryPage(page) {
  return renderApprovalHistoryHTML(page.items) +
    listPager('approval-history', page, '审批记录', () => refreshApprovalHistory(true));
}

async function pageApprovals(app, epoch) {
  const [pendingRows, history] = await Promise.all([
    api('POST', '/api/approvals/list', { status: 'pending' }),
    api('POST', listURL('/api/approvals/list', 'approval-history'), { status: 'history' }),
  ]);
  if (epoch !== renderEpoch) return;
  APPROVALS.pending = pendingRows;
  for (const id of [...APPROVALS.sessions.keys()]) cleanupApprovalSession(id);
  app.innerHTML = `
    <div class="card" id="approval-pending-section">
      <div class="row approval-history-heading">
        <h2 class="grow" id="approval-pending-heading">待审批列表 <span id="approval-pending-badge" class="pill approval-status-pending" hidden></span></h2>
        <button type="button" onclick="refreshApprovals(true)">刷新</button>
      </div>
      <p class="muted small">多条待审批调用会同时展示在此列表中。请核对 AI 提交的操作说明与影响分析、调用参数及请求预览；审批完成后会自动转移到下方的「审批记录」中。</p>
      <div id="approval-pending-list" class="approval-pending-list"></div>
      <div id="approval-pending-pager"></div>
    </div>
    <div class="card" id="approval-history-section">
      <div class="row approval-history-heading">
        <h2 class="grow" id="approval-history-heading">审批记录</h2>
        <button type="button" onclick="refreshApprovalHistory()">刷新</button>
      </div>
      <p class="muted small">最近 1000 条已处理的记录。工具、操作说明、参数和执行结果均来自审批时保存的脱敏快照。</p>
      <div id="approval-history-container">${renderApprovalHistoryPage(history)}</div>
    </div>`;
  syncPendingApprovalsDOM();
}
function approvalResultCell(item) {
  const open = item.has_full_result ? `viewApprovalResult(${Number(item.id)})` : '';
  return `<td class="approval-wrap approval-result-cell">${resultPreviewHTML(item.result, open)}</td>`;
}
function resultPreviewHTML(text, open) {
  const preview = text ? `<pre class="approval-result-preview">${esc(text)}</pre>` : '<span class="muted">—</span>';
  const button = open ? `<button type="button" class="sm" onclick="${esc(open)}">查看全部</button>` : '';
  return preview + button;
}
function viewApprovalResult(id) {
  return viewExecutionResult(`/api/approvals/${encodeURIComponent(id)}/result`);
}
async function viewExecutionResult(path) {
  try {
    const data = await api('POST', path, {});
    const text = data.result || '';
    const note = data.truncated ? '<p class="muted small">结果超过 1MB，已截断保存。</p>' : '';
    openModal(`<div class="approval-result-modal"><h3>执行结果</h3>${note}<div class="row approval-result-actions"><button type="button" class="sm" id="approval-result-copy">复制</button></div><pre class="approval-result-full" id="approval-result-full">${esc(text)}</pre></div>`);
    const copy = $('#approval-result-copy');
    if (copy) copy.addEventListener('click', copyExecutionResult);
  } catch (e) {
    toast(e.message || '无法加载执行结果');
  }
}
async function copyExecutionResult() {
  const node = $('#approval-result-full');
  const text = node ? node.textContent : '';
  try {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      if (!legacyCopyText(text)) throw new Error('Copy failed');
    }
    toast('已复制执行结果');
  } catch {
    toast('复制失败，请手动选择文本');
  }
}
updateApprovalSoundButton();
if (window.ResizeObserver) new ResizeObserver(() => {
  document.documentElement.style.setProperty('--console-top-height', $('#console-top').offsetHeight + 'px');
}).observe($('#console-top'));
refreshApprovals();
setInterval(refreshApprovals, 1500);

// ---------- recordings ----------
async function pageRecordings(app, epoch) {
  const page = await api('GET', listURL('/api/recordings', 'recordings'));
  if (epoch !== renderEpoch) return;
  const rec = STATUS.recording;
  const last = localStorage.getItem('a2m_last_url') || '';
  app.innerHTML = `
  <div class="page-heading"><h2>录制一次业务操作</h2></div>
  <div class="card">
    ${rec ? `<div class="row"><span class="pill recording"><span class="dot"></span>正在录制「${esc(STATUS.recording_name)}」，已捕获 <span id="live-count">${STATUS.captured}</span> 个请求</span>
        <button class="rec big" onclick="stopRec()">■ 结束录制</button></div>
        <p class="muted small">在弹出的专用浏览器窗口里操作。结束方式任选：点页面右下角「结束录制」、点这里的按钮、命令行执行 <code>a2m stop</code>，或直接关闭浏览器窗口。</p>`
    : `<div class="hero">
        <label>录制名称（就是这项业务操作叫什么）<input id="rec-name" placeholder="例如：查询客户" onkeydown="if(event.key==='Enter')startRec()"></label>
        <label class="grow">起始网址（可选）<input id="rec-url" style="width:100%" placeholder="http://10.0.1.5:8080 或 https://crm.example.com" value="${esc(last)}" onkeydown="if(event.key==='Enter')startRec()"></label>
        <button id="rec-btn" class="rec big" onclick="startRec()">● 开始录制</button>
      </div>
      <p class="muted small" style="margin-bottom:0">点击后会打开一个专用的浏览器窗口（登录一次以后会记住）。也可以在命令行执行：<code>a2m rec 查询客户 https://crm.example.com</code>　·　只想登录不录制？<a href="javascript:openLogin()">打开浏览器登录</a></p>`}
  </div>
  <div class="card">
    <h3>录制记录</h3>
    <div id="recordings-list">${renderRecordingsList(page)}</div>
  </div>`;
}
function renderRecordingsList(page) {
  const { items: list } = page;
  return `
    ${list.length === 0 ? '<div class="empty">还没有录制。给它起个名字，点「开始录制」试试。</div>' : `
    <div class="table-scroll"><table><thead><tr><th>名称</th><th>时间</th><th>请求</th><th>状态</th><th></th></tr></thead><tbody>
    ${list.map(r => `<tr class="click" onclick="location.hash='#/recordings/${r.id}'">
      <td><b>${esc(r.name)}</b><div class="muted small url">${esc(r.start_url || '')}</div></td>
      <td class="small">${esc(r.created_at)}</td>
      <td><b>${r.useful_count}</b> 个业务请求 <span class="muted small">/ 共 ${r.request_count}</span></td>
      <td>${r.status === 'recording' ? '<span class="pill recording"><span class="dot"></span>录制中</span>' : '<span class="muted">已完成</span>'}</td>
      <td style="text-align:right"><button class="danger" onclick="event.stopPropagation();delRec(${r.id})">删除</button></td></tr>`).join('')}
    </tbody></table></div>`}
    ${listPager('recordings', page, '录制记录', refreshRecordingsList)}`;
}
async function refreshRecordingsList() {
  const container = $('#recordings-list');
  const page = await api('GET', listURL('/api/recordings', 'recordings'));
  if (container?.isConnected) container.innerHTML = renderRecordingsList(page);
}
async function delRec(id) { if (!confirm('删除这条录制？（已保存的工具不受影响）')) return; await api('DELETE', '/api/recordings/' + id); render(); }

let REC_STATE = { id: 0, showNoise: false, sel: 0, pageGroup: '', loginResults: {}, requests: {} };
const NOTE_CATEGORIES = { query: '查询', write: '写操作', auth: '登录认证', config: '配置枚举', page: '页面', noise: '无关' };
function requestOverrideHint(q) {
  const override = q.note?.noise_override;
  if (override == null || override === q.noise_heuristic) return '';
  return (q.note.source === 'agent' ? 'AI 判定为' : '手动判定为') + (override ? '无关' : '业务请求');
}
function requestNoteHTML(q, detail = false) {
  const n = q.note, hint = requestOverrideHint(q);
  return `<div class="request-note" data-note-id="${q.id}" data-note-detail="${detail}">
    <button class="note-purpose" onclick="event.stopPropagation();editRequestNote(this,${q.id})" title="点击编辑作用说明" aria-label="编辑作用说明">${n?.purpose ? esc(n.purpose) : '<span class="muted">未标注</span>'}</button>
    <div class="note-meta">${n?.category ? `<span class="badge note-cat-${esc(n.category)}">${esc(NOTE_CATEGORIES[n.category] || n.category)}</span>` : ''}${n?.useful === true ? '<span class="note-useful" title="完成流程所需的请求" aria-label="流程需要">★</span>' : ''}</div>
    ${hint ? `<div class="note-override small">${esc(hint)}</div>` : ''}
    ${detail && n ? `<div class="muted small">${n.source === 'agent' ? 'AI 标注' : '手动标注'} · ${esc(n.updated_at)}${n.useful === false ? ' · 流程不需要' : ''}</div>` : ''}
  </div>`;
}
function editRequestNote(btn, id) {
  const q = REC_STATE.requests[id] || CUR_REQ?.request;
  if (!q || q.id !== id) return;
  const n = q.note || { purpose: '', category: q.is_login ? 'auth' : q.resource_type === 'Document' ? 'page' : ['GET', 'HEAD', 'WS'].includes(q.method) ? 'query' : 'write' };
  const box = btn.closest('[data-note-id]');
  const triOptions = (value, labels) => [['', labels[0]], ['true', labels[1]], ['false', labels[2]]].map(([v, label]) => `<option value="${v}" ${String(value ?? '') === v ? 'selected' : ''}>${label}</option>`).join('');
  box.innerHTML = `<form class="note-editor" onclick="event.stopPropagation()" onsubmit="event.preventDefault();saveRequestNote(event,${id})" onkeydown="if(event.key==='Escape'){event.stopPropagation();cancelRequestNote(this,${id})}">
    <label>作用说明<textarea name="purpose" placeholder="用一句话说明这个请求做什么，例如：按订单号查询处理进度">${esc(n.purpose)}</textarea></label>
    <label>类别<select name="category">${Object.entries(NOTE_CATEGORIES).map(([k, label]) => `<option value="${k}" ${n.category === k ? 'selected' : ''}>${label}</option>`).join('')}</select></label>
    <label>流程是否需要<select name="useful">${triOptions(n.useful, ['未判断', '★ 流程需要', '流程不需要'])}</select></label>
    <label>放在哪个列表<select name="noise_override">${triOptions(n.noise_override, ['自动判断', '无关请求', '业务请求'])}</select></label>
    <div class="row"><button type="submit" class="pri sm">保存</button><button type="button" class="sm" onclick="cancelRequestNote(this,${id})">取消</button>${q.note ? `<button type="button" class="sm danger" onclick="deleteRequestNote(this,${id})" title="清除说明和判定，恢复自动分类">清除标注</button>` : ''}</div>
  </form>`;
  $('textarea', box).focus();
}
function cancelRequestNote(el, id) {
  const box = el.closest('[data-note-id]');
  const q = REC_STATE.requests[id] || CUR_REQ?.request;
  if (q) box.outerHTML = requestNoteHTML(q, box.dataset.noteDetail === 'true');
}
async function saveRequestNote(event, id) {
  const form = event.currentTarget, fields = new FormData(form);
  const tri = name => fields.get(name) === '' ? null : fields.get(name) === 'true';
  const btn = $('button[type="submit"]', form);
  btn.disabled = true;
  try {
    const n = await api('PUT', `/api/requests/${id}/note`, { purpose: fields.get('purpose').trim(), category: fields.get('category'), useful: tri('useful'), noise_override: tri('noise_override') });
    REC_STATE.sel = id;
    if (n.noise_override === true) REC_STATE.showNoise = true;
    await render();
    toast('作用说明已保存');
  } catch (e) { toast('保存失败：' + e.message, 5000); btn.disabled = false; }
}
async function deleteRequestNote(btn, id) {
  btn.disabled = true;
  try { await api('DELETE', `/api/requests/${id}/note`); await render(); toast('已清除标注，恢复自动分类'); }
  catch (e) { toast('清除失败：' + e.message, 5000); btn.disabled = false; }
}
async function pageRecording(app, id, epoch) {
  if (REC_STATE.id !== id) {
    REC_STATE.id = id;
    REC_STATE.sel = 0;
    REC_STATE.pageGroup = '';
    listPage('recording-business').page = 1;
    listPage('recording-noise').page = 1;
  }
  const path = '/api/recordings/' + id;
  const [d, noisePage] = await Promise.all([
    api('GET', listURL(path, 'recording-business', { group: 'business' })),
    REC_STATE.showNoise ? api('GET', listURL(path, 'recording-noise', { group: 'noise' })) : null,
  ]);
  if (epoch !== renderEpoch) return;
  const useful = d.requests;
  const noise = noisePage?.requests || [];
  const reqs = [...useful, ...noise];
  REC_STATE.requests = Object.fromEntries(reqs.map(q => [q.id, q]));
  const stoppedLogin = STATUS.last_stop?.recording_id === id ? STATUS.last_stop.login_detection : null;
  const login = REC_STATE.loginResults[id] || (stoppedLogin?.action !== 'none' ? stoppedLogin : null);
  const reasons = Object.entries(d.noise_reasons || {});
  const noiseTotal = noisePage?.total ?? reasons.reduce((total, [, count]) => total + count, 0);
  const row = r => `<tr class="click ${REC_STATE.sel === r.id ? 'sel' : ''}" data-id="${r.id}" onclick="selectReq(${r.id}, true)">
      <td>${methodBadge(r.method)}</td>
      <td>${requestNoteHTML(r)}</td>
      <td class="request-path"><button type="button" class="row-title url mono" aria-controls="req-detail" ${REC_STATE.sel === r.id ? 'aria-current="true"' : ''} title="${esc(r.url)}" onclick="event.stopPropagation();selectReq(${r.id}, true)">${esc(shortURL(r.url))}</button><div class="muted small">${esc(hostOf(r.url))} · ${esc(r.resource_type)}${r.noise && !requestOverrideHint(r) ? ' · ' + esc(r.noise_reason) : ''}${r.is_login ? ' · <span class="badge login-badge">登录请求</span>' : ''}</div></td>
      <td class="${r.status >= 200 && r.status < 400 ? 'st-ok' : 'st-bad'}">${r.status || '-'}</td>
      <td class="small muted">${fmtSize(r.resp_size)}</td></tr>`;
  const table = rows => `<table class="request-table"><colgroup><col class="request-method-col"><col class="request-purpose-col"><col><col class="request-status-col"><col class="request-size-col"></colgroup><thead><tr><th>方法</th><th>作用</th><th>接口地址</th><th>状态</th><th>响应大小</th></tr></thead><tbody>${rows.map(row).join('')}</tbody></table>`;
  app.innerHTML = `
  <div class="workspace-split">
    <section class="workspace-main" aria-labelledby="recording-title">
      <div class="page-heading">
        <div><h2 id="recording-title">${esc(d.recording.name)}</h2><p class="muted small">${esc(d.recording.created_at)} · ${d.recording.status === 'recording' ? '录制中…' : '已完成'}</p></div>
        <div class="row"><a class="btn" href="#/recordings">← 返回</a><button onclick="detectRecLogin(this,${id})" ${d.recording.status === 'recording' ? 'disabled' : ''} title="从录制中的企业微信登录流程识别并补充登录配置">加入登录中心</button><button onclick="render()">刷新</button></div>
      </div>
      ${login ? `<div class="${login.detected && login.action !== 'suggestion' ? 'ok-notice' : 'notice'}" id="recording-login-notice" role="status">${esc(login.message)}${login.site_id ? '。<a href="#/sites">查看登录中心 →</a>' : ''}</div>` : ''}
      ${d.recording.summary ? `<div class="recording-summary"><h3>这次操作的作用</h3><p>${esc(d.recording.summary)}</p></div>` : ''}
      <div class="recording-list-heading"><h3>业务请求（${d.total}）</h3><p class="muted small">点击作用可编辑说明，点击接口可查看请求详情。</p></div>
      ${useful.length ? `<div class="table-scroll">${table(useful)}</div>` : '<div class="empty">没有识别出业务请求，可以展开下面的无关请求看看。</div>'}
      ${listPager('recording-business', d, '业务请求', () => changeRecordingPage('business'))}
      <button class="collapse-h" onclick="REC_STATE.showNoise=!REC_STATE.showNoise;render()" aria-expanded="${REC_STATE.showNoise}">${REC_STATE.showNoise ? '▾' : '▸'} 无关请求（${noiseTotal}）
        <span class="small">${reasons.map(([k, v]) => esc(k) + ' ' + v).join(' · ')}</span></button>
      ${noisePage ? `${noise.length ? `<div class="table-scroll">${table(noise)}</div>` : '<div class="empty">没有无关请求</div>'}
        ${listPager('recording-noise', noisePage, '无关请求', () => changeRecordingPage('noise'))}` : ''}
    </section>
    <aside class="workspace-inspector" id="req-detail" aria-label="请求详情"><h3>请求详情</h3><div class="empty">选择一条请求查看详情</div></aside>
  </div>`;
  const first = REC_STATE.pageGroup === 'noise' ? noise[0] : (useful[0] || noise[0]);
  REC_STATE.pageGroup = '';
  if (REC_STATE.sel || first) await selectReq(REC_STATE.sel || first.id);
}
async function changeRecordingPage(group) {
  const selected = REC_STATE.sel;
  REC_STATE.sel = 0;
  REC_STATE.pageGroup = group;
  try { await render(true); }
  catch (e) { REC_STATE.sel = selected; REC_STATE.pageGroup = ''; throw e; }
}
async function detectRecLogin(btn, id) {
  btn.disabled = true; btn.textContent = '正在识别…';
  try {
    const r = await api('POST', '/api/recordings/' + id + '/detect-login');
    REC_STATE.loginResults[id] = r;
    toast(r.message, 6500);
    if (ROUTE === 'recordings/' + id) await render();
  } catch (e) { toast(e.message, 5000); }
  finally { if (btn.isConnected) { btn.disabled = false; btn.textContent = '加入登录中心'; } }
}
let CUR_REQ = null;
async function selectReq(id, reveal = false) {
  const detail = $('#req-detail');
  if (!detail) return;
  REC_STATE.sel = id;
  document.querySelectorAll('.request-table tr[data-id]').forEach(tr => {
    const active = +tr.dataset.id === id;
    tr.classList.toggle('sel', active);
    const btn = $('button[aria-controls="req-detail"]', tr);
    if (active) btn.setAttribute('aria-current', 'true');
    else btn.removeAttribute('aria-current');
  });
  detail.innerHTML = '<h3>请求详情</h3><div class="empty" role="status">正在加载请求…</div>';
  let d;
  try {
    d = await api('GET', '/api/requests/' + id);
  } catch (e) {
    if (detail.isConnected && REC_STATE.sel === id) {
      detail.innerHTML = `<h3>请求详情</h3><div class="notice" role="alert">${esc(e.message)}</div>`;
    }
    return;
  }
  if (!detail.isConnected || REC_STATE.sel !== id) return;
  CUR_REQ = d;
  const q = d.request;
  const ws = q.resource_type === 'WebSocket' || q.method === 'WS';
  const hdrCell = (k, v) => {
    if (/cookie|authorization/i.test(k)) {
      if (ws) return '******';
      const s = String(v);
      return s.slice(0, 40) + (s.length > 40 ? '…' : '');
    }
    return v;
  };
  const hdrs = (h, key, label) => `<table class="kv"><tbody data-page-list="${key}" data-label="${label}">${Object.entries(h || {}).sort().map(([k, v]) => `<tr><td>${esc(k)}</td><td class="mono">${esc(hdrCell(k, v))}</td></tr>`).join('')}</tbody></table>`;
  detail.innerHTML = `
    <div class="inspector-heading"><h3>请求详情</h3>
      <div class="row"><button class="pri" onclick="openToolEditorFromReq()">保存为工具</button>${ws ? '<button onclick="saveRecordedWS()">保存为 WebSocket 连接</button>' : ''}</div></div>
    <div class="row request-endpoint">${methodBadge(q.method)}<span class="mono">${esc(q.url)}</span></div>
    <div class="row"><b class="${q.status < 400 ? 'st-ok' : 'st-bad'}">${q.status || '-'}</b><span class="muted small">${esc(q.resource_type)} · ${esc(q.ts)}</span></div>
    <section class="request-note-panel" aria-label="接口作用说明"><h3>作用说明</h3>${requestNoteHTML(q, true)}</section>
    ${ws ? `<div class="notice">这是一条 WebSocket 连接。可以把带 SQL 的出站消息保存为「工具」（走 SQL 护栏和审批），也可以保存为中间件「WebSocket 连接」。保存为工具时不会写入登录令牌，调用时从本机已收获的请求头注入。</div>` : ''}
    ${q.is_login ? `<div class="ok-notice login-box">🔑 这看起来是一个<b>登录请求</b>（密码已在页面上隐藏）。保存后，账号密码会加密存进「配置管理」，以后这个网站登录过期时会自动用它重新登录，AI 看不到账号密码。
      <div class="row" style="margin-top:8px"><button class="pri" onclick="saveLoginReq(${q.id})">保存为登录配置</button></div></div>` : ''}
    ${q.noise ? `<div class="notice">${esc(requestOverrideHint(q) || ('已被识别为无关请求：' + q.noise_reason))}${ws ? '' : '（如果它其实有用，也可以保存为工具）'}</div>` : ''}
    <div class="tabs"><button class="on" data-t="body" onclick="reqTab(this)">${ws ? '发出的消息' : '请求体'}</button><button data-t="resp" onclick="reqTab(this)">${ws ? '收到的消息' : '响应'}</button><button data-t="hdr" onclick="reqTab(this)">请求头</button><button data-t="rhdr" onclick="reqTab(this)">响应头</button></div>
    <div data-p="body">${q.req_body ? (ws ? wsRender(q.req_body, '→', 'ws-sent', '发出的消息') : `<pre>${esc(pretty(q.req_body))}</pre>`) : '<div class="muted small">无请求体</div>'}</div>
    <div data-p="resp" hidden>${ws ? wsRender(q.resp_body, '←', 'ws-received', '收到的消息') : `<pre>${esc(pretty(q.resp_body)) || '(空)'}</pre>`}</div>
    <div data-p="hdr" hidden>${hdrs(q.req_headers, 'request-headers', '请求头')}</div>
    <div data-p="rhdr" hidden>${hdrs(q.resp_headers, 'response-headers', '响应头')}</div>`;
  mountPageLists(detail);
  if (reveal) scrollToInspector(detail);
}
function wsRender(body, arrow, key, label) {
  let env;
  try { env = JSON.parse(body || ''); } catch { return `<pre>${esc(body || '')}</pre>`; }
  if (!env || env.v !== 1 || !Array.isArray(env.frames)) return `<pre>${esc(pretty(body))}</pre>`;
  const lines = [];
  for (const f of env.frames) {
    const kind = f.op === 1 ? 'text' : f.op === 2 ? 'binary' : ('op ' + f.op);
    let payload = '';
    if (f.op === 1) payload = f.text || '';
    else if (f.op === 2) payload = (f.bytes || 0) + ' 字节';
    lines.push(arrow + ' ' + (f.ts || '') + ' ' + kind + (payload ? '\n' + payload : ''));
  }
  if (env.state === 'closed') lines.push(arrow + ' closed');
  if (env.state === 'error') lines.push(arrow + ' error' + (env.error ? '\n' + env.error : ''));
  if (env.truncated) lines.push('…[已截断，只保留完整的帧]');
  if (!lines.length) return '<pre>(空)</pre>';
  return `<pre class="ws-frame-list" data-page-list="${key}" data-label="${label}">${lines.map(line => `<span>${esc(line)}</span>`).join('')}</pre>`;
}
function wsNameFromURL(url) {
  try { return new URL(url).hostname.replace(/[^\p{L}\p{N}_.\-]/gu, '').slice(0, 40); }
  catch (e) { return ''; }
}
async function saveRecordedWS() {
  const q = CUR_REQ && CUR_REQ.request;
  if (!q) return;
  let u;
  try { u = new URL(q.url); } catch (e) { toast('这条记录没有可用的 WebSocket 地址'); return; }
  if (u.protocol !== 'ws:' && u.protocol !== 'wss:') { toast('只能把 ws:// 或 wss:// 地址保存为 WebSocket 连接'); return; }
  try {
    if (!MW || !MW.perm_defs) MW = await api('GET', '/api/middleware');
    const m = mwDefault('websocket');
    m.name = wsNameFromURL(q.url);
    m.config.url = q.url || '';
    m.config.ws_messages = [];
    m.fromRecording = true;
    m.recordedBody = q.req_body || '';
    openMWEditor(m);
  } catch (e) { toast(e.message, 5000); }
}
function reqTab(btn) {
  const box = btn.closest('#req-detail');
  box.querySelectorAll('.tabs button').forEach(b => b.classList.toggle('on', b === btn));
  box.querySelectorAll('[data-p]').forEach(p => p.hidden = p.dataset.p !== btn.dataset.t);
}

// ---------- tool editor ----------
let EDIT = null; // {tool, candidates, reqId, packs, packSel, envServices}
async function openToolEditorFromReq() {
  const d = CUR_REQ;
  const cands = (d.candidates || []).map(c => ({ ...c, on: c.suggest }));
  EDIT = { reqId: d.request.id, candidates: cands, tool: null, envServices: [] };
  const [_, packs, envSvcs] = await Promise.all([
    redraft(),
    api('GET', '/api/packs'),
    api('GET', '/api/env-services').catch(() => []),
  ]);
  // pre-select the pack(s) the user put the previous recorded tool into (nothing on first use)
  let last = []; try { last = JSON.parse(localStorage.getItem('a2m_last_packs') || '[]'); } catch (e) { }
  EDIT.packs = packs; EDIT.packSel = new Set(packs.filter(p => last.includes(p.id)).map(p => p.id));
  EDIT.envServices = envSvcs || [];
  drawEditor();
}
async function redraft() {
  const params = EDIT.candidates.filter(c => c.on);
  const t = await api('POST', `/api/requests/${EDIT.reqId}/draft`, { params });
  if (EDIT.tool) {
    t.name = EDIT.tool.name || t.name; t.title = EDIT.tool.title || t.title; t.description = EDIT.tool.description || '';
    t.method = EDIT.tool.method; t.approval = EDIT.tool.approval;
    if (EDIT.tool.config) {
      t.config = t.config || {};
      if (EDIT.tool.config.env_service !== undefined) t.config.env_service = EDIT.tool.config.env_service;
      if (EDIT.tool.config.env_param !== undefined) t.config.env_param = EDIT.tool.config.env_param;
    }
  }
  EDIT.tool = t;
}
async function toggleCand(i, on) { EDIT.candidates[i].on = on; collectEditor(); await redraft(); drawEditor(); }
function candName(i, v) { EDIT.candidates[i].name = v.replace(/[^A-Za-z0-9_]/g, '_'); }
function secretCand(c, i) {
  const useRef = c.ref !== '' && c.ref !== undefined && c.ref !== null;
  return `<div class="chk secret-cand"><div>🔒 <span class="mono">${esc(c.path)}</span> <span class="muted small">${c.loc === 'query' ? '网址参数' : c.loc === 'form' ? '表单' : 'JSON'} · 疑似密码 / 敏感值（${esc(c.example)}）</span><br>
    <label class="small"><input type="radio" name="sc${i}" ${useRef ? 'checked' : ''} onchange="secretMode(${i},true)"> 从「配置管理」取（推荐，AI 看不到）</label>
    ${useRef ? `<input class="small mono" style="padding:2px 6px;width:170px" value="${esc(c.ref)}" title="配置项名称" onchange="secretRef(${i},this.value)"> <span class="muted small">${c.ref_exists ? '已存在' : '保存时自动用录制到的值创建'}</span>` : ''}<br>
    <label class="small"><input type="radio" name="sc${i}" ${useRef ? '' : 'checked'} onchange="secretMode(${i},false)"> 让 AI 每次传入</label></div></div>`;
}
async function secretMode(i, ref) {
  const c = EDIT.candidates[i];
  if (ref) { c.ref = c._ref || c.ref || ''; if (!c.ref) c.ref = (c.name || 'password'); c.on = true; }
  else { c._ref = c.ref; c.ref = ''; c.on = true; }
  collectEditor(); await redraft(); drawEditor();
}
async function secretRef(i, v) { EDIT.candidates[i].ref = v.replace(/[^A-Za-z0-9_]/g, '_'); collectEditor(); await redraft(); drawEditor(); }
function refsIn(t) {
  const all = [t.url, t.body, ...Object.values(t.headers || {}), ...((t.config && t.config.messages) || [])].join('\n');
  const refs = [...new Set([...all.matchAll(/\{\{\s*((?:secret|cfg|header|cookie)\.[A-Za-z0-9_.-]+)\s*\}\}/g)].map(m => m[1]))];
  return refs.length ? '<br>当前引用：' + refs.map(r => `<code>${esc(r)}</code>`).join(' ') : '';
}
async function saveLoginReq(id) {
  try {
    const r = await api('POST', `/api/requests/${id}/save-login`, {});
    toast(`已保存：账号 ${r.username_name || '（无）'}、密码 ${r.password_name} 已加密存入配置管理；${r.site.origin} 的登录方式改为「账号密码」`, 6000);
    selectReq(id);
  } catch (e) { toast('保存失败：' + e.message, 5000); }
}
async function editTool(id) {
  const [d, packs, envSvcs] = await Promise.all([
    api('GET', '/api/tools/' + id),
    api('GET', '/api/packs'),
    api('GET', '/api/env-services').catch(() => []),
  ]);
  if (String(d.tool.method || '').toUpperCase() === 'FLOW') {
    return openCustomToolEditor(null, id, d.tool, packs);
  }
  EDIT = { tool: d.tool, candidates: null, packs, packSel: new Set(packs.filter(p => p.tool_ids.includes(id)).map(p => p.id)), envServices: envSvcs || [] };
  drawEditor();
}
function splitToolURLForPreview(raw) {
  const s = String(raw || '').trim();
  const idx = s.indexOf('://');
  if (idx <= 0) return null;
  const scheme = s.slice(0, idx).toLowerCase();
  const rest = s.slice(idx + 3);
  const pos = rest.search(/[/?#]/);
  const auth = pos < 0 ? rest : rest.slice(0, pos);
  const tail = pos < 0 ? '' : rest.slice(pos);
  try {
    const u = new URL((scheme === 'wss' ? 'https' : scheme === 'ws' ? 'http' : scheme) + '://' + auth);
    return { scheme, origin: u.origin, tail };
  } catch { return null; }
}
function adaptPreviewBaseScheme(baseURL, isWS) {
  const idx = baseURL.indexOf('://');
  if (idx <= 0) return baseURL;
  let scheme = baseURL.slice(0, idx).toLowerCase();
  const rest = baseURL.slice(idx + 3);
  if (isWS) {
    if (scheme === 'http') scheme = 'ws';
    else if (scheme === 'https') scheme = 'wss';
  } else {
    if (scheme === 'ws') scheme = 'http';
    else if (scheme === 'wss') scheme = 'https';
  }
  return scheme + '://' + rest;
}
function previewRewriteURL(toolURL, method, svc, targetEntry) {
  const isWS = String(method || '').toUpperCase() === 'WS';
  const parsed = splitToolURLForPreview(toolURL);
  if (!parsed) return '';
  let bestLen = -1;
  for (const e of (svc.envs || [])) {
    const cand = splitToolURLForPreview(adaptPreviewBaseScheme(e.base_url, isWS));
    if (!cand || cand.origin !== parsed.origin) continue;
    const p = cand.tail;
    const ok = !p || parsed.tail === p || parsed.tail.startsWith(p + '/') || parsed.tail.startsWith(p + '?') || parsed.tail.startsWith(p + '#');
    if (ok && p.length > bestLen) bestLen = p.length;
  }
  const suffix = bestLen > 0 ? parsed.tail.slice(bestLen) : parsed.tail;
  const targetBase = adaptPreviewBaseScheme(targetEntry.base_url, isWS).replace(/\/+$/, '');
  const targetParsed = splitToolURLForPreview(targetBase);
  const hasBasePath = targetParsed && targetParsed.tail;
  if (!suffix) return hasBasePath ? targetBase : targetBase + '/';
  if (suffix.startsWith('?') || suffix.startsWith('#')) return (hasBasePath ? targetBase : targetBase + '/') + suffix;
  return targetBase + (suffix.startsWith('/') ? suffix : '/' + suffix);
}
function toolEnvChanged() {
  const sel = $('#t-env-svc');
  const paramEl = $('#t-env-param');
  if (paramEl && sel) paramEl.style.display = sel.value ? '' : 'none';
  renderToolEnvPreview();
}
function renderToolEnvPreview() {
  const box = $('#t-env-preview');
  const sel = $('#t-env-svc');
  if (!box || !sel) return;
  const svcName = sel.value.trim();
  if (!svcName) {
    box.innerHTML = '<div class="muted small">不绑定则每次都请求上方固定地址；支持同时使用 <code>http://</code> 与 <code>https://</code>，也支持用 <code>{{cfg.配置名}}/路径</code> 作为可变地址开头。</div>';
    return;
  }
  const svc = (EDIT && EDIT.envServices || []).find(x => x.name === svcName);
  const curURL = ($('#t-url') && $('#t-url').value || '').trim();
  const curMethod = $('#t-method') ? $('#t-method').value : 'GET';
  const envParam = ($('#t-env-param') && $('#t-env-param').value.trim()) || 'env';
  const params = (EDIT && EDIT.tool && EDIT.tool.params) || [];
  const conflict = params.some(p => p.name === envParam);
  if (!svc) {
    box.innerHTML = `<div class="notice small" style="margin-top:6px">未找到服务环境「${esc(svcName)}」，请先在「配置管理 → 服务环境」中创建或重新选择。</div>`;
    return;
  }
  const rows = (svc.envs || []).map(e => {
    const resolved = previewRewriteURL(curURL, curMethod, svc, e);
    const isDef = !svc.env_required && svc.default_env === e.key;
    return `<div><span class="env-tag">${esc(e.key)}${e.label ? ' · ' + esc(e.label) : ''}${isDef ? ' ★默认' : ''}</span> <code class="small">${esc(resolved || e.base_url)}</code></div>`;
  }).join('');
  box.innerHTML = `${conflict ? `<div class="notice small" style="margin-top:6px">提示：当前工具已有同名参数 <code>${esc(envParam)}</code>，请修改右侧「环境参数名」（如 <code>target_env</code>）。</div>` : ''}
    ${/^\{\{\s*cfg\./.test(curURL) ? '<div class="notice small" style="margin-top:6px">提示：绑定服务环境时，上方请求地址需保留完整的基准 URL（如 https://... 或 http://...），不要写 {{cfg.*}} 前缀。</div>' : ''}
    <div class="env-preview-list" data-page-list="tool-env-preview" data-label="环境地址预览">${rows}</div>
    <div class="muted small" style="margin-top:4px">AI 调用时会看到枚举参数 <code>${esc(envParam)}</code>（${svc.env_required ? '必填' : '默认 ' + esc(svc.default_env || (svc.envs[0] && svc.envs[0].key) || '')}），真实 URL 仅在本机映射。</div>`;
  mountPageLists(box);
}
function isGenericHTTPMethod(m) {
  return String(m || '').toUpperCase() === 'HTTP';
}
const GENERIC_PROD_TOKENS = new Set(['prod', 'prd', 'production', 'online', 'live', 'release']);
function genericHTTPProdEnv(entry) {
  const key = String(entry && entry.key || '').toLowerCase().trim();
  const toks = key.split(/[^a-z0-9]+/).filter(Boolean);
  if (toks.some(t => GENERIC_PROD_TOKENS.has(t))) return true;
  const label = String(entry && entry.label || '').replace(/非生产|非线上/g, '');
  return label.includes('生产') || label.includes('线上');
}
function genericHTTPEnvAllowed(cfg, entry) {
  if (!cfg) return false;
  if (!cfg.allow_prod && genericHTTPProdEnv(entry)) return false;
  const keyLow = String(entry && entry.key || '').toLowerCase();
  if ((cfg.denied_envs || []).some(d => String(d || '').toLowerCase() === keyLow)) return false;
  if ((cfg.allowed_envs || []).length > 0 && !cfg.allowed_envs.some(a => String(a || '').toLowerCase() === keyLow)) return false;
  return true;
}
function defaultGenericHTTPConfig() {
  return {
    allowed_services: [],
    default_service: '',
    allowed_methods: ['GET', 'POST'],
    allowed_path_prefixes: [],
    allowed_envs: [],
    denied_envs: [],
    allow_prod: false,
    auto_csrf: true,
    csrf_headers: ['xsrf-token'],
    auto_origin: true,
    auto_referer: false,
    default_timeout_ms: 30000,
    max_timeout_ms: 120000,
  };
}
async function openGenericHTTPEditor() {
  const [packs, envSvcs] = await Promise.all([
    api('GET', '/api/packs').catch(() => []),
    api('GET', '/api/env-services').catch(() => []),
  ]);
  let last = []; try { last = JSON.parse(localStorage.getItem('a2m_last_packs') || '[]'); } catch (e) { }
  const cfg = defaultGenericHTTPConfig();
  if ((envSvcs || []).length === 1) {
    cfg.allowed_services = [envSvcs[0].name];
    cfg.default_service = envSvcs[0].name;
  }
  EDIT = {
    tool: {
      id: 0,
      name: '',
      title: '',
      description: '',
      method: 'HTTP',
      url: 'env-http://generic',
      approval: 'off',
      headers: {
        'Accept': 'application/json, text/plain, */*',
        'X-Requested-With': 'XMLHttpRequest',
      },
      body: '',
      params: [],
      cred_headers: [],
      config: { op_kind: 'auto', generic_http: cfg },
    },
    candidates: null,
    packs: packs || [],
    packSel: new Set((packs || []).filter(p => last.includes(p.id)).map(p => p.id)),
    envServices: envSvcs || [],
    approvalManual: true,
  };
  drawEditor();
}
function splitListInput(raw, sep) {
  return String(raw || '').split(sep).map(s => s.trim()).filter(Boolean);
}
function syncGenericHTTPDefaultService() {
  const sel = $('#gh-default-svc');
  if (!sel) return;
  const checked = [...document.querySelectorAll('.gh-svc:checked')].map(el => el.value);
  const cur = sel.value;
  sel.innerHTML = `<option value="">（必传 service 参数）</option>${checked.map(n => `<option value="${esc(n)}" ${n === cur ? 'selected' : ''}>${esc(n)}</option>`).join('')}`;
  if (checked.length === 1) sel.value = checked[0];
}
function syncGenericHTTPProdApproval() {
  const allowProd = !!$('#gh-allow-prod')?.checked;
  const appSel = $('#t-approval');
  if (!appSel) return;
  if (allowProd) {
    appSel.value = 'always';
    appSel.disabled = true;
    appSel.title = '允许访问生产环境时必须开启「每次都审批」';
  } else {
    appSel.disabled = false;
    appSel.title = '';
  }
}
function drawEditor() {
  const t = EDIT.tool;
  const cands = EDIT.candidates;
  const isGeneric = isGenericHTTPMethod(t.method);
  if (!t.id && !EDIT.approvalManual) t.approval = defaultToolApproval(t.method);
  const gh = isGeneric ? Object.assign(defaultGenericHTTPConfig(), (t.config && t.config.generic_http) || {}) : null;
  if (gh && gh.allow_prod) t.approval = 'always';
  const ghMethods = new Set((gh && gh.allowed_methods && gh.allowed_methods.length ? gh.allowed_methods : ['GET', 'POST']).map(m => String(m).toUpperCase()));
  const ghSvcs = new Set(gh && gh.allowed_services || []);
  const methodOptions = ['GET','HEAD','POST','PUT','PATCH','DELETE','WS','HTTP'];
  openModal(`
  <h2>${t.id ? '编辑工具' : (isGeneric ? '新建通用 HTTP 工具' : '保存为工具')} ${isGeneric ? '<span class="badge m-HTTP">HTTP</span>' : ''}</h2>
  ${!isGeneric && cands ? `<h3>哪些值需要 AI 每次传入？<span class="muted small" style="font-weight:400">（勾选后会变成参数 {{名称}}）</span></h3>
   ${cands.length ? `<div class="cands" data-page-list="tool-candidates" data-label="候选参数">${cands.map((c, i) => c.secret ? secretCand(c, i) : `<label class="chk"><input type="checkbox" ${c.on ? 'checked' : ''} onchange="toggleCand(${i},this.checked)">
     <div><span class="mono">${esc(c.path)}</span> <span class="muted small">${c.loc === 'query' ? '网址参数' : c.loc === 'form' ? '表单' : 'JSON'}</span><br>
     <span class="muted small">示例：${esc(String(c.example).slice(0, 40))}</span>
     ${c.on ? `<br><input class="small" style="padding:2px 6px;width:150px" value="${esc(c.name)}" title="参数名" onchange="candName(${i},this.value);collectEditor();redraft().then(drawEditor)">` : ''}</div></label>`).join('')}</div>`
     : '<div class="muted small">这个请求没有可识别的参数，可以在下面模板里手动写 {{参数名}}。</div>'}<hr style="border:none;border-top:1px solid var(--line);margin:16px 0">` : ''}
  <div class="form-grid">
    <label>工具标识 *</label><input id="t-name" class="mono" value="${esc(t.name)}" placeholder="${isGeneric ? 'openxsb_test_http（英文、数字、下划线）' : 'search_customer（英文、数字、下划线）'}">
    <label>显示名称</label><input id="t-title" value="${esc(t.title)}" placeholder="${isGeneric ? '测试环境通用 HTTP 直调' : '查询客户'}">
    <label>用途说明</label><input id="t-desc" value="${esc(t.description)}" placeholder="${isGeneric ? '告诉 AI 允许调用哪些服务和路径，自动带登录中心 Cookie 与 xsrf-token' : '告诉 AI 什么时候用它，例如：按关键字查询 CRM 客户，返回客户列表'}">
    <label>请求</label><div class="row"><select id="t-method" onchange="toolMethodChanged()">${methodOptions.map(m => `<option ${m === t.method ? 'selected' : ''}>${m}</option>`).join('')}</select>${isGeneric ? '<span class="muted small mono">env-http://generic（运行时按 service / env 解析目标地址，防 SSRF 与禁 prod）</span>' : `<input id="t-url" class="grow mono" value="${esc(t.url)}" oninput="renderToolEnvPreview()">`}</div>
    ${isGeneric ? `
    <label>允许的服务 *</label>
    <div class="ghttp-box">
      ${(EDIT.envServices || []).length ? `<div class="ghttp-checks">${(EDIT.envServices || []).map(sv => `<label class="chk"><input type="checkbox" class="gh-svc" value="${esc(sv.name)}" ${ghSvcs.has(sv.name) ? 'checked' : ''} onchange="syncGenericHTTPDefaultService()"> <span>${esc(sv.name)}</span> <span class="muted small">(${(sv.envs || []).map(e => esc(e.key)).join(' / ')})</span></label>`).join('')}</div>` : '<div class="notice small">还没有服务环境，请先前往「配置管理 → 服务环境」创建。</div>'}
      <div class="row">
        <span class="small muted">默认服务：</span>
        <select id="gh-default-svc">
          <option value="">（必传 service 参数）</option>
          ${[...ghSvcs].map(n => `<option value="${esc(n)}" ${gh.default_service === n ? 'selected' : ''}>${esc(n)}</option>`).join('')}
        </select>
        <button type="button" class="sm" onclick="goToEnvServices()">管理服务环境</button>
      </div>
    </div>
    <label>允许的方法</label>
    <div class="ghttp-checks">${['GET','HEAD','POST','PUT','PATCH','DELETE'].map(m => `<label class="chk"><input type="checkbox" class="gh-method" value="${m}" ${ghMethods.has(m) ? 'checked' : ''}> <span class="mono">${m}</span></label>`).join('')}</div>
    <label>路径前缀白名单</label>
    <div>
      <textarea id="gh-prefixes" class="mono" style="min-height:68px" placeholder="/socinsweb/&#10;/ptsshweb/&#10;/iitanalysis/">${esc((gh.allowed_path_prefixes || []).join('\n'))}</textarea>
      <div class="muted small">每行一个，按路径段边界校验（如 <code>/socinsweb/</code> 仅允许 <code>/socinsweb</code> 及子路径）；留空表示不限制服务根路径下的子路径。</div>
    </div>
    <label>环境安全护栏</label>
    <div class="ghttp-box">
      <label class="chk"><input type="checkbox" id="gh-allow-prod" ${gh.allow_prod ? 'checked' : ''} onchange="syncGenericHTTPProdApproval()"> 允许访问生产环境（allow_prod；勾选后强制开启「每次都审批」）</label>
      <div class="row">
        <label class="small muted" style="display:flex;align-items:center;gap:6px">仅允许环境 <input id="gh-allowed-envs" class="mono" style="width:170px" value="${esc((gh.allowed_envs || []).join(', '))}" placeholder="可选，如 dev, test"></label>
        <label class="small muted" style="display:flex;align-items:center;gap:6px">额外禁用环境 <input id="gh-denied-envs" class="mono" style="width:170px" value="${esc((gh.denied_envs || []).join(', '))}" placeholder="可选，如 uat, pre"></label>
      </div>
    </div>
    <label>自动登录态头</label>
    <div class="ghttp-box">
      <div class="ghttp-checks">
        <label class="chk"><input type="checkbox" id="gh-auto-csrf" ${gh.auto_csrf !== false ? 'checked' : ''}> 自动从同名 Cookie 补齐 CSRF 头</label>
        <input id="gh-csrf-headers" class="mono" style="width:180px" value="${esc((gh.csrf_headers && gh.csrf_headers.length ? gh.csrf_headers : ['xsrf-token']).join(', '))}" placeholder="xsrf-token">
      </div>
      <div class="ghttp-checks">
        <label class="chk"><input type="checkbox" id="gh-auto-origin" ${gh.auto_origin !== false ? 'checked' : ''}> 写方法自动补目标 Origin</label>
        <label class="chk"><input type="checkbox" id="gh-auto-referer" ${gh.auto_referer ? 'checked' : ''}> 自动补目标 Referer</label>
      </div>
      <div class="muted small">不会主动生成或注入 <code>traceId</code> / <code>rpcId</code>；响应仅透出服务端实际返回的值。</div>
    </div>
    <label>超时（毫秒）</label>
    <div class="row">
      <label class="small muted" style="display:flex;align-items:center;gap:6px">默认 <input id="gh-def-timeout" type="number" min="1000" max="180000" style="width:110px" value="${gh.default_timeout_ms || 30000}"></label>
      <label class="small muted" style="display:flex;align-items:center;gap:6px">上限 <input id="gh-max-timeout" type="number" min="1000" max="180000" style="width:110px" value="${gh.max_timeout_ms || 120000}"></label>
    </div>
    ` : `
    <label for="t-env-svc">服务环境</label><div>
      <div class="row">
        <select id="t-env-svc" onchange="toolEnvChanged()">
          <option value="">（不绑定，始终请求上方固定地址）</option>
          ${(EDIT.envServices || []).map(sv => `<option value="${esc(sv.name)}" ${(t.config && t.config.env_service) === sv.name ? 'selected' : ''}>${esc(sv.name)}（${(sv.envs || []).map(e => e.key).join(' / ')}）</option>`).join('')}
        </select>
        <input id="t-env-param" class="mono" style="width:150px;${(t.config && t.config.env_service) ? '' : 'display:none'}" value="${esc((t.config && t.config.env_param) || '')}" placeholder="参数名，默认 env" oninput="renderToolEnvPreview()" title="暴露给 AI 的环境参数名（默认为 env）">
        <button type="button" class="sm" onclick="goToEnvServices()">管理服务环境</button>
      </div>
      <div id="t-env-preview"></div>
    </div>`}
    <label for="t-approval">审批模式</label><select id="t-approval" onchange="EDIT.approvalManual=true;EDIT.tool.approval=this.value"><option value="off" ${t.approval !== 'always' ? 'selected' : ''}>不审批</option><option value="always" ${t.approval === 'always' ? 'selected' : ''}>每次都审批</option></select>
    ${isGeneric ? '' : `
    <label for="t-result-format">返回格式</label><div><select id="t-result-format" onchange="resultFormatChanged()">${[['auto','自动清洗'],['raw','原始 HTML'],['selector','只取区域']].map(([v,l]) => `<option value="${v}" ${(t.config && t.config.result_format || 'auto') === v ? 'selected' : ''}>${l}</option>`).join('')}</select>
      <input id="t-result-selector" class="mono" style="margin-top:6px;width:100%;${(t.config && t.config.result_format) === 'selector' ? '' : 'display:none'}" placeholder="CSS 选择器，例如 div#main 或 #bug-content" value="${esc((t.config && t.config.result_selector) || '')}">
      <div class="muted small">JSON 原样返回。HTML 默认去掉脚本和导航并转成 Markdown；清洗后几乎为空会退回原始 HTML。</div></div>
    <label for="t-detect-failure">失败检测</label><div><label class="chk"><input type="checkbox" id="t-detect-failure" ${(t.config && t.config.detect_failure === false) ? '' : 'checked'}> 开启后，页面上的错误提示或 JSON 失败码会标成工具错误，而不是成功结果。</label></div>`}
    <label for="t-op-kind">操作类型</label><div><select id="t-op-kind">${[['auto','自动（按请求方法）'],['read','只读'],['write','写操作']].map(([v,l]) => `<option value="${v}" ${(t.config && t.config.op_kind || 'auto') === v ? 'selected' : ''}>${l}</option>`).join('')}</select>
      <div class="muted small">站点用 POST 做查询时应选「只读」，这样不会被标成写操作。</div></div>
    <label>${isGeneric ? '默认请求头 (JSON)' : '请求头 (JSON)'}</label><textarea id="t-headers" style="min-height:80px">${esc(JSON.stringify(t.headers || {}, null, 2))}</textarea>
    ${isGeneric ? '' : `<label>请求体模板</label><textarea id="t-body" style="min-height:120px">${esc(t.body || '')}</textarea>`}
    ${String(t.method).toUpperCase() === 'WS' ? `<label>WebSocket 消息</label><textarea id="t-messages" class="mono" style="min-height:120px">${esc((t.config && t.config.messages || []).join('\n'))}</textarea>
    <label>SQL 护栏</label><div class="row"><label class="chk"><input type="checkbox" id="t-sqlguard" ${t.config && t.config.sql_guard && t.config.sql_guard.enabled ? 'checked' : ''}> 仅允许单条只读 SELECT，且必须有 LIMIT（最多 200 行）</label></div>
    <div class="muted small">护栏开启后执行前会发 EXPLAIN 预检；关闭护栏不能同时把审批降为「不审批」。令牌请使用 <code>{{header.sso-epctoken}}</code>，不要写入字面值。</div>` : ''}
    ${isGeneric ? '' : `<label>参数</label><div id="t-params">${paramsTable(t.params || [])}</div>`}
    <label>配置引用</label><div class="muted small">${isGeneric ? '默认请求头里可写 <code>{{secret.名称}}</code> / <code>{{cfg.名称}}</code> 引用「配置管理」里的值，调用时在本机替换，AI 看不到。' : '模板里可以写 <code>{{secret.名称}}</code> / <code>{{cfg.名称}}</code> 引用「配置管理」里的值，调用时在本机替换，AI 看不到。'}${refsIn(t)}</div>
    <label>登录凭证</label><div class="ok-notice">${(t.cred_headers || []).length ? `已移除 <span class="mono">${esc(t.cred_headers.join(', '))}</span>，不会保存进工具。` : '工具里不保存任何登录凭证。'}调用时会自动从专用浏览器的登录态里取 Cookie（CSRF 类请求头会从同名 Cookie 自动补上）。</div>
    <label>放进流程包</label><div><div class="row" data-page-list="tool-edit-packs" data-label="可选流程包">${(EDIT.packs || []).map(p => `<label class="chk"><input type="checkbox" class="t-pack" value="${p.id}" ${EDIT.packSel.has(p.id) ? 'checked' : ''}> ${esc(p.name)} ${p.enabled ? '<span class="badge" style="background:#dcfce7;color:#15803d">已开启</span>' : ''}</label>`).join('')}</div>
      <input id="t-newpack" placeholder="或新建流程包，如：客服查单" style="width:220px"></div>
    <div class="muted small">可以不选：工具会先保存，之后在「流程包」页用「+ 添加工具」放进去。</div>
  </div>
  <div class="row" style="margin-top:18px;justify-content:flex-end"><button onclick="closeModal()">取消</button><button class="pri big" onclick="saveTool()">保存工具</button></div>`);
  if (isGeneric) syncGenericHTTPProdApproval();
  else renderToolEnvPreview();
}
function defaultToolApproval(method) { return ['POST', 'PUT', 'PATCH', 'DELETE', 'WS', 'HTTP'].includes(String(method).toUpperCase()) ? 'always' : 'off'; }
function toolMethodChanged() {
  const prev = EDIT.tool.method;
  EDIT.tool.method = $('#t-method').value;
  if (!EDIT.tool.id && !EDIT.approvalManual) {
    EDIT.tool.approval = defaultToolApproval(EDIT.tool.method);
    if ($('#t-approval')) $('#t-approval').value = EDIT.tool.approval;
  }
  if (isGenericHTTPMethod(prev) !== isGenericHTTPMethod(EDIT.tool.method)) {
    if (isGenericHTTPMethod(EDIT.tool.method)) {
      EDIT.tool.url = 'env-http://generic';
      EDIT.tool.config = EDIT.tool.config || {};
      EDIT.tool.config.generic_http = EDIT.tool.config.generic_http || defaultGenericHTTPConfig();
    } else if (EDIT.tool.url === 'env-http://generic') {
      EDIT.tool.url = '';
    }
    drawEditor();
    return;
  }
  renderToolEnvPreview();
}
function paramsTable(ps) {
  if (!ps.length) return '<span class="muted small">无参数（模板里出现的 {{名称}} 会自动成为参数）</span>';
  return `<table class="kv"><thead><tr><th>名称</th><th>类型</th><th>必填</th><th>说明（给 AI 看）</th><th>示例/默认值</th></tr></thead>
   <tbody data-page-list="tool-edit-params" data-label="工具参数">${ps.map((p, i) => `<tr data-pi="${i}">
   <td class="mono">${esc(p.name)}</td>
   <td><select class="p-type">${['string','number','integer','boolean'].map(x => `<option ${x === p.type ? 'selected' : ''}>${x}</option>`).join('')}</select></td>
   <td><input type="checkbox" class="p-req" ${p.required ? 'checked' : ''}></td>
   <td><input class="p-desc" style="width:100%" value="${esc(p.description)}"></td>
   <td><input class="p-def" style="width:110px" value="${esc(p.default || '')}"></td></tr>`).join('')}</tbody></table>`;
}
function resultFormatChanged() {
  const sel = $('#t-result-selector');
  const fmt = $('#t-result-format');
  if (sel && fmt) sel.style.display = fmt.value === 'selector' ? '' : 'none';
}
function collectEditor() {
  const t = EDIT.tool; if (!$('#t-name')) return t;
  t.name = $('#t-name').value.trim(); t.title = $('#t-title').value.trim(); t.description = $('#t-desc').value.trim();
  t.method = $('#t-method').value;
  const isGeneric = isGenericHTTPMethod(t.method);
  t.url = isGeneric ? 'env-http://generic' : ($('#t-url') ? $('#t-url').value.trim() : t.url);
  t.body = $('#t-body') ? $('#t-body').value : '';
  t.approval = $('#t-approval').value;
  t.config = t.config || {};
  if ($('#t-result-format')) t.config.result_format = $('#t-result-format').value || 'auto';
  if ($('#t-result-selector')) t.config.result_selector = $('#t-result-selector').value.trim();
  if ($('#t-detect-failure')) t.config.detect_failure = $('#t-detect-failure').checked;
  if ($('#t-op-kind')) t.config.op_kind = $('#t-op-kind').value || 'auto';
  if (isGeneric) {
    const allowedServices = [...document.querySelectorAll('.gh-svc:checked')].map(el => el.value);
    const defaultService = ($('#gh-default-svc')?.value || '').trim();
    const allowedMethods = [...document.querySelectorAll('.gh-method:checked')].map(el => el.value);
    const allowedPathPrefixes = splitListInput($('#gh-prefixes')?.value, /\r?\n/);
    const allowProd = !!$('#gh-allow-prod')?.checked;
    if (allowProd) t.approval = 'always';
    t.config.env_service = '';
    t.config.env_param = '';
    t.config.generic_http = {
      allowed_services: allowedServices,
      default_service: defaultService || (allowedServices.length === 1 ? allowedServices[0] : ''),
      allowed_methods: allowedMethods,
      allowed_path_prefixes: allowedPathPrefixes,
      allow_prod: allowProd,
      allowed_envs: splitListInput($('#gh-allowed-envs')?.value, /[,，\s]+/),
      denied_envs: splitListInput($('#gh-denied-envs')?.value, /[,，\s]+/),
      auto_csrf: !!$('#gh-auto-csrf')?.checked,
      csrf_headers: splitListInput($('#gh-csrf-headers')?.value, /[,，\s]+/),
      auto_origin: !!$('#gh-auto-origin')?.checked,
      auto_referer: !!$('#gh-auto-referer')?.checked,
      default_timeout_ms: Number($('#gh-def-timeout')?.value || 30000) || 30000,
      max_timeout_ms: Number($('#gh-max-timeout')?.value || 120000) || 120000,
    };
    t.params = [];
  } else {
    delete t.config.generic_http;
    if ($('#t-env-svc')) t.config.env_service = $('#t-env-svc').value.trim();
    if ($('#t-env-param')) t.config.env_param = t.config.env_service ? $('#t-env-param').value.trim() : '';
  }
  try { t.headers = JSON.parse($('#t-headers').value || '{}'); } catch { throw new Error('请求头不是合法的 JSON'); }
  if (String(t.method).toUpperCase() === 'WS') {
    t.config = t.config || {};
    if ($('#t-messages')) t.config.messages = $('#t-messages').value.split('\n').map(s => s.trim()).filter(Boolean);
    const on = $('#t-sqlguard') ? $('#t-sqlguard').checked : !!(t.config.sql_guard && t.config.sql_guard.enabled);
    t.config.sql_guard = Object.assign({ param: 'sql', path: 'data.sql', max_rows: 200 }, t.config.sql_guard || {}, { enabled: on });
  }
  document.querySelectorAll('#t-params tr[data-pi]').forEach(tr => {
    const p = t.params[+tr.dataset.pi]; if (!p) return;
    p.type = $('.p-type', tr).value; p.required = $('.p-req', tr).checked; p.description = $('.p-desc', tr).value; p.default = $('.p-def', tr).value;
  });
  EDIT.packSel = new Set([...document.querySelectorAll('.t-pack:checked')].map(x => +x.value));
  return t;
}
async function saveTool() {
  let t;
  try { t = collectEditor(); } catch (e) { toast(e.message); return; }
  try {
    const saved = t.id ? await api('PUT', '/api/tools/' + t.id, t) : await api('POST', '/api/tools', t);
    const newPack = $('#t-newpack').value.trim();
    const packs = await api('GET', '/api/packs');
    for (const p of packs) {
      const want = EDIT.packSel.has(p.id), has = p.tool_ids.includes(saved.id);
      if (want && !has) await api('POST', `/api/packs/${p.id}/tools`, { ids: [saved.id] });
      if (!want && has) await api('DELETE', `/api/packs/${p.id}/tools/${saved.id}`);
    }
    let np = null;
    if (newPack) np = await api('POST', '/api/packs', { name: newPack, description: '', enabled: true, tool_ids: [saved.id] });
    if (!t.id) localStorage.setItem('a2m_last_packs', JSON.stringify([...EDIT.packSel, ...(np ? [np.id] : [])]));
    closeModal(); toast('已保存工具 ' + saved.name + (newPack ? '，并放进新流程包「' + newPack + '」（已开启）' : ''));
    refreshStatus(); if (ROUTE === 'tools') render();
  } catch (e) { toast('保存失败：' + e.message, 5000); }
}

// ---------- tools ----------
const TOOLS_UI = {
  tools: [],
  packs: [],
  catalog: new Map(),
  result: null,
  request: 0,
  searchTimer: 0,
  dim: (() => { try { return localStorage.getItem('a2m_tools_dim') === 'host' ? 'host' : 'pack'; } catch { return 'pack'; } })(),
  sel: 'ALL',
  query: '',
  filter: 'all',
  sort: (() => { try { const v = localStorage.getItem('a2m_tools_sort'); return ['recent', 'name', 'method'].includes(v) ? v : 'recent'; } catch { return 'recent'; } })(),
  selected: new Set(),
  detailId: 0,
  composing: false,
};

function toolSubtitle(t) {
  if (t.description) return t.description;
  if (isGenericHTTPMethod(t.method)) {
    const gh = (t.config && t.config.generic_http) || {};
    const svcs = (gh.allowed_services || []).join(' / ') || '未绑定服务';
    const ms = (gh.allowed_methods && gh.allowed_methods.length ? gh.allowed_methods : ['GET', 'POST']).join(', ');
    const pf = (gh.allowed_path_prefixes || []).length ? ` · 路径 ${gh.allowed_path_prefixes.join(', ')}` : '';
    return `通用 HTTP 直调（${svcs} · ${ms} · ${gh.allow_prod ? '可含生产需审批' : '禁 prod'}${pf}）`;
  }
  if (String(t.method || '').toUpperCase() === 'FLOW') {
    const steps = (t.config && t.config.flow && t.config.flow.steps) || [];
    if (steps.length === 1 && steps[0].kind === 'script') return `自定义脚本（${runtimeDisplayLabel(steps[0].runtime)}）`;
    if (steps.length > 0) return `编排 ${steps.length} 个节点：${steps.map(s => s.id || s.tool_name || s.kind).join(' → ')}`;
    return t.url || 'flow://custom';
  }
  return t.url || '（暂无用途说明）';
}

function toolsPageURL() {
  const { dim, sel, query, filter, sort } = TOOLS_UI;
  return listURL('/api/tools', 'tools', { dim, group: sel, q: query, filter, sort });
}
function acceptToolsPage(result) {
  TOOLS_UI.result = result;
  TOOLS_UI.tools = result.items;
  TOOLS_UI.catalog = new Map(result.catalog.map(t => [t.id, t.name]));
  TOOLS_UI.sel = result.group;
  for (const id of TOOLS_UI.selected) {
    if (!TOOLS_UI.catalog.has(id)) TOOLS_UI.selected.delete(id);
  }
}
async function refreshToolsPage() {
  const body = $('#tools-body');
  if (!body) return;
  const request = ++TOOLS_UI.request;
  setToolsPageBusy(true);
  try {
    const result = await api('GET', toolsPageURL());
    if (!body.isConnected || request !== TOOLS_UI.request) return;
    acceptToolsPage(result);
    renderToolsBody();
  } finally {
    if (request === TOOLS_UI.request && body.isConnected) setToolsPageBusy(false);
  }
}
function setToolsPageBusy(busy) {
  for (const id of ['tools-body', 'tools-batch', 'tools-detail']) {
    const element = document.getElementById(id);
    if (!element) continue;
    element.inert = busy;
    element.setAttribute('aria-busy', String(busy));
  }
}
function applyToolFilters(delay = 0) {
  clearTimeout(TOOLS_UI.searchTimer);
  TOOLS_UI.request++;
  listPage('tools').page = 1;
  const body = $('#tools-body');
  if (!body) return;
  setToolsPageBusy(true);
  const load = () => {
    if (body.isConnected && ROUTE === 'tools') refreshToolsPage().catch(e => toast('加载工具失败：' + e.message, 5000));
  };
  if (delay) TOOLS_UI.searchTimer = setTimeout(load, delay);
  else load();
}
function searchTools(value) {
  const query = value.trim();
  if (TOOLS_UI.query === query) return;
  TOOLS_UI.query = query;
  applyToolFilters(150);
}
async function pageTools(app, epoch) {
  clearTimeout(TOOLS_UI.searchTimer);
  const request = ++TOOLS_UI.request;
  const [result, packs] = await Promise.all([api('GET', toolsPageURL()), api('GET', '/api/packs')]);
  if (epoch !== renderEpoch || request !== TOOLS_UI.request) return;
  acceptToolsPage(result);
  TOOLS_UI.packs = packs || [];

  app.innerHTML = `
  <div class="workspace-split">
    <section class="workspace-main" aria-labelledby="tools-title">
      <div class="page-heading">
        <div><h2 id="tools-title">工具</h2><p class="muted small">共 ${TOOLS_UI.catalog.size} 个。AI 可调用已开启流程包中的工具。</p></div>
        <div class="row">
          <button type="button" onclick="openGenericHTTPEditor()">＋ 新建通用 HTTP 工具</button>
          <button type="button" class="pri" onclick="openCustomToolEditor()">＋ 新建自定义工具</button>
        </div>
      </div>
      <div class="tools-toolbar">
        <div class="tools-search-wrap">
          <label for="tools-search" class="visually-hidden">搜索工具</label>
          <svg class="tools-search-ico" aria-hidden="true"><use href="nav-icons.svg#search"></use></svg>
          <input id="tools-search" type="search" value="${esc(TOOLS_UI.query)}" placeholder="搜索工具名、标题、路径、参数…">
          <kbd class="tools-search-kbd" aria-hidden="true">/</kbd>
        </div>
        <div id="tools-filter-chips" class="tools-fchips" role="group" aria-label="按类型筛选">
          <button type="button" class="tools-fchip" data-filter="all" aria-pressed="${TOOLS_UI.filter === 'all'}">全部</button>
          <button type="button" class="tools-fchip" data-filter="write" aria-pressed="${TOOLS_UI.filter === 'write'}">写操作</button>
          <button type="button" class="tools-fchip" data-filter="approval" aria-pressed="${TOOLS_UI.filter === 'approval'}">需审批</button>
          <button type="button" class="tools-fchip" data-filter="http" aria-pressed="${TOOLS_UI.filter === 'http'}">通用 HTTP</button>
          <button type="button" class="tools-fchip" data-filter="flow" aria-pressed="${TOOLS_UI.filter === 'flow'}">FLOW 编排</button>
        </div>
      </div>
      <div id="tools-side" class="tools-directory">
        <div class="tools-seg" role="group" aria-label="目录分组维度">
          <button type="button" data-dim="pack">按流程包</button>
          <button type="button" data-dim="host">按站点</button>
        </div>
        <label for="tools-group" class="visually-hidden">工具分组</label>
        <select id="tools-group"></select>
        <label for="tools-sort" class="visually-hidden">排序方式</label>
        <select id="tools-sort" class="tools-sort">
          <option value="recent" ${TOOLS_UI.sort === 'recent' ? 'selected' : ''}>最近更新优先</option>
          <option value="name" ${TOOLS_UI.sort === 'name' ? 'selected' : ''}>按标识 A-Z</option>
          <option value="method" ${TOOLS_UI.sort === 'method' ? 'selected' : ''}>按请求类型</option>
        </select>
      </div>
      <div id="tools-batch" class="tools-batch" hidden></div>
      <div id="tools-body"></div>
    </section>
    <aside id="tools-detail" class="workspace-inspector" aria-label="工具详情"></aside>
  </div>`;

  const search = $('#tools-search');
  search.addEventListener('compositionstart', () => { TOOLS_UI.composing = true; });
  search.addEventListener('compositionend', () => {
    TOOLS_UI.composing = false;
    searchTools(search.value);
  });
  search.addEventListener('input', () => {
    if (TOOLS_UI.composing) return;
    searchTools(search.value);
  });
  $('#tools-filter-chips').addEventListener('click', e => {
    const btn = e.target.closest('button[data-filter]');
    if (!btn) return;
    TOOLS_UI.filter = btn.dataset.filter;
    applyToolFilters();
  });
  $('#tools-sort').addEventListener('change', e => {
    TOOLS_UI.sort = e.target.value;
    try { localStorage.setItem('a2m_tools_sort', TOOLS_UI.sort); } catch { }
    applyToolFilters();
  });
  $('#tools-side').addEventListener('click', e => {
    const dimBtn = e.target.closest('button[data-dim]');
    if (!dimBtn) return;
    TOOLS_UI.dim = dimBtn.dataset.dim === 'host' ? 'host' : 'pack';
    TOOLS_UI.sel = 'ALL';
    try { localStorage.setItem('a2m_tools_dim', TOOLS_UI.dim); } catch { }
    applyToolFilters();
  });
  $('#tools-group').addEventListener('change', e => {
    TOOLS_UI.sel = e.target.value;
    applyToolFilters();
  });
  $('#tools-body').addEventListener('click', e => {
    const packBtn = e.target.closest('button[data-pack-jump]');
    if (packBtn) {
      TOOLS_UI.dim = 'pack';
      TOOLS_UI.sel = packBtn.dataset.packJump;
      try { localStorage.setItem('a2m_tools_dim', 'pack'); } catch { }
      applyToolFilters();
      return;
    }
    const popBtn = e.target.closest('.tools-more-list button');
    if (popBtn) {
      const pop = popBtn.closest('[popover]');
      if (pop && pop.hidePopover) { try { pop.hidePopover(); } catch { } }
      return;
    }
    const row = e.target.closest('tr[data-tool-detail]');
    if (row && (e.target.closest('.row-title') || !e.target.closest('button,a,input,label,[popover]'))) {
      const t = TOOLS_UI.tools.find(item => item.id === +row.dataset.toolDetail);
      if (!t) return;
      TOOLS_UI.detailId = t.id;
      markToolDetailSelection(t.id);
      renderToolDetail(t);
      scrollToInspector($('#tools-detail'));
    }
  });

  renderToolsBody();
}

function markToolDetailSelection(id) {
  document.querySelectorAll('#tools-body tr[data-tool-detail]').forEach(row => {
    const active = +row.dataset.toolDetail === id;
    row.classList.toggle('sel', active);
    const button = $('.row-title', row);
    if (active) button.setAttribute('aria-current', 'true');
    else button.removeAttribute('aria-current');
  });
}

function renderToolDetail(t) {
  const detail = $('#tools-detail');
  if (!t) {
    detail.innerHTML = '<h3>工具详情</h3><div class="empty">选择一个工具查看详情</div>';
    return;
  }
  const params = t.params || [];
  detail.innerHTML = `
    <div class="inspector-heading"><h3>${esc(t.title || t.name)}</h3>
      <div class="row"><button type="button" aria-label="测试 ${esc(t.name)}" onclick="testTool(${t.id})">测试</button>
        <button type="button" class="pri" aria-label="编辑 ${esc(t.name)}" onclick="editTool(${t.id})">编辑</button></div></div>
    <div class="row request-endpoint">${toolTypeBadge(t)}<span class="mono">${esc(t.url || '')}</span></div>
    <dl class="inspector-facts">
      <dt>标识符</dt><dd class="mono">${esc(t.name)}</dd>
      <dt>所属流程包</dt><dd>${(t.packs || []).map(esc).join('、') || '未加入流程包'}</dd>
      <dt>审批</dt><dd>${t.approval === 'always' ? '每次审批' : '关闭'}</dd>
      ${t.config?.env_service ? `<dt>服务环境</dt><dd>${esc(t.config.env_service)}</dd>` : ''}
      ${isGenericHTTPMethod(t.method) && t.config?.generic_http ? `<dt>允许服务</dt><dd>${esc((t.config.generic_http.allowed_services || []).join('、') || '—')}</dd>
      <dt>HTTP 策略</dt><dd class="small">方法：${esc((t.config.generic_http.allowed_methods || ['GET','POST']).join(', '))} · ${t.config.generic_http.allow_prod ? '允许 prod（强制审批）' : '禁 prod'}${(t.config.generic_http.allowed_path_prefixes || []).length ? `<br>路径前缀：<code>${esc(t.config.generic_http.allowed_path_prefixes.join('、'))}</code>` : ''}</dd>` : ''}
      ${t.description ? `<dt>说明</dt><dd>${esc(t.description)}</dd>` : ''}
    </dl>
    <section class="inspector-section"><h3>参数</h3>
      ${params.length ? `<div class="table-scroll"><table class="tool-params"><thead><tr><th>参数名</th><th>说明</th><th>类型</th><th>必填</th></tr></thead>
        <tbody data-page-list="tool-detail-params" data-label="工具参数">${params.map(p => `<tr><td class="mono">${esc(p.name)}</td><td>${esc(p.description || '—')}</td><td class="mono">${esc(p.type || 'string')}</td><td>${p.required ? '是' : '否'}</td></tr>`).join('')}</tbody></table></div>`
        : '<p class="muted small">这个工具没有业务参数。</p>'}</section>`;
  mountPageLists(detail);
  detail.scrollTop = 0;
}

function renderToolsBody() {
  const group = $('#tools-group');
  const body = $('#tools-body');
  const batch = $('#tools-batch');
  if (!group || !body || !batch) return;

  const { result, tools: visible, dim, sel, selected, catalog } = TOOLS_UI;
  const entries = result.groups;

  group.innerHTML = `
    <option value="ALL">全部工具（${catalog.size}）</option>
    <option value="UNPACKED">未加入流程包（${result.unpacked}）</option>
    ${entries.map(it => `<option value="${esc(it.key)}">${esc(it.label)}（${it.count}）${it.enabled === false ? ' · 已关闭' : ''}</option>`).join('')}`;
  group.value = sel;
  document.querySelectorAll('#tools-side button[data-dim]').forEach(btn => {
    btn.setAttribute('aria-pressed', String(btn.dataset.dim === dim));
  });

  document.querySelectorAll('#tools-filter-chips button[data-filter]').forEach(btn => {
    btn.setAttribute('aria-pressed', String(btn.dataset.filter === TOOLS_UI.filter));
  });

  const detail = visible.find(t => t.id === TOOLS_UI.detailId) || visible[0];
  if (detail) TOOLS_UI.detailId = detail.id;
  renderToolDetail(detail);
  const selCount = selected.size;
  const activePack = dim === 'pack' && sel !== 'ALL' && sel !== 'UNPACKED'
    ? TOOLS_UI.packs.find(p => p.name === sel)
    : null;
  const removableInPack = activePack
    ? [...selected].filter(id => (activePack.tool_ids || []).includes(id)).length
    : 0;

  if (selCount > 0) {
    batch.hidden = false;
    batch.innerHTML = `
      <span>已选 <b>${selCount}</b> 个工具</span>
      ${result.total > visible.length && result.matched_ids.some(id => !selected.has(id))
        ? `<button type="button" class="sm" onclick="selectAllMatchingTools()">选择筛选结果中全部 ${result.total} 个</button>` : ''}
      <button type="button" class="sm pri" onclick="openBatchPackModal()">加入流程包</button>
      ${removableInPack > 0 ? `<button type="button" class="sm" onclick="batchRemoveFromCurrentPack()">从「${esc(activePack.name)}」移除（${removableInPack}）</button>` : ''}
      <button type="button" class="sm" onclick="openBatchApprovalModal()">修改审批</button>
      <button type="button" class="sm danger" onclick="batchDeleteTools()">删除</button>
      <button type="button" class="sm tools-batch-cancel" onclick="clearToolsSelection()">取消选择</button>`;
  } else {
    batch.hidden = true;
    batch.innerHTML = '';
  }

  const currentEntry = entries.find(e => e.key === sel);
  const currentLabel = sel === 'ALL' ? '全部工具' : (sel === 'UNPACKED' ? '未加入流程包' : (currentEntry ? currentEntry.label : sel));
  const pager = listPager('tools', result, '工具列表', refreshToolsPage);

  if (visible.length === 0) {
    if (catalog.size === 0) {
      body.innerHTML = '<div class="empty">还没有工具。可从录制保存工具，或新建自定义工具。</div>' + pager;
      return;
    }
    body.innerHTML = `<div class="empty" style="padding:36px 20px">
      <div>当前「${esc(currentLabel)}」下没有匹配的工具</div>
      <div style="margin-top:10px"><button type="button" class="sm" onclick="resetToolsFilters()">清除筛选条件</button></div>
    </div>${pager}`;
    return;
  }

  const checkedVis = visible.filter(t => selected.has(t.id)).length;
  const allChecked = checkedVis > 0 && checkedVis === visible.length;
  const someChecked = checkedVis > 0 && checkedVis < visible.length;

  body.innerHTML = `
    <div tabindex="0" role="region" aria-labelledby="tools-table-caption" class="tools-table-wrap">
      <table class="tools-table">
        <caption id="tools-table-caption" class="visually-hidden">工具列表</caption>
        <thead>
          <tr>
            <th scope="col" style="width:36px"><input type="checkbox" id="tools-check-all" aria-label="全选本页工具" ${allChecked ? 'checked' : ''} onchange="toggleAllVisibleTools(this.checked)"></th>
            <th scope="col" style="width:62px">类型</th>
            <th scope="col">工具与说明</th>
            <th scope="col" style="width:23%">所属流程包</th>
            <th scope="col" style="width:86px">状态</th>
            <th scope="col" style="width:44px"><span class="visually-hidden">操作</span></th>
          </tr>
        </thead>
        <tbody>
          ${visible.map(t => {
            const chk = selected.has(t.id);
            const isW = t.is_write;
            const isApp = t.approval === 'always';
            const sub = toolSubtitle(t);
            const pCnt = (t.params || []).length;
            const hasTitle = t.title && t.title.trim() && t.title.trim() !== t.name;
            const statusHtml = [
              isW ? '<span class="badge tools-st-write">写操作</span>' : '',
              isApp ? '<span class="badge tools-st-approval">需审批</span>' : '',
            ].filter(Boolean).join(' ') || '<span class="muted small">只读</span>';
            const active = t.id === TOOLS_UI.detailId;
            return `<tr data-tool-detail="${t.id}" class="click ${chk ? 'checked' : ''} ${active ? 'sel' : ''}">
              <td><input type="checkbox" aria-label="选择 ${esc(t.name)}" ${chk ? 'checked' : ''} onchange="toggleOneTool(${t.id}, this.checked)"></td>
              <td data-label="类型">${toolTypeBadge(t)}</td>
              <th scope="row" class="tools-main-cell">
                <div class="tools-title-line">
                  <button type="button" class="row-title" aria-controls="tools-detail" ${active ? 'aria-current="true"' : ''}>${esc(hasTitle ? t.title : t.name)}</button>
                  ${hasTitle ? `<span class="tools-code mono">${esc(t.name)}</span>` : ''}
                  ${t.config && t.config.env_service ? `<span class="badge tools-st-env" title="已绑定服务环境：${esc(t.config.env_service)}">🌐 ${esc(t.config.env_service)}</span>` : ''}
                  ${isGenericHTTPMethod(t.method) && (t.config?.generic_http?.allowed_services || []).length ? `<span class="badge tools-st-env" title="允许的服务环境：${esc(t.config.generic_http.allowed_services.join('、'))}">🌐 ${esc(t.config.generic_http.allowed_services.join(', '))}</span>` : ''}
                  ${pCnt ? `<span class="tools-param-cnt" title="业务参数数量">${pCnt} 参</span>` : ''}
                </div>
                <div class="tools-desc" title="${esc(sub + (t.url ? '\n' + t.url : ''))}">${esc(sub)}</div>
              </th>
              <td data-label="所属流程包">
                <div class="tools-packs-cell">
                  ${(t.packs || []).length
                    ? t.packs.map(p => `<button type="button" class="tools-pack-tag ${p === sel ? 'active' : ''}" data-pack-jump="${esc(p)}" title="点击仅看「${esc(p)}」的工具">${esc(p)}</button>`).join('')
                    : '<span class="badge tools-st-unpacked">未加入流程包</span>'}
                </div>
              </td>
              <td data-label="状态">${statusHtml}</td>
              <td>
                <div class="tools-row-actions">
                  <button type="button" class="sm" popovertarget="tool-more-${t.id}" aria-label="更多操作 ${esc(t.name)}">⋯</button>
                  <div id="tool-more-${t.id}" popover="auto" class="tools-more-pop">
                    <div class="tools-more-list">
                      <button type="button" onclick="testTool(${t.id})">测试</button>
                      <button type="button" onclick="editTool(${t.id})">编辑</button>
                      <button type="button" onclick="copyToolName(${JSON.stringify(t.name).replace(/"/g, '&quot;')})">复制工具标识</button>
                      <button type="button" onclick="openBatchPackModal(${t.id})">调整所属流程包</button>
                      <button type="button" onclick="setToolsApproval([${t.id}], '${isApp ? 'off' : 'always'}')">${isApp ? '关闭审批' : '开启审批'}</button>
                      ${isWSGuardTool(t) ? `<button type="button" onclick="convertToolToMW(${t.id})">转为 SQL 控制台</button>` : ''}
                      <hr>
                      <button type="button" class="danger" onclick="delTool(${t.id})">删除工具</button>
                    </div>
                  </div>
                </div>
              </td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>
    <div class="tools-foot" aria-live="polite">
      <span>当前分类：<b>${esc(currentLabel)}</b></span>
      <span>按 <code>/</code> 快速聚焦搜索 · 勾选工具可批量归包或改审批</span>
    </div>
    ${pager}`;

  const checkAll = $('#tools-check-all');
  if (checkAll) checkAll.indeterminate = someChecked;
}

function toggleOneTool(id, on) {
  if (on) TOOLS_UI.selected.add(id); else TOOLS_UI.selected.delete(id);
  renderToolsBody();
}
function toggleAllVisibleTools(on) {
  for (const t of TOOLS_UI.tools) {
    if (on) TOOLS_UI.selected.add(t.id); else TOOLS_UI.selected.delete(t.id);
  }
  renderToolsBody();
}
function selectAllMatchingTools() {
  for (const id of TOOLS_UI.result.matched_ids) TOOLS_UI.selected.add(id);
  renderToolsBody();
}
function clearToolsSelection() {
  TOOLS_UI.selected.clear();
  renderToolsBody();
}
function resetToolsFilters() {
  TOOLS_UI.sel = 'ALL';
  TOOLS_UI.query = '';
  TOOLS_UI.filter = 'all';
  const s = $('#tools-search');
  if (s) s.value = '';
  applyToolFilters();
}

async function copyToolName(name) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(name);
    } else {
      const ta = document.createElement('textarea');
      ta.value = name;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast('已复制工具标识：' + name);
  } catch {
    toast('复制失败，请手动复制：' + name, 4000);
  }
}

function openBatchPackModal(singleId) {
  const isSingle = singleId !== undefined && singleId !== null;
  const ids = isSingle ? [singleId] : [...TOOLS_UI.selected];
  if (!ids.length) { toast('请先勾选工具'); return; }
  const singleTool = isSingle ? TOOLS_UI.tools.find(t => t.id === singleId) : null;
  const title = isSingle
    ? `调整「${esc(singleTool ? singleTool.name : '#' + singleId)}」所属流程包`
    : `将 ${ids.length} 个工具加入流程包`;

  openModal(`<h2>${title}</h2>
    <div class="pick-list" id="batch-pack-list">
      ${TOOLS_UI.packs.map(p => {
        const checked = isSingle && (p.tool_ids || []).includes(singleId);
        return `<label class="chk"><input type="checkbox" class="bp-pack" value="${p.id}" ${checked ? 'checked' : ''}>
          <div><b>${esc(p.name)}</b> ${p.enabled ? '<span class="badge" style="background:#dcfce7;color:#15803d">已开启</span>' : '<span class="badge">已关闭</span>'}
          <span class="muted small"> · ${(p.tool_ids || []).length} 个工具</span></div></label>`;
      }).join('') || '<div class="muted small">还没有流程包，可在下方直接新建一个。</div>'}
    </div>
    <div class="row" style="margin-top:12px">
      <label for="bp-new-pack" class="small muted">新建流程包（可选）</label>
      <input id="bp-new-pack" class="grow" placeholder="输入新流程包名称，如：17work文档操作包">
    </div>
    <div class="row" style="justify-content:flex-end;margin-top:16px">
      <button type="button" onclick="closeModal()">取消</button>
      <button type="button" class="pri" onclick="confirmBatchPackModal(${isSingle ? singleId : 'null'})">确定保存</button>
    </div>`);
  const list = $('#batch-pack-list');
  if (list.querySelector('.chk')) {
    listPage('batch-pack-picker').page = 1;
    mountListPaging(list, 'batch-pack-picker', '可选流程包');
  }
}

async function confirmBatchPackModal(singleId) {
  const isSingle = singleId !== null && singleId !== undefined;
  const ids = isSingle ? [singleId] : [...TOOLS_UI.selected];
  const wantPackIds = new Set([...document.querySelectorAll('#modal-body .bp-pack:checked')].map(el => +el.value));
  const newName = ($('#bp-new-pack') && $('#bp-new-pack').value || '').trim();
  if (!isSingle && wantPackIds.size === 0 && !newName) {
    toast('请至少选择一个目标流程包或填写新流程包名称');
    return;
  }
  try {
    for (const p of TOOLS_UI.packs) {
      const want = wantPackIds.has(p.id);
      if (isSingle) {
        const has = (p.tool_ids || []).includes(singleId);
        if (want && !has) await api('POST', `/api/packs/${p.id}/tools`, { ids: [singleId] });
        if (!want && has) await api('DELETE', `/api/packs/${p.id}/tools/${singleId}`);
      } else if (want) {
        await api('POST', `/api/packs/${p.id}/tools`, { ids });
      }
    }
    if (newName) {
      await api('POST', '/api/packs', { name: newName, description: '', enabled: true, tool_ids: ids });
    }
    closeModal();
    if (!isSingle) TOOLS_UI.selected.clear();
    toast(isSingle ? '已更新所属流程包' : `已处理 ${ids.length} 个工具的流程包归属`);
    await refreshStatus();
    render();
  } catch (e) {
    toast('操作失败：' + e.message, 5000);
  }
}

async function batchRemoveFromCurrentPack() {
  const p = TOOLS_UI.packs.find(x => x.name === TOOLS_UI.sel);
  if (!p) return;
  const ids = [...TOOLS_UI.selected].filter(id => (p.tool_ids || []).includes(id));
  if (!ids.length) return;
  if (!confirm(`确定从流程包「${p.name}」移除这 ${ids.length} 个工具？（工具本身不会被删除）`)) return;
  try {
    for (const id of ids) {
      await api('DELETE', `/api/packs/${p.id}/tools/${id}`);
      TOOLS_UI.selected.delete(id);
    }
    toast(`已从「${p.name}」移除 ${ids.length} 个工具`);
    await refreshStatus();
    render();
  } catch (e) {
    toast('移除失败：' + e.message, 5000);
  }
}

function openBatchApprovalModal() {
  const ids = [...TOOLS_UI.selected];
  if (!ids.length) { toast('请先勾选工具'); return; }
  openModal(`<h2>批量修改审批模式（已选 ${ids.length} 个工具）</h2>
    <div class="mode-opts" style="margin-top:12px">
      <label class="mode-opt"><input type="radio" name="batch-app" value="always" checked>
        <div><b>每次都审批</b><br><span class="muted small">AI 调用前必须写明操作说明，并在控制台确认后才执行。</span></div></label>
      <label class="mode-opt"><input type="radio" name="batch-app" value="off">
        <div><b>不审批</b><br><span class="muted small">AI 调用时直接执行（部分带特殊护栏的工具若不允许关闭审批会被后端跳过）。</span></div></label>
    </div>
    <div class="row" style="justify-content:flex-end;margin-top:16px">
      <button type="button" onclick="closeModal()">取消</button>
      <button type="button" class="pri" onclick="confirmBatchApprovalModal()">应用到已选工具</button>
    </div>`);
}

async function confirmBatchApprovalModal() {
  const checked = document.querySelector('input[name="batch-app"]:checked');
  const mode = checked ? checked.value : 'always';
  closeModal();
  await setToolsApproval([...TOOLS_UI.selected], mode);
}

async function setToolsApproval(ids, mode) {
  if (!ids || !ids.length) return;
  let ok = 0;
  const errs = [];
  for (const id of ids) {
    try {
      const d = await api('GET', '/api/tools/' + id);
      const t = d.tool;
      if (!t) continue;
      t.approval = mode;
      await api('PUT', '/api/tools/' + id, t);
      ok++;
    } catch (e) {
      errs.push(e.message);
    }
  }
  if (errs.length) {
    toast(`成功更新 ${ok} 个，失败 ${errs.length} 个：${errs[0]}`, 5000);
  } else {
    toast(`已将 ${ok} 个工具设为「${mode === 'always' ? '每次都审批' : '不审批'}」`);
    if (ids.length > 1) TOOLS_UI.selected.clear();
  }
  await refreshStatus();
  render();
}

async function batchDeleteTools() {
  const ids = [...TOOLS_UI.selected];
  if (!ids.length) return;
  const names = ids.slice(0, 3).map(id => TOOLS_UI.catalog.get(id) || '#' + id);
  const preview = names.join('、') + (ids.length > 3 ? ` 等 ${ids.length} 个` : '');
  if (!confirm(`确定删除选中的 ${ids.length} 个工具（${preview}）？此操作不可撤销。`)) return;
  let ok = 0;
  const errs = [];
  for (const id of ids) {
    try {
      await api('DELETE', '/api/tools/' + id);
      TOOLS_UI.selected.delete(id);
      ok++;
    } catch (e) {
      errs.push(e.message);
    }
  }
  if (errs.length) toast(`已删除 ${ok} 个，失败 ${errs.length} 个：${errs[0]}`, 5000);
  else toast(`已删除 ${ok} 个工具`);
  await refreshStatus();
  render();
}

function isWSGuardTool(t) {
  return String(t.method || '').toUpperCase() === 'WS' && t.config && t.config.sql_guard && t.config.sql_guard.enabled;
}
async function convertToolToMW(id) {
  if (!confirm('把这个 WebSocket SQL 工具转成「中间件管理」里的 SQL 控制台？原工具会删除，所属流程包会改挂到新的中间件。请补全数据源的名称和说明。')) return;
  try {
    const m = await api('POST', '/api/tools/' + id + '/convert-to-middleware');
    toast('已转为中间件「' + m.name + '」，请到「中间件」页核对数据源并填写说明');
    refreshStatus(); render();
  } catch (e) { toast('转换失败：' + e.message, 5000); }
}
async function delTool(id) { if (!confirm('删除这个工具？')) return; await api('DELETE', '/api/tools/' + id); refreshStatus(); render(); }
let TEST_GHTTP = null;
function updateGenericHTTPTestEnvs() {
  if (!TEST_GHTTP) return;
  const svcSel = $('#gh-test-svc');
  const envSel = $('#gh-test-env');
  if (!envSel) return;
  const svcName = svcSel ? svcSel.value : (TEST_GHTTP.cfg.default_service || TEST_GHTTP.services[0]?.name || '');
  const sv = TEST_GHTTP.services.find(x => x.name === svcName);
  const allowedEnvs = (sv && sv.envs || []).filter(e => genericHTTPEnvAllowed(TEST_GHTTP.cfg, e));
  const defEnv = sv && !sv.env_required ? (sv.default_env || allowedEnvs[0]?.key || '') : '';
  envSel.innerHTML = `${sv && sv.env_required ? '<option value="">-- 请选择环境 --</option>' : ''}` +
    allowedEnvs.map(e => `<option value="${esc(e.key)}" ${e.key === defEnv ? 'selected' : ''}>${esc(e.key)}${e.label ? '（' + esc(e.label) + '）' : ''} — ${esc(e.base_url)}</option>`).join('');
}
async function testTool(id) {
  const d = await api('GET', '/api/tools/' + id);
  const t = d.tool;
  const sv = d.env_service;
  const isFlow = String(t.method || '').toUpperCase() === 'FLOW';
  if (isGenericHTTPMethod(t.method)) {
    const cfg = (t.config && t.config.generic_http) || defaultGenericHTTPConfig();
    const services = d.env_services || [];
    TEST_GHTTP = { cfg, services };
    const methods = (cfg.allowed_methods && cfg.allowed_methods.length) ? cfg.allowed_methods : ['GET', 'POST'];
    const defMethod = methods.includes('GET') ? 'GET' : methods[0];
    const defSvc = cfg.default_service || services[0]?.name || '';
    const prefixHint = (cfg.allowed_path_prefixes || [])[0] || '/';
    openModal(`<h2>测试工具 <span class="mono">${esc(t.name)}</span> <span class="badge m-HTTP">HTTP</span></h2>
      <div class="form-grid">
        ${services.length > 1 ? `<label>service *</label><select id="gh-test-svc" onchange="updateGenericHTTPTestEnvs()">${services.map(s => `<option value="${esc(s.name)}" ${s.name === defSvc ? 'selected' : ''}>${esc(s.name)}${s.description ? ' — ' + esc(s.description) : ''}</option>`).join('')}</select>` : `<label>service</label><div class="mono small">${esc(defSvc || '（未配置）')}</div>`}
        <label>env</label><select id="gh-test-env"></select>
        <label>method</label><select id="gh-test-method">${methods.map(m => `<option value="${esc(m)}" ${m === defMethod ? 'selected' : ''}>${esc(m)}</option>`).join('')}</select>
        <label>uri *</label><input id="gh-test-uri" class="mono" value="${esc(prefixHint)}" placeholder="/socinsweb/tms/...">
        <label>query (JSON)</label><textarea id="gh-test-query" class="mono" style="min-height:58px" placeholder='{"customerId":"123"}'></textarea>
        <label>body</label><textarea id="gh-test-body" class="mono" style="min-height:84px" placeholder='{"pageNo":1,"pageSize":20}'></textarea>
        <label>headers (JSON)</label><textarea id="gh-test-headers" class="mono" style="min-height:58px" placeholder='{"Accept":"application/json"}'></textarea>
        <label>timeout_ms</label><input id="gh-test-timeout" type="number" min="1000" max="${cfg.max_timeout_ms || 120000}" value="${cfg.default_timeout_ms || 30000}">
      </div>
      <div class="row" style="margin-top:14px"><button type="button" class="pri" onclick="runGenericHTTPTool(${id})">▶ 运行</button><span class="muted small">自动携带登录中心 Cookie 与同名 xsrf-token；不主动生成 traceId/rpcId</span></div>
      <div id="run-out" style="margin-top:12px"></div>`);
    updateGenericHTTPTestEnvs();
    return;
  }
  let envHtml = '';
  if (!isFlow && sv && Array.isArray(sv.envs) && sv.envs.length) {
    const envParam = (t.config && t.config.env_param) || 'env';
    const defEnv = sv.env_required ? '' : (sv.default_env || sv.envs[0].key);
    envHtml = `<div class="form-grid-row"><label>${esc(envParam)}${sv.env_required ? ' *' : ''} <span class="badge tools-st-env">服务环境</span></label>
      <select class="targ" data-n="${esc(envParam)}" data-t="string">
        ${sv.env_required ? '<option value="">-- 请选择环境 --</option>' : ''}
        ${sv.envs.map(e => `<option value="${esc(e.key)}" ${e.key === defEnv ? 'selected' : ''}>${esc(e.key)}${e.label ? '（' + esc(e.label) + '）' : ''} — ${esc(e.base_url)}</option>`).join('')}
      </select></div>`;
  }
  const paramsHtml = (t.params || []).map(p => `<div class="form-grid-row"><label>${esc(p.name)}${p.required ? ' *' : ''}</label><input class="targ" data-n="${esc(p.name)}" data-t="${esc(p.type)}" value="${esc(p.test_value || p.default || '')}" placeholder="${esc(p.description)}"></div>`).join('');
  openModal(`<h2>测试工具 <span class="mono">${esc(t.name)}</span> ${isFlow ? toolTypeBadge(t) : ''}</h2>
   <div class="form-grid" data-page-list="tool-test-args" data-label="测试参数">${envHtml}${paramsHtml || (envHtml ? '' : '<div class="full muted">这个工具没有参数</div>')}</div>
   <div class="row" style="margin-top:14px"><button type="button" class="pri" onclick="runTool(${id})">▶ 运行</button><span class="muted small">${isFlow ? '将按节点编排顺序执行自定义脚本与子工具（留空将尝试使用参数默认值）' : '会用专用浏览器里的登录态发出真实请求'}</span></div>
   <div id="run-out" style="margin-top:12px"></div>`);
}
async function runGenericHTTPTool(id) {
  const args = {};
  const svcSel = $('#gh-test-svc');
  if (svcSel && svcSel.value) args.service = svcSel.value;
  else if (TEST_GHTTP) args.service = TEST_GHTTP.cfg.default_service || TEST_GHTTP.services[0]?.name || '';
  const envVal = ($('#gh-test-env')?.value || '').trim();
  if (envVal) args.env = envVal;
  args.method = ($('#gh-test-method')?.value || 'GET').trim();
  args.uri = ($('#gh-test-uri')?.value || '').trim();
  const qRaw = ($('#gh-test-query')?.value || '').trim();
  if (qRaw) {
    try { args.query = JSON.parse(qRaw); } catch { $('#run-out').innerHTML = '<div class="notice">query 不是合法的 JSON 对象</div>'; return; }
  }
  const bRaw = $('#gh-test-body')?.value || '';
  if (bRaw.trim()) args.body = bRaw;
  const hRaw = ($('#gh-test-headers')?.value || '').trim();
  if (hRaw) {
    try { args.headers = JSON.parse(hRaw); } catch { $('#run-out').innerHTML = '<div class="notice">headers 不是合法的 JSON 对象</div>'; return; }
  }
  const toVal = Number($('#gh-test-timeout')?.value || 0);
  if (toVal > 0) args.timeout_ms = toVal;
  $('#run-out').innerHTML = '<div class="muted">执行中…</div>';
  try {
    const r = await api('POST', `/api/tools/${id}/run`, { args });
    let envl = null;
    try { envl = JSON.parse(r.body); } catch { }
    if (envl && typeof envl === 'object' && 'response_headers' in envl) {
      const ok = !!envl.ok;
      const bodyStr = typeof envl.body === 'string' ? pretty(envl.body) : JSON.stringify(envl.body, null, 2);
      $('#run-out').innerHTML = `
        <div class="ghttp-meta">
          <b class="${ok ? 'st-ok' : 'st-bad'}">HTTP ${envl.status || '失败'}</b>
          <span class="muted small">${envl.duration_ms ?? r.duration_ms} ms · ${esc(envl.service || '')}/${esc(envl.env || '')} · 登录态：${esc(r.cred_source || '')}</span>
          ${envl.relogged ? '<span class="badge tools-st-env">已自动重登</span>' : ''}
          ${envl.truncated ? `<span class="badge tools-st-approval">已截断 (${esc(envl.truncation_reason || '')})</span>` : ''}
        </div>
        ${(envl.traceId || envl.rpcId) ? `<div class="ghttp-meta small">${envl.traceId ? `<span>traceId: <code>${esc(envl.traceId)}</code></span>` : ''}${envl.rpcId ? `<span>rpcId: <code>${esc(envl.rpcId)}</code></span>` : ''}</div>` : ''}
        ${envl.error ? `<div class="notice">${esc(envl.error)}</div>` : ''}
        <div class="small muted mono" style="margin-top:6px">${esc(envl.method || r.method)} ${esc(envl.uri || r.url)}</div>
        <details class="ghttp-headers"><summary>响应头（${Object.keys(envl.response_headers || {}).length} 项，已过滤敏感头）</summary><pre>${esc(JSON.stringify(envl.response_headers || {}, null, 2))}</pre></details>
        <div class="small muted" style="margin-top:8px">响应体</div><pre>${esc(bodyStr)}</pre>`;
      return;
    }
    $('#run-out').innerHTML = `<div class="row"><b class="${r.status && r.status < 400 ? 'st-ok' : 'st-bad'}">HTTP ${r.status || '失败'}</b><span class="muted small">${r.duration_ms} ms</span></div><pre>${esc(pretty(r.body))}</pre>`;
  } catch (e) { $('#run-out').innerHTML = `<div class="notice">${esc(e.message)}</div>`; }
}
async function runTool(id) {
  const args = {};
  document.querySelectorAll('.targ').forEach(i => { let v = i.value; if (i.dataset.t === 'number' || i.dataset.t === 'integer') v = v === '' ? undefined : Number(v); if (i.dataset.t === 'boolean') v = v === '' ? undefined : v === 'true'; if (v !== undefined) args[i.dataset.n] = v; });
  $('#run-out').innerHTML = '<div class="muted">执行中…</div>';
  try {
    const r = await api('POST', `/api/tools/${id}/run`, { args });
    if (r && ('steps_trace' in r || 'final_output' in r)) {
      const out = $('#run-out');
      out.innerHTML = renderFlowRunResult(r);
      mountPageLists(out);
      return;
    }
    $('#run-out').innerHTML = `<div class="row"><b class="${r.status && r.status < 400 ? 'st-ok' : 'st-bad'}">HTTP ${r.status || '失败'}</b><span class="muted small">${r.duration_ms} ms · 登录态来源：${esc(r.cred_source)} · 带上的 Cookie：${(r.cookie_names || []).map(esc).join(', ') || '无'}</span></div>
      ${r.error ? `<div class="notice">${esc(r.error)}</div>` : ''}
      ${r.status === 401 || r.status === 403 ? '<div class="notice">目标网站返回未登录/无权限：点「录制」页的「打开浏览器登录」登录一次后再试。</div>' : ''}
      <div class="small muted" style="margin-top:6px">${esc(r.method)} ${esc(r.url)}</div>${r.request_body ? `<pre>${esc(r.request_body)}</pre>` : ''}
      <div class="small muted" style="margin-top:8px">响应</div><pre>${esc(pretty(r.body))}</pre>`;
  } catch (e) { $('#run-out').innerHTML = `<div class="notice">${esc(e.message)}</div>`; }
}

// ---------- packs ----------
let PACK_SELECTED_ID = 0;

async function pagePacks(app, epoch) {
  const [page, tools, mwr] = await Promise.all([api('GET', listURL('/api/packs', 'packs')), api('GET', '/api/tools'), api('GET', '/api/middleware')]);
  await refreshStatus();
  if (epoch !== renderEpoch) return;
  const { items: packs } = page;
  const mws = mwr.items; MW = mwr;
  PACKDATA = { packs, tools, mws };
  const toolById = Object.fromEntries(tools.map(t => [t.id, t])), mwById = Object.fromEntries(mws.map(m => [m.id, m]));
  const tiered = STATUS.mcp_mode !== 'flat';
  PACK_SELECTED_ID = (packs.find(p => p.id === PACK_SELECTED_ID) || packs[0])?.id || 0;
  app.innerHTML = `
  <div class="workspace-split">
    <section class="workspace-main" aria-labelledby="packs-title">
      <div class="page-heading"><h2 id="packs-title">流程包</h2><button type="button" class="pri" onclick="openPackCreator()">＋ 新建流程包</button></div>
  <div class="card mode-card"><h3>MCP 暴露模式</h3>
    <div class="mode-opts">
      <label class="mode-opt ${tiered ? 'sel' : ''}"><input type="radio" name="mcpmode" ${tiered ? 'checked' : ''} onchange="setMode('tiered')">
        <div><b>阶梯模式</b><br><span class="muted small">AI 按需加载流程包。</span></div></label>
      <label class="mode-opt ${!tiered ? 'sel' : ''}"><input type="radio" name="mcpmode" ${!tiered ? 'checked' : ''} onchange="setMode('flat')">
        <div><b>平铺模式</b><br><span class="muted small">AI 直接看到已开启流程包的工具。</span></div></label>
    </div></div>
  <details class="section-help">
    <summary>已开启 ${STATUS.enabled_packs} 个流程包 · ${STATUS.exposed_tools} 个可用工具${STATUS.exposed_middleware ? `（含 ${STATUS.exposed_middleware} 个中间件的通用工具）` : ''}</summary>
    <p>${tiered
      ? 'AI 先用 <code>list_packs</code> 查看流程包及其适用场景，再用 <code>load_pack</code> 加载需要的包，用完可调用 <code>unload_pack</code>。'
      : 'AI 连接后直接看到全部已开启的工具，适合工具较少或客户端无法动态刷新工具的场景。'}</p>
    <p>「说明」和「适用场景」帮助 AI 选择流程包。「使用说明」描述调用顺序。开关变更会通知已连接的 AI 客户端。</p>
  </details>
  ${packs.length ? `<div class="table-scroll"><table class="pack-list"><thead><tr><th>名称</th><th>成员</th><th>状态</th></tr></thead><tbody>
    ${packs.map(p => `<tr class="click ${p.id === PACK_SELECTED_ID ? 'sel' : ''}" onclick="selectPackDetail(${p.id})">
      <th scope="row"><button type="button" class="row-title" data-pack-choice="${p.id}" aria-controls="pack-${p.id}" ${p.id === PACK_SELECTED_ID ? 'aria-current="true"' : ''}>${esc(p.name)}</button></th>
      <td>${p.tool_ids.length} 个工具 · ${(p.middleware_ids || []).length} 个中间件</td>
      <td><span class="badge ${p.enabled ? 'enabled-badge' : ''}">${p.enabled ? '已开启' : '已关闭'}</span></td>
    </tr>`).join('')}</tbody></table></div>` : '<div class="empty">还没有流程包。创建流程包后，可以把一起使用的工具和中间件加入同一个包。</div>'}
    ${listPager('packs', page, '流程包列表')}
    </section>
    <aside id="pack-detail" class="workspace-inspector" aria-label="流程包详情">
  ${packs.length ? packs.map(p => `<div class="pack" id="pack-${p.id}" ${p.id === PACK_SELECTED_ID ? '' : 'hidden'}>
    <div class="inspector-heading"><h3><b>${esc(p.name)}</b></h3>
      <div class="row"><label class="switch"><input type="checkbox" aria-label="启用 ${esc(p.name)}" ${p.enabled ? 'checked' : ''} onchange="togglePack(${p.id},this.checked)"><span></span></label>
      <button type="button" class="sm danger" onclick="delPack(${p.id})">删除</button></div></div>
    <div class="pack-meta"><label class="small muted" for="pack-desc-${p.id}">说明</label><input id="pack-desc-${p.id}" value="${esc(p.description)}" placeholder="这个流程包是做什么的" onchange="packField(${p.id},'description',this.value)">
      <label class="small muted" for="pack-scenarios-${p.id}">适用场景</label><input id="pack-scenarios-${p.id}" value="${esc(p.scenarios || '')}" placeholder="AI 遇到哪些任务时该加载它" onchange="packField(${p.id},'scenarios',this.value)"></div>
    <div class="pack-guide"><label class="small muted" for="pack-guide-${p.id}">使用说明</label><textarea id="pack-guide-${p.id}" class="mono" placeholder="写清工具的调用顺序和参数来源。不要写密码、Cookie 或密钥。" onchange="packField(${p.id},'guide',this.value)">${esc(p.guide || '')}</textarea>
      <div class="muted small">最多 8KB。阶梯模式在 load_pack 的返回里给出。平铺模式写在连接说明里，改完需要重新连接。</div></div>
    <div class="sec-head inspector-section"><h3>工具（${p.tool_ids.length}）</h3><button class="sm add-btn" data-add="tools" onclick="openPackPicker(${p.id},'tools')">+ 添加工具</button></div>
    <div class="chips" data-pack-members="pack-tools-${p.id}" data-label="成员工具">${p.tool_ids.map(id => toolById[id]).filter(Boolean).map(t => `<div class="chip" data-tool="${esc(t.name)}"><div class="chip-txt"><span class="mono">${esc(t.name)}</span><span class="muted small">${esc(t.title || t.description || '')}</span></div><button class="chip-x" title="从流程包移除（工具本身不会删除）" onclick="removeFromPack(${p.id},'tools',${t.id})">×</button></div>`).join('') || '<div class="muted small chips-empty">还没有工具，点「+ 添加工具」把需要的工具加进来。</div>'}</div>
    <div class="sec-head inspector-section"><h3>中间件（${(p.middleware_ids || []).length}）</h3><button class="sm add-btn" data-add="middleware" onclick="openPackPicker(${p.id},'middleware')">+ 添加中间件</button></div>
    <div class="chips" data-pack-members="pack-middleware-${p.id}" data-label="成员中间件">${(p.middleware_ids || []).map(id => mwById[id]).filter(Boolean).map(m => `<div class="chip" data-mw="${esc(m.name)}"><div class="chip-txt"><span><span class="mw-type t-${esc(m.type)}">${esc(m.kind_label)}</span> <b>${esc(m.name)}</b></span><span class="muted small">${esc(permText(m))}</span></div><button class="chip-x" title="从流程包移除（中间件本身不会删除）" onclick="removeFromPack(${p.id},'middleware',${m.id})">×</button></div>`).join('') || '<div class="muted small chips-empty">还没有中间件。需要查库、读缓存、收发消息时点「+ 添加中间件」。</div>'}</div>
  </div>`).join('') : '<h3>流程包详情</h3><div class="empty">选择一个流程包查看详情</div>'}
    </aside>
  </div>`;
  for (const list of app.querySelectorAll('[data-pack-members]:has(.chip)')) {
    mountListPaging(list, list.dataset.packMembers, list.dataset.label, row => row.matches('.chip'));
  }
}
function selectPackDetail(id) {
  PACK_SELECTED_ID = id;
  document.querySelectorAll('.pack-list [data-pack-choice]').forEach(button => {
    const active = +button.dataset.packChoice === id;
    button.closest('tr').classList.toggle('sel', active);
    if (active) button.setAttribute('aria-current', 'true');
    else button.removeAttribute('aria-current');
  });
  const detail = $('#pack-detail');
  detail.querySelectorAll('.pack').forEach(panel => panel.hidden = panel.id !== 'pack-' + id);
  detail.scrollTop = 0;
  scrollToInspector(detail);
}
function openPackCreator() {
  openModal(`<h2>新建流程包</h2>
    <form onsubmit="event.preventDefault();createPack(event.submitter)">
      <div class="form-grid">
        <label for="p-name">名称</label><input id="p-name" required placeholder="例如：客服查单">
        <label for="p-desc">说明</label><input id="p-desc" placeholder="可选">
        <label for="p-scen">适用场景</label><input id="p-scen" placeholder="例如：查询订单状态">
      </div>
      <div class="row form-actions"><button type="button" onclick="closeModal()">取消</button><button type="submit" class="pri">新建</button></div>
    </form>`);
  $('#p-name').focus();
}
async function createPack(button) {
  const name = $('#p-name').value.trim(); if (!name) { toast('请输入流程包名称'); return; }
  button.disabled = true;
  try {
    const p = await api('POST', '/api/packs', { name, description: $('#p-desc').value.trim(), scenarios: $('#p-scen').value.trim(), enabled: true, tool_ids: [] });
    PACK_SELECTED_ID = p.id;
    const page = listPage('packs');
    page.page = page.last + 1;
    closeModal();
    render();
  } catch (e) { toast(e.message); }
  finally { button.disabled = false; }
}
async function setRecAnalysis(on) {
  try {
    await api('PUT', '/api/settings', { rec_analysis: on });
    toast(on ? '已开启录制分析：AI 可以识别录制并保存成工具' : '已关闭录制分析：AI 不再看到这些工具');
    render();
  } catch (e) { toast(e.message); render(); }
}
async function setMode(m) {
  await api('PUT', '/api/settings', { mcp_mode: m });
  toast(m === 'flat' ? '已切换为平铺模式：AI 直接看到所有已开启流程包的工具' : '已切换为阶梯模式：AI 先列出流程包，再按需加载', 5000);
  render();
}
async function packField(pid, field, val) {
  const packs = await api('GET', '/api/packs'); const p = packs.find(x => x.id === pid);
  p[field] = val.trim();
  try { await api('PUT', '/api/packs/' + pid, p); toast('已保存'); } catch (e) { toast(e.message); }
}
async function togglePack(id, en) { await api('POST', `/api/packs/${id}/toggle`, { enabled: en }); toast(en ? '已开启，AI 可以看到这组工具' : '已关闭，这组工具对 AI 隐藏'); render(); }
let PACKDATA = null;
function openPackPicker(pid, kind) {
  const { packs, tools, mws } = PACKDATA;
  const p = packs.find(x => x.id === pid);
  const isTools = kind === 'tools';
  const have = new Set(isTools ? p.tool_ids : (p.middleware_ids || []));
  const items = (isTools ? tools : mws).filter(x => !have.has(x.id));
  const total = (isTools ? tools : mws).length;
  const row = x => isTools
    ? `<label class="chk pick-row" data-q="${esc((x.name + ' ' + (x.title || '') + ' ' + (x.description || '')).toLowerCase())}"><input type="checkbox" class="pick" value="${x.id}"><div><span class="mono">${esc(x.name)}</span>${x.title ? ' · ' + esc(x.title) : ''}<br><span class="muted small">${esc(x.description || '')}</span></div></label>`
    : `<label class="chk pick-row" data-q="${esc((x.name + ' ' + x.kind_label + ' ' + (x.config.description || '')).toLowerCase())}"><input type="checkbox" class="pick" value="${x.id}"><div><span class="mw-type t-${esc(x.type)}">${esc(x.kind_label)}</span> <b>${esc(x.name)}</b><br><span class="muted small">${esc(permText(x))}</span></div></label>`;
  const what = isTools ? '工具' : '中间件';
  openModal(`<button class="modal-close" onclick="closeModal()">×</button>
    <h2 style="margin-top:0">添加${what}到「${esc(p.name)}」</h2>
    ${items.length ? `<div class="row"><input id="pick-q" class="grow" placeholder="搜索${what}名称或说明" oninput="filterPick()"><label class="small" style="white-space:nowrap"><input type="checkbox" id="pick-all" onchange="pickAll(this.checked)"> 全选</label></div>
    <div class="pick-list" id="pack-pick-list">${items.map(row).join('')}</div>
    <div class="muted small" id="pick-none" style="display:none;padding:12px 0">没有匹配的${what}</div>`
    : `<div class="empty">${total ? `所有${what}都已经在这个流程包里了。` : (isTools ? '还没有工具，请先录制并保存为工具。' : '还没有中间件，可在「中间件」页添加。')}</div>`}
    <div class="row" style="justify-content:flex-end;margin-top:16px"><span class="muted small grow" id="pick-count">已选 0 个</span><button onclick="closeModal()">取消</button><button class="pri" id="pick-ok" ${items.length ? '' : 'disabled'} onclick="confirmPick(${pid},'${kind}')">确定</button></div>`);
  document.querySelectorAll('#modal-body .pick').forEach(c => c.addEventListener('change', pickCount));
  const list = $('#pack-pick-list');
  if (list) {
    listPage('pack-picker').page = 1;
    mountListPaging(list, 'pack-picker', '可添加' + what, row => row.style.display !== 'none');
  }
  const q = $('#pick-q'); if (q) q.focus();
}
function pickCount() { $('#pick-count').textContent = `已选 ${document.querySelectorAll('#modal-body .pick:checked').length} 个`; }
function filterPick() {
  const q = $('#pick-q').value.trim().toLowerCase(); let n = 0;
  document.querySelectorAll('#modal-body .pick-row').forEach(r => { const on = !q || r.dataset.q.includes(q); r.style.display = on ? '' : 'none'; if (on) n++; });
  const page = listPage('pack-picker');
  page.page = 1;
  mountedListDraws.get($('#pack-pick-list'))?.();
  $('#pick-none').style.display = n ? 'none' : '';
}
function pickAll(on) { document.querySelectorAll('#modal-body .pick-row').forEach(r => { if (r.style.display !== 'none') r.querySelector('.pick').checked = on; }); pickCount(); }
async function confirmPick(pid, kind) {
  const ids = [...document.querySelectorAll('#modal-body .pick:checked')].map(x => +x.value);
  if (!ids.length) { toast('请先勾选要添加的' + (kind === 'tools' ? '工具' : '中间件')); return; }
  try { const r = await api('POST', `/api/packs/${pid}/${kind}`, { ids }); closeModal(); toast(`已添加 ${r.added} 个${kind === 'tools' ? '工具' : '中间件'}`); render(); } catch (e) { toast(e.message); }
}
async function removeFromPack(pid, kind, id) {
  const it = (kind === 'tools' ? PACKDATA.tools : PACKDATA.mws).find(x => x.id === id); const name = it ? it.name : '#' + id;
  try { await api('DELETE', `/api/packs/${pid}/${kind}/${id}`); toast(`已从流程包移除「${name}」（${kind === 'tools' ? '工具' : '中间件'}本身没有删除）`); render(); } catch (e) { toast(e.message); }
}
async function delPack(id) { if (!confirm('删除这个流程包？（工具本身不会删除）')) return; await api('DELETE', '/api/packs/' + id); render(); }

// ---------- copy button (Invoker Commands + click fallback) ----------
const copyTimers = new WeakMap();
let lastCopyMessage = '';

function legacyCopyText(text) {
  const field = Object.assign(document.createElement('textarea'), { value: text });
  field.setAttribute('readonly', '');
  field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
  document.body.append(field);
  field.select();
  try { return document.execCommand('copy'); } finally { field.remove(); }
}

function reportCopyState(button, ok) {
  const tip = button.nextElementSibling;
  clearTimeout(copyTimers.get(button));
  button.removeAttribute('data-copied');
  button.removeAttribute('data-failed');
  let message = ok ? '已复制' : '复制失败';
  if (message === lastCopyMessage) message += '\u00A0';
  lastCopyMessage = message;
  if (tip) tip.textContent = '';
  void button.offsetWidth;
  button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
  requestAnimationFrame(() => { if (tip) tip.textContent = message; });
  copyTimers.set(button, setTimeout(() => {
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');
    if (tip) tip.textContent = '';
  }, 2000));
}

async function copyElementText(button, target) {
  const text = target.matches('input, textarea') ? target.value : target.innerText.trim();
  if (!text) return;
  try {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      if (!legacyCopyText(text)) throw new Error('Copy failed');
    }
    reportCopyState(button, true);
  } catch {
    reportCopyState(button, false);
  }
}

if ('CommandEvent' in window) {
  document.addEventListener('command', (event) => {
    if (event.command === '--copy') copyElementText(event.source, event.target);
  }, true);
} else {
  document.addEventListener('click', (event) => {
    const button = event.target.closest('button[command="--copy"]');
    if (!button) return;
    const target = document.getElementById(button.getAttribute('commandfor'));
    if (target) copyElementText(button, target);
  });
}

function renderCopyableConfig(title, id, content, label) {
  return `<div class="cfg-block">
    <h3>${esc(title)}</h3>
    <div class="cfg-code">
      <span class="copy">
        <button type="button" class="copy-button" command="--copy" commandfor="${esc(id)}" aria-label="复制 ${esc(label)}" title="复制">
          <svg class="copy-ico copy-ico-idle" viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5"/><path d="M10.5 5.5V3.5A1.5 1.5 0 0 0 9 2H3.5A1.5 1.5 0 0 0 2 3.5V9a1.5 1.5 0 0 0 1.5 1.5h2"/></svg>
          <svg class="copy-ico copy-ico-ok" viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M3 8.5l3.2 3.2L13 4.8"/></svg>
        </button>
        <span class="copy-tip" role="status"></span>
      </span>
      <pre><code id="${esc(id)}">${esc(content)}</code></pre>
    </div>
  </div>`;
}

// ---------- settings ----------
async function pageSettings(app, epoch) {
  await refreshStatus();
  const creds = await api('GET', '/api/credentials');
  const settings = await api('GET', '/api/settings');
  if (epoch !== renderEpoch) return;
  const recOn = !!settings.rec_analysis;
  const s = STATUS;
  const exe = s.exe_path || 'a2m';
  const mcpURL = s.mcp_url;
  const cfgClaude = JSON.stringify({ mcpServers: { action2mcp: { command: exe, args: ['mcp'] } } }, null, 2);
  const cfgCursor = JSON.stringify({ mcpServers: { action2mcp: { url: mcpURL } } }, null, 2);
  const cfgCodex = `[mcp_servers.action2mcp]\ncommand = ${JSON.stringify(exe)}\nargs = ["mcp"]`;
  const cfgClaudeCode = `claude mcp add --transport http action2mcp ${mcpURL}`;
  app.innerHTML = `
  <div class="page-heading"><h2>接入 AI / 设置</h2></div>
  <div class="card">
    <p>MCP 地址（Streamable HTTP）：<code>${esc(mcpURL)}</code>　·　只支持命令行方式的客户端，用 <code>${esc(exe)} mcp</code>（stdio）。</p>
    ${renderCopyableConfig('Cursor（~/.cursor/mcp.json）', 'cfg-cursor', cfgCursor, 'Cursor 配置')}
    ${renderCopyableConfig('Claude Desktop（claude_desktop_config.json）', 'cfg-claude', cfgClaude, 'Claude Desktop 配置')}
    ${renderCopyableConfig('Codex（~/.codex/config.toml）', 'cfg-codex', cfgCodex, 'Codex 配置')}
    ${renderCopyableConfig('Claude Code', 'cfg-claude-code', cfgClaudeCode, 'Claude Code 命令')}
    <p class="muted small">AI 调用工具时，Action2MCP 必须在运行（stdio 方式会自动在后台启动它）。</p>
    <p class="small">当前 MCP 暴露模式：<b>${s.mcp_mode === 'flat' ? '平铺模式' : '阶梯模式'}</b>（在「流程包」页切换）。${s.mcp_mode === 'flat' ? '' : 'AI 会先调用 <code>list_packs</code> 查看流程包，再 <code>load_pack</code> 加载需要的那个；客户端不刷新工具列表时用 <code>call_pack_tool</code> 调用。'}</p></div>
  <div class="card"><h2>录制分析</h2>
    <div class="row">
      <label class="switch"><input type="checkbox" ${recOn ? 'checked' : ''} onchange="setRecAnalysis(this.checked)"><span></span></label>
      <div class="grow"><b>让 AI 分析录制</b>
        <div class="muted small">默认开启。AI 可以通过内置流程包「录制分析」列出录制、查看请求、给接口写作用，并把完成流程所需的最少请求保存成工具。对 AI 说「帮我把录制记录里的某某流程识别一下并保存成工具」即可。如果没说保存到哪个流程包，AI 会先问你。关闭后这些 rec_* 工具不再出现，也无法调用。返回给 AI 的内容会去掉 Cookie、Token 和密码。</div>
      </div>
    </div>
  </div>
  <div class="card"><h2>审批设置</h2>
    <form class="row" onsubmit="event.preventDefault();saveApprovalTimeout(this)">
      <label for="approval-timeout">审批等待时间（秒）</label>
      <input id="approval-timeout" name="approval_timeout_secs" type="number" min="30" max="1800" step="1" required value="${esc(settings.approval_timeout_secs ?? 300)}" aria-describedby="approval-timeout-hint">
      <button type="submit" class="pri">保存</button><span class="muted small" id="approval-timeout-hint">30–1800，默认 300。超时后本次调用不会执行。</span>
    </form>
  </div>
  <div class="card"><h2>导出 / 导入</h2>
    <p class="muted">导出的 .a2m 文件只有工具定义、流程包、登录配置和配置项的<b>名称</b>，<b>不包含任何 Cookie、Token、登录态，也不包含密码等配置值</b>，可以放心发给同事。对方导入后，在「配置管理」里填上自己的账号密码（或用企业微信登录一次）就能用。</p>
    <div class="row"><a class="btn pri" style="background:var(--pri);color:#fff" href="/api/export">⬇ 导出 .a2m</a>
    <label class="btn">⬆ 导入 .a2m<input type="file" accept=".a2m,.json" style="display:none" onchange="importFile(this)"></label></div></div>
  <div class="card"><h2>登录态</h2>
    <p class="muted">登录态只保存在本机的 <code>${esc(s.data_dir)}</code> 里（专用浏览器配置 + 本地快照），不会进入工具和导出文件。</p>
    <p>已保存登录态的网站</p>
    ${Object.keys(creds.domains).length ? `<div id="credential-domains" class="row credential-domains">${Object.keys(creds.domains).sort().map(d => `<code>${esc(d)}</code>`).join(' ')}</div>` : '<p class="muted">暂无</p>'}
    <div class="row"><button onclick="openLogin()">打开浏览器登录</button><button class="danger" onclick="clearCreds()">清除本地登录态快照</button></div></div>
  <div class="card small muted row" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
    <span>Action2MCP ${esc(s.version)} · 进程 ${s.pid} · 数据目录 ${esc(s.data_dir)}${s.update?.checked_at ? ` · 上次检查更新 ${esc(s.update.checked_at)}` : ''}${s.update?.source_label ? `（${esc(s.update.source_label)}）` : ''}</span>
    <span class="row" style="gap:8px;align-items:center">
      <label for="update-source" class="small muted">更新源</label>
      <select id="update-source" aria-label="更新源" onchange="saveUpdateSource(this.value)" style="width:auto;padding:4px 8px;font-size:12px">
        <option value="auto" ${(settings.update_source || 'auto') === 'auto' ? 'selected' : ''}>自动（国内 Gitee / 国际 GitHub）</option>
        <option value="gitee" ${settings.update_source === 'gitee' ? 'selected' : ''}>国内源（Gitee）</option>
        <option value="github" ${settings.update_source === 'github' ? 'selected' : ''}>国际源（GitHub）</option>
      </select>
      <button type="button" class="sm" onclick="checkUpdateManual(this)">检查更新</button>
      <button type="button" class="sm danger" onclick="quitServer(this)">停止服务</button>
    </span>
  </div>`;
  const domains = $('#credential-domains');
  if (domains) mountListPaging(domains, 'credential-domains', '登录态网站');
}

function openUpdateModal() {
  const u = STATUS.update;
  if (!u || !u.available) {
    toast('当前已是最新版本 v' + (STATUS.version || ''));
    return;
  }
  const sourceName = u.source === 'gitee' ? 'Gitee' : 'GitHub';
  const sourceBadge = u.source_label ? `<span class="upd-chip">${esc(u.source_label)}</span>` : '';
  openModal(`
    <div class="update-modal">
      <div class="upd-head">
        <div class="upd-icon" aria-hidden="true">⬆</div>
        <div>
          <h2>发现新版本</h2>
          <div class="upd-ver">
            <span class="upd-chip">v${esc(u.current_version || STATUS.version)}</span>
            <span class="upd-arrow" aria-hidden="true">→</span>
            <span class="upd-chip new">v${esc(u.latest_version)}</span>
            ${sourceBadge}
          </div>
        </div>
      </div>
      <div class="upd-section">
        <div class="upd-label">更新内容${u.release_url ? `<a href="${esc(u.release_url)}" target="_blank" rel="noopener">在 ${sourceName} 查看 ↗</a>` : ''}</div>
        <pre class="upd-notes">${esc(u.release_notes || `暂未获取到更新说明，可点击右上方链接在 ${sourceName} 查看。`)}</pre>
      </div>
      <p class="upd-hint"><span aria-hidden="true">✓</span>更新后服务会自动重启，本地所有配置、工具与登录数据均不受影响。</p>
      <div class="upd-actions">
        <button type="button" class="upd-btn ghost" id="cancel-update-btn" onclick="closeModal()">稍后再说</button>
        <button type="button" class="upd-btn primary" id="confirm-update-btn" onclick="applySelfUpdate(this)">立即更新</button>
      </div>
    </div>`);
  $('#confirm-update-btn')?.focus();
}

async function saveUpdateSource(val) {
  try {
    await api('PUT', '/api/settings', { update_source: val });
    const labels = { auto: '自动（国内 Gitee / 国际 GitHub）', gitee: '国内源（Gitee）', github: '国际源（GitHub）' };
    toast('更新源已切换为：' + (labels[val] || val));
  } catch (e) {
    toast('保存更新源失败：' + e.message, 5000);
  }
}

async function quitServer(btn) {
  if (!confirm('确定要停止 Action2MCP 后台服务吗？\n停止后已连接的 AI 工具将暂时不可用，需要重新启动服务。')) return;
  if (btn) { btn.disabled = true; btn.textContent = '正在停止…'; }
  try {
    await api('POST', '/api/quit', {});
    toast('Action2MCP 后台服务已停止，可关闭此页面', 8000);
    if (btn && btn.isConnected) btn.textContent = '已停止';
  } catch (e) {
    toast('停止服务失败：' + e.message, 5000);
    if (btn && btn.isConnected) { btn.disabled = false; btn.textContent = '停止服务'; }
  }
}

async function checkUpdateManual(btn) {
  if (btn) { btn.disabled = true; btn.textContent = '检查中…'; }
  try {
    const u = await api('POST', '/api/update/check', {});
    await refreshStatus();
    if (u.available) {
      openUpdateModal();
    } else {
      toast(`当前已是最新版本（v${u.current_version || STATUS.version}）`);
      if (ROUTE === 'settings') render();
    }
  } catch (e) {
    toast('检查更新失败：' + e.message, 5000);
  } finally {
    if (btn && btn.isConnected) { btn.disabled = false; btn.textContent = '检查更新'; }
  }
}

async function applySelfUpdate(btn) {
  const cancelBtn = $('#cancel-update-btn');
  const oldPID = STATUS.pid;
  if (btn) {
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
    btn.textContent = '正在下载并替换新版本…';
  }
  if (cancelBtn) cancelBtn.disabled = true;
  try {
    const r = await api('POST', '/api/update', {});
    if (btn) btn.textContent = `正在重启至 v${r.target_version || ''}，请稍候…`;
    for (let i = 0; i < 45; i++) {
      await new Promise(res => setTimeout(res, 600));
      try {
        const st = await api('GET', '/api/status');
        if (st && st.version && (st.pid !== oldPID || st.version === r.target_version)) {
          STATUS = st;
          closeModal();
          await refreshStatus();
          await render();
          toast(`已成功更新并重启至 v${st.version}`, 6000);
          return;
        }
      } catch {
        // Server is briefly offline while restarting; keep polling.
      }
    }
    toast('更新已完成，请手动刷新页面查看最新状态', 6000);
    closeModal();
    await refreshStatus();
    await render();
  } catch (e) {
    toast('更新失败：' + e.message, 6000);
    if (btn && btn.isConnected) {
      btn.disabled = false;
      btn.removeAttribute('aria-busy');
      btn.textContent = '立即更新';
    }
    if (cancelBtn && cancelBtn.isConnected) cancelBtn.disabled = false;
  }
}
async function saveApprovalTimeout(form) {
  const secs = Number(form.elements.approval_timeout_secs.value);
  if (!Number.isInteger(secs) || secs < 30 || secs > 1800) { toast('审批等待时间必须是 30–1800 的整数'); return; }
  const btn = $('button[type="submit"]', form); btn.disabled = true;
  try { await api('PUT', '/api/settings', { approval_timeout_secs: secs }); toast('审批等待时间已保存'); }
  catch (e) { toast('保存失败：' + e.message, 5000); }
  finally { btn.disabled = false; }
}
async function importFile(inp) {
  const f = inp.files[0]; if (!f) return;
  try { const r = await api('POST', '/api/import', await f.text()); const envCnt = (r.env_services_added || 0) + (r.env_services_updated || 0); toast(`导入完成：新增工具 ${r.tools_added}，更新 ${r.tools_updated}；新增流程包 ${r.packs_added}；登录配置 ${r.sites_added + r.sites_updated} 个${envCnt ? `；服务环境 ${envCnt} 个` : ''}` + ((r.vault_to_fill || []).length ? `。请到「配置管理」填写：${r.vault_to_fill.join('、')}` : ''), 7000); refreshStatus(); }
  catch (e) { toast('导入失败：' + e.message, 5000); }
  inp.value = '';
}
async function clearCreds() { if (!confirm('清除本地登录态快照？（专用浏览器里的登录不受影响）')) return; await api('DELETE', '/api/credentials'); render(); }

document.addEventListener('keydown', e => {
  const modal = $('#modal');
  const modalOpen = modal && !modal.classList.contains('hidden');
  if (e.key === 'Escape') {
    if (modalOpen) closeModal();
    return;
  }
  if (e.key === '/' && ROUTE === 'tools' && !modalOpen && !e.ctrlKey && !e.metaKey && !e.altKey) {
    const ae = document.activeElement;
    const tag = ae ? ae.tagName : '';
    if (!['INPUT', 'TEXTAREA', 'SELECT'].includes(tag) && !(ae && ae.isContentEditable)) {
      const search = $('#tools-search');
      if (search) { e.preventDefault(); search.focus(); search.select(); }
    }
  }
});
refreshStatus().then(render);

// ---------- 登录中心 ----------
const METHOD_NAMES = { wecom_sso: '企业微信 / 单点登录', form: '账号密码', manual: '手动登录' };
const STATUS_NAMES = { valid: ['有效', 'st-ok'], invalid: ['已失效', 'st-bad'], unknown: ['未知', 'muted'] };
let SITES = [];
function siteResourceList(site) {
  const rows = site.tools.map(name => {
    const bound = site.tool_envs?.[name];
    const envs = bound?.envs?.length ? `（${esc(bound.service)} / ${bound.envs.map(esc).join('、')}）` : '';
    return `工具 ${esc(name)}${envs}`;
  });
  for (const m of site.middleware || []) {
    const tools = m.tools?.length ? '（' + m.tools.map(esc).join('、') + '）' : '';
    const refs = m.header_refs?.length ? ' · 引用请求头 ' + m.header_refs.map(esc).join('、') : '';
    rows.push(`中间件 ${esc(m.name)}${tools}${refs}`);
  }
  if (!rows.length) rows.push('暂无关联工具或中间件');
  return rows.map(row => `<div class="muted small">${row}</div>`).join('');
}
async function pageSites(app, epoch) {
  const page = await api('GET', listURL('/api/sites', 'sites'));
  if (epoch !== renderEpoch) return;
  SITES = page.items;
  app.innerHTML = `
  <div class="page-heading">
    <h2>登录中心</h2>
    <div class="row"><button type="button" class="pri" onclick="editSite(0)">＋ 添加网站</button><button type="button" onclick="render()">刷新</button></div>
  </div>
  <div class="card">
    <p class="muted small">AI 调用工具时，如果目标网站返回“未登录”（401/403、被跳转到登录页、返回登录页面或“请先登录”提示），Action2MCP 会按这里的配置在后台自动重新登录，然后重试一次。
    支持企业微信的网站用<b>企业微信 / 单点登录</b>；不支持的网站用<b>账号密码</b>（账号密码保存在「配置管理」里，AI 看不到）。保存工具时会自动为新网站创建一条配置；点「打开浏览器登录」会先自动验证登录及重登配置，仅在失效或未配置时打开浏览器录入并更新账号密码或单点登录配置。</p>
    ${SITES.length === 0 ? '<div class="empty">还没有网站。保存第一个工具后会自动出现在这里。</div>' : `
    <div class="table-scroll"><table><thead><tr><th>网站</th><th>登录方式</th><th>状态</th><th>上次登录</th><th></th></tr></thead><tbody>
    ${SITES.map(s => { const st = STATUS_NAMES[s.status] || STATUS_NAMES.unknown; return `<tr>
      <td><b>${esc(s.name || hostOf(s.origin))}</b><div class="muted small mono">${esc(s.origin)}</div>
        ${siteResourceList(s)}</td>
      <td>${esc(METHOD_NAMES[s.method] || s.method)}${s.method === 'form' ? `<div class="muted small">${(s.form.mode !== 'fill' && s.form.request) ? '重放录制的登录请求' : '浏览器自动填表'}${(s.form.password_ref || s.creds.length) ? '' : ' · <span class="st-bad">未配置账号密码</span>'}</div>` : ''}
        ${s.keepalive_min ? `<div class="muted small">保活：每 ${s.keepalive_min} 分钟</div>` : ''}</td>
      <td><b class="${st[1]}">${st[0]}</b>${s.pending ? `<div class="small" style="color:#b45309">${esc(s.pending_msg || '等待登录')}…</div>` : ''}
        ${s.last_error && s.status !== 'valid' ? `<div class="muted small" style="max-width:280px">${esc(s.last_error)}</div>` : ''}
        ${s.cooldown ? `<div class="small st-bad">已暂停自动登录（密码错误）</div>` : ''}</td>
      <td class="small">${esc(s.last_login_at || '-')}<div class="muted small">自动登录 ${s.login_count} 次</div></td>
      <td style="text-align:right;white-space:nowrap">${s.pending ? `<button onclick="siteCancel(${s.id}, this)">${s.status === 'valid' ? '关闭窗口' : '取消'}</button> ` : ''}<button onclick="siteRelogin(${s.id}, this)">测试重新登录</button> <button onclick="siteOpen(${s.id}, this)">打开浏览器登录</button>
        <button onclick="editSite(${s.id})">编辑</button> <button class="danger" onclick="delSite(${s.id})">删除</button></td></tr>`; }).join('')}
    </tbody></table></div>`}
    ${listPager('sites', page, '网站列表')}
  </div>
  <div class="card small muted">提示：企业微信本身的登录（扫码）过期时，AI 调用会返回“企业微信登录已过期，请在弹出的窗口扫码后重试”，并自动弹出登录窗口；扫码后再让 AI 重试即可。</div>`;
  const pending = SITES.some(s => s.pending);
  clearTimeout(pageSites._poll);
  if (pending) pageSites._poll = setTimeout(() => { if (ROUTE === 'sites' || location.hash === '#/sites') render(); }, 1500);
}
async function siteRelogin(id, btn) {
  btn.disabled = true; btn.textContent = '登录中…';
  try {
    const r = await api('POST', `/api/sites/${id}/relogin`);
    if (r.ok) toast(r.check === false && r.check_msg ? '已重新登录，但检测地址显示：' + r.check_msg : '重新登录成功', 5000);
    else toast(r.error, 8000);
  } catch (e) { toast(e.message, 6000); }
  render();
}
async function siteOpen(id, btn, force = false) {
  const numId = Number(id);
  const el = btn || document.querySelector(`button[onclick="siteOpen(${numId}, this)"]`);
  const origText = el ? el.textContent : '打开浏览器登录';
  if (el) {
    el.disabled = true;
    el.setAttribute('aria-busy', 'true');
    el.textContent = force ? '打开中…' : '检测登录中…';
  }
  try {
    const r = await api('POST', `/api/sites/${numId}/open`, { force: !!force });
    if (r.already_valid) {
      await render();
      openModal(`
        <h2>登录状态正常</h2>
        <p>${esc(r.message || '当前登录态和自动重登配置已通过检测。')}</p>
        <p class="muted small">如果你需要切换账号或修改保存的登录密码，可以强制重新打开浏览器录入。</p>
        <div class="row" style="margin-top:18px;justify-content:flex-end">
          <button type="button" onclick="closeModal(); siteOpen(${numId}, null, true)">仍要打开浏览器（切换账号）</button>
          <button type="button" class="pri" onclick="closeModal()">知道了</button>
        </div>`);
      $('#modal-body button.pri')?.focus();
    } else {
      toast(r.message || '已打开登录窗口，完成登录并确认页面正常后请手动关闭窗口（系统会自动保存登录态与配置）', 6000);
      await render();
    }
  } catch (e) {
    toast(e.message, 5000);
  } finally {
    if (el && el.isConnected) {
      el.disabled = false;
      el.removeAttribute('aria-busy');
      el.textContent = origText;
    }
  }
}
async function siteCancel(id, btn) {
  if (btn) btn.disabled = true;
  try { await api('POST', `/api/sites/${id}/cancel`, {}); toast('已取消登录等待'); }
  catch (e) { toast(e.message, 5000); }
  render();
}
async function delSite(id) { if (!confirm('删除这个网站的登录配置？（不影响工具，下次调用时会重新创建默认配置）')) return; await api('DELETE', '/api/sites/' + id); render(); }
let VAULT_NAMES = [];
async function editSite(id) {
  const s = id ? SITES.find(x => x.id === id) : { id: 0, origin: '', name: '', method: 'wecom_sso', entry_url: '', check_url: '', success_url: '', sso_hosts: '', keepalive_min: 0, detect: { statuses: [], url_patterns: [], body_patterns: [], no_defaults: false }, form: { mode: 'fill' } };
  const v = await api('GET', '/api/vault'); VAULT_NAMES = v.items;
  const f = s.form || {}, d = s.detect || {};
  const refOpts = (cur, kind) => `<option value="">（自动：按网站匹配）</option>` + VAULT_NAMES.map(it => { const r = (it.type === 'secret' ? 'secret.' : 'cfg.') + it.name; return `<option value="${esc(r)}" ${r === cur ? 'selected' : ''}>${esc(r)}${it.has_value ? '' : '（未填写）'}</option>`; }).join('');
  openModal(`
  <h2>${id ? '编辑登录配置' : '添加网站'}</h2>
  <div class="form-grid">
    <label>网站地址 *</label><div><input id="s-origin" class="mono" value="${esc(s.origin)}" placeholder="http://10.0.1.5:8080 或 https://app.example.com"><div class="muted small">请填写 http:// 或 https://。WebSocket 地址请改成对应的网页源（wss → https，ws → http）。</div></div>
    <label>名称</label><input id="s-name" value="${esc(s.name)}" placeholder="禅道">
    <label>登录方式</label><select id="s-method" onchange="siteMethodUI()">${Object.entries(METHOD_NAMES).map(([k, n]) => `<option value="${k}" ${k === s.method ? 'selected' : ''}>${n}</option>`).join('')}</select>
    <label>登录入口</label><input id="s-entry" class="mono" value="${esc(s.entry_url)}" placeholder="留空 = 网站首页（会自动跳到登录页）">
    <label>单点登录地址</label><input id="s-sso" class="mono" value="${esc(s.sso_hosts)}" placeholder="可选，如 sso.company.com（企业微信地址已内置）">
    <label>登录成功地址</label><input id="s-success" class="mono" value="${esc(s.success_url)}" placeholder="可选，正则；浏览器到达匹配的地址即算登录成功">
    <label>检测地址</label><input id="s-check" class="mono" value="${esc(s.check_url)}" placeholder="可选，GET 一个需要登录的地址来判断状态">
  </div>
  <div id="s-form-box" class="form-grid" style="margin-top:10px">
    <label>账号</label><select id="s-user">${refOpts(f.username_ref)}</select>
    <label>密码</label><select id="s-pass">${refOpts(f.password_ref)}</select>
    <label>方式</label><select id="s-mode"><option value="replay" ${f.mode === 'replay' ? 'selected' : ''} ${f.request ? '' : 'disabled'}>重放录制的登录请求${f.request ? '（' + esc(f.request.method + ' ' + shortURL(f.request.url)) + '）' : '（需先在录制里「保存为登录配置」）'}</option><option value="fill" ${f.mode !== 'replay' ? 'selected' : ''}>在浏览器里自动填写登录表单</option></select>
    <label>登录页</label><input id="s-loginurl" class="mono" value="${esc(f.login_url || '')}" placeholder="可选，登录表单所在页面（也用于获取 CSRF）">
    <label>CSRF 字段</label><input id="s-csrf" class="mono" value="${esc(f.csrf_field || '')}" placeholder="可选，自动识别">
    <label>表单选择器</label><div class="row"><input id="s-usel" class="mono" style="width:150px" value="${esc(f.user_selector || '')}" placeholder="账号框（自动）"><input id="s-psel" class="mono" style="width:150px" value="${esc(f.pass_selector || '')}" placeholder="密码框（自动）"><input id="s-ssel" class="mono" style="width:150px" value="${esc(f.submit_selector || '')}" placeholder="登录按钮（自动）"></div>
  </div>
  <details style="margin-top:10px"><summary>未登录识别规则 / 保活</summary>
  <div class="form-grid" style="margin-top:8px">
    <label>状态码</label><input id="s-statuses" class="mono" value="${esc((d.statuses || []).join(','))}" placeholder="默认 401,403">
    <label>登录页地址</label><input id="s-urlpat" class="mono" value="${esc((d.url_patterns || []).join('\n'))}" placeholder="正则，多个用 ; 分隔；默认识别 login / sso / passport 等">
    <label>响应内容</label><input id="s-bodypat" class="mono" value="${esc((d.body_patterns || []).join('\n'))}" placeholder="正则，多个用 ; 分隔，如 &quot;result&quot;:&quot;fail&quot;.*登录">
    <label>内置规则</label><label class="chk"><input type="checkbox" id="s-nodef" ${d.no_defaults ? 'checked' : ''}> 关闭内置规则（登录页 HTML、“请先登录”提示等）</label>
    <label>定时保活</label><div class="row"><input id="s-keep" type="number" min="0" style="width:90px" value="${s.keepalive_min || 0}"> <span class="muted small">分钟检查一次，失效就后台重新登录（0 = 关闭）</span></div>
  </div></details>
  <div class="row" style="margin-top:18px;justify-content:flex-end"><button onclick="closeModal()">取消</button><button class="pri big" onclick="saveSite(${id})">保存</button></div>`);
  siteMethodUI();
}
function siteMethodUI() { const b = $('#s-form-box'); if (b) b.style.display = $('#s-method').value === 'form' ? '' : 'none'; }
async function saveSite(id) {
  const old = id ? SITES.find(x => x.id === id) : null;
  const split = v => v.split(/[;\n]/).map(x => x.trim()).filter(Boolean);
  const s = {
    origin: $('#s-origin').value.trim(), name: $('#s-name').value.trim(), method: $('#s-method').value,
    entry_url: $('#s-entry').value.trim(), sso_hosts: $('#s-sso').value.trim(), success_url: $('#s-success').value.trim(), check_url: $('#s-check').value.trim(),
    keepalive_min: +$('#s-keep').value || 0,
    detect: { statuses: $('#s-statuses').value.split(/[,，\s]+/).filter(Boolean).map(Number).filter(n => n > 0), url_patterns: split($('#s-urlpat').value), body_patterns: split($('#s-bodypat').value), no_defaults: $('#s-nodef').checked },
    form: { mode: $('#s-mode').value, username_ref: $('#s-user').value, password_ref: $('#s-pass').value, login_url: $('#s-loginurl').value.trim(), csrf_field: $('#s-csrf').value.trim(),
      user_selector: $('#s-usel').value.trim(), pass_selector: $('#s-psel').value.trim(), submit_selector: $('#s-ssel').value.trim(), request: old && old.form ? old.form.request : null },
  };
  const mapOrigin = v => {
    if (!v) return v;
    try {
      const u = new URL(applyDefaultScheme(v));
      if (u.protocol === 'wss:') u.protocol = 'https:';
      else if (u.protocol === 'ws:') u.protocol = 'http:';
      if (u.protocol === 'http:' || u.protocol === 'https:') return u.origin;
    } catch {}
    return v;
  };
  const httpURL = (v, field) => {
    if (!v) return '';
    try {
      const u = new URL(v);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return field + '必须是 http:// 或 https:// 地址' + (u.protocol === 'ws:' || u.protocol === 'wss:' ? '，不能使用 ' + u.protocol + '//' : '');
    } catch { return field + '格式不正确，请填写 http:// 或 https:// 地址'; }
    return '';
  };
  s.origin = mapOrigin(s.origin);
  const bad = httpURL(s.origin, '网站地址') || httpURL(s.entry_url, '登录入口') || httpURL(s.check_url, '检测地址') || httpURL(s.form.login_url, '登录页');
  if (bad) { toast('保存失败：' + bad, 5000); return; }
  try { id ? await api('PUT', '/api/sites/' + id, s) : await api('POST', '/api/sites', s); closeModal(); toast('已保存登录配置'); render(); }
  catch (e) { toast('保存失败：' + e.message, 5000); }
}

// ---------- 配置管理 ----------
let VAULT = { items: [] };
let VAULT_TAB = 'items'; // 'items' | 'envs'
let VAULT_SELECTED_ID = 0;
let ENV_SERVICES = [];

function setVaultTab(tab) {
  VAULT_TAB = tab === 'envs' ? 'envs' : 'items';
  render();
}
function goToEnvServices() {
  VAULT_TAB = 'envs';
  closeModal();
  if (ROUTE === 'vault') render();
  else location.hash = '#/vault';
}
async function pageVault(app, epoch) {
  const [vaultResp, envResp] = await Promise.all([
    api('GET', listURL('/api/vault', 'vault')),
    api('GET', listURL('/api/env-services', 'env-services')).catch(e => {
      if (VAULT_TAB === 'envs') throw e;
      return { items: [], total: 0 };
    }),
  ]);
  if (epoch !== renderEpoch) return;
  VAULT = vaultResp;
  ENV_SERVICES = envResp.items;

  const tabsHtml = `<div class="tabs workspace-tabs" role="tablist" aria-label="配置管理">
    <button type="button" role="tab" aria-selected="${VAULT_TAB === 'items'}" class="${VAULT_TAB === 'items' ? 'on' : ''}" onclick="setVaultTab('items')">凭证与配置（${vaultResp.total}）</button>
    <button type="button" role="tab" aria-selected="${VAULT_TAB === 'envs'}" class="${VAULT_TAB === 'envs' ? 'on' : ''}" onclick="setVaultTab('envs')">服务环境（${envResp.total}）</button>
  </div>`;

  if (VAULT_TAB === 'envs') {
    app.innerHTML = `
    <div class="page-heading"><h2>配置管理</h2><button type="button" class="pri" onclick="editEnvService(0)">＋ 新建服务环境</button></div>
      ${tabsHtml}
      <p class="muted small">按「服务」管理不同环境（如 <code>dev</code> / <code>test</code> / <code>prod</code>）的基础地址映射，同时支持 <code>http://</code>、<code>https://</code>（含 IP、端口、路径前缀）以及 <code>ws://</code> / <code>wss://</code>。
      同一流程包里即便有多个不同域名的工具，只要绑定各自的服务环境，AI 调用时只需传入逻辑环境名（如 <code>test</code>），系统会自动路由到对应服务的真实地址并自动隔离「登录中心」会话。</p>
      ${ENV_SERVICES.length === 0 ? '<div class="empty">还没有服务环境。新建后，同一套工具就能切换开发、测试和生产环境。</div>' : `
      <div class="table-scroll"><table class="env-svc-table">
        <colgroup>
          <col class="esv-col-name">
          <col class="esv-col-envs">
          <col class="esv-col-tools">
          <col class="esv-col-act">
        </colgroup>
        <thead><tr><th>服务名称</th><th>环境地址映射</th><th>已绑定工具</th><th></th></tr></thead><tbody>
      ${ENV_SERVICES.map(sv => {
        const bound = sv.bound_tools || [];
        const matched = sv.matched_unbound_tools || [];
        return `<tr>
          <td>
            <b>${esc(sv.name)}</b>
            <div class="muted small">${esc(sv.description || '')}</div>
            <div class="small" style="margin-top:4px">${sv.env_required ? '<span class="badge tools-st-approval">必传环境参数</span>' : `<span class="badge">默认: ${esc(sv.default_env || (sv.envs[0] && sv.envs[0].key) || '')}</span>`}</div>
          </td>
          <td>
            <div class="env-list" data-page-list="service-envs-${sv.id}" data-label="环境地址">${(sv.envs || []).map(e => {
              const isDef = !sv.env_required && sv.default_env === e.key;
              return `<div class="env-list-row"><span class="env-tag">${esc(e.key)}${e.label ? ' · ' + esc(e.label) : ''}${isDef ? ' ★默认' : ''}</span> <code class="small">${esc(e.base_url)}</code></div>`;
            }).join('')}</div>
          </td>
          <td class="env-svc-tools">
            <div><b>${bound.length}</b> 个工具${bound.length ? `<div class="muted small mono">${bound.slice(0, 4).map(t => esc(t.name)).join('、')}${bound.length > 4 ? ` 等 ${bound.length} 个` : ''}</div>` : ''}</div>
            ${matched.length ? `<div style="margin-top:6px"><button type="button" class="sm pri" onclick="bindMatchedEnvTools(${sv.id})" title="${matched.map(t => esc(t.name + ' (' + t.url + ')')).join('\n')}">⚡ 一键绑定 ${matched.length} 个同域名工具</button></div>` : ''}
          </td>
          <td style="text-align:right;white-space:nowrap">
            <button type="button" onclick="editEnvService(${sv.id})">编辑</button>
            <button type="button" class="danger" onclick="delEnvService(${sv.id})">删除</button>
          </td>
        </tr>`;
      }).join('')}
      </tbody></table></div>`}
      ${listPager('env-services', envResp, '服务环境列表')}`;
    mountPageLists(app);
    return;
  }

  const item = VAULT.items.find(it => it.id === VAULT_SELECTED_ID) || VAULT.items[0];
  VAULT_SELECTED_ID = item?.id || 0;
  app.innerHTML = `
  <div class="workspace-split">
    <section class="workspace-main" aria-labelledby="vault-title">
      <div class="page-heading"><h2 id="vault-title">配置管理</h2><button type="button" class="pri" onclick="editVault(0)">＋ 添加配置</button></div>
      ${tabsHtml}
      <details class="section-help"><summary>凭证的存储与引用</summary>
        <p>密码类配置加密保存在本机，页面上默认隐藏。工具模板可以用 <code>{{secret.名称}}</code> 或 <code>{{cfg.名称}}</code> 引用。密码类的值会在调用结果、错误信息和日志中遮罩。</p>
        <p>使用「账号密码」登录的网站会读取绑定到该网站的账号密码。</p>
      </details>
      ${VAULT.items.length ? `<div class="table-scroll"><table class="vault-list"><thead><tr><th>名称</th><th>值</th><th>所属网站</th></tr></thead><tbody>
      ${VAULT.items.map(it => `<tr class="click ${it.id === VAULT_SELECTED_ID ? 'sel' : ''}" onclick="selectVaultItem(${it.id})">
        <th scope="row"><button type="button" class="row-title mono" data-vault-choice="${it.id}" aria-controls="vault-detail" ${it.id === VAULT_SELECTED_ID ? 'aria-current="true"' : ''}>${esc(it.name)}</button>
          <div class="muted small">${it.type === 'secret' ? '密码类' : '普通'}</div></th>
        <td class="mono">${vaultValue(it)}</td><td class="mono">${esc(it.site || '—')}</td>
      </tr>`).join('')}</tbody></table></div>` : '<div class="empty">还没有配置。可手动添加，或从录制的登录请求保存。</div>'}
      ${listPager('vault', vaultResp, '凭证与配置列表')}
    </section>
    <aside id="vault-detail" class="workspace-inspector" aria-label="配置详情"></aside>
  </div>`;
  renderVaultDetail(item);
}
function vaultValue(it) {
  if (!it.has_value) return '<span class="st-bad">未填写</span>';
  return esc(it.type === 'secret' ? (it.masked || '******') : it.value);
}
function selectVaultItem(id) {
  const it = VAULT.items.find(item => item.id === id);
  if (!it) return;
  VAULT_SELECTED_ID = id;
  document.querySelectorAll('.vault-list [data-vault-choice]').forEach(button => {
    const active = +button.dataset.vaultChoice === id;
    button.closest('tr').classList.toggle('sel', active);
    if (active) button.setAttribute('aria-current', 'true');
    else button.removeAttribute('aria-current');
  });
  renderVaultDetail(it);
  scrollToInspector($('#vault-detail'));
}
function renderVaultDetail(it) {
  const detail = $('#vault-detail');
  if (!it) {
    detail.innerHTML = '<h3>配置详情</h3><div class="empty">选择一项配置查看详情</div>';
    return;
  }
  const secret = it.type === 'secret';
  detail.innerHTML = `
    <div class="inspector-heading"><h3 class="mono">${esc(it.name)}</h3>
      <div class="row"><button type="button" class="pri" onclick="editVault(${it.id})">编辑</button>
        <button type="button" class="danger" onclick="delVault(${it.id})">删除</button></div></div>
    <dl class="inspector-facts">
      <dt>类型</dt><dd>${secret ? '密码类' : '普通'}</dd>
      <dt>值</dt><dd><span class="mono" id="v-val-${it.id}">${vaultValue(it)}</span>
        ${secret && it.has_value && VAULT.can_reveal ? `<button type="button" class="sm reveal-button" onclick="revealVault(${it.id},this)">显示</button>` : ''}</dd>
      <dt>所属网站</dt><dd class="mono">${esc(it.site || '—')}</dd>
      <dt>模板引用</dt><dd><code>{{${secret ? 'secret' : 'cfg'}.${esc(it.name)}}}</code></dd>
      ${it.note ? `<dt>说明</dt><dd>${esc(it.note)}</dd>` : ''}
      <dt>使用工具</dt><dd>${(it.used_by || []).map(esc).join('、') || '—'}</dd>
    </dl>`;
}
let ENV_FORM_ROWS = [];
function collectEnvFormRows() {
  const rows = [];
  let defIdx = 0;
  document.querySelectorAll('#es-rows .env-row').forEach((tr, idx) => {
    const defRadio = $('input[name="es-def"]', tr);
    if (defRadio && defRadio.checked) defIdx = idx;
    rows.push({
      key: ($('.es-key', tr)?.value || '').trim(),
      label: ($('.es-label', tr)?.value || '').trim(),
      base_url: ($('.es-url', tr)?.value || '').trim(),
    });
  });
  return { rows, defIdx };
}
function renderEnvFormRows(rows, defIdx) {
  const box = $('#es-rows');
  if (!box) return;
  box.innerHTML = rows.map((r, i) => `
    <tr class="env-row">
      <td><input type="radio" name="es-def" value="${i}" ${i === defIdx ? 'checked' : ''} title="设为默认环境"></td>
      <td><input class="es-key mono" value="${esc(r.key)}" placeholder="dev / test / prod"></td>
      <td><input class="es-label" value="${esc(r.label || '')}" placeholder="线下开发 / 测试 / 生产"></td>
      <td><input class="es-url mono" value="${esc(r.base_url)}" placeholder="http://10.0.1.5:8080 或 https://api.example.com"></td>
      <td><button type="button" class="sm danger" onclick="removeEnvFormRow(${i})" ${rows.length <= 1 ? 'disabled' : ''}>×</button></td>
    </tr>`).join('');
  mountListPaging(box, 'env-address-rows', '环境地址映射');
}
function addEnvFormRow() {
  const { rows, defIdx } = collectEnvFormRows();
  rows.push({ key: '', label: '', base_url: '' });
  const page = listPage('env-address-rows');
  page.page = Math.ceil(rows.length / page.pageSize);
  renderEnvFormRows(rows, defIdx);
}
function removeEnvFormRow(idx) {
  const { rows, defIdx } = collectEnvFormRows();
  if (rows.length <= 1) return;
  rows.splice(idx, 1);
  const nextDef = defIdx >= rows.length ? 0 : (defIdx > idx ? defIdx - 1 : defIdx);
  renderEnvFormRows(rows, nextDef);
}
function editEnvService(id) {
  const sv = id ? ENV_SERVICES.find(x => x.id === id) : {
    id: 0,
    name: '',
    description: '',
    default_env: 'test',
    env_required: false,
    envs: [
      { key: 'dev', label: '线下开发', base_url: '' },
      { key: 'test', label: '测试环境', base_url: '' },
      { key: 'prod', label: '生产环境', base_url: '' },
    ],
  };
  if (!sv) return;
  const rows = (sv.envs || []).length ? sv.envs.map(e => ({ ...e })) : [{ key: 'dev', label: '线下开发', base_url: '' }];
  let defIdx = rows.findIndex(r => r.key === sv.default_env);
  if (defIdx < 0) defIdx = 0;
  openModal(`
  <div class="env-service-modal">
  <h2>${id ? '编辑服务环境' : '新建服务环境'}</h2>
  <div class="form-grid">
    <label>服务名称 *</label><input id="es-name" value="${esc(sv.name)}" placeholder="例如：订单服务 / order-service（可中文或英文，同一服务下多个接口共用）">
    <label>说明</label><input id="es-desc" value="${esc(sv.description || '')}" placeholder="可选，如：订单中心各环境接口地址映射">
    <label>环境地址 *</label>
    <div>
      <table class="env-table">
        <colgroup>
          <col class="es-col-def">
          <col class="es-col-key">
          <col class="es-col-label">
          <col class="es-col-url">
          <col class="es-col-act">
        </colgroup>
        <thead><tr><th>默认</th><th>环境标识 *</th><th>显示名</th><th>基础地址 * <span class="muted" style="font-weight:400">（http:// 或 https://，支持端口/路径前缀）</span></th><th></th></tr></thead>
        <tbody id="es-rows"></tbody>
      </table>
      <div class="row" style="margin-top:8px">
        <button type="button" class="sm" onclick="addEnvFormRow()">＋ 添加环境行</button>
        <span class="muted small">不写协议时，localhost / 内网 IP / 带端口默认补 <code>http://</code>，公网域名默认补 <code>https://</code>；可随时保留未填的行不保存。</span>
      </div>
    </div>
    <label>调用校验</label>
    <label class="chk"><input type="checkbox" id="es-required" ${sv.env_required ? 'checked' : ''}> 要求 AI 每次必须显式传入环境参数（不走默认环境）</label>
  </div>
  <div class="row" style="margin-top:18px;justify-content:flex-end"><button type="button" onclick="closeModal()">取消</button><button type="button" class="pri big" onclick="saveEnvService(${id})">保存服务环境</button></div>
  </div>`);
  renderEnvFormRows(rows, defIdx);
}
async function saveEnvService(id) {
  const { rows, defIdx } = collectEnvFormRows();
  const defKeyRaw = rows[defIdx] ? rows[defIdx].key : '';
  const envs = [];
  for (const r of rows) {
    if (!r.key && !r.label && !r.base_url) continue;
    envs.push({
      key: r.key,
      label: r.label,
      base_url: applyDefaultScheme(r.base_url),
    });
  }
  const envRequired = !!$('#es-required')?.checked;
  const body = {
    name: ($('#es-name')?.value || '').trim(),
    description: ($('#es-desc')?.value || '').trim(),
    env_required: envRequired,
    default_env: envRequired ? '' : (envs.some(e => e.key === defKeyRaw) ? defKeyRaw : ((envs[0] && envs[0].key) || '')),
    envs,
  };
  try {
    if (id) await api('PUT', '/api/env-services/' + id, body);
    else await api('POST', '/api/env-services', body);
    closeModal();
    toast('已保存服务环境');
    render();
  } catch (e) { toast('保存失败：' + e.message, 5000); }
}
async function delEnvService(id) {
  if (!confirm('删除这个服务环境？（已绑定的工具会自动解除绑定并保留原完整请求地址，不会损坏工具）')) return;
  try { await api('DELETE', '/api/env-services/' + id); toast('已删除服务环境'); render(); }
  catch (e) { toast(e.message, 5000); }
}
async function bindMatchedEnvTools(id) {
  const sv = ENV_SERVICES.find(x => x.id === id);
  const ids = (sv && sv.matched_unbound_tools || []).map(t => t.id);
  if (!ids.length) return;
  try {
    const r = await api('POST', `/api/env-services/${id}/bind-tools`, { tool_ids: ids });
    toast(`已将 ${r.bound || 0} 个工具绑定到服务环境「${sv.name}」`);
    render();
  } catch (e) { toast('绑定失败：' + e.message, 5000); }
}
async function revealVault(id, button) {
  const value = $('#v-val-' + id);
  const masked = value.textContent;
  button.disabled = true;
  try {
    const r = await api('POST', `/api/vault/${id}/reveal`);
    if (!value.isConnected) return;
    value.textContent = r.value;
    setTimeout(() => {
      value.textContent = masked;
      button.disabled = false;
    }, 15000);
  } catch (e) {
    button.disabled = false;
    toast(e.message, 5000);
  }
}
async function editVault(id) {
  const it = id ? VAULT.items.find(x => x.id === id) : { id: 0, name: '', type: 'secret', value: '', site: '', note: '', has_value: false };
  const sites = await api('GET', '/api/sites');
  openModal(`
  <h2>${id ? '编辑配置' : '添加配置'}</h2>
  <div class="form-grid">
    <label>名称 *</label><input id="v-name" class="mono" value="${esc(it.name)}" placeholder="zentao_password（英文、数字、下划线）">
    <label>类型</label><select id="v-type"><option value="secret" ${it.type === 'secret' ? 'selected' : ''}>🔒 密码类（加密、隐藏）</option><option value="plain" ${it.type === 'plain' ? 'selected' : ''}>普通（如用户名）</option></select>
    <label>值</label><input id="v-value" type="${it.type === 'secret' ? 'password' : 'text'}" autocomplete="new-password" value="${it.type === 'secret' ? '' : esc(it.value)}" placeholder="${it.type === 'secret' && it.has_value ? '留空 = 不修改' : ''}">
    <label>所属网站</label><input id="v-site" class="mono" list="v-sites" value="${esc(it.site)}" placeholder="可选，如 https://zentao.example.com；账号密码登录会自动使用">
    <datalist id="v-sites">${sites.map(s => `<option value="${esc(s.origin)}">`).join('')}</datalist>
    <label>说明</label><input id="v-note" value="${esc(it.note)}" placeholder="可选">
  </div>
  <div class="row" style="margin-top:18px;justify-content:flex-end"><button onclick="closeModal()">取消</button><button class="pri big" onclick="saveVault(${id})">保存</button></div>`);
  $('#v-type').onchange = () => { $('#v-value').type = $('#v-type').value === 'secret' ? 'password' : 'text'; };
}
async function saveVault(id) {
  const it = id ? VAULT.items.find(x => x.id === id) : null;
  const value = $('#v-value').value;
  const body = { name: $('#v-name').value.trim(), type: $('#v-type').value, site: $('#v-site').value.trim(), note: $('#v-note').value.trim(), value,
    keep_value: !!(it && it.type === 'secret' && $('#v-type').value === 'secret' && value === '') };
  try { id ? await api('PUT', '/api/vault/' + id, body) : await api('POST', '/api/vault', body); closeModal(); toast('已保存'); render(); }
  catch (e) { toast('保存失败：' + e.message, 5000); }
}
async function delVault(id) { if (!confirm('删除这个配置？引用它的工具和登录配置将无法使用。')) return; try { await api('DELETE', '/api/vault/' + id); render(); } catch (e) { toast(e.message, 5000); } }

// ---------- 中间件 ----------
let MW = null;
const MW_PORTS = { mysql: 3306, redis: 6379, rocketmq: 9876, kafka: 9092, rabbitmq: 5672 };
const DEFAULT_WS_TERM_MSGS = ['{"type":"TERMINAL_COMMAND","text":"{{command}}"}', '{"type":"TERMINAL_COMMAND","text":"\\r"}'];
const DEFAULT_WS_SQL_MSG = 'execute {"data":{"sql":"{{sql}}","spaceCode":"{{ds.space_code}}","dsId":"{{ds.ds_id}}","envId":"{{ds.env_id}}","envType":"{{ds.env_type}}","dbType":"{{ds.db_type}}"},"token":"{{header.sso-epctoken}}"}';
function mwIsSQL(m) {
  return !!(m && m.type === 'websocket' && m.config && m.config.ws_mode === 'sql_console');
}
function mwPermDefsFor(m) {
  if (mwIsSQL(m)) return (MW && MW.perm_defs_sql_console) || [];
  const typ = m && m.type;
  return (MW && MW.perm_defs && typ && MW.perm_defs[typ]) || [];
}
function currentWSMode() {
  const el = document.querySelector('#modal-body input[name="mw-wsmode"]:checked');
  return el ? el.value : 'terminal';
}
function asNumOrStr(v) { return v === undefined || v === null ? '' : String(v); }
function maybeJSONNum(v) {
  const s = String(v == null ? '' : v).trim();
  if (s !== '' && /^-?\d+$/.test(s)) return Number(s);
  return s;
}
function permText(m) {
  const defs = mwPermDefsFor(m);
  const on = defs.filter(d => m.config.perms && m.config.perms[d.key]).map(d => d.label);
  return on.length ? '权限：' + on.join('、') : '权限：无';
}
function mwAddr(m) {
  const c = m.config;
  if (m.type === 'websocket') {
    const u = (c.url || '').split('?')[0];
    return u.length > 72 ? u.slice(0, 72) + '…' : u;
  }
  if (m.type === 'mq' && c.mq_kind !== 'rabbitmq') return c.addrs;
  if (m.type === 'redis' && c.redis_mode && c.redis_mode !== 'standalone') return c.addrs;
  return `${c.host}:${c.port}`;
}
async function pageMiddleware(app, epoch, showAudit) {
  const page = showAudit
    ? await api('GET', listURL('/api/middleware/audit', 'middleware-audit'))
    : await api('GET', listURL('/api/middleware', 'middleware'));
  if (epoch !== renderEpoch) return;
  const actions = showAudit
    ? '<div class="row"><button type="button" onclick="render()">刷新</button><button type="button" class="danger" onclick="clearAudit()">清空</button></div>'
    : `<div class="row"><button class="pri" onclick="editMW(0,'mysql')">＋ 数据库</button><button class="pri" onclick="editMW(0,'redis')">＋ Redis</button><button class="pri" onclick="editMW(0,'mq')">＋ 消息队列</button><button class="pri" onclick="editMW(0,'websocket')">＋ WebSocket</button></div>`;
  if (!showAudit) MW = page;
  app.innerHTML = `<div class="page-heading"><h2>中间件</h2>${actions}</div>
  <div class="tabs workspace-tabs" role="tablist" aria-label="中间件">
    <button type="button" role="tab" id="middleware-management-tab" aria-controls="middleware-tab-panel" aria-selected="${!showAudit}" class="${showAudit ? '' : 'on'}" onclick="location.hash='#/middleware'">中间件管理</button>
    <button type="button" role="tab" id="middleware-audit-tab" aria-controls="middleware-tab-panel" aria-selected="${showAudit}" class="${showAudit ? 'on' : ''}" onclick="location.hash='#/middleware/audit'">操作审计</button>
  </div>
  <div id="middleware-tab-panel" role="tabpanel" aria-labelledby="${showAudit ? 'middleware-audit-tab' : 'middleware-management-tab'}">
    ${showAudit ? renderMiddlewareAudit(page) : renderMiddlewareManagement(page)}
  </div>`;
  if (showAudit) mountAuditOperationHover(app);
}
function renderMiddlewareManagement(page) {
  return `
  <div class="card">
    <p class="muted small">在这里登记数据库（MySQL / OceanBase）、Redis、消息队列（RocketMQ / Kafka / RabbitMQ）、WebSocket（终端或 SQL 控制台），再把它们加入「流程包」。流程包开启后，AI 会看到 <code>db_query</code>、<code>redis_command</code>、<code>mq_send</code>、<code>pod_read_log</code>、<code>ws_sql_query</code> 等通用工具，
    但<b>只能做你开启了权限的操作</b>，没开启的会收到「无权限」错误。<b>密码加密保存在「配置管理」里，AI 看不到</b>（工具列表、调用结果、错误、日志、导出文件里都不会出现）；连接地址也不会出现在工具说明里。</p>
    ${page.items.length === 0 ? '<div class="empty">还没有中间件。点上方的按钮添加第一个。</div>' : `
    <div class="table-scroll"><table><thead><tr><th>名称</th><th>类型 / 地址</th><th>权限</th><th>范围 / 限制</th><th>流程包</th><th></th></tr></thead><tbody>
    ${page.items.map(m => `<tr>
      <td><b>${esc(m.name)}</b><div class="muted small">${esc(m.config.description || '')}</div></td>
      <td class="mw-addr"><span class="mw-type t-${esc(m.type)}">${esc(m.kind_label)}</span><div class="mono small">${esc(mwAddr(m))}${m.type !== 'redis' && m.config.database ? ' / ' + esc(m.config.database) : ''}</div>
        <div class="small">${m.type === 'websocket' ? (mwIsSQL(m) ? '<span class="muted">登录中心 Cookie + 已收获的请求头令牌</span>' : '<span class="muted">使用登录中心的 Cookie</span>') : (m.config.password_ref ? (m.password_set ? '🔒 密码已保存' : '<span class="st-bad">密码待填写</span>') : '<span class="muted">无密码</span>')}</div></td>
      <td>${mwPermDefsFor(m).map(d => `<span class="perm ${m.config.perms[d.key] ? 'on' : ''}">${esc(d.label)}</span>`).join('')}${mwIsSQL(m) ? ' <span class="perm on">最多 ' + esc(m.config.max_rows || 200) + ' 行</span> <span class="perm on">必须索引</span>' + (m.config.approval === 'off' ? ' <span class="perm">审批已关闭</span>' : ' <span class="perm on">每次审批</span>') : ''}</td>
      <td class="small">${esc(mwScope(m))}</td>
      <td class="small mw-packs">${m.packs.length ? m.packs.map(esc).join('、') : '<span class="muted">未加入</span>'}</td>
      <td style="text-align:right;white-space:nowrap"><button onclick="testMWSaved(${m.id},this)">测试连接</button> <button onclick="editMW(${m.id})">编辑</button> <button class="danger" onclick="delMW(${m.id})">删除</button></td></tr>`).join('')}
    </tbody></table></div>`}
    ${listPager('middleware', page, '中间件列表')}
  </div>`;
}
function renderMiddlewareAudit(page) {
  return `<div class="card">
    <p class="muted small">AI 对中间件的调用记录，包含被拒绝的调用。</p>
    ${page.items.length === 0 ? '<div class="empty">还没有调用记录</div>' : `<div class="table-scroll"><table class="audit"><thead><tr><th>时间</th><th>客户端</th><th>目标 / 中间件</th><th>工具 / 操作</th><th>权限</th><th>结果</th></tr></thead><tbody>
    ${page.items.map(e => `<tr><td class="small mono" style="white-space:nowrap">${esc(e.ts.replace('T', ' ').slice(0, 19))}</td><td class="small">${esc(e.client)}</td><td>${esc(e.mw)}</td>
      <td><button class="audit-operation" type="button" aria-controls="audit-operation-popover" aria-expanded="false"><span class="audit-tool mono small">${esc(e.tool)}</span><span class="act mono small muted">${esc(e.action)}</span></button></td>
      <td class="small">${esc(e.perm)}</td>${middlewareAuditResultCell(e)}</tr>`).join('')}
    </tbody></table></div>`}
    <div id="audit-operation-popover" class="audit-operation-popover" popover="manual"><pre></pre></div>
    ${listPager('middleware-audit', page, '操作审计')}
  </div>`;
}
function middlewareAuditResultCell(item) {
  const succeeded = item.allowed && !item.result.startsWith('执行失败');
  const status = `<div class="audit-result-status"><span class="${succeeded ? 'st-ok' : 'st-bad'}">${succeeded ? '✔ ' : item.allowed ? '' : '✘ '}${esc(item.result)}</span>${item.ms ? ` <span class="muted">${item.ms}ms</span>` : ''}</div>`;
  const open = item.has_full_result ? `viewMiddlewareAuditResult(${Number(item.id)})` : '';
  const result = item.result_preview && (open || item.result_preview !== item.result)
    ? resultPreviewHTML(item.result_preview, open)
    : '';
  return `<td class="small approval-result-cell">${status}${result}</td>`;
}
function viewMiddlewareAuditResult(id) {
  return viewExecutionResult(`/api/middleware/audit/${encodeURIComponent(id)}/result`);
}
function mountAuditOperationHover(app) {
  const popup = $('#audit-operation-popover', app);
  const text = $('pre', popup);
  let active = null;
  let dismissTimer;
  const hide = () => {
    clearTimeout(dismissTimer);
    if (!active) return;
    if (popup.matches(':popover-open')) popup.hidePopover();
    active.setAttribute('aria-expanded', 'false');
    active = null;
  };
  const dismiss = () => {
    clearTimeout(dismissTimer);
    dismissTimer = setTimeout(hide, 150);
  };
  for (const trigger of app.querySelectorAll('.audit-operation')) {
    const content = [$('.audit-tool', trigger).textContent, $('.act', trigger).textContent].filter(Boolean).join('\n');
    if (!popup.showPopover) {
      popup.hidden = true;
      trigger.title = content;
      continue;
    }
    const show = () => {
      clearTimeout(dismissTimer);
      if (active === trigger) return;
      hide();
      text.textContent = content;
      popup.showPopover();
      const rect = trigger.getBoundingClientRect();
      const left = Math.max(8, Math.min(rect.left, innerWidth - popup.offsetWidth - 8));
      const top = rect.bottom + popup.offsetHeight + 16 <= innerHeight
        ? rect.bottom + 8
        : Math.max(8, rect.top - popup.offsetHeight - 8);
      popup.style.left = left + 'px';
      popup.style.top = top + 'px';
      active = trigger;
      trigger.setAttribute('aria-expanded', 'true');
    };
    trigger.addEventListener('mouseenter', show);
    trigger.addEventListener('mouseleave', dismiss);
    trigger.addEventListener('focus', show);
    trigger.addEventListener('blur', dismiss);
    trigger.addEventListener('click', show);
    trigger.addEventListener('keydown', event => { if (event.key === 'Escape') hide(); });
  }
  popup.addEventListener('mouseenter', () => clearTimeout(dismissTimer));
  popup.addEventListener('mouseleave', dismiss);
  $('.table-scroll', app)?.addEventListener('scroll', hide, { passive: true });
}
function mwScope(m) {
  const c = m.config, p = [];
  if (m.type === 'mysql') {
    if (c.allowed_dbs && c.allowed_dbs.length) p.push('库：' + c.allowed_dbs.join('、'));
    if (c.allowed_tables && c.allowed_tables.length) p.push('表：' + c.allowed_tables.join('、'));
    p.push('最多 ' + c.max_rows + ' 行'); if (c.require_where !== false) p.push('改/删须带 WHERE');
  } else if (m.type === 'redis') {
    const dbs = (c.redis_dbs || []).filter(d => d && d.db !== undefined && d.db !== null).map(d => d.db);
    if (dbs.length) p.push('仅限 DB：' + dbs.join('、'));
    if (c.key_prefixes && c.key_prefixes.length) p.push('key 前缀：' + c.key_prefixes.join('、'));
  } else if (m.type === 'websocket') {
    if (mwIsSQL(m)) {
      const aliases = (c.datasources || []).filter(d => d && d.alias && d.enabled !== false).map(d => d.alias);
      if (aliases.length) p.push('数据源：' + aliases.join('、'));
      p.push('最多 ' + (c.max_rows || 200) + ' 行');
      p.push('必须索引');
    } else if (c.command_allow && c.command_allow.length) p.push('命令：' + c.command_allow.join('、'));
    else p.push('执行命令不限');
  } else if (c.topics && c.topics.length) p.push('Topic：' + c.topics.join('、'));
  p.push(c.timeout_sec + ' 秒超时');
  return p.join('；');
}
function mwDefault(type) {
  const perms = {}; (MW.perm_defs[type] || []).forEach(d => perms[d.key] = d.default);
  const ws = type === 'websocket';
  return { id: 0, name: '', type, password_set: false, config: { host: ws ? '' : '127.0.0.1', port: type === 'mysql' ? 3306 : type === 'redis' ? 6379 : ws ? 0 : 9876, user: '', password_ref: '', database: '',
    addrs: '', mq_kind: 'rocketmq', redis_mode: 'standalone', master_name: '', tls: false, tls_skip_verify: false, sasl: '', broker_addr: '', perms,
    allowed_dbs: [], allowed_tables: [], key_prefixes: [], redis_dbs: [], topics: [], max_rows: 200, max_result_kb: 256, timeout_sec: ws ? 30 : 15, require_where: true, description: '',
    url: '', ws_mode: 'terminal', ws_messages: ['{"type":"TERMINAL_COMMAND","text":"{{command}}"}', '{"type":"TERMINAL_COMMAND","text":"\\r"}'],
    command_allow: ['tail', 'head', 'ls', 'cat', 'grep', 'pwd'], datasources: [], sql_defaults: {} } };
}
const lines = a => (a || []).join('\n');
function editMW(id, type) {
  openMWEditor(id ? MW.items.find(x => x.id === id) : mwDefault(type));
}
function openMWEditor(m) {
  const id = m.id || 0;
  const c = m.config, t = m.type;
  const sql = t === 'websocket' && c.ws_mode === 'sql_console';
  const defs = sql ? (MW.perm_defs_sql_console || []) : (MW.perm_defs[t] || []);
  const kindName = t === 'mysql' ? '数据库' : t === 'redis' ? ' Redis' : t === 'websocket' ? (sql ? ' SQL 控制台' : ' WebSocket') : '消息队列';
  const sd = c.sql_defaults || {};
  openModal(`
  <h2>${id ? '编辑' : '添加'}${kindName}</h2>
  <input type="hidden" id="mw-type" value="${esc(t)}">
  <input type="hidden" id="mw-id" value="${id}">
  <div class="form-grid">
    <label>名称 *</label><input id="mw-name" value="${esc(m.name)}" placeholder="${t === 'websocket' ? '如：容器终端 或 数据平台SQL（AI 用这个名字指定中间件）' : '如：订单库、缓存、订单MQ（AI 用这个名字指定中间件）'}">
    ${t === 'websocket' ? `
    ${m.fromRecording ? '<input type="hidden" id="mw-from-rec" value="1">' : ''}
    <label>连接类型</label><div class="row"><label class="chk"><input type="radio" name="mw-wsmode" value="terminal" ${sql ? '' : 'checked'} onchange="mwFormUI()"> 终端</label><label class="chk"><input type="radio" name="mw-wsmode" value="sql_console" ${sql ? 'checked' : ''} onchange="mwFormUI()"> SQL 控制台</label></div>
    <label>WebSocket 地址 *</label><textarea id="mw-url" class="mono" style="min-height:68px" placeholder="wss://example.com/ws/ssh?appCode={{app_code}}&podName={{pod_name}}&namespace={{namespace}}&serviceName={{service_name}}">${esc(c.url || '')}</textarea>
    <label>发送的文本帧</label><textarea id="mw-msgs" class="mono" style="min-height:68px" placeholder="${m.fromRecording ? '写一条模板，把命令或 SQL 的位置写成占位符' : '一行一条'}">${esc((c.ws_messages || []).join('\n'))}</textarea>
    ${m.fromRecording ? `<div class="full f-term recorded-ws-frames"><label>录到的帧（只读，不会发送）</label>${wsRender(m.recordedBody || '', '→', 'middleware-recorded-frames', '录到的帧')}</div>
    <div class="full f-term"><div class="notice">保存的是终端式的文本帧模板。请另写一条模板，把命令的位置写成 <code>{{command}}</code>。上面录到的帧只作对照，不会写入模板，测试连接和以后的调用也都不会自动发出这些帧。查询参数如果每次不同，写成 <code>{{参数名}}</code>。登录用「登录中心」的 Cookie。二进制帧、子协议和按响应决定的初始化不在这个连接里重放。</div></div>` : `<div class="full f-term"><p class="muted small" style="margin:0">认证用这个地址对应网站在「登录中心」里的 Cookie，不在这里填密码。默认的两行帧是：先发命令，再发一个回车。</p></div>`}
    <div class="full f-sql"><p class="muted small" style="margin:0">在消息里用 <code>{{sql}}</code> 表示要执行的语句。spaceCode、dsId、envId、envType、dbType 写成 <code>{{ds.space_code}}</code>、<code>{{ds.ds_id}}</code> 等，保存时按所选数据源自动填入，不会成为 AI 参数。登录令牌用 <code>{{header.sso-epctoken}}</code>，不要写入字面值。测试连接只做握手，不会执行 SQL。</p></div>
    <label class="f-sql" for="mw-approval">审批模式</label><div class="f-sql"><select id="mw-approval" onchange="mwApprovalHint()"><option value="always" ${c.approval !== 'off' ? 'selected' : ''}>每次审批</option><option value="off" ${c.approval === 'off' ? 'selected' : ''}>关闭</option></select><p id="mw-approval-hint" class="notice" style="margin:8px 0 0"${c.approval === 'off' ? '' : ' hidden'}>关闭后 AI 可直接执行查询，只读/LIMIT/索引等守卫仍生效。</p></div>
    <div class="full f-sql"><h3 style="margin:10px 0 4px">默认环境参数</h3><p class="muted small" style="margin:0 0 8px">各数据源共用的 spaceCode、dbType。某一行需要不同值时，点该行「高级」覆盖。envId 和 envType 按行填写，三个值一起确定一个库。</p>
      <div class="row ds-defaults"><label>spaceCode <input id="mw-space" class="mono" value="${esc(sd.space_code || '')}"></label><label>dbType <input id="mw-dbtype" class="mono" value="${esc(sd.db_type || '')}"></label></div></div>
    ${dsTableHTML(c.datasources)}` : ''}
    ${t === 'mysql' ? `<label>类型</label><div class="muted small">MySQL / OceanBase（MySQL 模式）/ MariaDB / TiDB 等兼容 MySQL 协议的数据库</div>` : ''}
    ${t === 'mq' ? `<label>消息队列</label><select id="mw-mqkind" onchange="mwFormUI()">${Object.entries(MW.mq_kinds).map(([k, v]) => `<option value="${k}" ${c.mq_kind === k ? 'selected' : ''}>${v}</option>`).join('')}</select>` : ''}
    ${t === 'redis' ? `<label>部署方式</label><select id="mw-rmode" onchange="mwFormUI()"><option value="standalone" ${c.redis_mode !== 'cluster' && c.redis_mode !== 'sentinel' ? 'selected' : ''}>单机 / 主从</option><option value="cluster" ${c.redis_mode === 'cluster' ? 'selected' : ''}>Cluster 集群</option><option value="sentinel" ${c.redis_mode === 'sentinel' ? 'selected' : ''}>Sentinel 哨兵</option></select>` : ''}
    <label class="f-host">主机 / 端口</label><div class="row f-host"><input id="mw-host" class="grow mono" value="${esc(c.host)}" placeholder="127.0.0.1"><input id="mw-port" class="mono" style="width:100px" value="${esc(c.port || '')}"></div>
    <label class="f-addrs">地址列表</label><input id="mw-addrs" class="mono f-addrs" value="${esc(c.addrs)}" placeholder="host1:port,host2:port">
    <label class="f-master">Master 名称</label><input id="mw-master" class="mono f-master" value="${esc(c.master_name)}" placeholder="mymaster">
    <label class="f-user">用户名</label><input id="mw-user" class="mono f-user" value="${esc(c.user)}" autocomplete="off">
    <label class="f-pw">密码</label><div class="f-pw"><input id="mw-pw" type="password" autocomplete="new-password" style="width:100%" placeholder="${m.password_set ? '已保存（留空 = 不修改）' : c.password_ref ? '待填写' : '没有密码可留空'}">
      <div class="muted small">加密保存到「配置管理」${c.password_ref ? '（配置项 <code>' + esc(c.password_ref) + '</code>）' : ''}，AI 看不到。${m.password_set ? ' <label><input type="checkbox" id="mw-pwclear"> 清除密码</label>' : ''}</div></div>
    <label class="f-db">${t === 'mysql' ? '默认库' : t === 'redis' ? 'DB 编号' : 'Vhost'}</label><input id="mw-db" class="mono f-db" value="${esc(c.database)}" placeholder="${t === 'mysql' ? '可选，如 shop' : t === 'redis' ? '0' : '/'}">
    <label class="f-sasl">SASL</label><select id="mw-sasl" class="f-sasl">${['', 'PLAIN', 'SCRAM-SHA-256', 'SCRAM-SHA-512'].map(x => `<option value="${x}" ${c.sasl === x ? 'selected' : ''}>${x || '不认证'}</option>`).join('')}</select>
    <label class="f-broker">Broker 地址</label><input id="mw-broker" class="mono f-broker" value="${esc(c.broker_addr)}" placeholder="创建 Topic 用，默认 NameServer 主机:10911">
    <label class="f-tls">TLS</label><div class="row f-tls"><label><input type="checkbox" id="mw-tls" ${c.tls ? 'checked' : ''}> 使用 TLS 加密连接</label><label><input type="checkbox" id="mw-tlsskip" ${c.tls_skip_verify ? 'checked' : ''}> 不校验证书</label></div>
    <label>说明</label><input id="mw-desc" value="${esc(c.description)}" placeholder="可选，会展示给 AI，如：订单相关表都在这里">
    ${t === 'redis' ? redisDBTableHTML(redisInitialDBs(c), c.redis_mode) : ''}
    <div class="full"><h3 style="margin:10px 0 4px">权限 <span class="muted small" style="font-weight:400">没开启的操作，AI 调用时会收到「无权限」错误</span></h3>
      <div class="perms" id="mw-perms">${defs.map(d => permSwitchHTML(d, !!(c.perms && c.perms[d.key]))).join('')}</div></div>
    <div class="full"><h3 style="margin:10px 0 4px">范围与限制</h3></div>
    ${t === 'mysql' ? `
    <label>允许的库</label><textarea id="mw-dbs" class="mono" style="min-height:50px" placeholder="每行一个，留空 = 不限制（mysql 系统库始终禁止；设置后 information_schema 等系统库也禁止）">${esc(lines(c.allowed_dbs))}</textarea>
    <label>允许的表</label><textarea id="mw-tables" class="mono" style="min-height:50px" placeholder="每行一个：orders 或 shop.orders 或 shop.*，留空 = 不限制">${esc(lines(c.allowed_tables))}</textarea>
    <label>最多返回行数</label><input id="mw-maxrows" type="number" value="${c.max_rows}" style="width:120px">
    <label>WHERE 保护</label><label><input type="checkbox" id="mw-where" ${c.require_where !== false ? 'checked' : ''}> UPDATE / DELETE 必须带 WHERE 条件，禁止 TRUNCATE（推荐）</label>` : ''}
    ${t === 'redis' ? `<label>允许的 key 前缀</label><textarea id="mw-prefixes" class="mono" style="min-height:50px" placeholder="每行一个，如 order:，留空 = 不限制">${esc(lines(c.key_prefixes))}</textarea>` : ''}
    ${t === 'mq' ? `<label>允许的 Topic / 队列</label><textarea id="mw-topics" class="mono" style="min-height:50px" placeholder="每行一个，支持 order_* 这样的前缀通配，留空 = 不限制">${esc(lines(c.topics))}</textarea>` : ''}
    ${t === 'websocket' ? `<label class="f-term">允许的命令</label><textarea id="mw-allow" class="mono f-term" style="min-height:50px" placeholder="每行一个，如 tail。只约束 pod_exec，管道的每一段也要在这里。留空 = 开启「执行命令」后不限制">${esc(lines(c.command_allow))}</textarea>
    <label class="f-sql">最多返回行数</label><div class="row f-sql"><input id="mw-maxrows" type="number" min="1" max="200" value="${c.max_rows || 200}" style="width:120px"><span class="muted small">行，最多 200，必须写 LIMIT 且走索引</span></div>` : ''}
    <label>结果大小上限</label><div class="row"><input id="mw-maxkb" type="number" value="${c.max_result_kb}" style="width:120px"><span class="muted small">KB，超出会截断</span></div>
    <label>超时</label><div class="row"><input id="mw-timeout" type="number" value="${c.timeout_sec}" style="width:120px"><span class="muted small">秒</span></div>
  </div>
  <div id="mw-test-res" style="margin-top:12px"></div>
  <div class="row" style="margin-top:18px;justify-content:flex-end"><button onclick="testMWForm(${id},this)">测试连接</button><span class="grow"></span><button onclick="closeModal()">取消</button><button class="pri big" onclick="saveMW(${id})">保存</button></div>`);
  lastWSMode = null;
  mwFormUI();
}
function permSwitchHTML(d, on) {
  return `<label class="perm-sw"><label class="switch"><input type="checkbox" data-perm="${esc(d.key)}" ${on ? 'checked' : ''}><span></span></label><div><b>${esc(d.label)}</b><div class="muted small">${esc(d.hint)}</div></div></label>`;
}
function dsTableHTML(rows) {
  const list = (rows && rows.length) ? rows : [{ alias: '', ds_id: '', env_id: '', env_type: 'PROD', description: '' }];
  return `<div class="full f-sql"><div class="row" style="margin:10px 0 6px"><h3 style="margin:0">数据源</h3><span class="muted small grow">填写「名称」「数据源 ID」「envId」「envType」「说明（给 AI 看）」。名称和说明会列在工具描述里，供 AI 选择数据库。数据源 ID、envId、envType 三个值一起确定一个库，只保存在本机。envType 默认为 PROD。可在数据平台对该库录制一次查询，从 execute 消息里复制这三个值。</span><button type="button" class="sm" onclick="addDSRow()">添加</button></div>
    <table class="ds-table"><thead><tr><th>名称</th><th>数据源ID</th><th>envId</th><th>envType</th><th>说明（给AI看）</th><th></th></tr></thead>
    <tbody id="mw-ds-body" data-page-list="middleware-datasources" data-label="数据源">${list.map(dsRowHTML).join('')}</tbody></table></div>`;
}
function dsRowHTML(d) {
  d = d || {};
  const adv = !!(d.space_code || d.db_type);
  const envType = (d.env_type == null || d.env_type === '') ? 'PROD' : d.env_type;
  return `<tr class="ds-row${adv ? ' adv-on' : ''}">
    <td><input class="ds-alias" placeholder="如 orders" value="${esc(d.alias || '')}"></td>
    <td><input class="ds-id mono" placeholder="数据源 ID" value="${esc(asNumOrStr(d.ds_id))}"></td>
    <td><input class="ds-envid mono" placeholder="envId" value="${esc(asNumOrStr(d.env_id))}"></td>
    <td><input class="ds-envtype mono" placeholder="PROD" value="${esc(envType)}"></td>
    <td><input class="ds-desc" placeholder="例如：订单相关表" value="${esc(d.description || '')}"></td>
    <td class="ds-actions"><button type="button" class="sm" onclick="toggleDSAdv(this)">高级</button> <button type="button" class="danger sm" onclick="delDSRow(this)">删除</button>
      <div class="ds-adv"><div class="row" style="margin-top:6px">
        <input class="ds-space" placeholder="spaceCode 覆盖" value="${esc(d.space_code || '')}">
        <input class="ds-dbtype" placeholder="dbType 覆盖" value="${esc(d.db_type || '')}">
      </div></div></td></tr>`;
}
function addDSRow() {
  const tb = $('#mw-ds-body');
  if (!tb) return;
  tb.insertAdjacentHTML('beforeend', dsRowHTML({ env_type: 'PROD' }));
  const page = listPage(tb.dataset.pageList);
  page.page = Math.ceil(tb.children.length / page.pageSize);
  mountedListDraws.get(tb)?.();
}
function delDSRow(btn) {
  const tr = btn.closest('tr');
  if (tr) tr.remove();
  const tb = $('#mw-ds-body');
  if (!tb) return;
  if (!tb.children.length) addDSRow();
  else mountedListDraws.get(tb)?.();
}
function toggleDSAdv(btn) {
  const tr = btn.closest('tr');
  if (tr) tr.classList.toggle('adv-on');
}
function collectDatasources() {
  return [...document.querySelectorAll('#mw-ds-body tr')].map(tr => {
    const d = {
      alias: ($('.ds-alias', tr).value || '').trim(),
      ds_id: maybeJSONNum($('.ds-id', tr).value),
      description: ($('.ds-desc', tr).value || '').trim(),
    };
    if (d.ds_id === '') delete d.ds_id;
    const ei = maybeJSONNum(($('.ds-envid', tr).value || ''));
    const et = ($('.ds-envtype', tr).value || '').trim() || 'PROD';
    if (ei !== '') d.env_id = ei;
    d.env_type = et;
    if (tr.classList.contains('adv-on')) {
      const sc = ($('.ds-space', tr).value || '').trim();
      const dt = ($('.ds-dbtype', tr).value || '').trim();
      if (sc) d.space_code = sc;
      if (dt) d.db_type = dt;
    }
    return d;
  }).filter(d => d.alias || d.ds_id || d.env_id || d.description);
}
function redisDBHintText(rmode) {
  if (rmode === 'cluster') return 'Cluster 集群模式仅支持 DB 0。可添加 DB 0 填写给 AI 的说明，或留空。';
  return '留空表示不限制 DB（可访问 0-255，不传 db 参数默认 0）。配置后既作为给 AI 的说明，也作为访问白名单，仅允许访问列表内的 DB。';
}
function redisInitialDBs(c) {
  if (c && Array.isArray(c.redis_dbs) && c.redis_dbs.length > 0) return c.redis_dbs;
  const legacy = c && c.database != null ? String(c.database).trim() : '';
  if (legacy !== '' && /^\d+$/.test(legacy)) {
    const n = Number(legacy);
    if (n >= 0 && n <= 255) return [{ db: n, description: '' }];
  }
  return [];
}
function redisDBTableHTML(rows, rmode) {
  const list = rows || [];
  return `<div class="full"><div class="row" style="margin:10px 0 6px"><h3 style="margin:0">DB 库配置</h3><span id="mw-rdb-hint" class="muted small grow">${esc(redisDBHintText(rmode))}</span><button type="button" class="sm" onclick="addRedisDBRow()">添加</button></div>
    <table class="ds-table rdb-table"><thead><tr><th>DB 编号</th><th>说明（给AI看）</th><th></th></tr></thead>
    <tbody id="mw-rdb-body" data-page-list="middleware-redis-dbs" data-label="DB 库">${list.map(redisDBRowHTML).join('')}</tbody></table></div>`;
}
function redisDBRowHTML(d) {
  d = d || {};
  const dbVal = (d.db === undefined || d.db === null || d.db === '') ? '' : String(d.db);
  return `<tr class="rdb-row">
    <td><input class="rdb-num mono" type="number" min="0" max="255" step="1" placeholder="如 0" value="${esc(dbVal)}"></td>
    <td><input class="rdb-desc" placeholder="例如：订单防重锁" value="${esc(d.description || '')}"></td>
    <td class="rdb-actions"><button type="button" class="danger sm" onclick="delRedisDBRow(this)">删除</button></td></tr>`;
}
function addRedisDBRow() {
  const tb = $('#mw-rdb-body');
  if (!tb) return;
  tb.insertAdjacentHTML('beforeend', redisDBRowHTML({}));
  const page = listPage(tb.dataset.pageList);
  page.page = Math.ceil(tb.children.length / page.pageSize);
  mountedListDraws.get(tb)?.();
}
function delRedisDBRow(btn) {
  const tr = btn.closest('tr');
  if (tr) tr.remove();
  const tb = $('#mw-rdb-body');
  if (!tb) return;
  mountedListDraws.get(tb)?.();
}
function collectRedisDBs(rmode) {
  const list = [];
  const seen = new Set();
  for (const tr of document.querySelectorAll('#mw-rdb-body tr')) {
    const raw = ($('.rdb-num', tr).value || '').trim();
    const desc = ($('.rdb-desc', tr).value || '').trim();
    if (raw === '' && desc === '') continue;
    if (raw === '') return { error: '请填写 DB 编号（已填写说明的行不能缺少编号）' };
    if (!/^\d+$/.test(raw)) return { error: 'Redis DB 编号必须是 0-255 的整数：' + raw };
    const n = Number(raw);
    if (n < 0 || n > 255) return { error: 'Redis DB 编号必须是 0-255 的整数：' + raw };
    if (rmode === 'cluster' && n !== 0) return { error: 'Redis Cluster 集群模式仅支持 DB 0' };
    if (seen.has(n)) return { error: 'Redis DB ' + n + ' 重复配置' };
    seen.add(n);
    list.push(desc ? { db: n, description: desc } : { db: n });
  }
  return { list };
}
function looksLikeTermMsgs(s) { return s.includes('{{command}}') && !s.includes('{{sql}}'); }
function looksLikeDefaultSQLMsgs(s) { return s.trim() === DEFAULT_WS_SQL_MSG; }
let lastWSMode = null;
function mwApprovalHint() {
  const hint = $('#mw-approval-hint');
  const sel = $('#mw-approval');
  if (!hint || !sel) return;
  hint.hidden = sel.value !== 'off';
}
function mwFormUI() {
  const t = $('#mw-type').value;
  const kind = $('#mw-mqkind') ? $('#mw-mqkind').value : '';
  const rmode = $('#mw-rmode') ? $('#mw-rmode').value : 'standalone';
  const ws = t === 'websocket';
  const useAddrs = !ws && ((t === 'mq' && kind !== 'rabbitmq') || (t === 'redis' && rmode !== 'standalone'));
  const show = (cls, on) => document.querySelectorAll('#modal-body .' + cls).forEach(el => el.style.display = on ? '' : 'none');
  show('f-host', !ws && !useAddrs); show('f-addrs', useAddrs); show('f-master', !ws && t === 'redis' && rmode === 'sentinel');
  show('f-db', !ws && (t === 'mysql' || (t === 'mq' && kind === 'rabbitmq'))); show('f-sasl', !ws && kind === 'kafka'); show('f-broker', !ws && kind === 'rocketmq');
  if (t === 'redis') {
    const rdbHint = $('#mw-rdb-hint');
    if (rdbHint) rdbHint.textContent = redisDBHintText(rmode);
  }
  show('f-tls', !ws && kind !== 'rocketmq'); show('f-user', !ws); show('f-pw', !ws);
  const sql = ws && currentWSMode() === 'sql_console';
  show('f-term', ws && !sql); show('f-sql', sql);
  if (ws) {
    const ta = $('#mw-msgs');
    if (ta && lastWSMode && lastWSMode !== currentWSMode()) {
      const v = ta.value || '';
      if (sql && looksLikeTermMsgs(v)) ta.value = DEFAULT_WS_SQL_MSG;
      if (!sql && looksLikeDefaultSQLMsgs(v)) ta.value = DEFAULT_WS_TERM_MSGS.join('\n');
    }
    lastWSMode = currentWSMode();
    syncMWPerms(sql);
    mwApprovalHint();
    if (ta) ta.placeholder = sql ? '一行一条，{{sql}} 会换成要执行的语句' : '一行一条，{{command}} 会换成要执行的命令';
  } else {
    lastWSMode = null;
  }
  const ul = document.querySelector('#modal-body label.f-user'); if (ul) ul.textContent = kind === 'rocketmq' ? 'AccessKey' : '用户名';
  const pl = document.querySelector('#modal-body label.f-pw'); if (pl) pl.textContent = kind === 'rocketmq' ? 'SecretKey' : '密码';
  const ap = $('#mw-addrs'); if (ap) ap.placeholder = kind === 'rocketmq' ? 'NameServer，如 10.0.0.1:9876;10.0.0.2:9876 用逗号分隔' : kind === 'kafka' ? 'Broker，如 10.0.0.1:9092,10.0.0.2:9092' : '节点，如 10.0.0.1:7000,10.0.0.2:7000';
  const port = $('#mw-port'); if (port && t === 'mq' && kind === 'rabbitmq' && (!port.value || port.value === '9876')) port.value = 5672;
}
function syncMWPerms(sql) {
  const box = $('#mw-perms');
  if (!box) return;
  const t = $('#mw-type').value;
  const defs = sql ? (MW.perm_defs_sql_console || []) : (MW.perm_defs[t] || []);
  const prev = {};
  box.querySelectorAll('[data-perm]').forEach(el => { prev[el.dataset.perm] = el.checked; });
  const id = +($('#mw-id') && $('#mw-id').value || 0);
  const old = id ? (MW.items || []).find(x => x.id === id) : null;
  box.innerHTML = defs.map(d => {
    let on = d.default;
    if (Object.prototype.hasOwnProperty.call(prev, d.key)) on = prev[d.key];
    else if (old && old.config && old.config.perms && Object.prototype.hasOwnProperty.call(old.config.perms, d.key)) on = !!old.config.perms[d.key];
    return permSwitchHTML(d, on);
  }).join('');
}
function mwCollect(id) {
  const t = $('#mw-type').value;
  const list = sel => $(sel) ? $(sel).value.split(/[\n,，]/).map(x => x.trim()).filter(Boolean) : [];
  const perms = {}; document.querySelectorAll('#modal-body [data-perm]').forEach(el => perms[el.dataset.perm] = el.checked);
  const old = id ? MW.items.find(x => x.id === id) : null;
  const cfg = {
    host: $('#mw-host').value.trim(), port: +$('#mw-port').value || 0, user: $('#mw-user').value.trim(), password_ref: old ? old.config.password_ref : '',
    database: $('#mw-db').value.trim(), addrs: $('#mw-addrs').value.trim(), mq_kind: $('#mw-mqkind') ? $('#mw-mqkind').value : '',
    redis_mode: $('#mw-rmode') ? $('#mw-rmode').value : '', master_name: $('#mw-master').value.trim(), tls: $('#mw-tls').checked, tls_skip_verify: $('#mw-tlsskip').checked,
    sasl: $('#mw-sasl').value, broker_addr: $('#mw-broker').value.trim(), perms,
    allowed_dbs: list('#mw-dbs'), allowed_tables: list('#mw-tables'), key_prefixes: list('#mw-prefixes'), topics: list('#mw-topics'),
    max_rows: $('#mw-maxrows') ? +$('#mw-maxrows').value : 200, max_result_kb: +$('#mw-maxkb').value, timeout_sec: +$('#mw-timeout').value,
    require_where: $('#mw-where') ? $('#mw-where').checked : true, description: $('#mw-desc').value.trim(),
  };
  if (t === 'redis') {
    cfg.database = '';
    const rdb = collectRedisDBs(cfg.redis_mode || 'standalone');
    if (rdb.error) return { error: rdb.error };
    cfg.redis_dbs = rdb.list;
  }
  if (t === 'websocket') {
    cfg.url = $('#mw-url').value.trim();
    cfg.ws_messages = $('#mw-msgs').value.split('\n').map(s => s.trim()).filter(Boolean);
    cfg.ws_mode = currentWSMode();
    cfg.host = ''; cfg.port = 0;
    if (old && old.config) {
      if (old.config.ws_headers) cfg.ws_headers = old.config.ws_headers;
      if (old.config.sql_path) cfg.sql_path = old.config.sql_path;
      if (old.config.ds_field_paths) cfg.ds_field_paths = old.config.ds_field_paths;
      if (old.config.ws_auth) cfg.ws_auth = old.config.ws_auth;
      if (old.config.ws_collect) cfg.ws_collect = old.config.ws_collect;
    }
    if (cfg.ws_mode === 'sql_console') {
      const defaults = {
        space_code: ($('#mw-space') && $('#mw-space').value || '').trim(),
        db_type: ($('#mw-dbtype') && $('#mw-dbtype').value || '').trim(),
      };
      cfg.sql_defaults = defaults;
      cfg.datasources = collectDatasources();
      cfg.command_allow = [];
      cfg.approval = ($('#mw-approval') && $('#mw-approval').value) || 'always';
    } else {
      cfg.command_allow = list('#mw-allow');
      delete cfg.approval;
    }
  }
  const useAddrs = (t === 'mq' && cfg.mq_kind !== 'rabbitmq') || (t === 'redis' && cfg.redis_mode !== 'standalone');
  if (useAddrs && !cfg.addrs && cfg.host) cfg.addrs = cfg.host + ':' + (cfg.port || MW_PORTS[cfg.mq_kind] || 6379);
  return { id, name: $('#mw-name').value.trim(), type: t, config: cfg, password: $('#mw-pw').value, clear_password: !!($('#mw-pwclear') && $('#mw-pwclear').checked) };
}
function wsTemplateReady() {
  if (currentWSMode() === 'sql_console') return ($('#mw-msgs') && $('#mw-msgs').value || '').includes('{{sql}}');
  const flag = $('#mw-from-rec');
  if (!flag || flag.value !== '1') return true;
  return ($('#mw-msgs').value || '').includes('{{command}}');
}
function wsTemplateHint() {
  if (currentWSMode() === 'sql_console') return '请先在文本帧里写上 {{sql}}。测试连接只做握手，不会执行 SQL。';
  return '请先写一条包含 {{command}} 的文本帧。录到的历史帧不会代发。';
}
async function saveMW(id) {
  if (!wsTemplateReady()) { toast(wsTemplateHint()); return; }
  const body = mwCollect(id);
  if (body.error) { toast(body.error, 5000); return; }
  try { id ? await api('PUT', '/api/middleware/' + id, body) : await api('POST', '/api/middleware', body); closeModal(); toast('已保存'); render(); }
  catch (e) { toast('保存失败：' + e.message, 5000); }
}
async function testMWForm(id, btn) {
  if (!wsTemplateReady()) { $('#mw-test-res').innerHTML = '<div class="notice">' + esc(wsTemplateHint()) + '</div>'; return; }
  const body = mwCollect(id);
  if (body.error) { $('#mw-test-res').innerHTML = '<div class="notice">' + esc(body.error) + '</div>'; return; }
  btn.disabled = true; $('#mw-test-res').innerHTML = '<span class="muted">正在连接…</span>';
  try { const r = await api('POST', '/api/middleware/test', body);
    $('#mw-test-res').innerHTML = r.ok ? `<div class="ok-notice">✔ ${esc(r.msg)}（${r.ms}ms）</div>` : `<div class="notice">✘ 连接失败：${esc(r.error)}</div>`; }
  catch (e) { $('#mw-test-res').innerHTML = `<div class="notice">✘ ${esc(e.message)}</div>`; }
  btn.disabled = false;
}
async function testMWSaved(id, btn) {
  btn.disabled = true; const old = btn.textContent; btn.textContent = '连接中…';
  try { const r = await api('POST', '/api/middleware/test', { id }); toast(r.ok ? '✔ ' + r.msg : '✘ 连接失败：' + r.error, 6000); }
  catch (e) { toast(e.message, 5000); }
  btn.disabled = false; btn.textContent = old;
}
async function delMW(id) {
  const m = MW.items.find(x => x.id === id);
  if (!confirm(`删除中间件「${m.name}」？它会从所有流程包里移除，自动保存的密码也会一起删除。`)) return;
  try { await api('DELETE', '/api/middleware/' + id); toast('已删除'); render(); } catch (e) { toast(e.message, 5000); }
}
async function clearAudit() { if (!confirm('清空操作审计记录？')) return; await api('DELETE', '/api/middleware/audit'); render(); }

// ---------- custom script & multi-tool flow editor ----------
let FLOW_STATE = null;

const FLOW_RUNTIME_FALLBACK = [
  { id: 'builtin_js', label: '内置 JS 引擎 (推荐 · 零依赖内置)', builtin: true, available: true, version: 'builtin ES6+' },
  { id: 'python', label: 'Python (python3 / python)', available: false },
  { id: 'go', label: 'Go (go run)', available: false },
  { id: 'java', label: 'Java (java 11+ 单文件运行)', available: false },
  { id: 'node', label: 'Node.js (node)', available: false },
  { id: 'shell', label: 'Shell (sh / bash)', available: false },
];

const FLOW_SAMPLES = {
  builtin_js: `function main(input, steps) {
  console.log("input:", input);
  return {
    ok: true,
    received: input,
    prev_steps: Object.keys(steps)
  };
}`,
  python: `import sys, json

ctx = json.load(sys.stdin)
inp = ctx.get("input", {})
steps = ctx.get("steps", {})
print(json.dumps({
    "ok": True,
    "received": inp,
    "step_keys": list(steps.keys())
}, ensure_ascii=False))`,
  go: `package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	var ctx map[string]any
	_ = json.NewDecoder(os.Stdin).Decode(&ctx)
	out, _ := json.Marshal(map[string]any{
		"ok":       true,
		"received": ctx["input"],
	})
	fmt.Println(string(out))
}`,
  java: `import java.nio.charset.StandardCharsets;

public class Main {
    public static void main(String[] args) throws Exception {
        String ctx = new String(System.in.readAllBytes(), StandardCharsets.UTF_8);
        System.out.println("{\\"ok\\":true,\\"ctx_bytes\\":" + ctx.length() + "}");
    }
}`,
  node: `const fs = require('fs');
const raw = fs.readFileSync(0, 'utf8') || '{}';
const ctx = JSON.parse(raw);
console.log(JSON.stringify({
  ok: true,
  received: ctx.input || {},
  step_keys: Object.keys(ctx.steps || {})
}));`,
  shell: `#!/usr/bin/env sh
cat >/dev/null
echo '{"ok":true,"note":"shell script executed"}'`,
};

function runtimeDisplayLabel(rtId) {
  const map = {
    builtin_js: '内置 JS',
    python: 'Python',
    go: 'Go',
    java: 'Java',
    node: 'Node.js',
    shell: 'Shell',
  };
  return map[rtId] || rtId || 'builtin_js';
}

function isSingleScriptFlow(t) {
  const steps = (t && t.config && t.config.flow && t.config.flow.steps) || [];
  return String(t && t.method || '').toUpperCase() === 'FLOW' && steps.length === 1 && steps[0].kind === 'script';
}

function toolTypeBadge(t) {
  if (String(t && t.method || '').toUpperCase() !== 'FLOW') return methodBadge(t && t.method);
  return isSingleScriptFlow(t)
    ? '<span class="badge m-SCRIPT">SCRIPT</span>'
    : '<span class="badge m-FLOW">FLOW</span>';
}

function toolBadgeAndTarget(t) {
  if (String(t.method || '').toUpperCase() !== 'FLOW') {
    return `${methodBadge(t.method)} <span class="mono">${esc(t.url)}</span>`;
  }
  const steps = (t.config && t.config.flow && t.config.flow.steps) || [];
  if (steps.length === 1 && steps[0].kind === 'script') {
    return `${toolTypeBadge(t)} <span class="muted">自定义脚本（${esc(runtimeDisplayLabel(steps[0].runtime))}）</span>`;
  }
  if (steps.length > 0) {
    const chain = steps.map(s => `${s.id || s.tool_name || s.kind}${s.parallel_with_prev ? ' ⚡' : ''}`).join(' → ');
    return `${toolTypeBadge(t)} <span class="muted">编排 ${steps.length} 个节点：<span class="mono">${esc(chain)}</span></span>`;
  }
  return `${toolTypeBadge(t)} <span class="mono">${esc(t.url || 'flow://custom')}</span>`;
}

function buildFlowPresetData(mode) {
  if (mode === 'flow') {
    return {
      params: [],
      steps: [
        { id: 'step_1', name: '调用子工具', kind: 'tool', tool_name: '', args: {} },
        { id: 'step_2', name: '汇总处理脚本', kind: 'script', runtime: 'builtin_js', code: FLOW_SAMPLES.builtin_js },
      ],
      output: { mode: 'last', template: '' },
    };
  }
  return {
    params: [{ name: 'input_text', type: 'string', required: false, default: '', test_value: 'hello', description: '示例入参（可按需修改或删除）' }],
    steps: [{ id: 'run_script', name: '执行脚本', kind: 'script', runtime: 'builtin_js', args: { input_text: '{{input.input_text}}' }, code: FLOW_SAMPLES.builtin_js }],
    output: { mode: 'last', template: '' },
  };
}

function flowPresetSnapshot(tool) {
  const flow = (tool && tool.config && tool.config.flow) || { steps: [], output: { mode: 'last', template: '' } };
  return JSON.stringify({ params: tool.params || [], steps: flow.steps || [], output: flow.output || { mode: 'last', template: '' } });
}

function switchFlowPreset(mode) {
  if (!FLOW_STATE || FLOW_STATE.tool.id) return;
  if (FLOW_STATE.presetMode === mode) return;
  collectFlowForm();
  const curSnap = flowPresetSnapshot(FLOW_STATE.tool);
  if (FLOW_STATE.presetBaseline && curSnap !== FLOW_STATE.presetBaseline) {
    if (!confirm('切换初始模板会覆盖当前的入参定义与节点编排（基本信息与流程包归属会保留），确认切换吗？')) return;
  }
  const preset = buildFlowPresetData(mode);
  FLOW_STATE.presetMode = mode;
  FLOW_STATE.tool.params = preset.params;
  FLOW_STATE.tool.config.flow = { steps: preset.steps, output: preset.output };
  FLOW_STATE.presetBaseline = flowPresetSnapshot(FLOW_STATE.tool);
  FLOW_STATE.testResult = null;
  drawFlowEditor();
}

async function openCustomToolEditor(presetMode, id, loadedTool, loadedPacks) {
  try {
    const [rtResp, allTools, allPacks, detailResp, envSvcs] = await Promise.all([
      api('GET', '/api/runtimes').catch(() => ({ runtimes: FLOW_RUNTIME_FALLBACK })),
      api('GET', '/api/tools'),
      loadedPacks ? Promise.resolve(loadedPacks) : api('GET', '/api/packs'),
      id && !loadedTool ? api('GET', '/api/tools/' + id) : Promise.resolve(null),
      api('GET', '/api/env-services').catch(() => []),
    ]);
    const existing = loadedTool || (detailResp && detailResp.tool);
    const activePreset = presetMode === 'flow' ? 'flow' : 'script';
    let tool;
    if (existing) {
      tool = JSON.parse(JSON.stringify(existing));
      tool.method = 'FLOW';
      tool.url = tool.url || 'flow://custom';
      tool.params = Array.isArray(tool.params) ? tool.params : [];
      tool.config = tool.config || {};
      tool.config.flow = tool.config.flow || { steps: [], output: { mode: 'last' } };
      tool.config.flow.steps = Array.isArray(tool.config.flow.steps) ? tool.config.flow.steps : [];
      tool.config.flow.output = tool.config.flow.output || { mode: 'last', template: '' };
    } else {
      const preset = buildFlowPresetData(activePreset);
      tool = {
        id: 0,
        name: '',
        title: '',
        description: '',
        method: 'FLOW',
        url: 'flow://custom',
        approval: 'off',
        params: preset.params,
        config: {
          op_kind: 'auto',
          flow: {
            steps: preset.steps,
            output: preset.output,
          },
        },
      };
    }
    const selPacks = new Set(
      existing
        ? allPacks.filter(p => p.tool_ids.includes(existing.id)).map(p => p.id)
        : JSON.parse(localStorage.getItem('a2m_last_packs') || '[]')
    );
    FLOW_STATE = {
      tool,
      presetMode: existing ? (isSingleScriptFlow(tool) ? 'script' : 'flow') : activePreset,
      presetBaseline: existing ? '' : flowPresetSnapshot(tool),
      runtimes: (rtResp && rtResp.runtimes && rtResp.runtimes.length) ? rtResp.runtimes : FLOW_RUNTIME_FALLBACK,
      tools: allTools || [],
      packs: allPacks || [],
      envServices: envSvcs || [],
      packSel: selPacks,
      testResult: null,
      traceFields: {},
      stepLiveOutputs: {},
      toolSamples: {},
      testing: false,
      lastTarget: null,
    };
    drawFlowEditor();
    preloadFlowToolSamples();
  } catch (e) {
    toast('打开自定义工具编辑器失败：' + e.message, 5000);
  }
}

async function fetchToolSampleOutput(toolId) {
  if (!FLOW_STATE || !toolId) return;
  if (FLOW_STATE.toolSamples[toolId]) return;
  FLOW_STATE.toolSamples[toolId] = { loading: true, has_sample: false, source: '', sample: null, fields: [] };
  try {
    const r = await api('GET', `/api/tools/${toolId}/sample-output`);
    const sample = r && r.has_sample ? r.sample : null;
    FLOW_STATE.toolSamples[toolId] = {
      loading: false,
      has_sample: !!sample,
      source: (r && r.source) || '',
      sample,
      fields: sample && typeof sample === 'object' ? extractTraceFieldPaths(sample) : [],
    };
  } catch {
    FLOW_STATE.toolSamples[toolId] = { loading: false, has_sample: false, source: '', sample: null, fields: [] };
  }
  if (FLOW_STATE && $('#f-name')) {
    collectFlowForm();
    drawFlowEditor();
  }
}

function preloadFlowToolSamples() {
  if (!FLOW_STATE) return;
  const steps = (FLOW_STATE.tool.config && FLOW_STATE.tool.config.flow && FLOW_STATE.tool.config.flow.steps) || [];
  for (const s of steps) {
    if (s.kind === 'tool' && s.tool_name) {
      const sub = FLOW_STATE.tools.find(x => x.name === s.tool_name);
      if (sub && sub.id) fetchToolSampleOutput(sub.id);
    }
  }
}

// Lightweight static extractor for JS `return { ... }` object literals to preview script outputs before running a test.
function inferJSScriptOutputSample(code) {
  const src = String(code || '');
  if (!src.trim()) return null;
  // Find the last `return {` token outside strings/comments
  let lastBraceIdx = -1;
  let i = 0;
  const n = src.length;
  const skipStrOrComment = (pos) => {
    const c = src[pos];
    if (c === '/' && src[pos + 1] === '/') {
      const nl = src.indexOf('\n', pos + 2);
      return nl < 0 ? n : nl + 1;
    }
    if (c === '/' && src[pos + 1] === '*') {
      const end = src.indexOf('*/', pos + 2);
      return end < 0 ? n : end + 2;
    }
    if (c === '"' || c === "'" || c === '`') {
      let j = pos + 1;
      while (j < n) {
        if (src[j] === '\\') { j += 2; continue; }
        if (src[j] === c) return j + 1;
        j += 1;
      }
      return n;
    }
    return pos;
  };
  while (i < n) {
    const next = skipStrOrComment(i);
    if (next !== i) { i = next; continue; }
    if (src.slice(i, i + 6) === 'return' && (i === 0 || !/[A-Za-z0-9_$]/.test(src[i - 1])) && !/[A-Za-z0-9_$]/.test(src[i + 6] || '')) {
      let k = i + 6;
      while (k < n && /\s/.test(src[k])) k += 1;
      if (src[k] === '{') lastBraceIdx = k;
      i = k;
      continue;
    }
    i += 1;
  }
  if (lastBraceIdx < 0) return null;

  function parseObjLiteral(startIdx, depth) {
    if (depth > 3 || src[startIdx] !== '{') return null;
    const obj = {};
    let p = startIdx + 1;
    let keyCount = 0;
    const skipWS = () => {
      while (p < n) {
        if (/\s/.test(src[p])) { p += 1; continue; }
        const nx = skipStrOrComment(p);
        if (nx !== p && src[p] === '/') { p = nx; continue; }
        break;
      }
    };
    while (p < n) {
      skipWS();
      if (p >= n || src[p] === '}') return { obj, end: p + 1 };
      let key = '';
      if (src[p] === '"' || src[p] === "'") {
        const q = src[p++];
        const s0 = p;
        while (p < n && src[p] !== q) { if (src[p] === '\\') p += 2; else p += 1; }
        key = src.slice(s0, p);
        if (src[p] === q) p += 1;
      } else if (/[A-Za-z_$]/.test(src[p])) {
        const s0 = p;
        while (p < n && /[A-Za-z0-9_$]/.test(src[p])) p += 1;
        key = src.slice(s0, p);
      } else {
        return keyCount > 0 ? { obj, end: p } : null;
      }
      skipWS();
      if (src[p] === ',' || src[p] === '}') {
        // ES6 shorthand `{ foo, bar }`
        obj[key] = `<${key}>`;
        keyCount += 1;
        if (src[p] === ',') p += 1;
        continue;
      }
      if (src[p] !== ':') return keyCount > 0 ? { obj, end: p } : null;
      p += 1;
      skipWS();
      if (src[p] === '{') {
        const nested = parseObjLiteral(p, depth + 1);
        if (nested) {
          obj[key] = nested.obj;
          p = nested.end;
        } else {
          obj[key] = {};
          let b = 1; p += 1;
          while (p < n && b > 0) {
            const nx = skipStrOrComment(p); if (nx !== p) { p = nx; continue; }
            if (src[p] === '{') b += 1; else if (src[p] === '}') b -= 1;
            p += 1;
          }
        }
      } else if (src[p] === '[') {
        obj[key] = [];
        let b = 1; p += 1;
        while (p < n && b > 0) {
          const nx = skipStrOrComment(p); if (nx !== p) { p = nx; continue; }
          if (src[p] === '[') b += 1; else if (src[p] === ']') b -= 1;
          p += 1;
        }
      } else {
        const v0 = p;
        let dCurly = 0, dParen = 0, dBrack = 0;
        while (p < n) {
          const nx = skipStrOrComment(p);
          if (nx !== p) { p = nx; continue; }
          const ch = src[p];
          if (ch === '{') dCurly += 1;
          else if (ch === '}') { if (dCurly === 0 && dParen === 0 && dBrack === 0) break; dCurly -= 1; }
          else if (ch === '(') dParen += 1;
          else if (ch === ')') dParen -= 1;
          else if (ch === '[') dBrack += 1;
          else if (ch === ']') dBrack -= 1;
          else if (ch === ',' && dCurly === 0 && dParen === 0 && dBrack === 0) break;
          p += 1;
        }
        const rawExpr = src.slice(v0, p).trim();
        if (rawExpr === 'true') obj[key] = true;
        else if (rawExpr === 'false') obj[key] = false;
        else if (rawExpr === 'null') obj[key] = null;
        else if (/^-?\d+(\.\d+)?$/.test(rawExpr)) obj[key] = Number(rawExpr);
        else if ((rawExpr.startsWith('"') && rawExpr.endsWith('"')) || (rawExpr.startsWith("'") && rawExpr.endsWith("'"))) obj[key] = rawExpr.slice(1, -1);
        else obj[key] = `<${rawExpr.slice(0, 32)}>`;
      }
      keyCount += 1;
      skipWS();
      if (src[p] === ',') p += 1;
    }
    return keyCount > 0 ? { obj, end: p } : null;
  }

  const parsed = parseObjLiteral(lastBraceIdx, 0);
  return parsed && Object.keys(parsed.obj).length > 0 ? parsed.obj : null;
}

function getStepSampleInfo(s) {
  if (!FLOW_STATE || !s) return { sample: null, label: '暂无样本，点击下方「▶ 测试运行」后自动捕获', fields: [] };
  if (s.id && FLOW_STATE.stepLiveOutputs && FLOW_STATE.stepLiveOutputs[s.id] !== undefined) {
    const val = FLOW_STATE.stepLiveOutputs[s.id];
    const fields = val && typeof val === 'object' ? extractTraceFieldPaths(val) : [];
    return {
      sample: val,
      label: `来自本次测试运行${fields.length ? ` · 已提取 ${fields.length} 个字段` : ''}`,
      fields,
    };
  }
  if (s.kind === 'tool') {
    const sub = FLOW_STATE.tools.find(x => x.name === s.tool_name);
    if (!sub) return { sample: null, label: '请先选择目标工具', fields: [] };
    const info = FLOW_STATE.toolSamples && FLOW_STATE.toolSamples[sub.id];
    if (info && info.loading) return { sample: null, label: '正在加载工具出参示例…', fields: [] };
    if (info && info.has_sample) {
      const srcLabel = info.source === 'recording' ? '来自录制样本' : '来自历史样本';
      return {
        sample: info.sample,
        label: `${srcLabel}${info.fields.length ? ` · 已提取 ${info.fields.length} 个字段` : ''}`,
        fields: info.fields || [],
      };
    }
    return { sample: null, label: '该工具暂无历史出参样本，点击下方「▶ 测试运行」后自动捕获', fields: [] };
  }
  // Script step
  const rt = s.runtime || 'builtin_js';
  if (rt === 'builtin_js') {
    const inferred = inferJSScriptOutputSample(s.code);
    if (inferred) {
      const fields = extractTraceFieldPaths(inferred);
      return {
        sample: inferred,
        label: `根据脚本代码静态解析 · 已识别 ${fields.length} 个字段（测试运行后更新为真实数据）`,
        fields,
      };
    }
  }
  return { sample: null, label: '点击下方「▶ 测试运行」后自动捕获真实出参示例', fields: [] };
}

function getStepFieldSuggestions(stepId) {
  if (!FLOW_STATE || !stepId) return [];
  const merged = [];
  const seen = new Set();
  const addAll = (arr) => {
    for (const f of arr || []) {
      if (!seen.has(f)) { seen.add(f); merged.push(f); }
    }
  };
  if (FLOW_STATE.traceFields && FLOW_STATE.traceFields[stepId]) {
    addAll(FLOW_STATE.traceFields[stepId]);
  }
  const steps = (FLOW_STATE.tool.config && FLOW_STATE.tool.config.flow && FLOW_STATE.tool.config.flow.steps) || [];
  const targetStep = steps.find(x => x.id === stepId);
  if (targetStep) {
    addAll(getStepSampleInfo(targetStep).fields);
  }
  return merged;
}

function flowComputeStages(steps) {
  const out = [];
  let stage = 0;
  steps.forEach((s, idx) => {
    if (idx === 0 || !s.parallel_with_prev) stage += 1;
    out.push({ stage, parallel: idx > 0 && !!s.parallel_with_prev });
  });
  return out;
}

function flowUniqueStepId(steps, prefix) {
  const used = new Set(steps.map(s => String(s.id || '').trim()).filter(Boolean));
  let n = steps.length + 1;
  while (used.has(`${prefix}_${n}`)) n += 1;
  return `${prefix}_${n}`;
}

function parseFlowArgExpr(raw) {
  const s = String(raw ?? '').trim();
  const inMatch = s.match(/^\{\{\s*input\.([A-Za-z0-9_-]+)\s*\}\}$/);
  if (inMatch) return { source: 'input', name: inMatch[1] };
  const stMatch = s.match(/^\{\{\s*steps\.([A-Za-z0-9_]+)(?:\.([^\s\}]+))?\s*\}\}$/);
  if (stMatch) return { source: 'step', stepId: stMatch[1], path: stMatch[2] || '' };
  return { source: 'literal', value: String(raw ?? '') };
}

function composeFlowArgExpr(source, primary, secondary) {
  if (source === 'input') {
    const n = String(primary || '').trim();
    return n ? `{{input.${n}}}` : '';
  }
  if (source === 'step') {
    const sid = String(primary || '').trim();
    const path = String(secondary || '').trim().replace(/^\.+/, '');
    if (!sid) return '';
    return path ? `{{steps.${sid}.${path}}}` : `{{steps.${sid}}}`;
  }
  return String(primary ?? '');
}

function extractTraceFieldPaths(val, prefix = '', out = [], limit = 80) {
  if (out.length >= limit || val === null || val === undefined) return out;
  if (Array.isArray(val)) {
    if (prefix) out.push(prefix);
    if (val.length > 0 && out.length < limit) {
      extractTraceFieldPaths(val[0], prefix ? `${prefix}.0` : '0', out, limit);
    }
    return out;
  }
  if (typeof val === 'object') {
    if (prefix) out.push(prefix);
    for (const k of Object.keys(val)) {
      if (out.length >= limit) break;
      const next = prefix ? `${prefix}.${k}` : k;
      const child = val[k];
      if (child !== null && typeof child === 'object') {
        extractTraceFieldPaths(child, next, out, limit);
      } else {
        out.push(next);
      }
    }
    return out;
  }
  if (prefix) out.push(prefix);
  return out;
}

function flowSubToolParams(sub) {
  const base = sub && Array.isArray(sub.params) ? [...sub.params] : [];
  const svcName = sub && sub.config && sub.config.env_service;
  if (svcName && FLOW_STATE && Array.isArray(FLOW_STATE.envServices)) {
    const sv = FLOW_STATE.envServices.find(x => x.name === svcName);
    if (sv && Array.isArray(sv.envs) && sv.envs.length) {
      const envParam = (sub.config && sub.config.env_param) || 'env';
      if (!base.some(p => p.name === envParam)) {
        base.push({
          name: envParam,
          type: 'string',
          required: !!sv.env_required,
          default: sv.env_required ? '' : (sv.default_env || (sv.envs[0] && sv.envs[0].key) || ''),
          description: `目标服务环境（${sv.name}）：${sv.envs.map(e => e.key).join(' / ')}`,
        });
      }
    }
  }
  return base;
}

function syncFlowDerivedParams() {
  if (!FLOW_STATE) return;
  const t = FLOW_STATE.tool;
  t.params = Array.isArray(t.params) ? t.params : [];
  const referenced = new Map(); // paramName -> subToolParamMeta | null
  const inputRefRe = /\{\{\s*input\.([A-Za-z0-9_-]+)\s*\}\}/g;

  for (const s of (t.config && t.config.flow && t.config.flow.steps) || []) {
    const sub = s.kind === 'tool' ? FLOW_STATE.tools.find(x => x.name === s.tool_name) : null;
    const subParams = new Map(flowSubToolParams(sub).map(p => [p.name, p]));
    if (s.args_from) {
      for (const m of String(s.args_from).matchAll(inputRefRe)) {
        if (!referenced.has(m[1])) referenced.set(m[1], null);
      }
    }
    for (const [k, v] of Object.entries(s.args || {})) {
      const strVal = String(v ?? '');
      for (const m of strVal.matchAll(inputRefRe)) {
        const refName = m[1];
        const meta = subParams.get(k) || subParams.get(refName) || null;
        if (!referenced.has(refName) || (!referenced.get(refName) && meta)) {
          referenced.set(refName, meta);
        }
      }
    }
  }

  const existingByName = new Map(t.params.filter(p => p.name).map(p => [p.name, p]));
  for (const [refName, meta] of referenced.entries()) {
    if (!existingByName.has(refName)) {
      const created = {
        name: refName,
        type: (meta && meta.type) || 'string',
        required: meta ? !!meta.required : true,
        default: (meta && meta.default) || '',
        test_value: (meta && meta.test_value) || '',
        description: (meta && meta.description) || '',
        _auto: true,
      };
      t.params.push(created);
      existingByName.set(refName, created);
    }
  }
  // Drop untouched auto-derived params that are no longer referenced by any node
  t.params = t.params.filter(p => {
    if (!p._auto) return true;
    if (referenced.has(p.name)) return true;
    if (p.test_value) return true;
    return false;
  });
}

function collectFlowForm() {
  if (!FLOW_STATE || !$('#f-name')) return;
  const t = FLOW_STATE.tool;
  t.name = $('#f-name').value.trim();
  t.title = $('#f-title').value.trim();
  t.description = $('#f-desc').value.trim();
  t.method = 'FLOW';
  t.url = t.url || 'flow://custom';
  t.approval = $('#f-approval').value || 'off';
  t.config = t.config || {};
  t.config.op_kind = ($('#f-op-kind') && $('#f-op-kind').value) || 'auto';

  const params = [];
  document.querySelectorAll('#f-params-body tr[data-pi]').forEach(tr => {
    const idx = +tr.dataset.pi;
    const prev = t.params[idx] || {};
    params.push({
      ...prev,
      name: ($('.fp-name', tr)?.value || '').trim(),
      type: $('.fp-type', tr)?.value || 'string',
      required: !!$('.fp-req', tr)?.checked,
      default: $('.fp-def', tr)?.value ?? '',
      test_value: $('.fp-test', tr)?.value ?? '',
      description: $('.fp-desc', tr)?.value ?? '',
    });
  });
  t.params = params;

  const flow = t.config.flow = t.config.flow || { steps: [], output: { mode: 'last', template: '' } };
  document.querySelectorAll('#f-steps-list .flow-step-card[data-si]').forEach(card => {
    const si = +card.dataset.si;
    const s = flow.steps[si];
    if (!s) return;
    s.id = ($('.f-step-id', card)?.value || '').trim();
    s.name = ($('.f-step-name', card)?.value || '').trim();
    const parEl = $('.f-step-parallel', card);
    s.parallel_with_prev = si > 0 && !!(parEl && parEl.checked);
    const collectStepArgs = () => {
      const args = {};
      card.querySelectorAll('.f-step-arg-row').forEach(row => {
        const k = ($('.f-step-arg-key', row)?.value || '').trim();
        if (!k) return;
        const src = $('.f-arg-src', row)?.value || 'literal';
        let expr = '';
        if (src === 'input') {
          expr = composeFlowArgExpr('input', $('.f-arg-in-name', row)?.value || '');
        } else if (src === 'step') {
          expr = composeFlowArgExpr('step', $('.f-arg-step-id', row)?.value || '', $('.f-arg-step-path', row)?.value || '');
        } else {
          expr = $('.f-step-arg-val', row)?.value ?? '';
        }
        args[k] = expr;
      });
      return args;
    };
    if (s.kind === 'tool') {
      const toolSel = $('.f-step-tool', card);
      if (toolSel) s.tool_name = toolSel.value;
      s.args = collectStepArgs();
    } else {
      const rtSel = $('.f-step-runtime', card);
      if (rtSel) s.runtime = rtSel.value;
      const codeEl = $('.f-step-code', card);
      if (codeEl) s.code = codeEl.value;
      s.args = collectStepArgs();
    }
  });

  flow.output = {
    mode: ($('#f-out-mode') && $('#f-out-mode').value) || 'last',
    template: ($('#f-out-tpl') && $('#f-out-tpl').value) || '',
  };
  FLOW_STATE.packSel = new Set([...document.querySelectorAll('.f-pack:checked')].map(x => +x.value));
}

function flowSubToolOptions(currentToolName) {
  const selfId = FLOW_STATE.tool.id;
  return FLOW_STATE.tools.filter(x => !selfId || x.id !== selfId).map(x => ({
    name: x.name,
    label: `${x.name}${x.title ? ' — ' + x.title : ''} [${String(x.method || '').toUpperCase() === 'FLOW' ? 'FLOW' : x.method}]`,
    tool: x,
  }));
}

function renderFlowArgControl(si, paramKey, rawVal, prevSteps) {
  const parsed = parseFlowArgExpr(rawVal);
  const src = parsed.source;
  const stepOptions = prevSteps.map(ps => ps.id);
  const curStepId = parsed.stepId || stepOptions[0] || '';
  const fieldListId = curStepId ? `flow-fields-${si}-${curStepId}` : '';
  const fieldSuggestions = getStepFieldSuggestions(curStepId);

  return `<div class="flow-arg-ctrl">
    <select class="f-arg-src" aria-label="参数来源" onchange="onFlowArgSourceChange(${si}, '${esc(paramKey)}', this.value)">
      <option value="input" ${src === 'input' ? 'selected' : ''}>工具入参</option>
      <option value="step" ${src === 'step' ? 'selected' : ''} ${stepOptions.length === 0 && src !== 'step' ? 'disabled' : ''}>前置节点出参</option>
      <option value="literal" ${src === 'literal' ? 'selected' : ''}>固定值 / 模板</option>
    </select>
    ${src === 'input'
      ? `<input class="f-arg-in-name mono" value="${esc(parsed.name || paramKey)}" placeholder="对外入参名" onchange="onFlowArgInputChange()">`
      : src === 'step'
      ? `<select class="f-arg-step-id mono" onchange="onFlowArgStepIdChange(${si}, '${esc(paramKey)}', this.value)">
          ${(stepOptions.includes(curStepId) ? stepOptions : [curStepId, ...stepOptions].filter(Boolean)).map(id => `<option value="${esc(id)}" ${id === curStepId ? 'selected' : ''}>${esc(id)}</option>`).join('')}
        </select>
        <input class="f-arg-step-path mono" list="${esc(fieldListId)}" value="${esc(parsed.path || '')}" placeholder="字段路径，如 body.0.customerId（留空取整个输出）" onchange="onFlowArgInputChange()">
        ${fieldSuggestions.length ? `<datalist id="${esc(fieldListId)}">${fieldSuggestions.map(fp => `<option value="${esc(fp)}"></option>`).join('')}</datalist>` : ''}`
      : `<input class="f-step-arg-val mono" data-si="${si}" data-key="${esc(paramKey)}" value="${esc(parsed.value ?? '')}" placeholder="固定值或 {{cfg.x}} / {{input.x}} / {{steps.prev.field}}" onfocus="setFlowVarTarget(this)" onkeyup="setFlowVarTarget(this)" onmouseup="setFlowVarTarget(this)" onchange="onFlowArgInputChange()">`}
  </div>`;
}

function renderFlowStepOutputSample(s) {
  const info = getStepSampleInfo(s);
  const body = info.sample !== null && info.sample !== undefined
    ? `<pre>${esc(formatTraceVal(info.sample))}</pre>`
    : `<div class="muted small" style="margin-top:6px">${esc(info.label)}</div>`;
  return `<details class="flow-sample-box">
    <summary>出参示例 <span class="muted small">（${esc(info.label)}）</span></summary>
    ${body}
  </details>`;
}

function refreshScriptStepSample(si, code) {
  if (!FLOW_STATE) return;
  const s = FLOW_STATE.tool.config.flow.steps[si];
  if (!s || s.kind !== 'script') return;
  s.code = code;
  const box = $(`#f-step-sample-${si}`);
  if (box) {
    const wasOpen = !!($('details', box)?.open);
    box.innerHTML = renderFlowStepOutputSample(s);
    if (wasOpen && $('details', box)) $('details', box).open = true;
  }
}

function renderFlowStepToolBody(s, si, stage, steps) {
  const opts = flowSubToolOptions(s.tool_name);
  const selectedTool = FLOW_STATE.tools.find(x => x.name === s.tool_name);
  const knownParams = flowSubToolParams(selectedTool);
  const knownNames = new Set(knownParams.map(p => p.name));
  const curArgs = (s.args && typeof s.args === 'object') ? s.args : {};
  const extraKeys = Object.keys(curArgs).filter(k => !knownNames.has(k));

  const prevSteps = steps.filter((_, idx) => FLOW_STATE._stages[idx].stage < stage && steps[idx].id);
  const inputChips = (FLOW_STATE.tool.params || []).filter(p => p.name).map(p => `{{input.${p.name}}}`);
  const stepChips = prevSteps.map(p => `{{steps.${p.id}}}`);
  const allChips = [...inputChips, ...stepChips];

  return `
    <div class="form-grid" style="margin-top:6px">
      <label for="f-step-tool-${si}">目标工具 *</label>
      <div>
        <select id="f-step-tool-${si}" class="f-step-tool" style="width:100%" onchange="onFlowStepToolChange(${si}, this.value)">
          <option value="">-- 请选择要编排的已有工具 --</option>
          ${opts.map(o => `<option value="${esc(o.name)}" ${o.name === s.tool_name ? 'selected' : ''}>${esc(o.label)}</option>`).join('')}
        </select>
        ${selectedTool ? `<div class="flow-step-meta">${toolTypeBadge(selectedTool)}<span class="mono">${esc(selectedTool.url || '')}</span>${selectedTool.description ? `<span>· ${esc(selectedTool.description)}</span>` : ''}</div>` : ''}
      </div>
      <label>入参映射</label>
      <div>
        ${(knownParams.length === 0 && extraKeys.length === 0)
          ? '<div class="muted small">当前子工具没有声明入参，如需额外字段可点击下方按钮添加。</div>'
          : `<table class="flow-param-table">
              <thead><tr><th style="width:24%">入参字段</th><th>来源与取值（选「工具入参」自动同步到上方「2. 对外入参定义」）</th><th style="width:76px">操作</th></tr></thead>
              <tbody data-page-list="flow-step-args-${si}" data-label="节点入参映射">
              ${knownParams.map(p => `
                <tr class="f-step-arg-row">
                  <td>
                    <input type="hidden" class="f-step-arg-key" value="${esc(p.name)}">
                    <span class="mono">${esc(p.name)}</span>${p.required ? ' <span class="st-bad">*</span>' : ''}
                    <div class="muted small">${esc(p.type || 'string')}${p.description ? ' · ' + esc(p.description) : ''}</div>
                  </td>
                  <td>${renderFlowArgControl(si, p.name, curArgs[p.name] ?? '', prevSteps)}</td>
                  <td class="muted small">${p.default ? `默认: <code>${esc(p.default)}</code>` : '-'}</td>
                </tr>`).join('')}
              ${extraKeys.map(k => `
                <tr class="f-step-arg-row">
                  <td><input class="f-step-arg-key mono" value="${esc(k)}" placeholder="参数名" onchange="onFlowArgInputChange()"></td>
                  <td>${renderFlowArgControl(si, k, curArgs[k] ?? '', prevSteps)}</td>
                  <td><button type="button" class="sm danger" onclick="removeFlowStepArg(${si}, '${esc(k)}')">移除</button></td>
                </tr>`).join('')}
              </tbody></table>`}
        <div class="row" style="margin-top:8px">
          <button type="button" class="sm" onclick="addFlowStepCustomArg(${si})">＋ 添加额外入参</button>
          <span class="muted small">选「前置节点出参」时，已自动提供上游样本字段联想</span>
        </div>
        ${allChips.length ? `<div class="var-chips"><span class="small muted">模板输入框快捷插入：</span>${allChips.map(c => `<button type="button" class="var-chip" onclick="insertFlowVar(${si}, '${esc(c)}')">${esc(c)}</button>`).join('')}</div>` : ''}
      </div>
      <label>出参示例</label>
      <div>${renderFlowStepOutputSample(s)}</div>
    </div>`;
}

function renderFlowStepScriptBody(s, si, stage, steps) {
  const rtId = s.runtime || 'builtin_js';
  const rtInfo = FLOW_STATE.runtimes.find(r => r.id === rtId) || { id: rtId, label: runtimeDisplayLabel(rtId), available: rtId === 'builtin_js' };
  const prevSteps = steps.filter((_, idx) => FLOW_STATE._stages[idx].stage < stage && steps[idx].id);
  const inputNames = (FLOW_STATE.tool.params || []).filter(p => p.name).map(p => p.name);
  const isJS = rtId === 'builtin_js';
  const curArgs = (s.args && typeof s.args === 'object') ? s.args : {};
  const argKeys = Object.keys(curArgs);

  return `
    <div class="form-grid" style="margin-top:6px">
      <label for="f-step-rt-${si}">运行环境</label>
      <div>
        <div class="row">
          <select id="f-step-rt-${si}" class="f-step-runtime grow" onchange="onFlowStepRuntimeChange(${si}, this.value)">
            ${FLOW_STATE.runtimes.map(r => `<option value="${esc(r.id)}" ${r.id === rtId ? 'selected' : ''}>${r.available ? '✓' : '⚠'} ${esc(r.label)}</option>`).join('')}
          </select>
          <button type="button" class="sm" onclick="insertFlowSampleCode(${si})">插入示例代码</button>
        </div>
        <div class="runtime-status ${rtInfo.available ? 'ok' : 'warn'}">
          <span>${rtInfo.available ? '✓' : '⚠'}</span>
          <div>
            <b>${esc(rtInfo.label)} ${rtInfo.available ? '已就绪' : '未检测到本地环境'}</b>
            ${rtInfo.version ? ` · <span class="mono">${esc(rtInfo.version)}</span>` : ''}
            ${rtInfo.path ? `<div class="small muted mono">${esc(rtInfo.path)}</div>` : ''}
            ${!rtInfo.available && rtInfo.hint ? `<div>${esc(rtInfo.hint)}</div>` : ''}
          </div>
        </div>
      </div>
      <label>入参映射</label>
      <div>
        ${argKeys.length === 0
          ? '<div class="muted small">可选：显式声明脚本依赖的入参变量（未配置时脚本也可直接读 <code>input.*</code> 和 <code>steps.*</code>）。</div>'
          : `<table class="flow-param-table">
              <thead><tr><th style="width:24%">脚本变量名</th><th>来源与取值（选「工具入参」自动同步到上方「2. 对外入参定义」）</th><th style="width:76px">操作</th></tr></thead>
              <tbody data-page-list="flow-step-args-${si}" data-label="脚本入参映射">
              ${argKeys.map(k => `
                <tr class="f-step-arg-row">
                  <td><input class="f-step-arg-key mono" value="${esc(k)}" placeholder="变量名" onchange="onFlowArgInputChange()"></td>
                  <td>${renderFlowArgControl(si, k, curArgs[k] ?? '', prevSteps)}</td>
                  <td><button type="button" class="sm danger" onclick="removeFlowStepArg(${si}, '${esc(k)}')">移除</button></td>
                </tr>`).join('')}
              </tbody></table>`}
        <div class="row" style="margin-top:8px">
          <button type="button" class="sm" onclick="addFlowStepCustomArg(${si})">＋ 添加脚本入参</button>
          <span class="muted small">${isJS ? '映射的字段可在脚本中直接按变量名、<code>params.字段</code> 或 <code>input.字段</code> 读取' : '映射的字段会随 stdin JSON 的 <code>params</code> 与 <code>input</code> 一并传入'}</span>
        </div>
      </div>
      <label for="f-step-code-${si}">脚本源码 *</label>
      <div>
        <div class="small muted">
          ${isJS
            ? `约定入口：<code>function main(input, steps) { ... return {...}; }</code>。支持正则 <code>/pattern/g</code>、<code>JSON</code>/<code>Object</code>/<code>Array</code>/<code>Math</code>/<code>console.log</code>，以及动态调用已有工具：<code>callTool("工具名", { 参数 })</code>。`
            : `运行时通过标准输入传入 JSON：<code>{"input": {...}, "params": {...}, "steps": {...}}</code>（路径亦写入 <code>A2M_CONTEXT_FILE</code>），stdout 末尾 JSON 将作为本节点输出。`}
        </div>
        ${(argKeys.length || inputNames.length || prevSteps.length) ? `<div class="var-chips">
          <span class="small muted">${isJS ? '点击插入表达式：' : '可用数据键名：'}</span>
          ${argKeys.map(k => `<button type="button" class="var-chip" onclick="insertFlowCodeSnippet(${si}, '${esc(isJS ? k : k)}')">${esc(isJS ? k : 'params["' + k + '"]')}</button>`).join('')}
          ${inputNames.filter(n => !argKeys.includes(n)).map(n => `<button type="button" class="var-chip" onclick="insertFlowCodeSnippet(${si}, '${esc(isJS ? 'input.' + n : n)}')">${esc(isJS ? 'input.' + n : 'input["' + n + '"]')}</button>`).join('')}
          ${prevSteps.map(p => `<button type="button" class="var-chip" onclick="insertFlowCodeSnippet(${si}, '${esc(isJS ? 'steps.' + p.id : p.id)}')">${esc(isJS ? 'steps.' + p.id : 'steps["' + p.id + '"]')}</button>`).join('')}
        </div>` : ''}
        <textarea id="f-step-code-${si}" class="flow-code f-step-code" spellcheck="false" onfocus="setFlowVarTarget(this)" onkeyup="setFlowVarTarget(this)" onmouseup="setFlowVarTarget(this)" onblur="refreshScriptStepSample(${si}, this.value)">${esc(s.code || '')}</textarea>
      </div>
      <label>出参示例</label>
      <div id="f-step-sample-${si}">${renderFlowStepOutputSample(s)}</div>
    </div>`;
}

function drawFlowEditor() {
  const st = FLOW_STATE;
  const t = st.tool;
  const flow = t.config.flow;
  const steps = flow.steps;
  st._stages = flowComputeStages(steps);
  const titleText = t.id ? '编辑自定义工具' : '新建自定义工具';
  const stageVars = [
    ...(t.params || []).filter(p => p.name).map(p => `{{input.${p.name}}}`),
    ...steps.filter(s => s.id).map(s => `{{steps.${s.id}}}`),
  ];

  openModal(`<form class="flow-editor" onsubmit="event.preventDefault();saveCustomTool()">
    <h2>${esc(titleText)} ${toolTypeBadge(t)}</h2>
    <p class="muted small" style="margin:-8px 0 12px">将脚本或现有工具作为编排节点，支持串行与「与上一步并行 ⚡」，保存后加入流程包即可暴露为一个统一工具给 AI。</p>
    ${!t.id ? `<div class="flow-preset-bar" role="group" aria-label="选择初始模板">
      <button type="button" class="flow-preset-btn ${st.presetMode === 'script' ? 'active' : ''}" aria-pressed="${st.presetMode === 'script'}" onclick="switchFlowPreset('script')">
        <span class="flow-preset-title"><span class="badge m-SCRIPT">SCRIPT</span> 自定义脚本模板</span>
        <span class="flow-preset-desc">单个脚本节点起步（内置 JS / Python / Go / Java / Node / Shell），也可随时追加工具节点</span>
      </button>
      <button type="button" class="flow-preset-btn ${st.presetMode === 'flow' ? 'active' : ''}" aria-pressed="${st.presetMode === 'flow'}" onclick="switchFlowPreset('flow')">
        <span class="flow-preset-title"><span class="badge m-FLOW">FLOW</span> 多工具编排模板</span>
        <span class="flow-preset-desc">「调用子工具 + 脚本处理」起步，适合串联或并行组合多个现有工具</span>
      </button>
    </div>` : ''}

    <fieldset class="flow-sec">
      <legend>1. 基本信息与流程包归属</legend>
      <div class="form-grid">
        <label for="f-name">工具标识 *</label>
        <input id="f-name" class="mono" value="${esc(t.name)}" placeholder="my_custom_tool（英文、数字、下划线）" required>
        <label for="f-title">显示名称</label>
        <input id="f-title" value="${esc(t.title)}" placeholder="例如：聚合用户信息并生成报表">
        <label for="f-desc">用途说明（给 AI 看）</label>
        <input id="f-desc" value="${esc(t.description)}" placeholder="告诉 AI 什么时候调用它、需要传什么参数、返回什么结果">
        <label for="f-approval">审批与操作类型</label>
        <div class="row">
          <select id="f-approval"><option value="off" ${t.approval !== 'always' ? 'selected' : ''}>不审批</option><option value="always" ${t.approval === 'always' ? 'selected' : ''}>每次都审批</option></select>
          <select id="f-op-kind"><option value="auto" ${(t.config.op_kind || 'auto') === 'auto' ? 'selected' : ''}>操作类型：自动（按审批设置）</option><option value="read" ${t.config.op_kind === 'read' ? 'selected' : ''}>操作类型：只读</option><option value="write" ${t.config.op_kind === 'write' ? 'selected' : ''}>操作类型：写操作</option></select>
        </div>
        <label>放进流程包</label>
        <div>
          <div class="row" data-page-list="flow-edit-packs" data-label="可选流程包">${st.packs.map(p => `<label class="chk"><input type="checkbox" class="f-pack" value="${p.id}" ${st.packSel.has(p.id) ? 'checked' : ''}> ${esc(p.name)} ${p.enabled ? '<span class="badge" style="background:#dcfce7;color:#15803d">已开启</span>' : ''}</label>`).join('')}</div>
          <input id="f-newpack" placeholder="或新建流程包，如：自动化工具" style="width:210px">
          <div class="muted small" style="margin-top:4px">提示：可只把编排后的总工具放进「已开启」流程包，原子子工具无需对 AI 暴露。</div>
        </div>
      </div>
    </fieldset>

    <fieldset class="flow-sec">
      <legend>2. 对外入参定义（AI 调用参数 & 控制台测试值）</legend>
      <div class="flow-sec-head">
        <span class="muted small">节点参数来源设为「工具入参」时会自动同步到此表；「测试值」仅用于本页「▶ 测试运行」，不会在 AI 调用时误传。</span>
        <div class="row">
          <button type="button" class="sm" onclick="extractFlowSubToolParams()">⚡ 从子工具同步入参</button>
          <button type="button" class="sm pri" onclick="addFlowParam()">＋ 添加入参</button>
        </div>
      </div>
      <div id="f-params-body">
        ${(t.params || []).length === 0
          ? '<div class="muted small">当前没有对外入参（若脚本/工具不需要传参可直接测试，或在下方工具节点中将参数来源设为「工具入参」自动添加）。</div>'
          : `<table class="flow-param-table">
              <thead><tr><th style="width:170px">参数名 *</th><th style="width:76px">类型</th><th style="width:40px;text-align:center">必填</th><th style="width:96px">默认值</th><th style="width:168px">测试值 (仅测试)</th><th>说明（给 AI 看）</th><th style="width:56px">操作</th></tr></thead>
              <tbody data-page-list="flow-edit-params" data-label="对外入参">
              ${(t.params || []).map((p, i) => `<tr data-pi="${i}">
                <td><input class="fp-name mono" value="${esc(p.name)}" placeholder="param_name"></td>
                <td><select class="fp-type">${['string','number','integer','boolean','object','array'].map(x => `<option ${x === (p.type || 'string') ? 'selected' : ''}>${x}</option>`).join('')}</select></td>
                <td style="text-align:center"><input type="checkbox" class="fp-req" ${p.required ? 'checked' : ''}></td>
                <td><input class="fp-def mono" value="${esc(p.default || '')}" placeholder="选填默认值"></td>
                <td><input class="fp-test mono" value="${esc(p.test_value || '')}" placeholder="测试运行样例"></td>
                <td><input class="fp-desc" value="${esc(p.description || '')}" placeholder="参数用途说明"></td>
                <td><button type="button" class="sm danger" onclick="removeFlowParam(${i})">删除</button></td>
              </tr>`).join('')}
              </tbody></table>`}
      </div>
    </fieldset>

    <fieldset class="flow-sec">
      <legend>3. 节点编排流水线（共 ${steps.length} 个节点）</legend>
      <div id="f-steps-list" class="flow-steps-list" data-page-list="flow-steps" data-label="编排节点">
        ${steps.map((s, si) => {
          const stg = st._stages[si];
          return `<div class="flow-step-card" data-si="${si}">
            <div class="flow-step-head">
              <span class="flow-stage-badge ${stg.parallel ? 'parallel' : ''}">Stage ${stg.stage}${stg.parallel ? ' · 与上一步并行 ⚡' : ''}</span>
              <span class="badge ${s.kind === 'tool' ? 'm-GET' : 'm-SCRIPT'}">${s.kind === 'tool' ? '工具节点' : '脚本节点'}</span>
              <input class="flow-step-id f-step-id mono" value="${esc(s.id)}" placeholder="节点ID" title="节点 ID，后续节点通过 steps.<ID> 引用此节点输出">
              <input class="flow-step-name f-step-name" value="${esc(s.name || '')}" placeholder="节点名称（可选）">
              ${si > 0 ? `<label class="flow-parallel-chk"><input type="checkbox" class="f-step-parallel" ${s.parallel_with_prev ? 'checked' : ''} onchange="toggleFlowStepParallel(${si}, this.checked)"> 与上一步并行 ⚡</label>` : ''}
              <button type="button" class="sm" ${si === 0 ? 'disabled' : ''} onclick="moveFlowStep(${si}, -1)" title="上移">↑</button>
              <button type="button" class="sm" ${si === steps.length - 1 ? 'disabled' : ''} onclick="moveFlowStep(${si}, 1)" title="下移">↓</button>
              <button type="button" class="sm danger" ${steps.length <= 1 ? 'disabled' : ''} onclick="removeFlowStep(${si})">删除</button>
            </div>
            ${s.kind === 'tool' ? renderFlowStepToolBody(s, si, stg.stage, steps) : renderFlowStepScriptBody(s, si, stg.stage, steps)}
          </div>`;
        }).join('')}
      </div>
      <div class="row" style="margin-top:12px">
        <button type="button" onclick="addFlowStep('tool')">＋ 添加现有工具节点</button>
        <button type="button" onclick="addFlowStep('script')">＋ 添加自定义脚本节点</button>
      </div>
    </fieldset>

    <fieldset class="flow-sec">
      <legend>4. 最终出参格式</legend>
      <div class="form-grid">
        <label for="f-out-mode">返回方式</label>
        <div>
          <select id="f-out-mode" onchange="onFlowOutModeChange(this.value)">
            <option value="last" ${(flow.output.mode || 'last') !== 'template' ? 'selected' : ''}>默认：使用最后一个节点（或最后 Stage）的返回结果</option>
            <option value="template" ${flow.output.mode === 'template' ? 'selected' : ''}>自定义模板拼接（JSON / 文本）</option>
          </select>
        </div>
        ${flow.output.mode === 'template' ? `
          <label for="f-out-tpl">输出模板</label>
          <div>
            ${stageVars.length ? `<div class="var-chips" style="margin-top:0;margin-bottom:6px"><span class="small muted">点击插入变量：</span>${stageVars.map(v => `<button type="button" class="var-chip" onclick="insertFlowOutputVar('${esc(v)}')">${esc(v)}</button>`).join('')}</div>` : ''}
            <textarea id="f-out-tpl" style="min-height:90px" placeholder='{"summary":"{{steps.step_1}}","raw":{{steps.merge_js}}}' onfocus="setFlowVarTarget(this)" onkeyup="setFlowVarTarget(this)" onmouseup="setFlowVarTarget(this)">${esc(flow.output.template || '')}</textarea>
          </div>` : ''}
      </div>
    </fieldset>

    <div class="flow-actions">
      <button type="button" class="pri" ${st.testing ? 'disabled' : ''} onclick="runFlowDraftTest()">${st.testing ? '正在测试运行…' : '▶ 测试运行（按默认入参）'}</button>
      <div class="row">
        <button type="button" onclick="closeModal()">取消</button>
        <button type="submit" class="pri big">保存自定义工具</button>
      </div>
    </div>
    <div id="flow-test-out" style="margin-top:12px">${st.testResult ? renderFlowRunResult(st.testResult) : ''}</div>
  </form>`);
}

function setFlowVarTarget(el) {
  if (!FLOW_STATE || !el) return;
  FLOW_STATE.lastTargetEl = el;
  FLOW_STATE.lastTargetStart = el.selectionStart ?? el.value.length;
  FLOW_STATE.lastTargetEnd = el.selectionEnd ?? el.value.length;
}

function insertIntoTextInput(el, snippet) {
  if (!el) return;
  const start = el.selectionStart ?? el.value.length;
  const end = el.selectionEnd ?? el.value.length;
  el.value = el.value.slice(0, start) + snippet + el.value.slice(end);
  const nextPos = start + snippet.length;
  el.focus();
  if (el.setSelectionRange) el.setSelectionRange(nextPos, nextPos);
  setFlowVarTarget(el);
}

function insertFlowVar(si, token) {
  const card = document.querySelector(`#f-steps-list .flow-step-card[data-si="${si}"]`);
  let target = FLOW_STATE.lastTargetEl;
  if (!target || !card || !card.contains(target) || !target.classList.contains('f-step-arg-val')) {
    const inputs = card ? [...card.querySelectorAll('.f-step-arg-val')] : [];
    target = inputs.find(i => !i.value.trim()) || inputs[0];
  }
  if (!target) { toast('该节点暂无可填入的变量输入框'); return; }
  insertIntoTextInput(target, token);
}

function insertFlowCodeSnippet(si, expr) {
  const card = document.querySelector(`#f-steps-list .flow-step-card[data-si="${si}"]`);
  const area = card && $('.f-step-code', card);
  if (area) insertIntoTextInput(area, expr);
}

function insertFlowOutputVar(token) {
  const el = $('#f-out-tpl');
  if (el) insertIntoTextInput(el, token);
}

function addFlowParam() {
  collectFlowForm();
  FLOW_STATE.tool.params.push({ name: '', type: 'string', required: true, default: '', test_value: '', description: '' });
  const page = listPage('flow-edit-params');
  page.page = Math.ceil(FLOW_STATE.tool.params.length / page.pageSize);
  drawFlowEditor();
}

function removeFlowParam(idx) {
  collectFlowForm();
  FLOW_STATE.tool.params.splice(idx, 1);
  drawFlowEditor();
}

function onFlowArgSourceChange(si, paramKey, newSrc) {
  collectFlowForm();
  const s = FLOW_STATE.tool.config.flow.steps[si];
  if (!s) return;
  s.args = s.args || {};
  const stages = flowComputeStages(FLOW_STATE.tool.config.flow.steps);
  const myStage = stages[si] ? stages[si].stage : 1;
  const prevSteps = FLOW_STATE.tool.config.flow.steps.filter((_, idx) => stages[idx].stage < myStage && FLOW_STATE.tool.config.flow.steps[idx].id);
  if (newSrc === 'input') {
    s.args[paramKey] = `{{input.${paramKey}}}`;
  } else if (newSrc === 'step') {
    const firstPrev = prevSteps[0] ? prevSteps[0].id : '';
    s.args[paramKey] = firstPrev ? `{{steps.${firstPrev}.${paramKey}}}` : '';
  } else {
    s.args[paramKey] = '';
  }
  syncFlowDerivedParams();
  drawFlowEditor();
}

function onFlowArgStepIdChange(si, paramKey, stepId) {
  collectFlowForm();
  const s = FLOW_STATE.tool.config.flow.steps[si];
  if (!s) return;
  const parsed = parseFlowArgExpr((s.args && s.args[paramKey]) || '');
  s.args[paramKey] = composeFlowArgExpr('step', stepId, parsed.path || '');
  syncFlowDerivedParams();
  drawFlowEditor();
}

function onFlowArgInputChange() {
  collectFlowForm();
  syncFlowDerivedParams();
  drawFlowEditor();
}

function extractFlowSubToolParams() {
  collectFlowForm();
  const before = (FLOW_STATE.tool.params || []).length;
  syncFlowDerivedParams();
  const after = (FLOW_STATE.tool.params || []).length;
  drawFlowEditor();
  toast(after > before ? `已自动同步 ${after - before} 个来源为「工具入参」的字段到对外入参定义` : '对外入参已与各节点「工具入参」完全同步');
}

function onFlowStepToolChange(si, toolName) {
  collectFlowForm();
  const s = FLOW_STATE.tool.config.flow.steps[si];
  if (!s) return;
  s.tool_name = toolName;
  const sub = FLOW_STATE.tools.find(x => x.name === toolName);
  const nextArgs = {};
  for (const p of flowSubToolParams(sub)) {
    nextArgs[p.name] = (s.args && s.args[p.name] !== undefined && s.args[p.name] !== '')
      ? s.args[p.name]
      : `{{input.${p.name}}}`;
  }
  s.args = nextArgs;
  syncFlowDerivedParams();
  drawFlowEditor();
  if (sub && sub.id) fetchToolSampleOutput(sub.id);
}

function addFlowStepCustomArg(si) {
  collectFlowForm();
  const s = FLOW_STATE.tool.config.flow.steps[si];
  if (!s) return;
  s.args = s.args || {};
  let idx = Object.keys(s.args).length + 1;
  while (s.args['arg_' + idx] !== undefined) idx += 1;
  const key = 'arg_' + idx;
  s.args[key] = `{{input.${key}}}`;
  const listKey = `flow-step-args-${si}`;
  const page = listPage(listKey);
  const count = $(`[data-page-list="${listKey}"]`)?.children.length || 0;
  page.page = Math.floor(count / page.pageSize) + 1;
  syncFlowDerivedParams();
  drawFlowEditor();
}

function removeFlowStepArg(si, key) {
  collectFlowForm();
  const s = FLOW_STATE.tool.config.flow.steps[si];
  if (s && s.args) delete s.args[key];
  syncFlowDerivedParams();
  drawFlowEditor();
}

function onFlowStepRuntimeChange(si, rt) {
  collectFlowForm();
  const s = FLOW_STATE.tool.config.flow.steps[si];
  if (!s) return;
  s.runtime = rt;
  drawFlowEditor();
}

function insertFlowSampleCode(si) {
  collectFlowForm();
  const s = FLOW_STATE.tool.config.flow.steps[si];
  if (!s) return;
  const rt = s.runtime || 'builtin_js';
  if ((s.code || '').trim() && !confirm('当前脚本编辑器已有代码，是否用示例代码覆盖？')) return;
  s.code = FLOW_SAMPLES[rt] || FLOW_SAMPLES.builtin_js;
  drawFlowEditor();
}

function toggleFlowStepParallel(si, checked) {
  collectFlowForm();
  const s = FLOW_STATE.tool.config.flow.steps[si];
  if (s && si > 0) s.parallel_with_prev = !!checked;
  drawFlowEditor();
}

function addFlowStep(kind) {
  collectFlowForm();
  const steps = FLOW_STATE.tool.config.flow.steps;
  if (kind === 'tool') {
    steps.push({ id: flowUniqueStepId(steps, 'step'), name: '调用工具', kind: 'tool', tool_name: '', args: {} });
  } else {
    steps.push({ id: flowUniqueStepId(steps, 'script'), name: '脚本处理', kind: 'script', runtime: 'builtin_js', code: FLOW_SAMPLES.builtin_js });
  }
  const page = listPage('flow-steps');
  page.page = Math.ceil(steps.length / page.pageSize);
  drawFlowEditor();
}

function moveFlowStep(si, delta) {
  collectFlowForm();
  const steps = FLOW_STATE.tool.config.flow.steps;
  const target = si + delta;
  if (target < 0 || target >= steps.length) return;
  const [item] = steps.splice(si, 1);
  steps.splice(target, 0, item);
  if (steps[0]) steps[0].parallel_with_prev = false;
  const page = listPage('flow-steps');
  page.page = Math.floor(target / page.pageSize) + 1;
  drawFlowEditor();
}

function removeFlowStep(si) {
  collectFlowForm();
  const steps = FLOW_STATE.tool.config.flow.steps;
  if (steps.length <= 1) return;
  steps.splice(si, 1);
  if (steps[0]) steps[0].parallel_with_prev = false;
  drawFlowEditor();
}

function onFlowOutModeChange(mode) {
  collectFlowForm();
  FLOW_STATE.tool.config.flow.output.mode = mode;
  drawFlowEditor();
}

function buildFlowTestArgs(params) {
  const args = {};
  for (const p of params || []) {
    if (!p.name) continue;
    let v = (p.test_value !== undefined && p.test_value !== '') ? p.test_value : (p.default ?? '');
    if (p.type === 'number' || p.type === 'integer') {
      if (v === '') continue;
      args[p.name] = Number(v);
    } else if (p.type === 'boolean') {
      if (v === '') continue;
      args[p.name] = v === 'true' || v === true;
    } else if ((p.type === 'object' || p.type === 'array') && typeof v === 'string' && v.trim()) {
      try { args[p.name] = JSON.parse(v); } catch { args[p.name] = v; }
    } else if (v !== '') {
      args[p.name] = v;
    }
  }
  return args;
}

function formatTraceVal(v) {
  if (v === undefined || v === null) return '';
  if (typeof v === 'string') return pretty(v);
  try { return JSON.stringify(v, null, 2); } catch { return String(v); }
}

function renderFlowRunResult(r) {
  if (!r) return '';
  const traces = Array.isArray(r.steps_trace) ? r.steps_trace : [];
  return `
    <div class="row" style="margin-bottom:8px">
      <b class="${r.ok ? 'st-ok' : 'st-bad'}">${r.ok ? '✓ 执行成功' : '✕ 执行失败'}</b>
      <span class="muted small">总耗时 ${r.duration_ms ?? 0} ms · 执行节点 ${traces.length} 个</span>
    </div>
    ${r.error ? `<div class="notice" style="margin-bottom:10px">${esc(r.error)}</div>` : ''}
    ${traces.length ? `<div class="trace-list" data-page-list="flow-run-traces" data-label="执行节点">${traces.map((tr, ti) => `
      <div class="trace-card ${tr.status === 'ok' ? 'trace-ok' : 'trace-err'}">
        <div class="trace-head">
          <b class="${tr.status === 'ok' ? 'st-ok' : 'st-bad'}">${tr.status === 'ok' ? '✓' : '✕'}</b>
          <span class="flow-stage-badge ${tr.parallel ? 'parallel' : ''}">Stage ${tr.stage}${tr.parallel ? ' · 并行 ⚡' : ''}</span>
          <b class="mono">${esc(tr.id)}</b>
          ${tr.name ? `<span>${esc(tr.name)}</span>` : ''}
          <span class="badge ${tr.kind === 'tool' ? 'm-GET' : 'm-SCRIPT'}">${tr.kind === 'tool' ? esc(tr.tool_name || 'tool') : esc(runtimeDisplayLabel(tr.runtime))}</span>
          <span class="muted small" style="margin-left:auto">${tr.duration_ms ?? 0} ms</span>
        </div>
        ${tr.error ? `<div class="notice" style="margin-top:8px">${esc(tr.error)}</div>` : ''}
        ${tr.input !== undefined ? `<details style="margin-top:6px"><summary class="small">节点入参</summary><pre>${esc(formatTraceVal(tr.input))}</pre></details>` : ''}
        ${Array.isArray(tr.sub_calls) && tr.sub_calls.length ? `<details open style="margin-top:6px"><summary class="small">脚本内动态调用 callTool（共 ${tr.sub_calls.length} 次）</summary>
          <div class="trace-subcalls" data-page-list="flow-run-subcalls-${ti}" data-label="动态调用">${tr.sub_calls.map((sc, sci) => `
            <div class="trace-subcall ${sc.status === 'ok' ? '' : 'err'}">
              <div class="trace-head">
                <b class="${sc.status === 'ok' ? 'st-ok' : 'st-bad'}">${sc.status === 'ok' ? '✓' : '✕'}</b>
                <span class="muted small">#${sci + 1}</span>
                <span class="badge m-GET">${esc(sc.tool_name)}</span>
                <span class="muted small" style="margin-left:auto">${sc.duration_ms ?? 0} ms</span>
              </div>
              ${sc.error ? `<div class="notice" style="margin-top:6px">${esc(sc.error)}</div>` : ''}
              ${sc.input !== undefined ? `<details style="margin-top:4px"><summary class="small">入参</summary><pre>${esc(formatTraceVal(sc.input))}</pre></details>` : ''}
              ${sc.output !== undefined ? `<details style="margin-top:4px"><summary class="small">返回</summary><pre>${esc(formatTraceVal(sc.output))}</pre></details>` : ''}
            </div>`).join('')}</div></details>` : ''}
        ${tr.logs ? `<details open style="margin-top:6px"><summary class="small">控制台日志 (stdout / console.log)</summary><pre>${esc(tr.logs)}</pre></details>` : ''}
        ${tr.output !== undefined ? `<div class="small muted" style="margin-top:6px">节点输出</div><pre>${esc(formatTraceVal(tr.output))}</pre>` : ''}
      </div>`).join('')}</div>` : ''}
    ${r.ok ? `<div class="small muted" style="margin-top:12px">最终返回（给 AI 的出参）</div><pre>${esc(r.final_output !== undefined ? formatTraceVal(r.final_output) : pretty(r.body))}</pre>` : ''}`;
}

async function runFlowDraftTest() {
  collectFlowForm();
  FLOW_STATE.testing = true;
  drawFlowEditor();
  try {
    const args = buildFlowTestArgs(FLOW_STATE.tool.params);
    const res = await api('POST', '/api/tools/flow/test', { tool: FLOW_STATE.tool, args });
    FLOW_STATE.testResult = res;
    if (res && Array.isArray(res.steps_trace)) {
      const tf = FLOW_STATE.traceFields || {};
      const live = FLOW_STATE.stepLiveOutputs || {};
      for (const tr of res.steps_trace) {
        if (tr.id && tr.output !== undefined) {
          live[tr.id] = tr.output;
          tf[tr.id] = extractTraceFieldPaths(tr.output);
        }
      }
      FLOW_STATE.stepLiveOutputs = live;
      FLOW_STATE.traceFields = tf;
    }
  } catch (e) {
    FLOW_STATE.testResult = { ok: false, duration_ms: 0, error: e.message, steps_trace: [] };
  }
  FLOW_STATE.testing = false;
  drawFlowEditor();
  const outEl = $('#flow-test-out');
  if (outEl) outEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function saveCustomTool() {
  collectFlowForm();
  const t = JSON.parse(JSON.stringify(FLOW_STATE.tool));
  if (!t.name) { toast('请填写工具标识（如 my_tool）'); return; }
  for (const p of t.params) {
    if (!p.name) { toast('入参表中有空的参数名，请填写或删除该行'); return; }
    delete p._auto;
  }
  if (FLOW_STATE.testResult && FLOW_STATE.testResult.ok && FLOW_STATE.testResult.final_output !== undefined) {
    try {
      const s = JSON.stringify(FLOW_STATE.testResult.final_output);
      if (s && s.length <= 16000) {
        t.config = t.config || {};
        t.config.sample_output = s;
      }
    } catch {}
  }
  try {
    const saved = t.id ? await api('PUT', '/api/tools/' + t.id, t) : await api('POST', '/api/tools', t);
    const newPack = ($('#f-newpack') && $('#f-newpack').value || '').trim();
    const packs = await api('GET', '/api/packs');
    for (const p of packs) {
      const want = FLOW_STATE.packSel.has(p.id), has = p.tool_ids.includes(saved.id);
      if (want && !has) await api('POST', `/api/packs/${p.id}/tools`, { ids: [saved.id] });
      if (!want && has) await api('DELETE', `/api/packs/${p.id}/tools/${saved.id}`);
    }
    let np = null;
    if (newPack) np = await api('POST', '/api/packs', { name: newPack, description: '', enabled: true, tool_ids: [saved.id] });
    if (!t.id) localStorage.setItem('a2m_last_packs', JSON.stringify([...FLOW_STATE.packSel, ...(np ? [np.id] : [])]));
    closeModal();
    toast('已保存自定义工具 ' + saved.name + (newPack ? '，并放进新流程包「' + newPack + '」（已开启）' : ''));
    refreshStatus();
    if (ROUTE === 'tools') render();
  } catch (e) {
    toast('保存失败：' + e.message, 5000);
  }
}
