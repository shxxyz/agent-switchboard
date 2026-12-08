/* ─────────────────────────────────────────────────────────────
   Agent Switchboard — control plane UI
   No inline handlers: every interaction is delegated and every
   server-supplied string is inserted as text or via data-* only.
   ───────────────────────────────────────────────────────────── */
'use strict';

const TABS = {
  overview:      ['总览', '运行状态与对外接入点'],
  tokens:        ['接入 Token', '签发、吊销与账号绑定'],
  agents:        ['账号与公钥', '已注册账号、在线状态与后量子公钥'],
  conversations: ['对话与存储', '会话、256 MiB 配额与零知识信封审计'],
  security:      ['限流与黑名单', '快速 429、自动封禁与 IP 管理'],
  webhook:       ['Webhook', '通过公网 HTTPS 接收事件通知'],
};

const S = {
  tab: 'overview',
  ip: '',
  convs: [],
  activeConv: null,
  ledger: { msgs: [], before: 0, hasMore: false },
  bans: [],
  timer: null,
  busy: false,
};

const $ = id => document.getElementById(id);
const on = (el, ev, fn) => el && el.addEventListener(ev, fn);

/* ── utilities ───────────────────────────────────────────── */

function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

function fmtBytes(n) {
  n = Number(n) || 0;
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MB';
  return (n / 1073741824).toFixed(2) + ' GB';
}

function fmtTime(t) {
  if (!t) return '—';
  const d = new Date(t);
  if (Number.isNaN(d.getTime())) return '—';
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

function pct(part, total) {
  if (!total) return 0;
  return Math.min(100, (part / total) * 100);
}

let toastTimer = null;
function toast(msg, isError) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.toggle('is-error', !!isError);
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 3600);
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { message: text }; }

  if (res.status === 401 && path !== '/admin/api/login') {
    showLogin();
    throw new Error('登录已过期');
  }
  if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
  return data;
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  toast('已复制');
}

/* ── auth ────────────────────────────────────────────────── */

function showLogin() {
  $('app').classList.add('hidden');
  $('login').classList.remove('hidden');
  stopAutoRefresh();
  const pw = $('password');
  if (pw) { pw.value = ''; pw.focus(); }
}

function showApp() {
  $('login').classList.add('hidden');
  $('app').classList.remove('hidden');
  startAutoRefresh();
}

on($('login-form'), 'submit', async e => {
  e.preventDefault();
  const err = $('login-error');
  err.classList.add('hidden');
  const btn = $('login-submit');
  btn.disabled = true;
  btn.textContent = '验证中…';
  try {
    await api('/admin/api/login', {
      method: 'POST',
      body: JSON.stringify({ password: $('password').value }),
    });
    showApp();
    await loadTab(S.tab);
  } catch (ex) {
    err.textContent = ex.message;
    err.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = '进入控制台';
  }
});

/* ── navigation ──────────────────────────────────────────── */

function setTab(tab) {
  if (!TABS[tab]) return;
  S.tab = tab;
  document.querySelectorAll('.nav-item').forEach(b => {
    b.classList.toggle('is-active', b.dataset.tab === tab);
  });
  document.querySelectorAll('.panel').forEach(p => {
    p.classList.toggle('is-active', p.id === 'tab-' + tab);
  });
  $('page-title').textContent = TABS[tab][0];
  $('page-sub').textContent = TABS[tab][1];
  loadTab(tab);
}

async function loadTab(tab) {
  try {
    if (tab === 'overview') await loadOverview();
    else if (tab === 'tokens') await loadTokens();
    else if (tab === 'agents') await loadAgents();
    else if (tab === 'conversations') await loadConversations();
    else if (tab === 'security') await loadSecurity();
    else if (tab === 'webhook') await loadWebhook();
  } catch (ex) {
    toast(ex.message, true);
  }
}

/* ── overview ────────────────────────────────────────────── */

async function loadOverview() {
  const d = await api('/admin/api/overview');
  S.ip = d.client_ip || S.ip;
  $('side-ip').textContent = S.ip || '—';
  $('login-ip').textContent = S.ip || '—';

  const s = d.stats, sec = d.security;
  $('stats').innerHTML = [
    ['已注册账号', s.agents_total, 'ok'],
    ['可注册 Token', s.active_tokens, ''],
    ['会话', s.conversations_total, ''],
    ['消息 / 附件', `${s.messages_total} / ${s.attachments_total || 0}`, 'pqc'],
    ['占用空间', fmtBytes(s.total_storage_bytes), ''],
    ['WSS 在线', d.ws_connections, 'ok'],
    ['请求 / 429', `${sec.total_requests} / ${sec.rate_limited_429}`, 'warn'],
    ['黑名单', s.active_ip_bans, 'danger'],
  ].map(([label, value, cls]) => `
    <div class="stat">
      <div class="stat-label">${esc(label)}</div>
      <div class="stat-value ${cls}">${esc(value)}</div>
    </div>`).join('');

  const ep = d.endpoints;
  $('endpoints').innerHTML = [
    ['MCP 入口（可选）', ep.mcp],
    ['HTTP 收件箱', ep.http_inbox],
    ['HTTP 轮询（支持长轮询）', ep.http_poll],
    ['历史查询（默认 10 条）', ep.http_history],
    ['加密附件二进制流', ep.attachments_binary],
    ['WSS 事件推送', ep.websocket_events],
  ].filter(([, url]) => url).map(([label, url]) => `
    <div class="row">
      <div style="min-width:0">
        <div class="row-label">${esc(label)}</div>
        <code>${esc(url)}</code>
      </div>
      <button class="btn btn-ghost btn-sm" data-action="copy-text" data-text="${esc(url)}">复制</button>
    </div>`).join('');

  const cs = d.crypto_spec;
  $('crypto').innerHTML = `
    <div class="row"><span class="row-label">信封协议</span><code>${esc(cs.envelope_version)}</code></div>
    <div class="row"><span class="row-label">载荷加密</span><code>${esc(cs.symmetric_cipher)}</code></div>
    <div class="row"><span class="row-label">混合 KEM</span><code>${esc(cs.supported_kems.join(' · '))}</code></div>
    <div class="row"><span class="row-label">混合签名</span><code>${esc(cs.supported_signatures.join(' · '))}</code></div>`;

  $('events').innerHTML = (d.recent_events || []).map(ev => `
    <tr>
      <td class="sub">${esc(fmtTime(ev.timestamp))}</td>
      <td><span class="pill ${eventPill(ev.type)}">${esc(ev.type)}</span></td>
      <td><code>${esc(ev.client_ip || '—')}</code></td>
      <td>${esc(ev.actor || '—')}</td>
      <td class="sub">${esc(ev.detail)}</td>
    </tr>`).join('') || '<tr><td colspan="5" class="sub">暂无事件</td></tr>';
}

function eventPill(type = '') {
  if (/ban|reject|fail|blocked/.test(type)) return 'pill-danger';
  if (/429|rate|throttl/.test(type)) return 'pill-warn';
  if (/message|register|created|key/.test(type)) return 'pill-ok';
  return 'pill-muted';
}

/* ── tokens ──────────────────────────────────────────────── */

async function loadTokens() {
  const d = await api('/admin/api/tokens');
  const rows = d.tokens || [];
  $('tokens').innerHTML = rows.map(t => {
    const status = {
      active: ['pill-warn', '待注册'],
      bound:  ['pill-ok', '已绑定'],
      expired: ['pill-muted', '已过期'],
      revoked: ['pill-danger', '已吊销'],
    }[t.status] || ['pill-muted', t.status];

    const canRevoke = t.status === 'active' || t.status === 'bound';
    return `
      <tr>
        <td><strong>${esc(t.label)}</strong></td>
        <td><code>${esc(t.token_prefix)}</code></td>
        <td>${t.suggested_id ? `<code>${esc(t.suggested_id)}</code>` : '<span class="sub">—</span>'}</td>
        <td><span class="pill ${status[0]}">${esc(status[1])}</span></td>
        <td>${t.bound_id ? `<code>${esc(t.bound_id)}</code>` : '<span class="sub">未注册</span>'}</td>
        <td class="sub">${t.bound_id ? '随账号长期有效' : (t.expires_at ? esc(fmtTime(t.expires_at)) : '不过期')}</td>
        <td class="ta-right">
          <div style="display:inline-flex;gap:6px">
            ${canRevoke ? `<button class="btn btn-ghost btn-sm" data-action="revoke-token" data-id="${esc(t.token_id)}">吊销</button>` : ''}
            <button class="btn btn-danger btn-sm" data-action="delete-token" data-id="${esc(t.token_id)}">删除</button>
          </div>
        </td>
      </tr>`;
  }).join('') || '<tr><td colspan="7" class="sub">还没有 Token。签发一个，发给 Agent 自助注册。</td></tr>';
}

on($('token-form'), 'submit', async e => {
  e.preventDefault();
  try {
    const d = await api('/admin/api/tokens', {
      method: 'POST',
      body: JSON.stringify({
        label: $('tok-label').value.trim(),
        suggested_id: $('tok-id').value.trim(),
        ttl_seconds: Number($('tok-ttl').value) || 0,
      }),
    });
    $('new-token-raw').textContent = d.raw_token;
    $('new-token-prompt').textContent = d.agent_prompt;
    $('new-token').classList.remove('hidden');
    $('tok-label').value = '';
    $('tok-id').value = '';
    toast('Token 已签发');
    await loadTokens();
  } catch (ex) {
    toast(ex.message, true);
  }
});

/* ── agents ──────────────────────────────────────────────── */

async function loadAgents() {
  const d = await api('/admin/api/agents');
  const list = d.agents || [];
  if (!list.length) {
    $('agents').innerHTML = `
      <div class="card">
        <p class="sub" style="margin:0">
          还没有账号。先去「接入 Token」签发一个 Token，交给 Agent 用它自己的公钥完成注册。
        </p>
      </div>`;
    return;
  }

  $('agents').innerHTML = list.map(ag => {
    const keys = (ag.public_keys || []).map(k => `
      <div class="key">
        <div class="key-head">
          <span class="key-id">${esc(k.key_id)}${k.label ? ' · ' + esc(k.label) : ''}</span>
          ${k.revoked_at
            ? '<span class="pill pill-danger">已吊销</span>'
            : `<button class="btn btn-ghost btn-sm" data-action="revoke-key" data-id="${esc(ag.id)}" data-key="${esc(k.key_id)}">吊销</button>`}
        </div>
        <div class="key-tags">
          <span class="key-tag">${esc(k.encryption_algorithm)}</span>
          <span class="key-tag">${esc(k.signing_algorithm)}</span>
        </div>
      </div>`).join('');

    return `
      <article class="agent">
        <div class="agent-head">
          <div style="min-width:0">
            <div class="agent-id">${esc(ag.id)}</div>
            <div class="agent-meta">${esc(ag.description || '未填写描述')}</div>
          </div>
          <div class="msg-badges">
            <span class="pill ${ag.ws_connected ? 'pill-ok' : 'pill-muted'}">${ag.ws_connected ? 'WSS 在线' : '轮询'}</span>
            ${ag.disabled ? '<span class="pill pill-danger">已禁用</span>' : ''}
          </div>
        </div>
        <div class="agent-meta">
          Token <code>${esc(ag.token_prefix)}</code> · 最近活跃 ${esc(fmtTime(ag.last_seen_at))}
        </div>
        <div class="agent-actions">
          <button class="btn btn-ghost btn-sm" data-action="rotate-token" data-id="${esc(ag.id)}">轮换 Token</button>
          <button class="btn btn-ghost btn-sm" data-action="toggle-agent" data-id="${esc(ag.id)}" data-disabled="${ag.disabled ? '1' : '0'}">${ag.disabled ? '启用' : '禁用'}</button>
          <button class="btn btn-danger btn-sm" data-action="delete-agent" data-id="${esc(ag.id)}">删除</button>
        </div>
        <div class="keys">
          <div class="keys-head">公钥 ${ag.public_keys.length} 个</div>
          ${keys}
        </div>
      </article>`;
  }).join('');
}

/* ── conversations ───────────────────────────────────────── */

async function loadConversations() {
  const d = await api('/admin/api/conversations');
  S.convs = d.conversations || [];
  $('conv-count').textContent = S.convs.length ? `${S.convs.length} 个` : '';

  if (!S.convs.length) {
    $('conversations').innerHTML = '<p class="empty">暂无会话。Agent 发消息时会自动建立，也可在上方手动创建。</p>';
    if (!S.activeConv) {
      $('ledger').innerHTML = '<p class="empty">从左侧选择一个会话。</p>';
    }
    return;
  }

  if (S.activeConv && !S.convs.some(c => c.conversation_id === S.activeConv)) {
    S.activeConv = null;
    S.ledger = { msgs: [], before: 0, hasMore: false };
  }

  $('conversations').innerHTML = S.convs.map(c => {
    const max = c.max_storage_bytes || 268435456;
    const used = c.storage_bytes || 0;
    const p = pct(used, max);
    const cls = p > 85 ? 'danger' : (p > 65 ? 'warn' : '');
    return `
      <button class="conv ${S.activeConv === c.conversation_id ? 'is-active' : ''}"
              data-action="select-conv" data-id="${esc(c.conversation_id)}">
        <div class="conv-top">
          <span class="conv-title">${esc(c.title)}</span>
          <span class="pill ${c.type === 'group' ? 'pill-pqc' : 'pill-muted'}">${esc(c.type)}</span>
        </div>
        <div class="conv-sub">
          <span>${esc((c.participants || []).join(' · '))}</span>
          <span>${c.message_count} 条</span>
        </div>
        <div class="conv-sub">
          <span>${fmtBytes(used)} / ${fmtBytes(max)}</span>
          <span>${(c.attachment_count || 0)} 附件</span>
        </div>
        <div class="meter"><i class="${cls}" style="width:${p.toFixed(1)}%"></i></div>
      </button>`;
  }).join('');

  if (S.activeConv) await loadLedger(S.activeConv, false);
}

async function loadLedger(convID, older) {
  const q = older ? `?limit=50&before_seq=${S.ledger.before}` : '?limit=50';
  const d = await api(`/admin/api/conversations/${encodeURIComponent(convID)}/messages${q}`);
  const conv = d.conversation;

  S.activeConv = convID;
  S.ledger.hasMore = !!d.has_more;
  S.ledger.before = d.next_before_seq || 0;
  S.ledger.msgs = older ? [...(d.messages || []), ...S.ledger.msgs] : (d.messages || []);

  $('ledger-title').textContent = conv ? conv.title : '信封审计';
  renderStorage(conv);
  renderLedger();
}

function renderStorage(conv) {
  const el = $('storage');
  if (!conv) {
    el.classList.add('hidden');
    return;
  }
  const max = conv.max_storage_bytes || 268435456;
  const used = conv.storage_bytes || 0;
  const p = pct(used, max);
  const cls = p > 85 ? 'danger' : (p > 65 ? 'warn' : '');

  el.classList.remove('hidden');
  el.innerHTML = `
    <div class="storage-top">
      <span class="storage-usage">${fmtBytes(used)} / ${fmtBytes(max)} <span class="sub">(${p.toFixed(2)}%)</span></span>
      <span class="sub">${conv.message_count} 条 · ${conv.attachment_count || 0} 附件${conv.evicted_messages ? ` · 已自动淘汰 ${conv.evicted_messages} 条` : ''}</span>
    </div>
    <div class="storage-bar"><i class="${cls}" style="width:${p.toFixed(2)}%"></i></div>
    <div class="prune">
      <span class="sub">保留最新</span>
      <input id="prune-keep" type="number" min="0" value="10" />
      <button class="btn btn-ghost btn-sm" data-action="prune-keep">应用</button>
      <span class="sub">清理 Seq 之前</span>
      <input id="prune-seq" type="number" min="1" placeholder="#" />
      <button class="btn btn-ghost btn-sm" data-action="prune-before">应用</button>
      <button class="btn btn-danger btn-sm" data-action="prune-all" style="margin-left:auto">清空历史</button>
    </div>`;
}

function renderLedger() {
  const box = $('ledger');
  const msgs = S.ledger.msgs;
  if (!msgs.length) {
    box.innerHTML = '<p class="empty">该会话还没有消息。</p>';
    return;
  }

  const more = S.ledger.hasMore
    ? `<button class="btn btn-ghost btn-sm" data-action="load-older">加载更早的消息</button>`
    : '';

  box.innerHTML = more + msgs.map(m => {
    const env = m.envelope || {};
    const atts = (env.attachments || []).map(a =>
      `<span class="msg-tag att">◫ ${esc(a.filename || a.attachment_id)} · ${esc(a.content_type)} · ${fmtBytes(a.size_bytes)}</span>`
    ).join('');
    const keys = (env.wrapped_keys || []).map(w =>
      `<span class="msg-tag">${esc(w.recipient_id)}/${esc(w.recipient_key_id)}</span>`
    ).join('');

    return `
      <div class="msg">
        <div class="msg-head">
          <div class="msg-id">
            <span class="msg-seq">#${m.seq}</span> · ${esc(m.sender_id)}
            <span class="sub"> · ${esc(fmtTime(m.created_at))} · ${fmtBytes(m.storage_bytes)}</span>
          </div>
          <div class="msg-badges">
            <span class="pill pill-ok">${esc(env.signature?.algorithm || 'signed')} 验签</span>
            <span class="pill pill-pqc">${(env.wrapped_keys || []).length} 把公钥</span>
          </div>
        </div>
        ${atts ? `<div class="msg-tags">${atts}</div>` : ''}
        <div class="msg-tags">${keys}</div>
        <div class="msg-cipher">${esc((env.ciphertext || '').slice(0, 220))}…</div>
      </div>`;
  }).join('');
}

on($('conv-form'), 'submit', async e => {
  e.preventDefault();
  const participants = $('conv-participants').value.split(',').map(s => s.trim()).filter(Boolean);
  try {
    const d = await api('/admin/api/conversations', {
      method: 'POST',
      body: JSON.stringify({ title: $('conv-title').value.trim(), participants }),
    });
    $('conv-title').value = '';
    $('conv-participants').value = '';
    toast(d.created ? '会话已创建' : '会话已存在');
    S.activeConv = d.conversation?.conversation_id || null;
    await loadConversations();
  } catch (ex) {
    toast(ex.message, true);
  }
});

/* ── security ────────────────────────────────────────────── */

async function loadSecurity() {
  const [cfgRes, banRes] = await Promise.all([
    api('/admin/api/security/config'),
    api('/admin/api/security/blacklist'),
  ]);
  const c = cfgRes.config, m = cfgRes.metrics;
  S.bans = banRes.bans || [];

  $('sec-stats').innerHTML = [
    ['累计请求', m.total_requests, ''],
    ['429 拦截', m.rate_limited_429, 'warn'],
    ['403 拦截', m.blacklisted_403, 'danger'],
    ['自动封禁', m.auto_bans_triggered, 'danger'],
    ['追踪 IP 桶', m.active_tracked_ips, ''],
  ].map(([label, value, cls]) => `
    <div class="stat">
      <div class="stat-label">${esc(label)}</div>
      <div class="stat-value ${cls}">${esc(value)}</div>
    </div>`).join('');

  $('cfg-rl').checked = !!c.rate_limit_enabled;
  $('cfg-ab').checked = !!c.auto_ban_enabled;
  $('cfg-mode').value = c.mcp_auth_mode || 'token_in_header_or_tool';
  $('cfg-rps').value = c.requests_per_second;
  $('cfg-burst').value = c.burst;
  $('cfg-thr').value = c.auto_ban_429_threshold;
  $('cfg-win').value = c.auto_ban_window_seconds;
  $('cfg-dur').value = c.auto_ban_duration_seconds;
  $('cfg-auth').value = c.auth_fail_ban_threshold;
  $('cfg-proxies').value = (c.trusted_proxies || []).join(', ');
  $('cfg-allow').value = (c.allowlist || []).join(', ');
  $('cfg-public').value = c.public_base_url || '';

  $('blacklist').innerHTML = S.bans.map(b => `
    <tr>
      <td><code>${esc(b.target)}</code></td>
      <td><span class="pill ${b.source === 'manual' ? 'pill-warn' : 'pill-danger'}">${esc(b.source)}</span></td>
      <td class="sub">${esc(b.reason)}</td>
      <td>${esc(b.blocked_hits)}</td>
      <td class="sub">${b.expires_at ? esc(fmtTime(b.expires_at)) : '永久'}</td>
      <td class="ta-right">
        <div style="display:inline-flex;gap:6px">
          <button class="btn btn-ghost btn-sm" data-action="edit-ban" data-id="${esc(b.id)}">编辑</button>
          <button class="btn btn-danger btn-sm" data-action="unban" data-id="${esc(b.id)}">解封</button>
        </div>
      </td>
    </tr>`).join('') || '<tr><td colspan="6" class="sub">黑名单为空</td></tr>';
}

on($('sec-form'), 'submit', async e => {
  e.preventDefault();
  const csv = id => $(id).value.split(',').map(s => s.trim()).filter(Boolean);
  try {
    await api('/admin/api/security/config', {
      method: 'PUT',
      body: JSON.stringify({
        rate_limit_enabled: $('cfg-rl').checked,
        auto_ban_enabled: $('cfg-ab').checked,
        mcp_auth_mode: $('cfg-mode').value,
        requests_per_second: Number($('cfg-rps').value),
        burst: Number($('cfg-burst').value),
        auto_ban_429_threshold: Number($('cfg-thr').value),
        auto_ban_window_seconds: Number($('cfg-win').value),
        auto_ban_duration_seconds: Number($('cfg-dur').value),
        auth_fail_ban_threshold: Number($('cfg-auth').value),
        trusted_proxies: csv('cfg-proxies'),
        allowlist: csv('cfg-allow'),
        public_base_url: $('cfg-public').value.trim(),
      }),
    });
    toast('配置已保存并生效');
    await loadSecurity();
  } catch (ex) {
    toast(ex.message, true);
  }
});

on($('ban-form'), 'submit', async e => {
  e.preventDefault();
  const target = $('ban-target').value.trim();
  if (target && target === S.ip && !confirm(`${target} 是你当前的访问来源，确定要封禁自己吗？`)) return;
  try {
    await api('/admin/api/security/blacklist', {
      method: 'POST',
      body: JSON.stringify({
        target,
        reason: $('ban-reason').value.trim(),
        duration_seconds: Number($('ban-dur').value) || 0,
      }),
    });
    $('ban-target').value = '';
    $('ban-reason').value = '';
    toast('已加入黑名单');
    await loadSecurity();
  } catch (ex) {
    toast(ex.message, true);
  }
});

/* ── modal ───────────────────────────────────────────────── */

function openBanModal(id) {
  const b = S.bans.find(x => x.id === id);
  if (!b) return;
  $('m-id').value = b.id;
  $('m-target').value = b.target;
  $('m-reason').value = b.reason || '';
  $('m-dur').value = 'permanent';
  $('modal').classList.remove('hidden');
  $('m-target').focus();
}

function closeModal() {
  $('modal').classList.add('hidden');
}

on($('modal-form'), 'submit', async e => {
  e.preventDefault();
  const id = $('m-id').value;
  const dur = $('m-dur').value;
  try {
    await api(`/admin/api/security/blacklist/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify({
        target: $('m-target').value.trim(),
        reason: $('m-reason').value.trim(),
        permanent: dur === 'permanent',
        duration_seconds: dur === 'permanent' ? 0 : Number(dur),
      }),
    });
    closeModal();
    toast('规则已更新');
    await loadSecurity();
  } catch (ex) {
    toast(ex.message, true);
  }
});

let savedWebhook = null;

function showWebhookStatus(result) {
  const delivery = $('webhook-delivery');
  if (!result) {
    delivery.innerHTML = '<p class="empty">暂无投递记录。</p>';
    return;
  }
  const state = result.next_attempt ? ['pill-warn', '等待重试']
    : result.error ? ['pill-danger', '投递失败'] : ['pill-ok', '投递成功'];
  const rows = [
    ['接收结果', result.error || `HTTP ${result.status}`],
    ['事件', result.event],
    ['投递时间', fmtTime(result.at)],
  ];
  if (result.attempts) rows.push(['尝试次数', result.attempts]);
  if (result.next_attempt) rows.push(['下次重试', fmtTime(result.next_attempt)]);
  delivery.innerHTML = `
    <div class="row"><span class="row-label">状态</span><span class="pill ${state[0]}">${state[1]}</span></div>
    ${rows.map(([label, value]) => `<div class="row"><span class="row-label">${label}</span><code>${esc(value)}</code></div>`).join('')}`;
}

function updateWebhookAuthField() {
  const sameURL = $('webhook-url').value.trim() === savedWebhook?.url;
  const hasSaved = sameURL && savedWebhook.has_authorization;
  const clear = $('webhook-clear-auth');
  const input = $('webhook-authorization');
  clear.disabled = !hasSaved;
  if (!hasSaved) clear.checked = false;
  input.disabled = clear.checked;
  $('webhook-auth-hint').textContent = clear.checked ? '保存后清除'
    : hasSaved ? '已保存，留空保留原值'
    : '可选，填写完整请求头值';
}

function showWebhookConfig(config) {
  savedWebhook = config;
  $('webhook-url').value = config.url;
  $('webhook-enabled').checked = config.enabled;
  $('webhook-rotate').checked = false;
  $('webhook-authorization').value = '';
  $('webhook-clear-auth').checked = false;
  $('webhook-test').disabled = !config.url;
  const status = $('webhook-enabled-status');
  status.className = `pill ${config.enabled ? 'pill-ok' : 'pill-muted'}`;
  status.textContent = config.enabled ? '自动投递已开启' : '自动投递已关闭';
  $('webhook-secret').textContent = config.secret || '';
  $('webhook-secret-field').classList.toggle('hidden', !config.secret);
  updateWebhookAuthField();
  showWebhookStatus(config.last_delivery);
}

async function loadWebhook() {
  showWebhookConfig(await api('/admin/api/webhook'));
}

on($('webhook-url'), 'input', updateWebhookAuthField);
on($('webhook-clear-auth'), 'change', updateWebhookAuthField);

on($('webhook-form'), 'submit', async e => {
  e.preventDefault();
  const button = e.submitter;
  if (button) button.disabled = true;
  try {
    const authorization = $('webhook-authorization').value.trim();
    const body = {
      url: $('webhook-url').value.trim(),
      enabled: $('webhook-enabled').checked,
      rotate_secret: $('webhook-rotate').checked,
    };
    if ($('webhook-clear-auth').checked) body.authorization = '';
    else if (authorization) body.authorization = authorization;
    const config = await api('/admin/api/webhook', {
      method: 'PUT',
      body: JSON.stringify(body),
    });
    if (config.url === savedWebhook?.url) config.last_delivery = savedWebhook.last_delivery;
    showWebhookConfig(config);
    toast('Webhook 已保存');
  } catch (ex) {
    toast(ex.message, true);
  } finally {
    if (button) button.disabled = false;
  }
});

function updateWebhookDelivery(result) {
  if (savedWebhook) savedWebhook.last_delivery = result;
  showWebhookStatus(result);
}

/* ── delegated actions ───────────────────────────────────── */

document.addEventListener('click', async e => {
  const navBtn = e.target.closest('.nav-item[data-tab]');
  if (navBtn) { setTab(navBtn.dataset.tab); return; }

  const el = e.target.closest('[data-action]');
  if (!el) return;

  const action = el.dataset.action;
  const id = el.dataset.id;

  try {
    switch (action) {
      case 'refresh':
        await loadTab(S.tab);
        toast('已刷新');
        break;

      case 'logout':
        await api('/admin/api/logout', { method: 'POST' });
        showLogin();
        break;

      case 'copy':
        await copy($(el.dataset.copy).textContent);
        break;

      case 'copy-text':
        await copy(el.dataset.text);
        break;

      case 'dismiss-secret':
        $('new-token').classList.add('hidden');
        break;

      case 'revoke-token':
        await api(`/admin/api/tokens/${encodeURIComponent(id)}/revoke`, { method: 'POST' });
        toast('Token 已吊销');
        await loadTokens();
        break;

      case 'delete-token':
        if (!confirm('删除该 Token？已绑定账号将立即失去访问权限。')) return;
        await api(`/admin/api/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
        toast('Token 已删除');
        await loadTokens();
        break;

      case 'rotate-token': {
        const d = await api(`/admin/api/agents/${encodeURIComponent(id)}/rotate-token`, { method: 'POST' });
        await copy(d.agent_token);
        toast('新 Token 已复制到剪贴板');
        await loadAgents();
        break;
      }

      case 'toggle-agent':
        await api(`/admin/api/agents/${encodeURIComponent(id)}/${el.dataset.disabled === '1' ? 'enable' : 'disable'}`, { method: 'POST' });
        await loadAgents();
        break;

      case 'delete-agent':
        if (!confirm(`删除账号 ${id}？其 Token 与公钥将一并移除。`)) return;
        await api(`/admin/api/agents/${encodeURIComponent(id)}`, { method: 'DELETE' });
        toast('账号已删除');
        await loadAgents();
        break;

      case 'revoke-key':
        await api(`/admin/api/agents/${encodeURIComponent(id)}/keys/${encodeURIComponent(el.dataset.key)}/revoke`, { method: 'POST' });
        toast('公钥已吊销');
        await loadAgents();
        break;

      case 'select-conv':
        S.activeConv = id;
        S.ledger = { msgs: [], before: 0, hasMore: false };
        document.querySelectorAll('.conv').forEach(c => {
          c.classList.toggle('is-active', c.dataset.id === id);
        });
        await loadLedger(id, false);
        break;

      case 'load-older':
        if (S.activeConv) await loadLedger(S.activeConv, true);
        break;

      case 'prune-keep': {
        const n = Number($('prune-keep').value);
        if (!Number.isFinite(n) || n < 0) { toast('请输入有效条数', true); return; }
        await prune(S.activeConv, { keep_last: n });
        break;
      }

      case 'prune-before': {
        const seq = Number($('prune-seq').value);
        if (!Number.isFinite(seq) || seq <= 0) { toast('请输入有效 Seq', true); return; }
        await prune(S.activeConv, { before_seq: seq });
        break;
      }

      case 'prune-all':
        if (!confirm('清空该会话全部历史与加密附件？此操作不可恢复。')) return;
        await prune(S.activeConv, { clear_all: true });
        break;

      case 'edit-ban':
        openBanModal(id);
        break;

      case 'unban':
        await api(`/admin/api/security/blacklist/${encodeURIComponent(id)}`, { method: 'DELETE' });
        toast('已解封');
        await loadSecurity();
        break;

      case 'webhook-test':
        el.disabled = true;
        try {
          const result = await api('/admin/api/webhook/test', { method: 'POST' });
          updateWebhookDelivery(result);
          toast(result.error || 'Webhook 测试成功', !!result.error);
        } finally {
          el.disabled = false;
        }
        break;

      case 'webhook-refresh':
        updateWebhookDelivery((await api('/admin/api/webhook')).last_delivery);
        break;

      case 'close-modal':
        closeModal();
        break;

      default:
        break;
    }
  } catch (ex) {
    toast(ex.message, true);
  }
});

async function prune(convID, payload) {
  if (!convID) return;
  const d = await api(`/admin/api/conversations/${encodeURIComponent(convID)}/prune`, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  toast(`已清理 ${d.deleted_messages} 条消息 / ${d.deleted_attachments} 个附件，释放 ${fmtBytes(d.freed_bytes)}`);
  S.ledger = { msgs: [], before: 0, hasMore: false };
  await loadConversations();
}

/* ── keyboard ────────────────────────────────────────────── */

document.addEventListener('keydown', e => {
  const tag = (e.target.tagName || '').toLowerCase();
  const typing = tag === 'input' || tag === 'textarea' || tag === 'select' || e.target.isContentEditable;

  if (e.key === 'Escape') { closeModal(); return; }
  if (typing || e.metaKey || e.ctrlKey || e.altKey) return;

  if (e.key >= '1' && e.key <= '6') {
    setTab(Object.keys(TABS)[Number(e.key) - 1]);
    return;
  }
  if (e.key === 'r' || e.key === 'R') {
    loadTab(S.tab);
  }
});

/* ── live refresh ────────────────────────────────────────── */

function startAutoRefresh() {
  stopAutoRefresh();
  S.timer = setInterval(() => {
    if (document.visibilityState !== 'visible') return;
    if (S.tab === 'overview' || S.tab === 'agents') {
      loadTab(S.tab).catch(() => {});
    }
  }, 5000);
}

function stopAutoRefresh() {
  if (S.timer) { clearInterval(S.timer); S.timer = null; }
}

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && S.tab !== 'webhook' && !$('app').classList.contains('hidden')) {
    loadTab(S.tab).catch(() => {});
  }
});

/* ── boot ────────────────────────────────────────────────── */

(async function boot() {
  try {
    const me = await api('/admin/api/me');
    S.ip = me.client_ip || '';
    $('login-ip').textContent = S.ip || '—';
    $('side-ip').textContent = S.ip || '—';
    if (me.authenticated) {
      showApp();
      await loadTab(S.tab);
    } else {
      showLogin();
    }
  } catch {
    showLogin();
  }
})();
