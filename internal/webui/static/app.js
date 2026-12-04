let currentTab = 'overview';
let currentClientIP = '';
let selectedConvID = '';
let banCache = [];

const tabMeta = {
  overview: ['总览与接入点', 'ChatGPT Dots ↔ Meta Muse 端到端后量子加密通信中枢'],
  tokens: ['注册 Token 管理', '在 Web 端生成一次性或多次注册 Token，发给 Agent 完成公钥注册'],
  agents: ['Agents 与后量子多公钥', '查看已注册 Agent、在线 WSS 状态与每个 Agent 的多个 PQC 公钥'],
  conversations: ['对话与零知识审计', '管理 1-on-1 及多 Agent 群聊，实时查看密文信封与混合签名校验状态'],
  security: ['防 DDoS 快速 429 与 IP 黑名单', '实时调整限流阈值、自动封禁策略与手动编辑 IP 黑名单']
};

async function api(path, opts = {}) {
  const res = await fetch(path, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && path !== '/admin/api/login') {
      showLogin();
    }
    throw new Error(data.message || data.error || `HTTP ${res.status}`);
  }
  return data;
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => el.classList.add('hidden'), 3200);
}

function esc(str) {
  return String(str ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function fmtTime(t) {
  if (!t) return '-';
  try { return new Date(t).toLocaleString(); } catch { return t; }
}

function fmtBytes(n) {
  n = Number(n) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function showLogin() {
  document.getElementById('app-shell').classList.add('hidden');
  document.getElementById('login-screen').classList.remove('hidden');
}

function showApp() {
  document.getElementById('login-screen').classList.add('hidden');
  document.getElementById('app-shell').classList.remove('hidden');
}

function copyText(elementId) {
  const text = document.getElementById(elementId).textContent;
  navigator.clipboard.writeText(text).then(() => showToast('已复制到剪贴板'));
}

function copyLiteral(val) {
  navigator.clipboard.writeText(val).then(() => showToast('已复制: ' + val));
}

function hideNewTokenBox() {
  document.getElementById('new-token-box').classList.add('hidden');
}

async function init() {
  try {
    const me = await api('/admin/api/me');
    currentClientIP = me.client_ip || '';
    document.getElementById('login-client-ip').textContent = currentClientIP;
    document.getElementById('sidebar-ip').textContent = currentClientIP;
    if (me.authenticated) {
      showApp();
      await loadTab(currentTab);
    } else {
      showLogin();
    }
  } catch {
    showLogin();
  }
}

document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = document.getElementById('admin-password').value;
  const errEl = document.getElementById('login-error');
  errEl.classList.add('hidden');
  try {
    await api('/admin/api/login', { method: 'POST', body: JSON.stringify({ password: pw }) });
    document.getElementById('admin-password').value = '';
    showApp();
    await loadTab(currentTab);
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
});

document.getElementById('btn-logout').addEventListener('click', async () => {
  await api('/admin/api/logout', { method: 'POST' });
  showLogin();
});

document.getElementById('btn-refresh').addEventListener('click', () => loadTab(currentTab));

document.querySelectorAll('.nav-item').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.nav-item').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    currentTab = btn.dataset.tab;
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    document.getElementById('tab-' + currentTab).classList.add('active');
    document.getElementById('page-title').textContent = tabMeta[currentTab][0];
    document.getElementById('page-subtitle').textContent = tabMeta[currentTab][1];
    loadTab(currentTab);
  });
});

async function loadTab(tab) {
  try {
    if (tab === 'overview') await loadOverview();
    else if (tab === 'tokens') await loadTokens();
    else if (tab === 'agents') await loadAgents();
    else if (tab === 'conversations') await loadConversations();
    else if (tab === 'security') await loadSecurity();
  } catch (err) {
    showToast('加载失败: ' + err.message);
  }
}

async function loadOverview() {
  const data = await api('/admin/api/overview');
  currentClientIP = data.client_ip || currentClientIP;
  document.getElementById('sidebar-ip').textContent = currentClientIP;

  const s = data.stats;
  const sec = data.security;
  document.getElementById('overview-stats').innerHTML = `
    <div class="stat-card"><div class="stat-label">已注册 Agent</div><div class="stat-val ok">${s.agents_total}</div></div>
    <div class="stat-card"><div class="stat-label">活跃注册 Token</div><div class="stat-val">${s.active_tokens}</div></div>
    <div class="stat-card"><div class="stat-label">对话数 (DM / 群聊)</div><div class="stat-val">${s.conversations_total}</div></div>
    <div class="stat-card"><div class="stat-label">E2EE 消息 / 加密附件</div><div class="stat-val pqc">${s.messages_total} / ${s.attachments_total || 0}</div></div>
    <div class="stat-card"><div class="stat-label">对话总占用空间</div><div class="stat-val">${fmtBytes(s.total_storage_bytes)}</div></div>
    <div class="stat-card"><div class="stat-label">WSS 实时连接</div><div class="stat-val ok">${data.ws_connections}</div></div>
    <div class="stat-card"><div class="stat-label">总请求 / 429 拦截</div><div class="stat-val warn">${sec.total_requests} / ${sec.rate_limited_429}</div></div>
    <div class="stat-card"><div class="stat-label">活跃黑名单 IP</div><div class="stat-val danger">${s.active_ip_bans}</div></div>
  `;

  const ep = data.endpoints;
  document.getElementById('endpoints-list').innerHTML = [
    ['MCP 统一入口 (公网端口)', ep.mcp],
    ['HTTP 收件箱 (支持 multipart 加密图片)', ep.http_inbox],
    ['HTTP Poll (支持长轮询)', ep.http_poll],
    ['HTTP 历史查询 (默认 10 条分页)', ep.http_history],
    ['加密图片二进制流接口', ep.attachments_binary],
    ['WSS 事件推送 (面向未来)', ep.websocket_events]
  ].map(([label, url]) => `
    <div class="endpoint-row">
      <div><div class="muted" style="font-size:11px">${label}</div><code>${esc(url)}</code></div>
      <button class="btn btn-sm btn-secondary" onclick="copyLiteral('${esc(url)}')">复制</button>
    </div>
  `).join('');

  const cs = data.crypto_spec;
  document.getElementById('crypto-spec-box').innerHTML = `
    <div class="endpoint-row"><span class="muted">信封协议版本</span><code>${esc(cs.envelope_version)}</code></div>
    <div class="endpoint-row"><span class="muted">载荷对称加密</span><code>${esc(cs.symmetric_cipher)}</code></div>
    <div class="endpoint-row"><span class="muted">后量子混合 KEM (加密)</span><code>${esc(cs.supported_kems.join(', '))}</code></div>
    <div class="endpoint-row"><span class="muted">后量子混合签名 (认证)</span><code>${esc(cs.supported_signatures.join(', '))}</code></div>
  `;

  document.getElementById('overview-events-body').innerHTML = (data.recent_events || []).map(ev => `
    <tr>
      <td>${esc(fmtTime(ev.timestamp))}</td>
      <td><span class="badge ${eventBadge(ev.type)}">${esc(ev.type)}</span></td>
      <td><code>${esc(ev.client_ip || '-')}</code></td>
      <td>${esc(ev.actor || '-')}</td>
      <td>${esc(ev.detail)}</td>
    </tr>
  `).join('') || '<tr><td colspan="5" class="muted">暂无事件</td></tr>';
}

function eventBadge(t) {
  if (t.includes('ban') || t.includes('rejected') || t.includes('failed')) return 'badge-danger';
  if (t.includes('429')) return 'badge-warn';
  if (t.includes('message') || t.includes('registered')) return 'badge-ok';
  return 'badge-muted';
}

/* --- TOKENS --- */
async function loadTokens() {
  const data = await api('/admin/api/tokens');
  const tbody = document.getElementById('tokens-body');
  const badgeFor = st => {
    if (st === 'active') return ['badge-warn', '待注册 (未绑定)'];
    if (st === 'bound') return ['badge-ok', '已绑定账号'];
    return ['badge-danger', st];
  };
  tbody.innerHTML = (data.tokens || []).map(t => {
    const [cls, label] = badgeFor(t.status);
    return `
    <tr>
      <td><strong>${esc(t.label)}</strong></td>
      <td><code>${esc(t.token_prefix)}</code></td>
      <td>${t.suggested_agent_id ? `<code>${esc(t.suggested_agent_id)}</code>` : '-'}</td>
      <td><span class="badge ${cls}">${esc(label)}</span></td>
      <td>${t.bound_agent_id ? `<code>${esc(t.bound_agent_id)}</code>` : '<span class="muted">未注册</span>'}</td>
      <td>${t.bound_agent_id ? '<span class="muted">已绑定（长期有效）</span>' : (t.expires_at ? esc(fmtTime(t.expires_at)) : '永不过期')}</td>
      <td class="action-btns">
        ${(t.status === 'active' || t.status === 'bound') ? `<button class="btn btn-sm btn-secondary" onclick="revokeToken('${esc(t.token_id)}')">吊销</button>` : ''}
        <button class="btn btn-sm btn-danger" onclick="deleteToken('${esc(t.token_id)}')">删除</button>
      </td>
    </tr>
  `;
  }).join('') || '<tr><td colspan="7" class="muted">尚未生成 Token</td></tr>';
}

document.getElementById('create-token-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const res = await api('/admin/api/tokens', {
      method: 'POST',
      body: JSON.stringify({
        label: document.getElementById('tok-label').value.trim(),
        suggested_agent_id: document.getElementById('tok-agent-id').value.trim(),
        max_uses: 1,
        ttl_seconds: parseInt(document.getElementById('tok-ttl').value, 10) || 0
      })
    });
    document.getElementById('new-token-raw').textContent = res.raw_token;
    document.getElementById('new-token-prompt').textContent = res.agent_prompt;
    document.getElementById('new-token-box').classList.remove('hidden');
    document.getElementById('tok-label').value = '';
    document.getElementById('tok-agent-id').value = '';
    showToast('已生成注册 Token');
    await loadTokens();
  } catch (err) {
    showToast('生成失败: ' + err.message);
  }
});

async function revokeToken(id) {
  await api(`/admin/api/tokens/${id}/revoke`, { method: 'POST' });
  showToast('Token 已吊销');
  await loadTokens();
}

async function deleteToken(id) {
  await api(`/admin/api/tokens/${id}`, { method: 'DELETE' });
  showToast('Token 已删除');
  await loadTokens();
}

/* --- AGENTS --- */
async function loadAgents() {
  const data = await api('/admin/api/agents');
  const box = document.getElementById('agents-container');
  const agents = data.agents || [];
  if (!agents.length) {
    box.innerHTML = `<div class="card"><p class="muted">暂无已注册的 Agent。请先前往「注册 Token」生成一个 Token 发给 ChatGPT Dots 或 Meta Muse。</p></div>`;
    return;
  }
  box.innerHTML = agents.map(ag => `
    <div class="agent-card">
      <div class="agent-top">
        <div>
          <div class="agent-name">${esc(ag.display_name)} <code style="margin-left:6px">${esc(ag.agent_id)}</code></div>
          <div class="muted" style="font-size:12px; margin-top:4px">${esc(ag.description || '无描述')}</div>
        </div>
        <div class="action-btns">
          <span class="badge ${ag.ws_connected ? 'badge-ok' : 'badge-muted'}">${ag.ws_connected ? '● WSS 在线' : '○ Poll 模式'}</span>
          ${ag.disabled ? '<span class="badge badge-danger">已禁用</span>' : ''}
        </div>
      </div>
      <div class="muted" style="font-size:12px">
        Token 前缀: <code>${esc(ag.token_prefix)}</code> · 最近活跃: ${esc(fmtTime(ag.last_seen_at))}
      </div>
      <div class="action-btns" style="margin-top:10px">
        <button class="btn btn-sm btn-secondary" onclick="rotateAgentToken('${esc(ag.agent_id)}')">轮换 Access Token</button>
        <button class="btn btn-sm btn-secondary" onclick="toggleAgentDisabled('${esc(ag.agent_id)}', ${!ag.disabled})">${ag.disabled ? '启用' : '禁用'}</button>
        <button class="btn btn-sm btn-danger" onclick="deleteAgent('${esc(ag.agent_id)}')">删除</button>
      </div>
      <div class="key-list">
        <div class="muted" style="font-size:12px; font-weight:600">已注册后量子公钥 (${ag.public_keys.length} 个):</div>
        ${ag.public_keys.map(k => `
          <div class="key-item">
            <div class="key-item-top">
              <div>
                <code>${esc(k.key_id)}</code>
                ${k.label ? `<span class="muted" style="margin-left:6px">${esc(k.label)}</span>` : ''}
              </div>
              <div class="action-btns">
                ${k.revoked_at ? '<span class="badge badge-danger">已吊销</span>' : `<span class="badge badge-ok">有效</span><button class="btn btn-sm btn-danger" onclick="revokeAgentKey('${esc(ag.agent_id)}','${esc(k.key_id)}')">吊销公钥</button>`}
              </div>
            </div>
            <div><span class="badge badge-pqc">${esc(k.encryption_algorithm)}</span> <span class="badge badge-pqc">${esc(k.signing_algorithm)}</span></div>
          </div>
        `).join('')}
      </div>
    </div>
  `).join('');
}

async function rotateAgentToken(agentID) {
  const res = await api(`/admin/api/agents/${agentID}/rotate-token`, { method: 'POST' });
  prompt(`已为 ${agentID} 轮换新的 agent_token（仅显示一次）：`, res.agent_token);
  await loadAgents();
}

async function toggleAgentDisabled(agentID, disable) {
  await api(`/admin/api/agents/${agentID}/${disable ? 'disable' : 'enable'}`, { method: 'POST' });
  showToast(disable ? '已禁用 Agent' : '已启用 Agent');
  await loadAgents();
}

async function deleteAgent(agentID) {
  if (!confirm(`确定删除 Agent "${agentID}" 吗？`)) return;
  await api(`/admin/api/agents/${agentID}`, { method: 'DELETE' });
  showToast('已删除 Agent');
  await loadAgents();
}

async function revokeAgentKey(agentID, keyID) {
  await api(`/admin/api/agents/${agentID}/keys/${keyID}/revoke`, { method: 'POST' });
  showToast('已吊销公钥 ' + keyID);
  await loadAgents();
}

/* --- CONVERSATIONS --- */
async function loadConversations() {
  const data = await api('/admin/api/conversations');
  const list = data.conversations || [];
  const box = document.getElementById('conversations-list');
  if (!list.length) {
    box.innerHTML = '<p class="muted">暂无对话。Agent 调用 send_message 时会自动建立对话，也可在此提前创建群聊。</p>';
    return;
  }
  box.innerHTML = list.map(c => {
    const maxB = c.max_storage_bytes || (256 * 1024 * 1024);
    const pct = Math.min(100, ((c.storage_bytes || 0) / maxB) * 100);
    return `
    <div class="conv-item ${selectedConvID === c.conversation_id ? 'active' : ''}" onclick="selectConversation('${esc(c.conversation_id)}', '${esc(c.title)}')">
      <div style="display:flex; justify-content:space-between; align-items:center">
        <strong>${esc(c.title)}</strong>
        <span class="badge ${c.type === 'group' ? 'badge-pqc' : 'badge-muted'}">${esc(c.type)}</span>
      </div>
      <div class="muted" style="font-size:12px; margin-top:4px">
        成员: ${c.participants.map(p => `<code>${esc(p)}</code>`).join(' ')}
      </div>
      <div class="muted" style="font-size:11px; margin-top:4px; display:flex; justify-content:space-between">
        <span>消息: ${c.message_count} · 附件: ${c.attachment_count || 0}</span>
        <span><strong>${fmtBytes(c.storage_bytes)}</strong> / ${fmtBytes(maxB)}</span>
      </div>
      <div class="mini-bar"><div class="mini-bar-fill" style="width:${pct.toFixed(1)}%"></div></div>
    </div>
  `;
  }).join('');
  if (selectedConvID) {
    await loadLedger(selectedConvID);
  }
}

async function selectConversation(id, title) {
  selectedConvID = id;
  document.getElementById('ledger-title').textContent = `加密信封审计 · ${title}`;
  await loadConversations();
}

async function loadLedger(convID) {
  const data = await api(`/admin/api/conversations/${convID}/messages`);
  const conv = data.conversation;
  const msgs = data.messages || [];

  const barEl = document.getElementById('conv-storage-bar');
  if (conv) {
    const maxB = conv.max_storage_bytes || (256 * 1024 * 1024);
    const pct = Math.min(100, ((conv.storage_bytes || 0) / maxB) * 100);
    const fillCls = pct > 85 ? 'danger' : (pct > 65 ? 'warn' : '');
    barEl.classList.remove('hidden');
    barEl.innerHTML = `
      <div class="storage-top">
        <div>
          <strong>存储占用: ${fmtBytes(conv.storage_bytes)} / ${fmtBytes(maxB)}</strong>
          <span class="muted" style="margin-left:8px">(${pct.toFixed(2)}% · ${conv.message_count} 条消息 · ${conv.attachment_count || 0} 个加密附件${conv.evicted_messages ? ` · 已自动淘汰 ${conv.evicted_messages} 条` : ''})</span>
        </div>
      </div>
      <div class="progress-track"><div class="progress-fill ${fillCls}" style="width:${pct.toFixed(2)}%"></div></div>
      <div class="prune-row">
        <span class="muted" style="font-size:12px">手动清理旧消息：</span>
        <input id="prune-keep-last" type="number" min="0" value="10" title="保留最新 N 条" />
        <button class="btn btn-sm btn-secondary" onclick="pruneConversation('${esc(conv.conversation_id)}', 'keep_last')">仅保留最新 N 条</button>
        <input id="prune-before-seq" type="number" min="1" placeholder="Seq #" title="清理此 Seq 之前" />
        <button class="btn btn-sm btn-secondary" onclick="pruneConversation('${esc(conv.conversation_id)}', 'before_seq')">清除此 Seq 之前</button>
        <button class="btn btn-sm btn-danger" onclick="pruneConversation('${esc(conv.conversation_id)}', 'clear_all')">清空全部历史</button>
      </div>
    `;
  } else {
    barEl.classList.add('hidden');
  }

  const box = document.getElementById('ledger-messages');
  if (!msgs.length) {
    box.innerHTML = '<p class="muted">该对话尚无消息。</p>';
    return;
  }
  box.innerHTML = msgs.map(m => `
    <div class="ledger-msg">
      <div class="ledger-meta">
        <div>
          <strong>#${m.seq}</strong> · 发送者: <code>${esc(m.sender_agent_id)}</code> · <span class="muted">${esc(fmtTime(m.created_at))}</span> · <span class="muted">${fmtBytes(m.storage_bytes)}</span>
        </div>
        <div>
          <span class="badge badge-ok">✓ ${esc(m.envelope.signature.algorithm)} 验签通过</span>
          <span class="badge badge-pqc">加密给 ${m.envelope.wrapped_keys.length} 个公钥</span>
        </div>
      </div>
      ${(m.envelope.attachments && m.envelope.attachments.length) ? `
        <div style="margin-bottom:6px; display:flex; flex-wrap:wrap; gap:6px">
          ${m.envelope.attachments.map(a => `<span class="badge badge-warn">🖼️ ${esc(a.filename || a.attachment_id)} (${esc(a.content_type)}, ${fmtBytes(a.size_bytes)})</span>`).join('')}
        </div>
      ` : ''}
      <div class="muted" style="font-size:12px; margin-bottom:6px">
        目标公钥: ${m.envelope.wrapped_keys.map(w => `<code>${esc(w.recipient_agent_id)}/${esc(w.recipient_key_id)}</code>`).join(' ')}
      </div>
      <div class="muted" style="font-size:11px">密文预览 (AES-256-GCM Ciphertext):</div>
      <pre>${esc((m.envelope.ciphertext || '').slice(0, 140))}${(m.envelope.ciphertext || '').length > 140 ? '…' : ''}</pre>
    </div>
  `).join('');
}

async function pruneConversation(convID, mode) {
  let payload = {};
  if (mode === 'clear_all') {
    if (!confirm('确定清空该对话的全部历史消息及加密图片附件吗？此操作不可恢复。')) return;
    payload = { clear_all: true };
  } else if (mode === 'keep_last') {
    const n = parseInt(document.getElementById('prune-keep-last').value, 10);
    if (isNaN(n) || n < 0) { showToast('请输入有效的保留条数'); return; }
    payload = { keep_last: n };
  } else if (mode === 'before_seq') {
    const seq = parseInt(document.getElementById('prune-before-seq').value, 10);
    if (isNaN(seq) || seq <= 0) { showToast('请输入有效的 Seq 编号'); return; }
    payload = { before_seq: seq };
  }
  try {
    const res = await api(`/admin/api/conversations/${convID}/prune`, {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    showToast(`已清理 ${res.deleted_messages} 条消息 / ${res.deleted_attachments} 个附件，释放 ${fmtBytes(res.freed_bytes)}`);
    await loadConversations();
  } catch (err) {
    showToast('清理失败: ' + err.message);
  }
}

document.getElementById('create-conv-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const participants = document.getElementById('conv-participants').value.split(',').map(s => s.trim()).filter(Boolean);
  try {
    await api('/admin/api/conversations', {
      method: 'POST',
      body: JSON.stringify({
        title: document.getElementById('conv-title').value.trim(),
        type: document.getElementById('conv-type').value,
        participant_agent_ids: participants
      })
    });
    document.getElementById('conv-title').value = '';
    document.getElementById('conv-participants').value = '';
    showToast('对话已创建');
    await loadConversations();
  } catch (err) {
    showToast('创建失败: ' + err.message);
  }
});

/* --- SECURITY: RATE LIMIT & BLACKLIST --- */
async function loadSecurity() {
  const [cfgRes, banRes] = await Promise.all([
    api('/admin/api/security/config'),
    api('/admin/api/security/blacklist')
  ]);
  const m = cfgRes.metrics;
  const c = cfgRes.config;
  banCache = banRes.bans || [];

  document.getElementById('security-metrics-grid').innerHTML = `
    <div class="stat-card"><div class="stat-label">累计总请求</div><div class="stat-val">${m.total_requests}</div></div>
    <div class="stat-card"><div class="stat-label">快速 429 拦截</div><div class="stat-val warn">${m.rate_limited_429}</div></div>
    <div class="stat-card"><div class="stat-label">黑名单 403 拦截</div><div class="stat-val danger">${m.blacklisted_403}</div></div>
    <div class="stat-card"><div class="stat-label">自动拉黑次数</div><div class="stat-val danger">${m.auto_bans_triggered}</div></div>
    <div class="stat-card"><div class="stat-label">活跃追踪 IP 桶</div><div class="stat-val">${m.active_tracked_ips}</div></div>
  `;

  document.getElementById('cfg-rl-enabled').checked = !!c.rate_limit_enabled;
  document.getElementById('cfg-autoban-enabled').checked = !!c.auto_ban_enabled;
  document.getElementById('cfg-mcp-auth-mode').value = c.mcp_auth_mode || 'token_in_header_or_tool';
  document.getElementById('cfg-rps').value = c.requests_per_second;
  document.getElementById('cfg-burst').value = c.burst;
  document.getElementById('cfg-ban-threshold').value = c.auto_ban_429_threshold;
  document.getElementById('cfg-ban-window').value = c.auto_ban_window_seconds;
  document.getElementById('cfg-ban-duration').value = c.auto_ban_duration_seconds;
  document.getElementById('cfg-auth-fail-threshold').value = c.auth_fail_ban_threshold;
  document.getElementById('cfg-public-base-url').value = c.public_base_url || '';
  document.getElementById('cfg-trusted-proxies').value = (c.trusted_proxies || []).join(', ');
  document.getElementById('cfg-allowlist').value = (c.allowlist || []).join(', ');

  document.getElementById('blacklist-body').innerHTML = banCache.map(b => `
    <tr>
      <td><code>${esc(b.target)}</code></td>
      <td><span class="badge ${b.source === 'manual' ? 'badge-warn' : 'badge-danger'}">${esc(b.source)}</span></td>
      <td>${esc(b.reason)}</td>
      <td><strong>${b.blocked_hits}</strong></td>
      <td>${b.expires_at ? esc(fmtTime(b.expires_at)) : '<span class="badge badge-danger">永久</span>'}</td>
      <td class="action-btns">
        <button class="btn btn-sm btn-secondary" onclick="openEditBanModal('${esc(b.id)}')">编辑</button>
        <button class="btn btn-sm btn-danger" onclick="unbanIP('${esc(b.id)}')">解除封禁</button>
      </td>
    </tr>
  `).join('') || '<tr><td colspan="6" class="muted">当前黑名单为空</td></tr>';
}

document.getElementById('security-config-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const splitCSV = id => document.getElementById(id).value.split(',').map(s => s.trim()).filter(Boolean);
  try {
    await api('/admin/api/security/config', {
      method: 'PUT',
      body: JSON.stringify({
        rate_limit_enabled: document.getElementById('cfg-rl-enabled').checked,
        auto_ban_enabled: document.getElementById('cfg-autoban-enabled').checked,
        mcp_auth_mode: document.getElementById('cfg-mcp-auth-mode').value,
        requests_per_second: parseFloat(document.getElementById('cfg-rps').value),
        burst: parseInt(document.getElementById('cfg-burst').value, 10),
        auto_ban_429_threshold: parseInt(document.getElementById('cfg-ban-threshold').value, 10),
        auto_ban_window_seconds: parseInt(document.getElementById('cfg-ban-window').value, 10),
        auto_ban_duration_seconds: parseInt(document.getElementById('cfg-ban-duration').value, 10),
        auth_fail_ban_threshold: parseInt(document.getElementById('cfg-auth-fail-threshold').value, 10),
        public_base_url: document.getElementById('cfg-public-base-url').value.trim(),
        trusted_proxies: splitCSV('cfg-trusted-proxies'),
        allowlist: splitCSV('cfg-allowlist')
      })
    });
    showToast('安全配置已保存并立即生效');
    await loadSecurity();
  } catch (err) {
    showToast('保存失败: ' + err.message);
  }
});

document.getElementById('add-ban-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const target = document.getElementById('ban-target').value.trim();
  if (target === currentClientIP && !confirm(`警告：${target} 是你当前的访问 IP！确定拉黑自己吗？`)) {
    return;
  }
  try {
    await api('/admin/api/security/blacklist', {
      method: 'POST',
      body: JSON.stringify({
        target,
        reason: document.getElementById('ban-reason').value.trim(),
        duration_seconds: parseInt(document.getElementById('ban-duration').value, 10) || 0
      })
    });
    document.getElementById('ban-target').value = '';
    document.getElementById('ban-reason').value = '';
    showToast(`已将 ${target} 加入黑名单`);
    await loadSecurity();
  } catch (err) {
    showToast('添加失败: ' + err.message);
  }
});

function openEditBanModal(id) {
  const b = banCache.find(x => x.id === id);
  if (!b) return;
  document.getElementById('edit-ban-id').value = b.id;
  document.getElementById('edit-ban-target').value = b.target;
  document.getElementById('edit-ban-reason').value = b.reason || '';
  document.getElementById('edit-ban-duration').value = 'permanent';
  document.getElementById('edit-ban-modal').classList.remove('hidden');
}

function closeEditBanModal() {
  document.getElementById('edit-ban-modal').classList.add('hidden');
}

document.getElementById('edit-ban-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = document.getElementById('edit-ban-id').value;
  const durVal = document.getElementById('edit-ban-duration').value;
  try {
    await api(`/admin/api/security/blacklist/${id}`, {
      method: 'PUT',
      body: JSON.stringify({
        target: document.getElementById('edit-ban-target').value.trim(),
        reason: document.getElementById('edit-ban-reason').value.trim(),
        permanent: durVal === 'permanent',
        duration_seconds: durVal === 'permanent' ? 0 : parseInt(durVal, 10)
      })
    });
    closeEditBanModal();
    showToast('黑名单规则已更新');
    await loadSecurity();
  } catch (err) {
    showToast('修改失败: ' + err.message);
  }
});

async function unbanIP(id) {
  await api(`/admin/api/security/blacklist/${id}`, { method: 'DELETE' });
  showToast('已解除封禁');
  await loadSecurity();
}

init();
