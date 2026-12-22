(() => {
  const token = localStorage.getItem('kraken_token');
  const panel = document.getElementById('native-lab-panel');
  if (!panel) return;

  const templateSelect = document.getElementById('lab-template');
  const startBtn = document.getElementById('lab-start');
  const stopBtn = document.getElementById('lab-stop');
  const statusEl = document.getElementById('lab-status');
  const usageEl = document.getElementById('lab-usage');
  const warningEl = document.getElementById('lab-warning');
  const messageEl = document.getElementById('lab-message');
  const listenersEl = document.getElementById('lab-listeners');
  const eventsEl = document.getElementById('lab-events');
  const assertionsEl = document.getElementById('lab-assertions');
  let current = null;
  let templatesLoaded = false;

  const authHeaders = () => ({
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
  });

  const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));

  async function api(path, options = {}) {
    const res = await fetch(path, { ...options, headers: authHeaders() });
    if (res.status === 401) {
      window.location.href = 'login';
      throw new Error('unauthorized');
    }
    let body = null;
    try { body = await res.json(); } catch (_) { body = null; }
    if (!res.ok) {
      const detail = body && body.detail ? body.detail : `HTTP ${res.status}`;
      throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
    }
    return body;
  }

  function renderListeners(listeners, running) {
    if (!running || !listeners || !listeners.length) {
      listenersEl.innerHTML = '<p class="text-xs text-slate-400">No active listeners. Lab is off by default.</p>';
      return;
    }
    const rows = listeners.map((l) => `
      <tr class="border-t border-slate-200 dark:border-slate-700">
        <td class="px-2 py-1.5 font-mono">${esc(l.host)}</td>
        <td class="px-2 py-1.5 font-mono">${esc(l.virtual_ip)}</td>
        <td class="px-2 py-1.5">${esc(l.service)}/${esc(l.port)}</td>
        <td class="px-2 py-1.5 font-mono">${esc(l.bind_host)}:${esc(l.bind_port)}</td>
        <td class="px-2 py-1.5 text-slate-400">${esc(l.banner || '—')} · ${esc(l.credentials_policy)}</td>
        <td class="px-2 py-1.5 text-right tabular-nums">${esc(l.connections)} / ${esc(l.events)}</td>
      </tr>`).join('');
    listenersEl.innerHTML = `
      <div class="overflow-x-auto">
        <table class="w-full text-xs">
          <thead class="text-slate-400 uppercase tracking-wider text-[10px]">
            <tr>
              <th class="text-left px-2 py-1">Host</th>
              <th class="text-left px-2 py-1">Virtual IP</th>
              <th class="text-left px-2 py-1">Service / port</th>
              <th class="text-left px-2 py-1">Loopback bind</th>
              <th class="text-left px-2 py-1">Banner / policy</th>
              <th class="text-right px-2 py-1">Conns / events</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>`;
  }

  function renderAssertions(assertions) {
    if (!assertions || !assertions.length) {
      assertionsEl.innerHTML = '';
      return;
    }
    assertionsEl.innerHTML = assertions.map((a) => {
      const tone = a.passed ? 'text-emerald-400' : 'text-amber-400';
      return `<span class="inline-flex items-center gap-1 mr-2 mb-1 ${tone}">${esc(a.host)}/${esc(a.service)}: ${esc(a.observed)}/${esc(a.min_events)} ${a.passed ? 'ok' : 'pending'}</span>`;
    }).join('');
  }

  function renderEvents(events) {
    if (!events || !events.length) {
      eventsEl.innerHTML = '<p class="text-xs text-slate-400">No attacker actions captured yet.</p>';
      return;
    }
    const recent = events.slice(-12).reverse();
    eventsEl.innerHTML = recent.map((e) => `
      <div class="border-b border-slate-200 dark:border-slate-700 py-1.5 text-xs">
        <span class="font-mono text-slate-400">${esc((e.ts || '').slice(11, 19))}</span>
        <span class="font-mono text-indigo-400">${esc(e.host)}</span>
        <span class="font-mono">${esc(e.service)}:${esc(e.port)}</span>
        <span class="font-medium">${esc(e.action)}</span>
        <span class="text-slate-400">${esc(e.detail)}</span>
        ${e.username ? `<span class="text-amber-400"> user=${esc(e.username)}</span>` : ''}
      </div>`).join('');
  }

  function render(data) {
    current = data;
    const running = Boolean(data && data.running);
    const usage = (data && data.resource_usage) || {};
    statusEl.textContent = running
      ? `Lab active — ${(data.topology && data.topology.name) || 'topology'} (${usage.hosts || 0} hosts, ${usage.listeners || 0} loopback listeners)`
      : 'Lab off — native multi-host simulation is stopped until an admin starts it.';
    usageEl.textContent = running || data.last_run
      ? `Connections: ${usage.connections_total || 0} · Events: ${usage.events_captured || 0}/${usage.events_capacity || 500} · Listeners: ${usage.listeners || 0}/${usage.max_listeners || 16}`
      : '';
    warningEl.textContent = (data && data.warning) || '';
    startBtn.disabled = running;
    stopBtn.disabled = !running;
    templateSelect.disabled = running;
    renderListeners(data.listeners || [], running);
    renderAssertions(data.assertions || []);
  }

  async function refreshEvents() {
    try {
      const body = await api('api/v1/lab/events?limit=50');
      renderEvents(body.events || []);
    } catch (_) {
      /* status refresh reports errors */
    }
  }

  async function refresh() {
    try {
      if (!templatesLoaded) {
        const templatesBody = await api('api/v1/lab/templates');
        const templates = templatesBody.templates || [];
        templateSelect.innerHTML = templates.map((t) => (
          `<option value="${esc(t.name)}">${esc(t.name)} — ${esc(t.hosts)} hosts, ${esc(t.listeners)} listeners</option>`
        )).join('');
        templatesLoaded = true;
      }
      render(await api('api/v1/lab/status'));
      await refreshEvents();
    } catch (err) {
      if (err.message !== 'unauthorized') {
        messageEl.textContent = `Lab status unavailable: ${err.message}`;
      }
    }
  }

  startBtn.addEventListener('click', async () => {
    messageEl.textContent = 'Starting native lab on loopback aliases...';
    try {
      await api('api/v1/lab/start', {
        method: 'POST',
        body: JSON.stringify({ template: templateSelect.value }),
      });
      messageEl.textContent = 'Lab started. Listeners are bound on 127.77.0.x loopback only.';
      await refresh();
    } catch (err) {
      messageEl.textContent = `Lab start failed: ${err.message}`;
    }
  });

  stopBtn.addEventListener('click', async () => {
    messageEl.textContent = 'Stopping lab and closing listeners...';
    try {
      await api('api/v1/lab/stop', { method: 'POST', body: '{}' });
      messageEl.textContent = 'Lab stopped. Evidence snapshot is available from the latest run.';
      await refresh();
    } catch (err) {
      messageEl.textContent = `Lab stop failed: ${err.message}`;
    }
  });

  if (token) {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', refresh);
    } else {
      refresh();
    }
  }
})();
