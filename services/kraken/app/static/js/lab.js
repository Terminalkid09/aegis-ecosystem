(() => {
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
  let pollTimer = null;
  let refreshInFlight = false;

  const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));

  async function api(path, options = {}) {
    const res = await apiFetch(path, options);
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
      listenersEl.innerHTML = '<p class="text-xs muted" style="margin:0;">No active listeners. Lab is off by default.</p>';
      return;
    }
    const rows = listeners.map((l) => `
      <tr>
        <td class="mono">${esc(l.host)}</td>
        <td class="mono">${esc(l.virtual_ip)}</td>
        <td>${esc(l.service)}/${esc(l.port)}</td>
        <td class="mono">${esc(l.bind_host)}:${esc(l.bind_port)}</td>
        <td class="muted">${esc(l.banner || '—')} · ${esc(l.credentials_policy)}</td>
        <td class="right mono">${esc(l.connections)} / ${esc(l.events)}</td>
      </tr>`).join('');
    listenersEl.innerHTML = `
      <div class="table-wrap">
        <table class="k-table">
          <thead>
            <tr>
              <th>Host</th>
              <th>Virtual IP</th>
              <th>Service / port</th>
              <th>Loopback bind</th>
              <th>Banner / policy</th>
              <th class="right">Conns / events</th>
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
      const tone = a.passed ? 'badge-ok' : 'badge-medium';
      const actions = Array.isArray(a.actions) && a.actions.length
        ? ` [${a.actions.map(esc).join(', ')}]`
        : '';
      return `<span class="badge ${tone}" style="margin:0 .35rem .35rem 0;text-transform:none;letter-spacing:0;">${esc(a.host)}/${esc(a.service)}${actions}: ${esc(a.observed)}/${esc(a.min_events)} ${a.passed ? 'ok' : 'pending'}</span>`;
    }).join('');
  }

  function renderEvents(events) {
    if (!events || !events.length) {
      eventsEl.innerHTML = '<p class="text-xs muted" style="margin:0;">No attacker actions captured yet.</p>';
      return;
    }
    const recent = events.slice(-12).reverse();
    eventsEl.innerHTML = `<div class="mini-list">${recent.map((e) => `
      <div class="mini-row">
        <span class="mono muted">${esc((e.ts || '').slice(11, 19))}</span>
        <span class="mono">${esc(e.host)}</span>
        <span class="mono">${esc(e.service)}:${esc(e.port)}</span>
        <span style="font-weight:550;">${esc(e.action)}</span>
        <span class="muted">${esc(e.detail)}</span>
        ${e.username ? `<span class="chip">user=${esc(e.username)}</span>` : ''}
      </div>`).join('')}</div>`;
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
    syncPolling(running);
  }

  function syncPolling(running) {
    if (running && pollTimer === null) {
      pollTimer = window.setInterval(() => { void refresh(true); }, 2000);
    } else if (!running && pollTimer !== null) {
      window.clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  async function refreshEvents() {
    try {
      const body = await api('api/v1/lab/events?limit=50');
      renderEvents(body.events || []);
    } catch (_) {
      /* status refresh reports errors */
    }
  }

  async function refresh(silent = false) {
    if (refreshInFlight) return;
    refreshInFlight = true;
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
      if (!silent && err.message !== 'unauthorized') {
        messageEl.textContent = `Lab status unavailable: ${err.message}`;
      }
    } finally {
      refreshInFlight = false;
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
      messageEl.textContent = 'Lab stopped. Captured sessions were ingested into Events (LAB tag) and queued for Aegis when enabled.';
      await refresh();
    } catch (err) {
      messageEl.textContent = `Lab stop failed: ${err.message}`;
    }
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', refresh);
  } else {
    refresh();
  }
})();
