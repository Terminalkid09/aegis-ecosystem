requireAuth();

function showPluginMessage(message, tone = 'error') {
  const el = document.getElementById('plugin-message');
  if (!el) return;
  el.textContent = message || '';
  el.className = message ? `notice ${tone}` : 'notice error hidden';
  if (message) el.classList.remove('hidden');
}

async function refreshPlugins() {
  const list = document.getElementById('plugin-list');
  list.innerHTML = '<div class="empty-state">Loading plugins…</div>';
  try {
    const res = await apiFetch('api/v1/plugins/');
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`request failed (${res.status})`);
    const plugins = await res.json();
    document.getElementById('plugin-count').textContent = `${plugins.length} plugin${plugins.length === 1 ? '' : 's'}`;
    renderPlugins(plugins);
    loadHookMap();
  } catch (e) {
    list.innerHTML = `<div class="notice error">Failed to load plugins: ${escapeHtml(e.message)}</div>`;
  }
}

function renderPlugins(plugins) {
  const list = document.getElementById('plugin-list');
  if (plugins.length === 0) {
    list.innerHTML = '<div class="empty-state">No plugins installed.</div>';
    return;
  }
  list.innerHTML = plugins.map((p) => `
    <div class="card plugin-card" data-enabled="${p.enabled}" data-id="${escapeHtml(p.id)}">
        <div class="plugin-head">
            <div style="min-width:0;flex:1;">
                <div class="plugin-title">
                    <span>${escapeHtml(p.name)}</span>
                    <span class="badge badge-muted">v${escapeHtml(p.version)}</span>
                    ${p.is_builtin ? '<span class="badge badge-info">built-in</span>' : ''}
                    <span class="badge ${p.enabled ? 'badge-ok' : 'badge-muted'}">${p.enabled ? 'Enabled' : 'Disabled'}</span>
                </div>
                <p class="plugin-desc">${escapeHtml(p.description)}</p>
                ${p.author ? `<p class="field-hint">by ${escapeHtml(p.author)}</p>` : ''}
                ${Array.isArray(p.hooks) && p.hooks.length > 0 ? `
                    <div class="plugin-tags">
                        ${p.hooks.map((h) => `<span class="chip">${escapeHtml(h)}</span>`).join('')}
                    </div>
                ` : ''}
                ${Object.keys(p.config || {}).length > 0 ? `
                    <div class="plugin-config">
                        <p class="section-label">Config</p>
                        <div class="config-fields" data-plugin="${escapeHtml(p.id)}">
                            ${Object.entries(p.config).map(([key, val]) => `
                                <div class="plugin-config-row">
                                    <label for="cfg-${escapeHtml(p.id)}-${escapeHtml(key)}">${escapeHtml(key)}</label>
                                    <input id="cfg-${escapeHtml(p.id)}-${escapeHtml(key)}" class="input mono"
                                        value="${escapeHtml(typeof val === 'string' ? val : JSON.stringify(val))}"
                                        data-plugin="${escapeHtml(p.id)}" data-config-key="${escapeHtml(key)}" />
                                </div>
                            `).join('')}
                        </div>
                    </div>
                ` : ''}
            </div>
            <button type="button" data-toggle-plugin="${escapeHtml(p.id)}" data-enable="${p.enabled ? 'false' : 'true'}"
                class="btn-sm ${p.enabled ? 'btn-danger' : 'btn-primary'}">
                ${p.enabled ? 'Disable' : 'Enable'}
            </button>
        </div>
    </div>
  `).join('');
}

async function togglePlugin(pid, enable) {
  showPluginMessage('');
  try {
    const res = await apiFetch(`api/v1/plugins/${encodeURIComponent(pid)}/${enable ? 'enable' : 'disable'}`, {
      method: 'POST',
    });
    if (res.ok) {
      refreshPlugins();
    } else {
      const err = await res.json().catch(() => ({}));
      showPluginMessage(err.detail || 'Failed to toggle plugin');
    }
  } catch (e) {
    showPluginMessage(e.message);
  }
}

async function updatePluginConfig(pid, key, value) {
  showPluginMessage('');
  try {
    const plugin = await getPlugin(pid);
    plugin.config = plugin.config || {};
    plugin.config[key] = value;
    const res = await apiFetch(`api/v1/plugins/${encodeURIComponent(pid)}/config`, {
      method: 'PUT',
      body: JSON.stringify(plugin.config),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      showPluginMessage(err.detail || 'Config update failed');
    }
  } catch (e) {
    showPluginMessage(`Config update failed: ${e.message}`);
  }
}

async function getPlugin(pid) {
  const res = await apiFetch('api/v1/plugins/');
  const plugins = await res.json();
  return plugins.find((p) => p.id === pid) || {};
}

async function loadHookMap() {
  const container = document.getElementById('hook-map');
  try {
    const res = await apiFetch('api/v1/plugins/hooks');
    const data = await res.json();
    const hooks = data.hook_points || [];
    const active = data.active_hooks || {};
    container.innerHTML = hooks.map((h) => {
      const subscribers = active[h] || [];
      return `
        <div class="hook-row">
            <span class="hook-name">${escapeHtml(h)}</span>
            <div class="chip-list" style="flex:1;">
                ${subscribers.length > 0
                  ? subscribers.map((s) => `<span class="chip">${escapeHtml(s)}</span>`).join('')
                  : '<span class="muted text-xs">No handlers</span>'}
            </div>
        </div>`;
    }).join('');
  } catch {
    container.innerHTML = '<div class="notice error">Failed to load hook map</div>';
  }
}

document.getElementById('refresh-plugins').addEventListener('click', refreshPlugins);
document.getElementById('plugin-list').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-toggle-plugin]');
  if (btn) togglePlugin(btn.dataset.togglePlugin, btn.dataset.enable === 'true');
});
document.getElementById('plugin-list').addEventListener('change', (e) => {
  const input = e.target.closest('[data-config-key]');
  if (input) updatePluginConfig(input.dataset.plugin, input.dataset.configKey, input.value);
});

refreshPlugins();
