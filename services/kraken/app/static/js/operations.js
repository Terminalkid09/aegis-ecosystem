requireAuth();
let topologies = [];

async function opsApi(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await apiFetch(`api/v1/ops${path}`, { ...options, headers });
  if (res.status === 401) {
    window.location.href = 'login';
    throw new Error('unauthorized');
  }
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body && body.detail) detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
    } catch { /* keep default */ }
    throw new Error(detail);
  }
  return res.status === 204 ? null : res.json();
}

function showError(message) {
  const box = document.getElementById('ops-error');
  box.textContent = message || '';
  box.classList.toggle('hidden', !message);
}

function showKey(key) {
  document.getElementById('ops-key-value').textContent = key;
  document.getElementById('ops-key').classList.remove('hidden');
}

function fmtDate(value) {
  return value ? new Date(value).toLocaleString() : '—';
}

function selectTab(name) {
  document.querySelectorAll('.ops-tab').forEach((button) => {
    const active = button.dataset.tab === name;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', active ? 'true' : 'false');
    button.tabIndex = active ? 0 : -1;
  });
  document.querySelectorAll('[data-panel]').forEach((panel) => {
    panel.classList.toggle('hidden', panel.dataset.panel !== name);
  });
}

async function loadCampaigns() {
  const rows = await opsApi('/campaigns');
  document.getElementById('campaigns-body').innerHTML = rows.length ? rows.map((row) => `
    <tr>
      <td>${escapeHtml(row.name)}</td>
      <td>${escapeHtml(row.status)}</td>
      <td class="mono">${escapeHtml(row.fingerprint || '—')}</td>
      <td class="text-xs muted">${fmtDate(row.created_at)}</td>
    </tr>`).join('') : '<tr><td colspan="4" class="empty-row">No campaigns yet.</td></tr>';
}

async function loadSensors() {
  const rows = await opsApi('/sensors');
  document.getElementById('sensors-body').innerHTML = rows.length ? rows.map((row) => `
    <tr>
      <td>${escapeHtml(row.name)}<div class="mono muted">${escapeHtml(row.node_id)}</div></td>
      <td>${escapeHtml(row.site)}</td>
      <td>${escapeHtml(row.status)}</td>
      <td class="mono">${row.config_version} / ${row.applied_version}</td>
      <td class="text-xs muted">${fmtDate(row.last_seen)}</td>
      <td class="right">${row.revoked ? '<span class="badge badge-muted">revoked</span>' : `<button type="button" class="btn-danger btn-sm revoke-node" data-node="${escapeHtml(row.node_id)}">Revoke</button>`}</td>
    </tr>`).join('') : '<tr><td colspan="6" class="empty-row">No sensor nodes yet.</td></tr>';
  document.querySelectorAll('.revoke-node').forEach((button) => {
    button.addEventListener('click', async () => {
      if (!confirm('Revoke this sensor node immediately?')) return;
      try {
        await opsApi(`/sensors/${encodeURIComponent(button.dataset.node)}/revoke`, { method: 'POST' });
        await loadSensors();
      } catch (error) { showError(error.message); }
    });
  });
}

async function loadTopologies() {
  topologies = await opsApi('/topologies');
  document.getElementById('topologies-body').innerHTML = topologies.length ? topologies.map((row) => `
    <tr>
      <td>${escapeHtml(row.name)}</td>
      <td class="muted">${escapeHtml(row.description || '—')}</td>
      <td>${row.active ? '<span class="badge badge-ok">yes</span>' : '<span class="badge badge-muted">no</span>'}</td>
      <td class="mono muted">${escapeHtml(JSON.stringify(row.spec || {}))}</td>
    </tr>`).join('') : '<tr><td colspan="4" class="empty-row">No topologies yet.</td></tr>';
  const select = document.querySelector('#lab-form select[name="topology_id"]');
  select.innerHTML = '<option value="">No topology</option>' + topologies.map((row) =>
    `<option value="${row.id}">${escapeHtml(row.name)}</option>`).join('');
}

async function loadLabRuns() {
  const rows = await opsApi('/lab-runs');
  document.getElementById('lab-body').innerHTML = rows.length ? rows.map((row) => `
    <tr>
      <td class="mono">${escapeHtml(row.run_id)}</td>
      <td>${escapeHtml(row.scenario_id)}</td>
      <td>${escapeHtml(row.mode)}</td>
      <td>${escapeHtml(row.status)}</td>
      <td class="text-xs muted">${fmtDate(row.started_at)}</td>
    </tr>`).join('') : '<tr><td colspan="5" class="empty-row">No Lab runs yet.</td></tr>';
}

async function loadSamples() {
  const sha = document.getElementById('sample-sha').value.trim();
  const sensor = document.getElementById('sample-sensor').value;
  const params = new URLSearchParams({ limit: '200' });
  if (sha) params.set('sha256', sha);
  if (sensor) params.set('sensor_type', sensor);
  const rows = await opsApi(`/samples?${params.toString()}`);
  document.getElementById('samples-body').innerHTML = rows.length ? rows.map((row) => `
    <tr>
      <td>${escapeHtml(row.filename)}</td>
      <td class="mono">${escapeHtml(row.sha256)}</td>
      <td>${Number(row.size || 0).toLocaleString()} B</td>
      <td>${escapeHtml(row.sensor_type || '—')}</td>
      <td class="text-xs muted">${fmtDate(row.timestamp)}</td>
    </tr>`).join('') : '<tr><td colspan="5" class="empty-row">No samples match the filter.</td></tr>';
}

const PANEL_LOADERS = {
  campaigns: loadCampaigns,
  sensors: loadSensors,
  topologies: loadTopologies,
  lab: loadLabRuns,
  samples: loadSamples,
};

// Each panel loads independently: a failing endpoint shows an error with
// a Retry button inside that panel only, and never blocks the others.
async function runPanel(name) {
  const box = document.getElementById(`ops-error-${name}`);
  if (box) { box.textContent = ''; box.classList.add('hidden'); }
  try {
    await PANEL_LOADERS[name]();
  } catch (error) {
    if (!box) { showError(error.message); return; }
    box.textContent = '';
    const span = document.createElement('span');
    span.textContent = error.message;
    const retry = document.createElement('button');
    retry.type = 'button';
    retry.className = 'btn-secondary btn-sm';
    retry.textContent = 'Retry';
    retry.addEventListener('click', () => runPanel(name));
    box.append(span, retry);
    box.classList.remove('hidden');
  }
}

async function loadAll() {
  // Panel errors are isolated per panel; concurrent loaders never throw.
  await Promise.all(Object.keys(PANEL_LOADERS).map(runPanel));
}

document.getElementById('ops-tabs').addEventListener('click', (event) => {
  const button = event.target.closest('[data-tab]');
  if (button) {
    selectTab(button.dataset.tab);
    runPanel(button.dataset.tab);
  }
});

document.getElementById('ops-tabs').addEventListener('keydown', (event) => {
  const buttons = Array.from(document.querySelectorAll('.ops-tab'));
  const current = buttons.indexOf(document.activeElement);
  if (current === -1) return;
  let next = null;
  if (event.key === 'ArrowRight') next = (current + 1) % buttons.length;
  else if (event.key === 'ArrowLeft') next = (current - 1 + buttons.length) % buttons.length;
  else if (event.key === 'Home') next = 0;
  else if (event.key === 'End') next = buttons.length - 1;
  if (next == null) return;
  event.preventDefault();
  buttons[next].focus();
  selectTab(buttons[next].dataset.tab);
  runPanel(buttons[next].dataset.tab);
});
document.getElementById('ops-refresh').addEventListener('click', loadAll);
document.getElementById('sample-filter').addEventListener('click', loadSamples);

document.getElementById('campaign-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  try {
    await opsApi('/campaigns', { method: 'POST', body: JSON.stringify({
      name: form.get('name'), description: form.get('description') || '',
    }) });
    event.currentTarget.reset();
    await loadCampaigns();
  } catch (error) { showError(error.message); }
});

document.getElementById('sensor-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  try {
    const created = await opsApi('/sensors', { method: 'POST', body: JSON.stringify({
      name: form.get('name'),
      site: form.get('site') || 'default',
      config: { smb_port: Number(form.get('smb_port') || 445), rdp_port: 3389 },
    }) });
    showKey(created.sensor_key);
    event.currentTarget.reset();
    await loadSensors();
  } catch (error) { showError(error.message); }
});

document.getElementById('topology-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  try {
    await opsApi('/topologies', { method: 'POST', body: JSON.stringify({
      name: form.get('name'), description: form.get('description') || '', spec: {},
    }) });
    event.currentTarget.reset();
    await loadTopologies();
  } catch (error) { showError(error.message); }
});

document.getElementById('lab-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  try {
    await opsApi('/lab-runs', { method: 'POST', body: JSON.stringify({
      scenario_id: form.get('scenario_id'),
      topology_id: form.get('topology_id') ? Number(form.get('topology_id')) : null,
      mode: 'shadow',
    }) });
    event.currentTarget.reset();
    await loadLabRuns();
  } catch (error) { showError(error.message); }
});

loadAll();
