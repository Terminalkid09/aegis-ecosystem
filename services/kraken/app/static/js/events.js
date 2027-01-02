requireAuth();
const DEFAULT_PAGE_SIZE = 50;
const PAGE_SIZES = [25, 50, 100, 200];
let currentPage = 0;
let totalEvents = null;

function pageSize() {
  const el = document.getElementById('filter-page-size');
  const value = el ? Number(el.value) : DEFAULT_PAGE_SIZE;
  return PAGE_SIZES.includes(value) ? value : DEFAULT_PAGE_SIZE;
}

const SENSOR_TONES = {
  ssh: 'badge-info',
  http: 'badge-low',
  ftp: 'badge-medium',
  telnet: 'badge-high',
  smb: 'badge-info',
  rdp: 'badge-high',
  smtp: 'badge-medium',
  mysql: 'badge-info',
  redis: 'badge-high',
};

function fmtTimestamp(value) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short' });
}

const PROVENANCE_TONE = {
  observed: { cls: 'badge-info', note: 'observed input from the sensor' },
  simulated: { cls: 'badge-medium', note: 'simulated response/output — not execution evidence' },
  'decoy-engine': { cls: 'badge-medium', note: 'decoy engine response/output' },
  'broker-sandbox': { cls: 'badge-medium', note: 'broker sandbox output — not a VM' },
  missing: { cls: 'badge-muted', note: 'missing evidence — not activity' },
};

const PROVENANCE_RE = /^([a-z]+)\[(observed|simulated|decoy-engine|broker-sandbox|missing)\]\s*([\s\S]*)$/;

function sensorBadge(s) {
  const key = String(s || '').toLowerCase();
  const tone = SENSOR_TONES[key] || 'badge-muted';
  return `<span class="badge ${tone}">${escapeHtml(key || '—')}</span>`;
}

function contextBadge(context) {
  const key = String(context || 'sensor').toLowerCase() === 'lab' ? 'lab' : 'sensor';
  const cls = key === 'lab' ? 'badge-medium' : 'badge-low';
  return `<span class="badge ${cls}">${escapeHtml(key)}</span>`;
}

function renderCommandEvidence(rawText, redactedFlag) {
  const text = String(rawText || '');
  const match = text.match(PROVENANCE_RE);
  if (match) {
    const tag = match[1];
    const kind = match[2];
    const rest = match[3].slice(0, 512);
    const tone = PROVENANCE_TONE[kind] || { cls: 'badge-muted', note: kind };
    return `<span class="badge ${tone.cls}">${escapeHtml(tag)}[${escapeHtml(kind)}]</span> <span class="text-xs muted">${escapeHtml(tone.note)}</span>`
      + `<div class="mono text-xs">${escapeHtml(rest)}</div>`;
  }
  return `<span class="mono text-xs">${escapeHtml(text)}</span>`
    + (redactedFlag ? ' <span class="muted">(masked on read; secrets redacted at ingest)</span>' : '');
}

async function loadEvents(reset = false) {
  if (reset) currentPage = 0;
  const sensor = document.getElementById('filter-sensor').value;
  const context = document.getElementById('filter-context').value;
  const ip = document.getElementById('filter-ip').value.trim();
  const limit = pageSize();
  const skip = currentPage * limit;

  let url = `api/v1/events/?skip=${skip}&limit=${limit}`;
  if (sensor) url += `&sensor_type=${encodeURIComponent(sensor)}`;
  if (context) url += `&context=${encodeURIComponent(context)}`;
  if (ip) url += `&attacker_ip=${encodeURIComponent(ip)}`;

  const tbody = document.getElementById('events-tbody');
  setEventsError('');
  tbody.setAttribute('aria-busy', 'true');
  tbody.innerHTML = '<tr><td colspan="7" class="empty-row">Loading…</td></tr>';

  try {
    const res = await apiFetch(url);
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-row">Failed to load events (${res.status}). <button type="button" id="events-retry" class="btn-secondary btn-sm">Retry</button></td></tr>`;
      const retry = document.getElementById('events-retry');
      if (retry) retry.addEventListener('click', () => loadEvents(true));
      return;
    }
    const events = await res.json();
    const totalHeader = res.headers.get('X-Total-Count');
    const parsedTotal = totalHeader != null && totalHeader !== '' ? Number(totalHeader) : NaN;
    totalEvents = Number.isFinite(parsedTotal) && parsedTotal >= 0 ? parsedTotal : null;

    if (!events.length) {
      const filtered = Boolean(sensor || context || ip);
      tbody.innerHTML = `<tr><td colspan="7" class="empty-row">${filtered ? 'No events match these filters.' : 'No events found.'}</td></tr>`;
    } else {
      tbody.innerHTML = events.map((e) => {
        const ts = fmtTimestamp(e.timestamp_start);
        const sip = escapeHtml(e.attacker_ip || '');
        const ssensor = e.sensor_type || '';
        const sCountry = escapeHtml(e.country || '');
        const sCity = escapeHtml(e.city || '');
        const sSid = escapeHtml(e.session_id || '');
        const tags = String(e.threat_tags || '').split(',').map((x) => x.trim()).filter(Boolean);
        const rowContext = String(e.context || (tags.includes('lab') ? 'lab' : 'sensor')).toLowerCase();
        const threat = e.is_known_threat ? '<span class="badge badge-critical">Known threat</span>' : '';
        return `
        <tr>
            <td class="mono muted whitespace-nowrap">${escapeHtml(ts)}</td>
            <td class="mono font-semibold">${sip}</td>
            <td>${sensorBadge(ssensor)}</td>
            <td>${sCountry || '—'}</td>
            <td class="muted text-xs">${sCity || '—'}</td>
            <td><div class="detail-inline-badges">${contextBadge(rowContext)}${threat}</div></td>
            <td class="whitespace-nowrap"><button type="button" class="btn-secondary btn-sm detail-btn" data-session="${sSid}">Details</button> <button type="button" class="btn-secondary btn-sm timeline-btn" data-session="${sSid}">Timeline</button></td>
        </tr>`;
      }).join('');
    }

    if (totalEvents != null) {
      const pages = Math.max(1, Math.ceil(totalEvents / limit));
      const rangeStart = totalEvents === 0 ? 0 : currentPage * limit + 1;
      const rangeEnd = currentPage * limit + events.length;
      document.getElementById('page-info').textContent = totalEvents === 0
        ? 'No matching events'
        : `Showing ${rangeStart}–${rangeEnd} of ${totalEvents} · Page ${currentPage + 1} of ${pages}`;
      document.getElementById('btn-prev').disabled = currentPage === 0;
      document.getElementById('btn-next').disabled = currentPage + 1 >= pages;
    } else {
      document.getElementById('page-info').textContent =
        `Page ${currentPage + 1} · ${events.length} event${events.length === 1 ? '' : 's'}`;
      document.getElementById('btn-prev').disabled = currentPage === 0;
      document.getElementById('btn-next').disabled = events.length < limit;
    }
  } catch (error) {
    if (error.message === 'unauthorized') return;
    setEventsError(`Events could not be loaded: ${error.message || 'request failed'}`);
    tbody.innerHTML = '<tr><td colspan="7" class="empty-row">Could not load events. Use Retry above.</td></tr>';
  } finally {
    tbody.setAttribute('aria-busy', 'false');
  }
}

function setEventsError(message) {
  const box = document.getElementById('events-error');
  const text = document.getElementById('events-error-text');
  if (!box || !text) return;
  text.textContent = message || '';
  box.classList.toggle('hidden', !message);
}

function changePage(dir) {
  currentPage = Math.max(0, currentPage + dir);
  loadEvents();
}

function resetFilters() {
  document.getElementById('filter-sensor').value = '';
  document.getElementById('filter-context').value = '';
  document.getElementById('filter-ip').value = '';
  loadEvents(true);
}

document.getElementById('events-filters').addEventListener('submit', (event) => {
  event.preventDefault();
  loadEvents(true);
});
document.getElementById('reset-filters').addEventListener('click', resetFilters);
document.getElementById('filter-page-size').addEventListener('change', () => loadEvents(true));
document.getElementById('btn-prev').addEventListener('click', () => changePage(-1));
document.getElementById('btn-next').addEventListener('click', () => changePage(1));
document.getElementById('events-retry').addEventListener('click', () => loadEvents());

const timelineDialog = document.getElementById('timeline-dialog');
const timelineTitle = document.getElementById('timeline-title');
const timelineBody = document.getElementById('timeline-body');
let activeTimelineSession = null;
const detailDialog = document.getElementById('detail-dialog');
const detailTitle = document.getElementById('detail-title');
const detailBody = document.getElementById('detail-body');

const PROVENANCE_LEGEND = 'Provenance badges: observed = captured input; simulated / decoy-engine / broker-sandbox = generated response or output, not host execution; missing = evidence absent (not activity).';

function renderVmTelemetry(vm) {
  const heading = 'High-interaction VM correlation';
  if (!vm || typeof vm !== 'object') {
    return `<h4 style="margin:.8rem 0 .3rem;font-size:.8rem;">${heading}</h4>`
      + '<p class="muted text-xs">No VM correlation data reported for this session.</p>';
  }
  const status = String(vm.status || 'unavailable');
  const correlated = Boolean(vm.correlated);
  const tone = correlated ? 'badge-medium' : 'badge-muted';
  const basis = Array.isArray(vm.match_basis) && vm.match_basis.length
    ? vm.match_basis.map((x) => escapeHtml(x)).join(', ')
    : 'none';
  const inst = vm.vm && typeof vm.vm === 'object' ? vm.vm : null;
  const forwards = inst && Array.isArray(inst.forwards) && inst.forwards.length
    ? inst.forwards.map((f) => `127.0.0.1:${escapeHtml(f.port ?? '—')} → guest ${escapeHtml(f.guest_port ?? '—')}`).join('; ')
    : '—';
  const serial = vm.serial && typeof vm.serial === 'object' ? vm.serial : {};
  const serialBlock = serial.available
    ? `<p class="text-xs muted">Serial excerpt (redacted) · ${escapeHtml(serial.returned_bytes ?? 0)}/${escapeHtml(serial.bytes ?? 0)} bytes · ${serial.redacted ? 'redaction applied' : 'no secret pattern matched'} · ${escapeHtml(serial.redaction || '')}</p>`
      + `<pre class="mono text-xs" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:10rem;overflow:auto;">${escapeHtml(serial.tail || '')}</pre>`
    : `<p class="text-xs muted">Serial excerpt not attached: ${escapeHtml(serial.reason || 'not available')}</p>`;
  const prov = vm.provenance && typeof vm.provenance === 'object' ? vm.provenance : {};
  const list = (items) => (Array.isArray(items) ? items : []).map((x) => `<li>${escapeHtml(x)}</li>`).join('');
  const observed = list(prov.observed);
  const inferred = list(prov.inferred);
  const notObserved = list(prov.not_observed);
  return `
    <section id="timeline-vm-telemetry" style="margin-top:.8rem;border-top:1px solid currentColor;padding-top:.6rem;">
      <h4 style="margin:0 0 .3rem;font-size:.8rem;">${heading} <span class="badge ${tone}">${escapeHtml(status)}</span></h4>
      <p class="text-xs">${escapeHtml(vm.note || '')}</p>
      ${correlated ? '<p class="text-xs muted">Candidate link only: shared time window and guest-port match. The serial console is one-way and does not prove the same attacker session.</p>' : ''}
      <p class="text-xs muted">Match basis: ${basis} · confidence: ${escapeHtml(vm.confidence || 'none')}${inst ? ` · VM ${escapeHtml(inst.vm_id || '—')} (guest port ${escapeHtml(inst.guest_port ?? '—')}; forwards ${forwards})` : ''}</p>
      ${serialBlock}
      ${observed ? `<details class="chart-data text-xs" style="margin-top:.4rem;"><summary>VM provenance — observed</summary><ul>${observed}</ul></details>` : ''}
      ${inferred ? `<details class="chart-data text-xs" style="margin-top:.4rem;"><summary>VM provenance — inferred</summary><ul>${inferred}</ul></details>` : ''}
      ${notObserved ? `<details class="chart-data text-xs" style="margin-top:.4rem;"><summary>VM provenance — not observed</summary><ul>${notObserved}</ul></details>` : ''}
    </section>`;
}

async function openTimeline(sessionId) {
  activeTimelineSession = sessionId;
  timelineTitle.textContent = `Session timeline · ${sessionId}`;
  timelineBody.innerHTML = '<p class="muted">Loading timeline…</p>';
  if (timelineDialog && !timelineDialog.open) timelineDialog.showModal();
  try {
    const res = await apiFetch(`api/v1/events/${encodeURIComponent(sessionId)}/timeline`);
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const items = Array.isArray(data.items) ? data.items : [];
    const rows = items.map((item) => {
      const d = item.data || {};
      let detail = '';
      if (item.kind === 'session') {
        detail = `${escapeHtml(d.sensor_type || '—')} · ${escapeHtml(d.attacker_ip || '—')}:${escapeHtml(d.attacker_port ?? '—')} · context ${contextBadge(d.context)}`;
      } else if (item.kind === 'credential') {
        detail = `user ${escapeHtml(d.username || '—')} · password present: ${d.password_present ? 'yes' : 'no'} · NTLM hash present: ${d.ntlm_hash_present ? 'yes' : 'no'}`;
      } else if (item.kind === 'command') {
        const command = String(d.command || '');
        const modeNote = command.includes('mode="emulated-banner"')
          ? ' [RDP emulated banner — not a real RDP session]'
          : command.includes('mode="real-xrdp-container"')
            ? ' [RDP real xrdp container — high_interaction=false, vm_isolation=false]'
            : '';
        detail = `${renderCommandEvidence(command, Boolean(d.redacted))}${modeNote ? `<span class="k-command-note">${escapeHtml(modeNote)}</span>` : ''}`;
      } else if (item.kind === 'artifact') {
        detail = `${escapeHtml(d.filename || '—')} · ${escapeHtml(d.sha256 || 'sha256 not reported')} · ${escapeHtml(d.size != null ? `${d.size} bytes` : 'size not reported')}`;
      }
      return `<tr><td class="mono">${escapeHtml(item.sequence)}</td><td>${escapeHtml(item.kind)}</td><td class="mono text-xs">${escapeHtml(item.timestamp || '—')}</td><td class="mono text-xs">${detail}</td></tr>`;
    }).join('');
    const provenance = data.provenance || {};
    const listItems = (items) => (Array.isArray(items) ? items : []).map((x) => `<li>${escapeHtml(x)}</li>`).join('');
    const observed = listItems(provenance.observed);
    const inferred = listItems(provenance.inferred);
    const notObserved = listItems(provenance.not_observed);
    timelineBody.innerHTML = `
      <p class="text-xs muted">Ordering: ${escapeHtml(data.ordering || '')}. Source: ${escapeHtml(provenance.source || '—')}. ${escapeHtml(provenance.capture_model || '')} ${escapeHtml(provenance.redaction || '')}</p>
      <p class="text-xs muted">${escapeHtml(PROVENANCE_LEGEND)}</p>
      <div class="table-wrap"><table class="k-table">
        <thead><tr><th scope="col">#</th><th scope="col">Kind</th><th scope="col">Timestamp</th><th scope="col">Detail</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="4" class="empty-row">No items.</td></tr>'}</tbody>
      </table></div>
      ${renderVmTelemetry(data.vm_telemetry)}
      <div class="k-provenance">
        ${observed ? `<details><summary>Provenance — observed</summary><ul>${observed}</ul></details>` : ''}
        ${inferred ? `<details><summary>Provenance — inferred</summary><ul>${inferred}</ul></details>` : ''}
        ${notObserved ? `<details><summary>Provenance — not observed</summary><ul>${notObserved}</ul></details>` : ''}
      </div>`;
  } catch (error) {
    timelineBody.innerHTML = `<div class="notice error" role="alert">Could not load timeline: ${escapeHtml(error.message)} <button type="button" class="btn-secondary btn-sm" id="timeline-retry">Retry</button></div>`;
    const retry = document.getElementById('timeline-retry');
    if (retry) retry.addEventListener('click', () => { if (activeTimelineSession) openTimeline(activeTimelineSession); });
  }
}

async function openDetail(sessionId) {
  detailTitle.textContent = `Session detail · ${sessionId}`;
  detailBody.innerHTML = '<p class="muted">Loading session detail…</p>';
  if (detailDialog && !detailDialog.open) detailDialog.showModal();
  await fetchDetail(sessionId);
}

async function fetchDetail(sessionId) {
  try {
    const res = await apiFetch(`api/v1/events/${encodeURIComponent(sessionId)}`);
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const d = await res.json();
    const context = d.context || ((String(d.threat_tags || '').split(',').map((x) => x.trim()).includes('lab')) ? 'lab' : 'sensor');
    const creds = (d.credentials || []).map((c) => `
      <tr>
        <td class="mono text-xs">${escapeHtml(c.username || '—')}</td>
        <td>${c.success ? '<span class="badge badge-high">accepted</span>' : '<span class="badge badge-muted">not accepted</span>'}</td>
        <td>password present: ${c.password_present ? 'yes' : 'no'}</td>
        <td>NTLM hash present: ${c.ntlm_hash_present ? 'yes' : 'no'}</td>
      </tr>`).join('');
    const commands = (d.commands || []).map((c) => `<li>${renderCommandEvidence(c.command || '', false)}</li>`).join('');
    const samples = (d.malware_samples || []).map((s) => `
      <tr>
        <td class="mono text-xs">${escapeHtml(s.filename || '—')}</td>
        <td class="mono text-xs">${escapeHtml(s.sha256 || '')}</td>
        <td>${escapeHtml(s.size ?? '—')} bytes</td>
      </tr>`).join('');
    const ended = d.timestamp_end ? fmtTimestamp(d.timestamp_end) : '—';
    const started = d.timestamp_start ? fmtTimestamp(d.timestamp_start) : '—';
    detailBody.innerHTML = `
      <p style="margin:0 0 .5rem;"><button type="button" id="export-session-btn" class="btn-secondary btn-sm">Export redacted JSON</button></p>
      <p class="k-detail-note">Redacted operator view. Passwords are stored as keyed hashes: only presence is shown. Commands are redacted at ingest and sample paths are never exposed.</p>
      <div class="k-detail-stats">
        <div class="stat-card"><div class="stat-label">Sensor</div><div class="stat-value">${sensorBadge(d.sensor_type)}</div><div class="stat-hint">port ${escapeHtml(d.sensor_port ?? '—')}</div></div>
        <div class="stat-card"><div class="stat-label">Attacker</div><div class="stat-value mono">${escapeHtml(d.attacker_ip || '—')}</div><div class="stat-hint">port ${escapeHtml(d.attacker_port ?? '—')}</div></div>
        <div class="stat-card"><div class="stat-label">Context</div><div class="stat-value">${contextBadge(context)}</div><div class="stat-hint">${escapeHtml(d.threat_tags || '—')}</div></div>
        <div class="stat-card"><div class="stat-label">Window</div><div class="stat-value mono">${escapeHtml(started)}</div><div class="stat-hint">ended ${escapeHtml(ended)}</div></div>
      </div>
      <p class="text-xs muted">Session <span class="mono">${escapeHtml(d.session_id || '')}</span> · geo ${escapeHtml(d.country || '—')} / ${escapeHtml(d.city || '—')} · known threat: ${d.is_known_threat ? 'yes' : 'no'}</p>
      <h4 class="k-detail-title">Credentials (presence only)</h4>
      ${creds ? `<div class="table-wrap"><table class="k-table"><thead><tr><th scope="col">Username</th><th scope="col">Outcome</th><th scope="col">Password</th><th scope="col">NTLM</th></tr></thead><tbody>${creds}</tbody></table></div>` : '<p class="muted text-xs">No credential attempts recorded.</p>'}
      <h4 class="k-detail-title">Commands (redacted)</h4>
      ${commands ? `<p class="k-detail-note">${escapeHtml(PROVENANCE_LEGEND)}</p><ol class="k-detail-commands">${commands}</ol>` : '<p class="muted text-xs">No commands recorded.</p>'}
      <h4 class="k-detail-title">Artifacts (metadata only)</h4>
      ${samples ? `<div class="table-wrap"><table class="k-table"><thead><tr><th scope="col">Filename</th><th scope="col">SHA-256</th><th scope="col">Size</th></tr></thead><tbody>${samples}</tbody></table></div>` : '<p class="muted text-xs">No artifact metadata recorded.</p>'}`;
    const exportBtn = document.getElementById('export-session-btn');
    if (exportBtn) exportBtn.addEventListener('click', () => exportSession(sessionId));
  } catch (error) {
    detailBody.innerHTML = `<div class="notice error" role="alert">Could not load session detail: ${escapeHtml(error.message)} <button type="button" id="detail-retry" class="btn-secondary btn-sm">Retry</button></div>`;
    const retry = document.getElementById('detail-retry');
    if (retry) retry.addEventListener('click', () => fetchDetail(sessionId));
  }
}

async function exportSession(sessionId) {
  try {
    const res = await apiFetch(`api/v1/export/sessions/${encodeURIComponent(sessionId)}`);
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `session-${sessionId}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  } catch (error) {
    const host = document.getElementById('detail-body');
    if (host) {
      const notice = document.createElement('div');
      notice.className = 'notice error';
      notice.setAttribute('role', 'alert');
      notice.textContent = `Export failed: ${error.message}`;
      host.prepend(notice);
    }
  }
}

async function loadCredentialsSummary() {
  const host = document.getElementById('credentials-summary-body');
  if (!host) return;
  host.textContent = 'Loading credential summary…';
  try {
    const res = await apiFetch('api/v1/events/credentials/summary?limit=10');
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const bySensor = (data.by_sensor || []).map((row) =>
      `<tr><td>${sensorBadge(row.sensor)}</td><td>${escapeHtml(row.attempts ?? 0)}</td><td>${escapeHtml(row.accepted_decoy ?? 0)}</td></tr>`).join('');
    const topUsers = (data.top_usernames || []).map((row) =>
      `<tr><td class="mono">${escapeHtml(row.username || '—')}</td><td>${escapeHtml(row.attempts ?? 0)}</td><td>${escapeHtml(row.accepted_decoy ?? 0)}</td></tr>`).join('');
    host.innerHTML = `
      <p style="margin:0 0 .5rem;">Attempts: ${escapeHtml(data.total_attempts ?? 0)} · usernames: ${escapeHtml(data.unique_usernames ?? 0)} · accepted decoy: ${escapeHtml(data.accepted_decoy_attempts ?? 0)} · password present: ${escapeHtml(data.password_present_attempts ?? 0)} · NTLM present: ${escapeHtml(data.ntlm_hash_present_attempts ?? 0)} (presence only, no secrets)</p>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:.7rem;">
        <div><h3 style="margin:.2rem 0 .3rem;font-size:.8rem;">By sensor</h3><div class="table-wrap"><table class="k-table"><thead><tr><th>Sensor</th><th>Attempts</th><th>Accepted decoy</th></tr></thead><tbody>${bySensor || '<tr><td colspan="3" class="empty-row">No credential attempts yet.</td></tr>'}</tbody></table></div></div>
        <div><h3 style="margin:.2rem 0 .3rem;font-size:.8rem;">Top usernames</h3><div class="table-wrap"><table class="k-table"><thead><tr><th>Username</th><th>Attempts</th><th>Accepted decoy</th></tr></thead><tbody>${topUsers || '<tr><td colspan="3" class="empty-row">No credential attempts yet.</td></tr>'}</tbody></table></div></div>
      </div>`;
  } catch (error) {
    host.innerHTML = `<div class="notice error" role="alert">Could not load credential summary: ${escapeHtml(error.message)}</div>`;
  }
}

document.getElementById('events-tbody').addEventListener('click', (event) => {
  const timelineBtn = event.target.closest('.timeline-btn');
  if (timelineBtn) { openTimeline(timelineBtn.dataset.session); return; }
  const detailBtn = event.target.closest('.detail-btn');
  if (detailBtn) openDetail(detailBtn.dataset.session);
});
document.getElementById('timeline-close').addEventListener('click', () => timelineDialog.close());
document.getElementById('detail-close').addEventListener('click', () => detailDialog.close());

const credentialsSummaryReload = document.getElementById('credentials-summary-reload');
if (credentialsSummaryReload) credentialsSummaryReload.addEventListener('click', loadCredentialsSummary);
loadEvents();
loadCredentialsSummary();
