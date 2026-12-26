requireAuth();
const PAGE_SIZE = 50;
let currentPage = 0;

const SENSOR_TONES = {
  ssh: 'badge-info',
  http: 'badge-low',
  ftp: 'badge-medium',
  telnet: 'badge-high',
  smb: 'badge-info',
  rdp: 'badge-high',
};

function sensorBadge(s) {
  const key = String(s || '').toLowerCase();
  const tone = SENSOR_TONES[key] || 'badge-muted';
  return `<span class="badge ${tone}">${escapeHtml(key || '—')}</span>`;
}

async function loadEvents(reset = false) {
  if (reset) currentPage = 0;
  const sensor = document.getElementById('filter-sensor').value;
  const ip = document.getElementById('filter-ip').value.trim();
  const skip = currentPage * PAGE_SIZE;

  let url = `api/v1/events/?skip=${skip}&limit=${PAGE_SIZE}`;
  if (sensor) url += `&sensor_type=${encodeURIComponent(sensor)}`;
  if (ip) url += `&attacker_ip=${encodeURIComponent(ip)}`;

  const tbody = document.getElementById('events-tbody');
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

    if (!events.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-row">No events found.</td></tr>';
    } else {
      tbody.innerHTML = events.map((e) => {
        const ts = e.timestamp_start ? e.timestamp_start.replace('T', ' ').slice(0, 19) : '';
        const sip = escapeHtml(e.attacker_ip || '');
        const ssensor = e.sensor_type || '';
        const sCountry = escapeHtml(e.country || '');
        const sCity = escapeHtml(e.city || '');
        const sSid = escapeHtml(e.session_id || '');
        const tags = String(e.threat_tags || '').split(',').map((x) => x.trim()).filter(Boolean);
        const threat = tags.includes('lab')
          ? '<span class="badge badge-medium">LAB</span>'
          : e.is_known_threat
            ? '<span class="badge badge-critical">Known threat</span>'
            : '<span class="muted">—</span>';
        return `
        <tr>
            <td class="mono muted whitespace-nowrap">${escapeHtml(ts)}</td>
            <td class="mono" style="font-weight:600;">${sip}</td>
            <td>${sensorBadge(ssensor)}</td>
            <td>${sCountry || '—'}</td>
            <td class="muted text-xs">${sCity || '—'}</td>
            <td>${threat}</td>
            <td><a href="api/v1/events/${sSid}" target="_blank" rel="noreferrer" class="text-xs">Open JSON</a></td>
        </tr>`;
      }).join('');
    }

    document.getElementById('page-info').textContent =
      `Page ${currentPage + 1} · ${events.length} event${events.length === 1 ? '' : 's'}`;
    document.getElementById('btn-prev').disabled = currentPage === 0;
    document.getElementById('btn-next').disabled = events.length < PAGE_SIZE;
  } catch {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-row">Failed to load events.</td></tr>';
  }
}

function changePage(dir) {
  currentPage = Math.max(0, currentPage + dir);
  loadEvents();
}

function resetFilters() {
  document.getElementById('filter-sensor').value = '';
  document.getElementById('filter-ip').value = '';
  loadEvents(true);
}

document.getElementById('events-filters').addEventListener('submit', (event) => {
  event.preventDefault();
  loadEvents(true);
});
document.getElementById('reset-filters').addEventListener('click', resetFilters);
document.getElementById('btn-prev').addEventListener('click', () => changePage(-1));
document.getElementById('btn-next').addEventListener('click', () => changePage(1));

loadEvents();
