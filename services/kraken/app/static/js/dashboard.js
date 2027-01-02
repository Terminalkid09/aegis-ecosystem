requireAuth();

function tokenColor(name, fallback = 'currentColor') {
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return value || fallback;
}

function tokenAlpha(color, alpha) {
  if (!color || color === 'currentColor') return color;
  const match = color.match(/^hsla?\(([^)]+)\)$/);
  if (!match) return color;
  const parts = match[1].split('/')[0].trim().split(/\s+/);
  if (parts.length !== 3) return color;
  return `hsla(${parts.join(', ')}, ${alpha})`;
}

function palette() {
  return ['--k-chart-1', '--k-chart-2', '--k-chart-3', '--k-chart-4', '--k-chart-5', '--k-chart-6']
    .map((name) => tokenColor(name));
}

function chartTheme() {
  return {
    axis: tokenColor('--k-chart-axis'),
    grid: tokenAlpha(tokenColor('--k-chart-grid'), 0.75),
    gridSolid: tokenColor('--k-chart-grid'),
    card: tokenColor('--k-card'),
    foreground: tokenColor('--k-foreground'),
    muted: tokenColor('--k-muted-foreground'),
    border: tokenColor('--k-border'),
    primary: tokenColor('--k-primary'),
    colors: palette(),
  };
}

function tooltipConfig(theme) {
  return {
    backgroundColor: theme.card,
    titleColor: theme.foreground,
    bodyColor: theme.muted,
    borderColor: theme.border,
    borderWidth: 1,
    cornerRadius: 6,
    padding: 10,
    boxPadding: 4,
    titleFont: { size: 11, weight: '600' },
    bodyFont: { size: 11, weight: '500' },
  };
}

const fmt = new Intl.NumberFormat();

function fmtCount(value) {
  return value == null || value === '' || !Number.isFinite(Number(value)) ? '—' : fmt.format(Number(value));
}

const map = L.map('map', { zoomControl: true, attributionControl: false }).setView([24, 8], 2);
// No external tile layer: markers remain usable in an air-gapped network.
const markers = L.layerGroup().addTo(map);

let timelineChart;
let countriesChart;
let sensorsChart;
let actionsChart;

function destroyCharts() {
  if (timelineChart) { timelineChart.destroy(); timelineChart = null; }
  if (countriesChart) { countriesChart.destroy(); countriesChart = null; }
  if (sensorsChart) { sensorsChart.destroy(); sensorsChart = null; }
  // actionsChart is owned by loadAttackerActions(); destroying it here would
  // blank the panel whenever the stats refresh resolves after the actions fetch.
}

function setChartEmpty(id, empty) {
  const el = document.getElementById(id);
  if (el) el.hidden = !empty;
}

function renderChartTable(id, caption, columns, rows) {
  const host = document.getElementById(id);
  if (!host) return;
  if (!rows.length) {
    host.innerHTML = `<p class="muted" style="margin:.4rem 0 .2rem;">${escapeHtml(caption)}: no data in this window.</p>`;
    return;
  }
  const head = columns.map((c) => `<th scope="col">${escapeHtml(c.label)}</th>`).join('');
  const body = rows.map((row) => `<tr>${columns.map((c) => `<td>${escapeHtml(String(c.value(row)))}</td>`).join('')}</tr>`).join('');
  host.innerHTML = `<table class="k-table"><caption class="sr-only">${escapeHtml(caption)}</caption><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

function renderTimeline(points, theme) {
  setChartEmpty('timeline-chart-empty', !points.length);
  renderChartTable(
    'timeline-chart-table', 'Attacks over time',
    [{ label: 'Day', value: (x) => x.day ?? '—' }, { label: 'Attacks', value: (x) => fmtCount(x.count) }],
    points,
  );
  const line = theme.colors[0];
  const singlePoint = points.length === 1;
  timelineChart = new Chart(document.getElementById('timelineChart'), {
    type: 'line',
    data: {
      labels: points.map((x) => x.day),
      datasets: [{
        label: 'Attacks',
        data: points.map((x) => x.count),
        borderColor: line,
        backgroundColor: tokenAlpha(line, 0.09),
        fill: true,
        tension: 0.35,
        borderWidth: 2,
        pointRadius: singlePoint ? 4 : 0,
        pointHoverRadius: 4,
        pointHoverBorderWidth: 2,
        pointBackgroundColor: line,
        pointBorderColor: theme.card,
        pointBorderWidth: 2,
        pointHoverBackgroundColor: line,
        pointHoverBorderColor: theme.card,
        spanGaps: true,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 420, easing: 'easeOutQuart' },
      interaction: { mode: 'index', intersect: false },
      layout: { padding: { top: 10, right: 12, bottom: 2, left: 4 } },
      plugins: {
        legend: { display: false },
        tooltip: {
          ...tooltipConfig(theme),
          displayColors: false,
          callbacks: {
            label: (ctx) => `${fmt.format(ctx.parsed.y)} attack${ctx.parsed.y === 1 ? '' : 's'}`,
          },
        },
      },
      scales: {
        x: {
          grid: { display: false },
          border: { display: false },
          ticks: {
            color: theme.axis,
            font: { size: 10 },
            maxTicksLimit: 6,
            maxRotation: 0,
            autoSkipPadding: 18,
            padding: 6,
          },
        },
        y: {
          beginAtZero: true,
          grid: { color: theme.grid, drawTicks: false },
          border: { display: false },
          ticks: {
            color: theme.axis,
            font: { size: 10 },
            precision: 0,
            maxTicksLimit: 5,
            padding: 8,
            callback: (value) => (Number(value) >= 1000 ? `${Math.round(Number(value) / 1000)}k` : value),
          },
        },
      },
    },
  });
}

function renderCountries(rows, theme) {
  setChartEmpty('countries-chart-empty', !rows.length);
  const labels = rows.map((c) => c.country || 'Unknown');
  renderChartTable(
    'countries-chart-table', 'Top countries by attack count',
    [{ label: 'Country', value: (c) => c.country || 'Unknown' }, { label: 'Attacks', value: (c) => fmtCount(c.count) }],
    rows,
  );
  countriesChart = new Chart(document.getElementById('countriesChart'), {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label: 'Attacks',
        data: rows.map((c) => c.count),
        backgroundColor: tokenAlpha(theme.colors[0], 0.85),
        hoverBackgroundColor: theme.colors[0],
        borderRadius: 4,
        borderSkipped: false,
        barThickness: rows.length <= 3 ? 18 : 14,
        maxBarThickness: 22,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 420, easing: 'easeOutQuart' },
      layout: { padding: { top: 6, right: 14, bottom: 2, left: 2 } },
      plugins: {
        legend: { display: false },
        tooltip: {
          ...tooltipConfig(theme),
          displayColors: false,
          callbacks: {
            label: (ctx) => ` ${fmt.format(ctx.parsed.x)} attack${ctx.parsed.x === 1 ? '' : 's'}`,
          },
        },
      },
      scales: {
        x: {
          beginAtZero: true,
          grid: { color: theme.grid, drawTicks: false },
          border: { display: false },
          ticks: {
            color: theme.axis,
            font: { size: 10 },
            precision: 0,
            maxTicksLimit: 5,
            padding: 6,
          },
        },
        y: {
          grid: { display: false },
          border: { display: false },
          ticks: {
            color: theme.foreground,
            font: { size: 10, weight: '500' },
            padding: 8,
            autoSkip: false,
            callback: (value) => {
              const raw = String(labels[Number(value)] ?? value);
              return raw.length > 22 ? `${raw.slice(0, 21)}…` : raw;
            },
          },
        },
      },
    },
  });
}

function renderSensors(rows, theme) {
  setChartEmpty('sensors-chart-empty', !rows.length);
  renderChartTable(
    'sensors-chart-table', 'Sensor distribution',
    [{ label: 'Sensor', value: (s) => String(s.sensor || '—').toUpperCase() }, { label: 'Events', value: (s) => fmtCount(s.count) }],
    rows,
  );
  sensorsChart = new Chart(document.getElementById('sensorsChart'), {
    type: 'doughnut',
    data: {
      labels: rows.map((s) => String(s.sensor || '').toUpperCase()),
      datasets: [{
        data: rows.map((s) => s.count),
        backgroundColor: theme.colors,
        hoverBackgroundColor: theme.colors,
        borderColor: theme.card,
        borderWidth: 2,
        borderRadius: 3,
        spacing: 2,
        hoverOffset: 3,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '68%',
      animation: { duration: 420, easing: 'easeOutQuart' },
      layout: { padding: { top: 8, right: 12, bottom: 4, left: 12 } },
      plugins: {
        legend: {
          position: 'bottom',
          labels: {
            color: theme.muted,
            usePointStyle: true,
            pointStyle: 'rectRounded',
            boxWidth: 7,
            boxHeight: 7,
            padding: 14,
            font: { size: 10, weight: '500' },
          },
        },
        tooltip: {
          ...tooltipConfig(theme),
          callbacks: {
            label: (ctx) => {
              const total = ctx.dataset.data.reduce((a, b) => a + b, 0) || 1;
              const pct = Math.round((ctx.parsed / total) * 100);
              return ` ${ctx.label}: ${fmt.format(ctx.parsed)} (${pct}%)`;
            },
          },
        },
      },
    },
  });
}

function setDashboardError(message) {
  const box = document.getElementById('dashboard-error');
  const text = document.getElementById('dashboard-error-text');
  if (!box || !text) return;
  if (!message) { box.classList.add('hidden'); text.textContent = ''; return; }
  text.textContent = message;
  box.classList.remove('hidden');
}

function setStat(id, value) {
  const el = document.getElementById(id);
  if (!el) return;
  if (value === null || value === undefined) {
    el.textContent = '—';
    return;
  }
  el.textContent = fmtCount(value);
}

function resetStats() {
  ['stat-total', 'stat-today', 'stat-ips'].forEach((id) => setStat(id, null));
  markers.clearLayers();
  const mapEmpty = document.getElementById('map-empty');
  if (mapEmpty) mapEmpty.hidden = false;
  destroyCharts();
  ['timeline-chart-table', 'countries-chart-table', 'sensors-chart-table'].forEach((id) => {
    const host = document.getElementById(id);
    if (host) host.innerHTML = '<p class="muted" style="margin:.4rem 0 .2rem;">Chart data unavailable: statistics could not be loaded.</p>';
  });
}

async function loadStats() {
  try {
    const res = await apiFetch('api/v1/events/stats');
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`stats failed (${res.status})`);
    const d = await res.json();
    setDashboardError('');
    const theme = chartTheme();

    setStat('stat-total', d.total_attacks);
    setStat('stat-today', d.attacks_today);
    setStat('stat-ips', d.unique_ips);

    markers.clearLayers();
    const geoPoints = d.geo_points || [];
    const mapEmpty = document.getElementById('map-empty');
    if (mapEmpty) mapEmpty.hidden = geoPoints.length > 0;
    geoPoints.forEach((p) => {
      L.circleMarker([p.lat, p.lng], {
        radius: 5,
        color: theme.card,
        weight: 1,
        fillColor: theme.colors[0],
        fillOpacity: 0.82,
      }).bindPopup(`<b>${escapeHtml(p.ip)}</b><br/>${escapeHtml(p.country || '')}`).addTo(markers);
    });

    destroyCharts();
    renderTimeline(d.attacks_over_time || [], theme);
    renderCountries(d.top_countries || [], theme);
    renderSensors(d.top_sensors || [], theme);
  } catch (e) {
    console.error('Stats load error:', e);
    resetStats();
    setDashboardError(`Could not load dashboard statistics: ${e.message}`);
  }
}

async function loadSandboxes() {
  const value = document.getElementById('stat-sandboxes');
  const hint = document.getElementById('stat-sandboxes-hint');
  const setState = (text, label) => {
    if (value) value.textContent = text;
    if (hint) hint.textContent = label;
  };
  try {
    // Use the activation status first: in standalone installs the sandbox
    // broker is intentionally absent, and calling /containers/active would
    // only produce a failed network request on every dashboard load.
    const activationRes = await apiFetch('api/v1/activation');
    if (activationRes.status === 401) return;
    if (activationRes.ok) {
      const activation = await activationRes.json();
      if (activation.available === false) {
        setState('—', 'activation unavailable');
        return;
      }
      if (activation.mode !== 'lab') {
        setState('—', 'sandbox broker off');
        return;
      }
    }
    const res = await apiFetch('api/v1/containers/active');
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (res.status === 503) {
      setState('—', 'sandbox broker unavailable');
      return;
    }
    if (!res.ok) throw new Error(`containers failed (${res.status})`);
    const data = await res.json();
    if (!Array.isArray(data)) throw new Error('unexpected containers payload');
    setState(fmt.format(data.length), 'running containers');
  } catch {
    setState('—', 'sandbox status unavailable');
  }
}

function renderAttackerActions(data) {
  const items = Array.isArray(data.items) ? data.items : [];
  const actionRows = Object.entries((data.counts || {}).by_sensor || {})
    .map(([sensor, count]) => ({ sensor: String(sensor).toUpperCase(), count: Number(count) || 0 }))
    .filter((row) => row.count > 0);
  setChartEmpty('actions-chart-empty', !actionRows.length);
  const theme = chartTheme();
  const counts = data.counts || {};
  const bySensor = counts.by_sensor || {};
  const rows = Object.entries(bySensor)
    .map(([sensor, count]) => ({ sensor: String(sensor).toUpperCase(), count: Number(count) || 0 }))
    .sort((a, b) => b.count - a.count);
  renderChartTable(
    'actions-chart-table', 'Attacker actions by sensor',
    [{ label: 'Sensor', value: (r) => r.sensor }, { label: 'Actions', value: (r) => fmt.format(r.count) }],
    rows,
  );
  if (actionsChart) { actionsChart.destroy(); actionsChart = null; }
  const canvas = document.getElementById('actionsChart');
  if (canvas) {
    actionsChart = new Chart(canvas, {
      type: 'bar',
      data: {
        labels: rows.map((r) => r.sensor),
        datasets: [{
          label: 'Actions',
          data: rows.map((r) => r.count),
          backgroundColor: tokenAlpha(theme.colors[1], 0.85),
          hoverBackgroundColor: theme.colors[1],
          borderRadius: 4,
          barThickness: rows.length <= 3 ? 18 : 14,
          maxBarThickness: 22,
        }],
      },
      options: {
        indexAxis: 'y',
        responsive: true,
        maintainAspectRatio: false,
        plugin: {},
        plugins: {
          legend: { display: false },
          tooltip: {
            ...tooltipConfig(theme),
            displayColors: false,
            callbacks: { label: (ctx) => ` ${fmt.format(ctx.parsed.x)} action${ctx.parsed.x === 1 ? '' : 's'}` },
          },
        },
        scales: {
          x: { beginAtZero: true, grid: { color: theme.grid, drawTicks: false }, border: { display: false }, ticks: { color: theme.axis, font: { size: 10 }, precision: 0, maxTicksLimit: 5 } },
          y: { grid: { display: false }, border: { display: false }, ticks: { color: theme.foreground, font: { size: 10, weight: '500' }, padding: 8 } },
        },
      },
    });
  }
  const host = document.getElementById('actions-list');
  if (!host) return;
  if (!items.length) {
    host.innerHTML = '<p class="muted" style="margin:0;">No attacker actions captured yet. Commands and credential attempts appear here as sensors ingest events.</p>';
    return;
  }
  const kindTone = (kind) => kind === 'credential' ? 'badge-medium' : 'badge-info';
  const rowsHtml = items.slice(0, 12).map((item) => `
    <tr>
      <td class="mono muted whitespace-nowrap">${escapeHtml(String(item.timestamp || '').replace('T', ' ').slice(0, 19))}</td>
      <td class="mono">${escapeHtml(item.attacker_ip || '—')}</td>
      <td><span class="badge badge-muted">${escapeHtml(String(item.sensor_type || '—').toUpperCase())}</span></td>
      <td><span class="badge ${kindTone(item.kind)}">${escapeHtml(item.kind || 'action')}</span></td>
      <td class="mono text-xs">${escapeHtml(item.summary || '')}${item.redacted ? ' <span class="badge badge-medium">redacted</span>' : ''}</td>
    </tr>`).join('');
  host.innerHTML = `<div class="table-wrap" style="padding:0 .2rem .2rem;"><table class="k-table"><thead><tr><th>Time (UTC)</th><th>Attacker</th><th>Sensor</th><th>Kind</th><th>Action</th></tr></thead><tbody>${rowsHtml}</tbody></table></div>`;
}

async function loadAttackerActions() {
  const host = document.getElementById('actions-list');
  try {
    const res = await apiFetch('api/v1/events/actions?limit=30');
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    renderAttackerActions(await res.json());
  } catch (error) {
    if (host) host.innerHTML = `<div class="notice error" role="alert">Could not load attacker actions: ${escapeHtml(error.message)}</div>`;
  }
}

async function loadConsumption() {
  const host = document.getElementById('consumption-panel');
  if (!host) return;
  host.textContent = 'Loading consumption…';
  try {
    const [vmRes, telemetryRes] = await Promise.all([
      apiFetch('api/v1/ops/deception/vm'),
      apiFetch('api/v1/ops/sensors/telemetry'),
    ]);
    if (vmRes.status === 401 || telemetryRes.status === 401) { window.location.href = 'login'; return; }
    const vm = vmRes.ok ? await vmRes.json() : null;
    const telemetry = telemetryRes.ok ? await telemetryRes.json() : null;
    const nodes = Array.isArray(telemetry?.nodes) ? telemetry.nodes : [];
    let listening = 0; let down = 0; let disabled = 0;
    let connections = 0; let ingested = 0; let dropped = 0;
    nodes.forEach((node) => {
      (node.sensors || []).forEach((sensor) => {
        if (sensor.status === 'listening') listening += 1;
        else if (sensor.status === 'disabled') disabled += 1;
        else down += 1;
        connections += Number(sensor.connections || 0);
        ingested += Number(sensor.events_ingested || 0);
        dropped += Number(sensor.events_dropped || 0);
      });
    });
    const vmOk = Boolean(vm?.active);
    const forwards = (vm?.instance?.forwards || []).map((f) => `127.0.0.1:${f.port}→guest:${f.guest_port}`).join(', ');
    const vmState = vm
      ? (vmOk ? `active · ${escapeHtml(vm.instance?.vm_id || '')}` : `${escapeHtml(vm.status || 'not available')} · inactive`)
      : 'not reachable';
    const vmDetail = vmOk
      ? `${escapeHtml(String(vm.instance?.memory_mb ?? '—'))} MiB RAM · ${escapeHtml(String(vm.instance?.cpus ?? '—'))} vCPU · TTL ${escapeHtml(String(vm.instance?.ttl_seconds ?? '—'))}s · serial ${escapeHtml(String(vm.instance?.serial_log_bytes ?? 0))} bytes<br>Forwards: <span class="mono">${escapeHtml(forwards || '—')}</span>`
      : (vm?.reasons?.length ? escapeHtml(vm.reasons[0]) : 'Disabled by default; no VM is created or started.');
    const sensorState = telemetry ? `${nodes.length} node(s) · ${listening} listening · ${down} down/stale · ${disabled} disabled` : 'not reachable';
    host.innerHTML = `
      <div class="stats-grid" style="grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.75rem;margin-bottom:.8rem;">
        <div class="stat-card"><div class="stat-label">Disposable VM</div><div class="stat-value" style="font-size:1.05rem;">${vmOk ? 'ACTIVE' : 'IDLE'}</div><div class="stat-hint">${vmState}</div></div>
        <div class="stat-card"><div class="stat-label">Container sensors</div><div class="stat-value" style="font-size:1.05rem;">${listening}</div><div class="stat-hint">${sensorState}</div></div>
        <div class="stat-card"><div class="stat-label">Sensor traffic</div><div class="stat-value" style="font-size:1.05rem;">${ingested}</div><div class="stat-hint">${connections} connections · ${dropped} dropped</div></div>
      </div>
      <p style="margin:.2rem 0;"><strong>VM (KVM):</strong> ${vmDetail}</p>
      <p style="margin:.2rem 0;">A container sensor is not a VM: the 9 container decoys emulate protocol dialogue, while the optional KVM guest runs a real Debian XFCE/xrdp desktop. No share, guest agent or host-to-guest command channel is configured.</p>`;
  } catch (error) {
    host.innerHTML = `<div class="notice error" role="alert">Could not load consumption: ${escapeHtml(error.message)}</div>`;
  }
}

function checklistBadge(status) {
  if (status === 'implemented') return '<span class="badge badge-low">implemented</span>';
  if (status === 'partial') return '<span class="badge badge-medium">partial</span>';
  return '<span class="badge badge-muted">unavailable on this host</span>';
}

function interactionBadge(interaction) {
  if (interaction === 'banner_only') return '<span class="badge badge-high">banner only</span>';
  if (interaction === 'fake_shell') return '<span class="badge badge-medium">emulated shell</span>';
  return '<span class="badge badge-info">emulated dialogue</span>';
}

async function loadOperatorView() {
  const host = document.getElementById('operator-view-body');
  if (!host) return;
  host.textContent = 'Loading operator view…';
  try {
    const res = await apiFetch('api/v1/ops/deception/operator-view');
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const checks = (data.checks || []).map((item) => `
      <li style="margin:.25rem 0;"><span class="badge badge-muted">${escapeHtml(item.status || '')}</span> <strong>${escapeHtml(item.label || '')}</strong> <span class="muted">${escapeHtml(item.detail || '')}</span></li>`).join('');
    const estate = data.estate || {};
    const hosts = Object.entries(estate.hosts || {}).map(([name, hostname]) =>
      `<tr><td>${escapeHtml(name)}</td><td class="mono">${escapeHtml(hostname || '')}</td></tr>`).join('');
    const sensors = (data.sensors || []).map((sensor) => `
      <tr><td class="mono">${escapeHtml(String(sensor.sensor || '').toUpperCase())}</td><td class="mono">${escapeHtml(sensor.hostname || '')}</td><td>${escapeHtml(sensor.role || '')}</td></tr>`).join('');
    host.innerHTML = `
      <p style="margin:0 0 .5rem;">${escapeHtml(data.note || '')}</p>
      <p style="margin:.3rem 0;"><strong>Estate:</strong> ${escapeHtml(estate.org || '')} · domain <span class="mono">${escapeHtml(estate.domain || '')}</span> · netbios <span class="mono">${escapeHtml(estate.netbios_domain || '')}</span> · id <span class="mono">${escapeHtml(estate.estate_id || '')}</span></p>
      <p style="margin:.3rem 0;"><strong>Redaction:</strong> decoy secrets included: ${data.redaction?.secrets_included ? 'YES' : 'no'} — ${escapeHtml((data.redaction?.excluded_fields || []).join(', '))}</p>
      <h3 style="margin:.7rem 0 .3rem;font-size:.8rem;">Checks</h3>
      <ul style="list-style:none;padding:0;margin:0 0 .7rem;">${checks}</ul>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:.7rem;">
        <div><h3 style="margin:.2rem 0 .3rem;font-size:.8rem;">Estate hosts</h3><div class="table-wrap"><table class="k-table"><thead><tr><th>Service</th><th>Hostname</th></tr></thead><tbody>${hosts}</tbody></table></div></div>
        <div><h3 style="margin:.2rem 0 .3rem;font-size:.8rem;">Sensor previews</h3><div class="table-wrap"><table class="k-table"><thead><tr><th>Sensor</th><th>Hostname</th><th>Role</th></tr></thead><tbody>${sensors}</tbody></table></div></div>
      </div>`;
  } catch (error) {
    host.innerHTML = `<div class="notice error" role="alert">Could not load operator view: ${escapeHtml(error.message)}</div>`;
  }
}

async function loadCamouflage() {
  const host = document.getElementById('camouflage-body');
  if (!host) return;
  host.textContent = 'Loading camouflage overview…';
  try {
    const res = await apiFetch('api/v1/ops/deception/camouflage');
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const checklist = (data.checklist || []).map((item) => `<li style="margin:.25rem 0;">${checklistBadge(item.status)} ${escapeHtml(item.label)}</li>`).join('');
    const sensors = (data.sensors || []).map((sensor) => `
      <div class="rounded-lg border border-[hsl(var(--border))]" style="border:1px solid var(--k-border);border-radius:.6rem;padding:.7rem;">
        <div style="display:flex;justify-content:space-between;gap:.5rem;align-items:center;"><strong class="mono">${escapeHtml(String(sensor.sensor || '').toUpperCase())}</strong>${interactionBadge(sensor.interaction)}</div>
        <p style="margin:.35rem 0;color:var(--k-foreground);">${escapeHtml(sensor.response_model || '')}</p>
        <p style="margin:.25rem 0;"><strong>Strengths:</strong> ${(sensor.strengths || []).map((x) => escapeHtml(x)).join('; ')}</p>
        <p style="margin:.25rem 0;"><strong>Recognition cues:</strong> ${(sensor.recognition_cues || []).map((x) => escapeHtml(x)).join('; ')}</p>
      </div>`).join('');
    const vm = data.high_interaction_vm || {};
    host.innerHTML = `
      <p style="margin:0 0 .6rem;">${escapeHtml(data.note || '')}</p>
      <ul style="list-style:none;padding:0;margin:0 0 .8rem;">${checklist}</ul>
      <p style="margin:.4rem 0 .7rem;"><strong>High-interaction VM:</strong> ${escapeHtml(vm.status || 'not available')} · active: ${vm.active ? 'yes' : 'no'} · guest: ${escapeHtml(vm.guest || '')}<br>${escapeHtml(vm.caveat || '')}</p>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:.7rem;">${sensors}</div>`;
  } catch (error) {
    host.innerHTML = `<div class="notice error" role="alert">Could not load camouflage overview: ${escapeHtml(error.message)}</div>`;
  }
}

async function loadAttackerView() {
  const host = document.getElementById('attacker-view-body');
  if (!host) return;
  host.textContent = 'Loading attacker view…';
  try {
    const res = await apiFetch('api/v1/events/attacker-view?limit=30');
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const recon = (data.what_attacker_sees?.recon_sequence || [])
      .map((step) => `<li style="margin:.2rem 0;">${escapeHtml(step)}</li>`).join('');
    const tactics = Object.entries(data.counts?.by_tactic || {})
      .map(([name, count]) => `<span class="badge badge-info" style="margin-right:.3rem;">${escapeHtml(name)}: ${escapeHtml(String(count))}</span>`)
      .join('');
    const sensors = (data.sensors || []).map((sensor) => `
      <div class="rounded-lg border border-[hsl(var(--border))]" style="border:1px solid var(--k-border);border-radius:.6rem;padding:.7rem;">
        <div style="display:flex;justify-content:space-between;gap:.5rem;align-items:center;">
          <strong class="mono">${escapeHtml(String(sensor.sensor || '').toUpperCase())}</strong>
          <span class="mono text-xs">${escapeHtml(sensor.hostname || '')}</span>
        </div>
        <p style="margin:.3rem 0;"><strong>Ruolo:</strong> ${escapeHtml(sensor.role || '')} · <span class="mono">${escapeHtml(sensor.exposure || '')}</span></p>
        <p style="margin:.25rem 0;"><strong>Perche' lo attacca:</strong> ${escapeHtml(sensor.why_attacker_targets || '')}</p>
        <p style="margin:.25rem 0;"><strong>Cosa vede:</strong> ${(sensor.what_attacker_sees || []).map((x) => escapeHtml(x)).join('; ')}</p>
        <p style="margin:.25rem 0;"><strong>Limiti del decoy:</strong> ${(sensor.signals_left || []).map((x) => escapeHtml(x)).join('; ')}</p>
      </div>`).join('');
    const rows = (data.actions || []).map((item) => `
      <tr>
        <td class="mono muted whitespace-nowrap">${escapeHtml(String(item.timestamp || '').replace('T', ' ').slice(0, 19))}</td>
        <td class="mono">${escapeHtml(item.attacker_ip || '—')}</td>
        <td><span class="badge badge-muted">${escapeHtml(String(item.sensor_type || '').toUpperCase())}</span></td>
        <td><span class="badge badge-info">${escapeHtml(item.interpretation?.label || '')}</span></td>
        <td class="mono text-xs">${escapeHtml(item.summary || '')}</td>
        <td class="text-xs">${escapeHtml(item.interpretation?.mitre?.id || '')} ${escapeHtml(item.interpretation?.mitre?.name || '')}<br><span class="muted">${escapeHtml(item.interpretation?.explanation || '')}</span></td>
      </tr>`).join('');
    host.innerHTML = `
      <p style="margin:0 0 .6rem;">${escapeHtml(data.note || '')}</p>
      <h3 style="margin:.2rem 0 .3rem;font-size:.8rem;">Cosa vede un attaccante durante il recon</h3>
      <ol style="margin:.2rem 0 .7rem 1.1rem;padding:0;">${recon}</ol>
      <p style="margin:.3rem 0 .7rem;">${tactics || '<span class="muted">Nessuna azione classificata ancora.</span>'}</p>
      ${rows ? `<div class="table-wrap" style="padding:0 .2rem .8rem;"><table class="k-table"><thead><tr><th>Time (UTC)</th><th>Attacker</th><th>Sensor</th><th>Interpretazione</th><th>Azione</th><th>MITRE / spiegazione</th></tr></thead><tbody>${rows}</tbody></table></div>` : '<p class="muted">Nessuna azione registrata ancora.</p>'}
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:.7rem;">${sensors}</div>`;
  } catch (error) {
    host.innerHTML = `<div class="notice error" role="alert">Could not load attacker view: ${escapeHtml(error.message)}</div>`;
  }
}

function provenanceList(items) {
  return (items || []).map((item) => `<li>${escapeHtml(item)}</li>`).join('');
}

function provenanceDetails(label, items, open = false) {
  const list = provenanceList(items);
  if (!list) return '';
  return `<details${open ? ' open' : ''}><summary>${escapeHtml(label)}</summary><ul>${list}</ul></details>`;
}

async function loadVmTelemetry() {
  const host = document.getElementById('vm-telemetry-body');
  if (!host) return;
  host.innerHTML = '<p class="muted text-xs" role="status">Loading high-interaction VM telemetry…</p>';
  try {
    const res = await apiFetch('api/v1/ops/deception/vm/telemetry?max_bytes=2048');
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (res.status === 403) {
      host.innerHTML = '<div class="notice" role="status">High-interaction VM console telemetry requires the analyst role (data:read). Runtime status remains visible in the Consumption panel.</div>';
      return;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const serial = data.serial || {};
    const instance = data.instance || {};
    const prov = data.provenance || {};
    const reasons = Array.isArray(data.reasons) ? data.reasons.filter(Boolean) : [];
    const stateBadge = data.active
      ? '<span class="badge badge-ok">ACTIVE</span>'
      : (data.available ? '<span class="badge badge-muted">INACTIVE</span>' : '<span class="badge badge-medium">UNAVAILABLE ON THIS HOST</span>');
    const forwards = (instance.forwards || []).map((f) => `127.0.0.1:${escapeHtml(f.port ?? '—')} → guest ${escapeHtml(f.guest_port ?? '—')}`).join('; ');
    const instanceValue = data.active
      ? `<span class="mono">${escapeHtml(instance.vm_id || '—')}</span> · ${escapeHtml(instance.memory_mb ?? '—')} MiB · ${escapeHtml(instance.cpus ?? '—')} vCPU · TTL ${escapeHtml(instance.ttl_seconds ?? '—')}s · forwards <span class="mono">${forwards || '—'}</span>`
      : escapeHtml(reasons[0] || serial.reason || 'no active VM');
    const serialBlock = serial.available
      ? `<p class="text-xs muted"><strong>Serial excerpt (redacted):</strong> ${escapeHtml(serial.returned_bytes ?? 0)} / ${escapeHtml(serial.bytes ?? 0)} bytes · redaction applied: ${serial.redacted ? 'yes' : 'no'}</p>
         <pre class="k-telemetry-pre">${escapeHtml(serial.tail || '(empty serial tail)')}</pre>`
      : `<p class="text-xs muted"><strong>Serial excerpt:</strong> not available — ${escapeHtml(serial.reason || reasons[0] || 'no active VM')}</p>`;
    const provenanceHtml = [
      provenanceDetails('Observed', prov.observed, true),
      provenanceDetails('Inferred', prov.inferred),
      provenanceDetails('Not observed', prov.not_observed),
    ].join('');
    host.innerHTML = `
      <div class="k-telemetry-head">${stateBadge}<span class="muted text-xs">profile ${escapeHtml(data.profile || '—')} · status ${escapeHtml(data.status || '—')} · runtime implemented: ${data.runtime_implemented ? 'yes' : 'no'}</span></div>
      <dl class="k-telemetry-meta">
        <div><dt>Instance</dt><dd>${instanceValue}</dd></div>
        <div><dt>Correlation</dt><dd><strong>Correlation:</strong> ${data.correlation?.with_attack_sessions ? 'linked' : 'not linked'} — ${escapeHtml(data.correlation?.note || '')}</dd></div>
        <div><dt>Redaction</dt><dd>${escapeHtml(serial.redaction || prov.redaction || '—')}</dd></div>
      </dl>
      ${serialBlock}
      ${data.telemetry ? `<p class="k-detail-note">${escapeHtml(data.telemetry)}</p>` : ''}
      <div class="k-provenance">
        <p class="text-xs font-semibold">Provenance (observed / inferred / not observed)</p>
        ${provenanceHtml || '<p class="muted text-xs">No provenance details reported.</p>'}
      </div>`;
  } catch (error) {
    host.innerHTML = `<div class="notice error" role="alert">Could not load high-interaction VM telemetry: ${escapeHtml(error.message)} <button type="button" id="vm-telemetry-retry" class="btn-secondary btn-sm">Retry</button></div>`;
    const retry = document.getElementById('vm-telemetry-retry');
    if (retry) retry.addEventListener('click', loadVmTelemetry);
  }
}

let themeTimer = null;
window.addEventListener('kraken:theme', () => {
  clearTimeout(themeTimer);
  themeTimer = setTimeout(() => {
    loadStats();
    loadAttackerActions();
    loadOperatorView();
    loadAttackerView();
    loadVmTelemetry();
    map.invalidateSize();
  }, 60);
});

const dashboardRetry = document.getElementById('dashboard-retry');
if (dashboardRetry) dashboardRetry.addEventListener('click', () => { loadStats(); loadSandboxes(); });
const vmTelemetryReload = document.getElementById('vm-telemetry-reload');
if (vmTelemetryReload) vmTelemetryReload.addEventListener('click', loadVmTelemetry);
const operatorViewReload = document.getElementById('operator-view-reload');
if (operatorViewReload) operatorViewReload.addEventListener('click', loadOperatorView);
loadStats();
loadSandboxes();
loadAttackerActions();
loadConsumption();
loadOperatorView();
loadCamouflage();
loadAttackerView();
loadVmTelemetry();
setInterval(loadSandboxes, 15000);
setInterval(loadStats, 60000);
setInterval(loadAttackerActions, 30000);
setInterval(loadConsumption, 30000);
setInterval(loadCamouflage, 60000);
setInterval(loadAttackerView, 60000);
setInterval(loadVmTelemetry, 30000);
