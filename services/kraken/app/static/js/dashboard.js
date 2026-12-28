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

const map = L.map('map', { zoomControl: true, attributionControl: false }).setView([24, 8], 2);
// No external tile layer: markers remain usable in an air-gapped network.
const markers = L.layerGroup().addTo(map);

let timelineChart;
let countriesChart;
let sensorsChart;

function destroyCharts() {
  if (timelineChart) { timelineChart.destroy(); timelineChart = null; }
  if (countriesChart) { countriesChart.destroy(); countriesChart = null; }
  if (sensorsChart) { sensorsChart.destroy(); sensorsChart = null; }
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
  renderChartTable(
    'timeline-chart-table', 'Attacks over time',
    [{ label: 'Day', value: (x) => x.day }, { label: 'Attacks', value: (x) => fmt.format(x.count || 0) }],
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
  renderChartTable(
    'countries-chart-table', 'Top countries by attack count',
    [{ label: 'Country', value: (c) => c.country || 'Unknown' }, { label: 'Attacks', value: (c) => fmt.format(c.count || 0) }],
    rows,
  );
  countriesChart = new Chart(document.getElementById('countriesChart'), {
    type: 'bar',
    data: {
      labels: rows.map((c) => c.country || 'Unknown'),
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
          ticks: { color: theme.foreground, font: { size: 10, weight: '500' }, padding: 8 },
        },
      },
    },
  });
}

function renderSensors(rows, theme) {
  renderChartTable(
    'sensors-chart-table', 'Sensor distribution',
    [{ label: 'Sensor', value: (s) => String(s.sensor || '').toUpperCase() }, { label: 'Events', value: (s) => fmt.format(s.count || 0) }],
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

async function loadStats() {
  try {
    const res = await apiFetch('api/v1/events/stats');
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`stats failed (${res.status})`);
    const d = await res.json();
    setDashboardError('');
    const theme = chartTheme();

    document.getElementById('stat-total').textContent = fmt.format(d.total_attacks || 0);
    document.getElementById('stat-today').textContent = fmt.format(d.attacks_today || 0);
    document.getElementById('stat-ips').textContent = fmt.format(d.unique_ips || 0);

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
    setDashboardError(`Could not load dashboard statistics: ${e.message}`);
  }
}

async function loadSandboxes() {
  try {
    const res = await apiFetch('api/v1/containers/active');
    if (!res.ok) throw new Error(`containers failed (${res.status})`);
    const data = await res.json();
    document.getElementById('stat-sandboxes').textContent = fmt.format(Array.isArray(data) ? data.length : 0);
  } catch {
    document.getElementById('stat-sandboxes').textContent = '0';
  }
}

let themeTimer = null;
window.addEventListener('kraken:theme', () => {
  clearTimeout(themeTimer);
  themeTimer = setTimeout(() => {
    loadStats();
    map.invalidateSize();
  }, 60);
});

const dashboardRetry = document.getElementById('dashboard-retry');
if (dashboardRetry) dashboardRetry.addEventListener('click', loadStats);
loadStats();
loadSandboxes();
setInterval(loadSandboxes, 15000);
setInterval(loadStats, 60000);
