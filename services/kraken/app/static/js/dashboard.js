requireAuth();
const TOKEN = localStorage.getItem('kraken_token');
function tokenColor(name) {
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return value || 'currentColor';
}
function tokenAlpha(color, alpha) {
  const match = color.match(/^hsla?\(([^)]+)\)$/);
  if (!match) return color;
  const parts = match[1].split('/')[0].trim().split(/\s+/);
  if (parts.length !== 3) return color;
  return `hsla(${parts.join(', ')}, ${alpha})`;
}
const PALETTE = ['--k-chart-1', '--k-chart-2', '--k-chart-3', '--k-chart-4', '--k-chart-5', '--k-chart-6'].map(tokenColor);

const map = L.map('map', { zoomControl: true, attributionControl: false }).setView([20, 0], 2);
// No external tile layer: markers remain usable in an air-gapped network.

let timelineChart, countriesChart, sensorsChart;

async function loadStats() {
  try {
    const res = await fetch('api/v1/events/stats', { headers: { Authorization: `Bearer ${TOKEN}` } });
    if (res.status === 401) { window.location.href = 'login'; return; }
    const d = await res.json();

    document.getElementById('stat-total').textContent = d.total_attacks.toLocaleString();
    document.getElementById('stat-today').textContent = d.attacks_today.toLocaleString();
    document.getElementById('stat-ips').textContent = d.unique_ips.toLocaleString();

    d.geo_points.forEach(p => {
      L.circleMarker([p.lat, p.lng], {
        radius: 5, color: tokenColor('--k-chart-1'), fillColor: tokenColor('--k-chart-2'), fillOpacity: 0.8, weight: 1,
      }).bindPopup(`<b>${escapeHtml(p.ip)}</b><br/>${escapeHtml(p.country || '')}`).addTo(map);
    });

    if (timelineChart) timelineChart.destroy();
    timelineChart = new Chart(document.getElementById('timelineChart'), {
      type: 'line',
      data: {
        labels: d.attacks_over_time.map(x => x.day),
        datasets: [{
          label: 'Attacks',
          data: d.attacks_over_time.map(x => x.count),
          borderColor: tokenColor('--k-chart-1'),
          backgroundColor: tokenAlpha(tokenColor('--k-chart-1'), 0.1),
          fill: true,
          tension: 0.4,
          pointRadius: 2,
        }],
      },
      options: {
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { maxTicksLimit: 6, color: tokenColor('--k-chart-axis') } },
          y: { ticks: { color: tokenColor('--k-chart-axis') } },
        },
      },
    });

    if (countriesChart) countriesChart.destroy();
    countriesChart = new Chart(document.getElementById('countriesChart'), {
      type: 'bar',
      data: {
        labels: d.top_countries.map(c => c.country),
        datasets: [{ data: d.top_countries.map(c => c.count), backgroundColor: tokenColor('--k-chart-1'), borderRadius: 4 }],
      },
      options: {
        indexAxis: 'y',
        plugins: { legend: { display: false } },
        scales: { x: { ticks: { color: tokenColor('--k-chart-axis') } }, y: { ticks: { color: tokenColor('--k-chart-axis') } } },
      },
    });

    if (sensorsChart) sensorsChart.destroy();
    sensorsChart = new Chart(document.getElementById('sensorsChart'), {
      type: 'doughnut',
      data: {
        labels: d.top_sensors.map(s => s.sensor.toUpperCase()),
        datasets: [{ data: d.top_sensors.map(s => s.count), backgroundColor: PALETTE }],
      },
      options: { plugins: { legend: { position: 'right', labels: { color: tokenColor('--k-chart-axis') } } } },
    });
  } catch (e) {
    console.error('Stats load error:', e);
  }
}

async function loadSandboxes() {
  try {
    const res = await fetch('api/v1/containers/active', { headers: { Authorization: `Bearer ${TOKEN}` } });
    const data = await res.json();
    document.getElementById('stat-sandboxes').textContent = Array.isArray(data) ? data.length : 0;
  } catch {
    document.getElementById('stat-sandboxes').textContent = '0';
  }
}

loadStats();
loadSandboxes();
setInterval(loadSandboxes, 15000);
setInterval(loadStats, 60000);
