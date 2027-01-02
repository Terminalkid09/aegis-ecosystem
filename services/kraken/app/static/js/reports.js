requireAuth();

function showReportMessage(message, tone = 'error') {
  const el = document.getElementById('report-message');
  if (!el) return;
  el.textContent = message || '';
  el.className = message ? `notice ${tone}` : 'notice error hidden';
  if (message) el.classList.remove('hidden');
}

function fmtTimestamp(value) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short' });
}

function fmtCount(value) {
  return value == null || value === '' || !Number.isFinite(Number(value)) ? '—' : Number(value).toLocaleString();
}

function fmtExpiry(value) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toISOString().slice(0, 10);
}

async function loadReports() {
  const list = document.getElementById('report-list');
  list.setAttribute('aria-busy', 'true');
  list.innerHTML = '<div class="empty-state">Loading reports…</div>';
  try {
    const res = await apiFetch('api/v1/reports/');
    if (res.status === 401) { window.location.href = 'login'; return; }
    if (!res.ok) throw new Error(`request failed (${res.status})`);
    const reports = await res.json();
    if (!Array.isArray(reports)) throw new Error('unexpected reports payload');
    renderReports(reports);
  } catch (e) {
    list.innerHTML = `<div class="notice error" role="alert">Failed to load reports: ${escapeHtml(e.message)} <button type="button" class="btn-secondary btn-sm" id="reports-retry">Retry</button></div>`;
    const retry = document.getElementById('reports-retry');
    if (retry) retry.addEventListener('click', loadReports);
  } finally {
    list.setAttribute('aria-busy', 'false');
  }
}

function renderReports(reports) {
  const list = document.getElementById('report-list');
  if (!reports || reports.length === 0) {
    list.innerHTML = `
      <div class="card empty-state">
        <p style="margin:0 0 .3rem;font-size:.86rem;font-weight:600;color:var(--k-foreground);">No reports yet</p>
        <p style="margin:0;">Generate your first report using the button above.</p>
      </div>`;
    return;
  }
  list.innerHTML = reports.map((r) => `
    <div class="card report-card">
        <div class="report-card-main">
            <div class="report-card-title">
                <span>${escapeHtml(r.title)}</span>
                <span class="badge badge-info">${escapeHtml(r.template)}</span>
            </div>
            <div class="report-card-meta">
                <span>${escapeHtml(fmtTimestamp(r.created_at))}</span>
                <span>Expires ${escapeHtml(fmtExpiry(r.expires_at))}</span>
                <span>${escapeHtml(fmtCount(r.event_count))} events</span>
                <span>${escapeHtml(fmtCount(r.total_attacks))} total attacks</span>
                <span>${escapeHtml(fmtCount(r.unique_ips))} unique IPs</span>
            </div>
        </div>
        <div class="report-card-actions">
            <a href="api/v1/reports/${encodeURIComponent(r.id)}/html" target="_blank" rel="noreferrer" class="btn-secondary btn-sm">HTML</a>
            <a href="api/v1/reports/${encodeURIComponent(r.id)}/pdf" target="_blank" rel="noreferrer" class="btn-primary btn-sm">PDF</a>
            <button type="button" data-delete-report="${escapeHtml(r.id)}" class="btn-danger btn-sm">Delete</button>
        </div>
    </div>
  `).join('');
}

async function deleteReport(id) {
  if (!confirm('Delete this report?')) return;
  showReportMessage('');
  try {
    const res = await apiFetch(`api/v1/reports/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    if (res.ok) {
      const body = await res.json().catch(() => ({}));
      await loadReports();
      showReportMessage(
        body.verified === true ? 'Report deleted — removal verified.' : 'Report deleted.',
        body.verified === true ? 'ok' : 'error',
      );
    } else {
      const err = await res.json().catch(() => ({}));
      showReportMessage(err.detail || 'Failed to delete report');
    }
  } catch (e) {
    showReportMessage(e.message);
  }
}

document.getElementById('gen-template').addEventListener('change', function onTemplateChange() {
  const descs = {
    professional: 'Full professional report with executive summary, findings matrix, recommendations, and detailed event listing.',
    executive: 'High-level executive summary with key metrics, top threats, and strategic recommendations.',
    technical: 'Detailed technical report with full event data, command logs, credential attempts, and malware samples.',
  };
  document.getElementById('template-desc').textContent = descs[this.value] || '';
});

function showGenerateModal() {
  showReportMessage('');
  document.getElementById('generate-modal').classList.remove('hidden');
}

function closeGenerateModal() {
  document.getElementById('generate-modal').classList.add('hidden');
  const status = document.getElementById('gen-status');
  status.classList.add('hidden');
  status.textContent = '';
}

async function generateReport() {
  const status = document.getElementById('gen-status');
  status.classList.remove('hidden');
  status.className = 'notice';
  status.textContent = 'Generating report…';

  const params = new URLSearchParams({
    title: document.getElementById('gen-title').value,
    template: document.getElementById('gen-template').value,
    include_executive_summary: document.getElementById('gen-summary').checked,
    include_findings_matrix: document.getElementById('gen-matrix').checked,
    include_recommendations: document.getElementById('gen-recs').checked,
    limit: document.getElementById('gen-limit').value,
  });
  const days = document.getElementById('gen-days').value;
  if (days) params.append('days_back', days);

  try {
    const res = await apiFetch(`api/v1/reports/generate?${params.toString()}`, {
      method: 'POST',
    });
    if (res.status === 401) { window.location.href = 'login'; return; }
    const report = await res.json().catch(() => ({}));
    if (!res.ok) {
      status.className = 'notice error';
      status.textContent = `Failed: ${report.detail || `request failed (${res.status})`}`;
      return;
    }
    closeGenerateModal();
    showReportMessage(`Report generated successfully (${report.event_count == null ? 'event count not reported' : `${report.event_count} events`}).`, 'ok');
    loadReports();
  } catch (e) {
    status.className = 'notice error';
    status.textContent = `Failed: ${e.message}`;
  }
}

document.getElementById('open-generate').addEventListener('click', showGenerateModal);
document.getElementById('generate-report').addEventListener('click', generateReport);
document.getElementById('cancel-generate').addEventListener('click', closeGenerateModal);
document.getElementById('report-list').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-delete-report]');
  if (btn) deleteReport(btn.dataset.deleteReport);
});

async function loadRetentionSummary() {
  const el = document.getElementById('retention-summary');
  if (!el) return;
  try {
    const res = await apiFetch('api/v1/ops/storage');
    if (!res.ok) {
      el.className = 'notice warn';
      el.textContent = `Retention status unavailable (HTTP ${res.status}).`;
      el.classList.remove('hidden');
      return;
    }
    const s = await res.json();
    const p = s.policy || {};
    const fa = s.file_analysis || {};
    const cycle = s.last_cycle || {};
    const gb = (n) => (n == null ? 'not reported' : `${(n / (1024 ** 3)).toFixed(2)} GiB`);
    const days = (n) => (n == null ? 'not reported' : `${n} days`);
    const errs = (cycle.errors || []).length
      + ((cycle.analysis || {}).errors || []).length
      + ((cycle.reports || {}).errors || []).length
      + ((cycle.partial_uploads || {}).errors || []).length;
    el.className = errs ? 'notice error' : 'notice';
    el.textContent = `Retention: reports after ${days(p.report_retention_days)}, events after ${days(p.event_retention_days)}, samples after ${days(p.file_analysis_retention_days)}. File-analysis storage ${gb(fa.used_bytes)} of ${gb(fa.quota_bytes)}${fa.error ? ' (usage unavailable)' : ''}. Last cycle: ${cycle.run_at || 'not run yet'}${errs ? ` (${errs} retention error(s))` : ''}.`;
    el.classList.remove('hidden');
  } catch {
    el.className = 'notice warn';
    el.textContent = 'Retention status could not be loaded.';
    el.classList.remove('hidden');
  }
}

loadReports();
loadRetentionSummary();
