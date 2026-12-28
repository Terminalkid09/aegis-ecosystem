requireAuth();

const analysisReports = new Map();
const engineCaps = new Map();
let engineDefaults = ['kraken'];
let capabilitiesLoaded = false;
let capabilitiesFailed = false;
let jobsLoading = false;
let pollTimer = null;

const FALLBACK_LABELS = {
  kraken: 'Kraken static',
  aegis: 'Aegis deep static',
  detonation: 'Dynamic sandbox',
};

const IOC_LABELS = {
  ips: 'IP addresses',
  domains: 'Domains',
  urls: 'URLs',
  sha256: 'SHA-256 hashes',
  emails: 'Email addresses',
};

function engineLabel(id) {
  return (engineCaps.get(id) || {}).label || FALLBACK_LABELS[id] || id;
}

async function analysisApi(path, options = {}) {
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
      if (body && body.detail) {
        detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
      }
    } catch { /* keep default detail */ }
    throw new Error(detail);
  }
  return res.status === 204 ? null : res.json();
}

function fmtBytes(value) {
  const n = Number(value || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function fmtDate(value) {
  return value ? new Date(value).toLocaleString() : '—';
}

function showUploadMessage(message, tone) {
  const el = document.getElementById('analysis-upload-msg');
  if (!el) return;
  el.textContent = message || '';
  el.className = message ? `notice ${tone || ''}` : 'notice hidden';
}

function showJobsError(message) {
  const el = document.getElementById('analysis-error');
  if (!el) return;
  el.textContent = message || '';
  el.classList.toggle('hidden', !message);
}

function setEngineUnavailable(id, reason) {
  const card = document.getElementById(`engine-${id}-card`);
  const input = document.getElementById(`engine-${id}`);
  const state = document.getElementById(`engine-${id}-state`);
  if (card) card.classList.add('is-disabled');
  if (input) {
    input.disabled = true;
    input.checked = false;
  }
  if (state) {
    state.textContent = `Unavailable — ${reason}`;
    state.className = 'engine-state error';
  }
}

function applyCapabilities(data) {
  capabilitiesLoaded = true;
  capabilitiesFailed = false;
  engineCaps.clear();
  (data.engines || []).forEach((cap) => engineCaps.set(cap.id, cap));
  engineDefaults = Array.isArray(data.default) && data.default.length ? data.default : ['kraken'];
  const label = document.getElementById('engine-detonation-label');
  if (label) label.textContent = engineLabel('detonation');

  const managedVmEl = document.getElementById('analysis-managed-vm');
  if (managedVmEl) {
    const managed = data.managed_vm_profiles;
    const profile = managed && managed.profiles ? managed.profiles.dynamic_analysis : null;
    if (managed && managed.runtime_implemented === false && profile && profile.status !== 'available') {
      managedVmEl.textContent = `Managed VM profiles are unavailable on this host: ${profile.reason || 'VM runtime not implemented'}. Static analysis remains available; the native lab is an in-process simulation, not a VM sandbox.`;
    } else if (managed && profile && profile.status === 'available') {
      managedVmEl.textContent = '';
    } else {
      managedVmEl.textContent = 'Managed VM profile status is unknown; no VM or native-lab fallback is used.';
    }
  }

  const limit = document.getElementById('analysis-limit');
  if (limit && data.limits && data.limits.max_file_bytes) {
    limit.textContent = `Select one file, up to ${fmtBytes(data.limits.max_file_bytes)}. ZIP archives are listed as a manifest, not extracted.`;
  }

  const kraken = engineCaps.get('kraken') || { available: false, reason: 'Capability missing' };
  const krakenCard = document.getElementById('engine-kraken-card');
  const krakenInput = document.getElementById('engine-kraken');
  const krakenState = document.getElementById('engine-kraken-state');
  const submit = document.getElementById('analysis-submit');
  if (kraken.available) {
    if (krakenInput) { krakenInput.checked = true; krakenInput.disabled = true; }
    if (krakenState) {
      krakenState.textContent = 'Available — always included in every scan';
      krakenState.className = 'engine-state ok';
    }
    if (krakenCard) krakenCard.classList.remove('is-disabled');
    if (submit) submit.disabled = false;
  } else {
    if (krakenInput) { krakenInput.checked = false; krakenInput.disabled = true; }
    if (krakenState) {
      krakenState.textContent = `Unavailable — ${kraken.reason || 'file analysis is disabled'}`;
      krakenState.className = 'engine-state error';
    }
    if (krakenCard) krakenCard.classList.add('is-disabled');
    if (submit) submit.disabled = true;
  }

  const aegis = engineCaps.get('aegis') || { available: false, reason: 'Capability missing' };
  const aegisCard = document.getElementById('engine-aegis-card');
  const aegisInput = document.getElementById('engine-aegis');
  const aegisState = document.getElementById('engine-aegis-state');
  if (aegis.available) {
    if (aegisInput) { aegisInput.disabled = false; aegisInput.checked = false; }
    if (aegisCard) aegisCard.classList.remove('is-disabled');
    if (aegisState) {
      aegisState.textContent = 'Available — optional, adds YARA, disassembly and deep parsers';
      aegisState.className = 'engine-state ok';
    }
  } else {
    setEngineUnavailable('aegis', aegis.reason || 'not configured');
  }

  const det = engineCaps.get('detonation') || { available: false, reason: 'Capability missing' };
  const detCard = document.getElementById('engine-detonation-card');
  const detInput = document.getElementById('engine-detonation');
  const detState = document.getElementById('engine-detonation-state');
  if (det.available) {
    if (detInput) {
      detInput.disabled = false;
      detInput.checked = engineDefaults.includes('detonation');
    }
    if (detCard) detCard.classList.remove('is-disabled');
    if (detState) {
      detState.textContent = `Available — optional, runs the sample in ${det.label || 'the isolated sandbox'}`;
      detState.className = 'engine-state ok';
    }
  } else {
    setEngineUnavailable('detonation', det.reason || 'not configured');
  }
}

async function loadCapabilities() {
  try {
    applyCapabilities(await analysisApi('/analysis-capabilities'));
  } catch (error) {
    capabilitiesFailed = true;
    const reason = 'engine capabilities could not be loaded';
    setEngineUnavailable('aegis', reason);
    setEngineUnavailable('detonation', reason);
    showUploadMessage(`Engine availability could not be loaded: ${error.message}`, 'error');
  }
}

function verdictBadge(verdict) {
  const raw = String(verdict || 'unknown').toLowerCase();
  // No verdict-capable engine produced a verdict: say so instead of the
  // opaque word "unknown". The backend Kraken static report carries no
  // verdict field at all, so "not assessed" is the honest label.
  const value = raw === 'unknown' ? 'not assessed' : raw;
  const tone = value === 'malicious' ? 'badge-critical'
    : (value === 'suspicious' || value === 'indicators_observed') ? 'badge-medium'
      : (value === 'clean' || value === 'benign') ? 'badge-ok'
        : 'badge-muted';
  return `<span class="badge ${tone}">${escapeHtml(value)}</span>`;
}

// Explanation shown when no verdict-capable engine (Aegis deep static or
// the dynamic sandbox) completed. It uses only fields the backend already
// returns (provenance, limitations) plus live engine availability, so the
// reason and the next step are visible without inventing a verdict.
function verdictExplanation(report) {
  if (reportVerdict(report) !== 'unknown') return '';
  const provenance = String(report.provenance || '');
  const limitations = Array.isArray(report.limitations) ? report.limitations : [];
  const staticOnly = provenance.includes('static-only') || !report.aegis || !report.detonation;
  const reason = staticOnly
    ? 'Kraken static triage does not return a malicious/benign verdict: it reports extracted indicators, coverage and limits.'
    : 'No verdict-capable engine completed for this job.';
  let nextStep;
  const aegisCap = engineCaps.get('aegis');
  const detCap = engineCaps.get('detonation');
  if (capabilitiesLoaded && aegisCap && aegisCap.available) {
    nextStep = 'Next step: re-run the sample with Aegis deep static for a verdict.';
  } else if (capabilitiesLoaded && detCap && detCap.available) {
    nextStep = 'Next step: re-run the sample with the dynamic sandbox for a behavioural verdict.';
  } else if (capabilitiesLoaded) {
    nextStep = 'No verdict-capable engine is available in this deployment; treat this report as indicator triage only.';
  } else {
    nextStep = 'Engine availability is still loading; re-run with Aegis deep static or the sandbox for a verdict.';
  }
  const evidence = limitations.length ? ` Limits: ${limitations.join(' ')}` : '';
  return `<div class="notice warn" style="margin-top:.6rem;"><strong>Not assessed.</strong> ${escapeHtml(reason)}${escapeHtml(evidence)} ${escapeHtml(nextStep)}</div>`;
}

function triageStatusBadge(status) {
  const value = String(status || 'unknown').toLowerCase();
  const tone = value === 'complete' ? 'badge-ok'
    : value === 'partial' ? 'badge-medium'
      : value === 'error' ? 'badge-critical'
        : 'badge-muted';
  return `<span class="badge ${tone}">${escapeHtml(value)}</span>`;
}

function severityBadge(severity) {
  const value = String(severity || 'info').toLowerCase();
  const tone = ['critical', 'high', 'medium', 'low', 'info'].includes(value)
    ? `badge-${value}`
    : 'badge-muted';
  return `<span class="badge ${tone}">${escapeHtml(value)}</span>`;
}

function reportVerdict(report) {
  const aegis = report.aegis || {};
  if (aegis.status === 'completed' && aegis.verdict) return aegis.verdict;
  const det = report.detonation || {};
  if (det.status === 'completed' && det.verdict) return det.verdict;
  // K4: the static technical judgment is explicit, never labelled "clean".
  if (report.verdict) return report.verdict;
  const triage = report.static_triage || {};
  if (triage.verdict) return triage.verdict;
  return 'unknown';
}

function reportScore(report) {
  const aegis = report.aegis || {};
  if (aegis.status === 'completed' && Number.isFinite(Number(aegis.score))) return Number(aegis.score);
  const det = report.detonation || {};
  if (det.status === 'completed' && det.score != null && Number.isFinite(Number(det.score))) return Number(det.score);
  return null;
}

function requestedEngineIds(report) {
  if (Array.isArray(report.requested_engines) && report.requested_engines.length) {
    return report.requested_engines;
  }
  return ['kraken'];
}

function renderChips(values, max = 60) {
  if (!Array.isArray(values) || !values.length) return '';
  const shown = values.slice(0, max);
  const extra = values.length - shown.length;
  return `<div class="chip-list">${shown.map((v) => `<span class="chip">${escapeHtml(v)}</span>`).join('')}`
    + `${extra > 0 ? `<span class="text-xs muted">+${extra} more</span>` : ''}</div>`;
}

function reportSection(title, badge, content) {
  return `
    <section class="report-section">
      <div class="report-section-head">
        <h4>${escapeHtml(title)}</h4>
        <div>${badge || ''}</div>
      </div>
      <div class="report-section-body">${content}</div>
    </section>`;
}

function renderAegisSection(report, requested) {
  const aegis = report.aegis;
  if (!aegis) {
    if (!requested.includes('aegis')) return '';
    return reportSection('Aegis deep static', '<span class="badge badge-muted">No result</span>',
      '<p class="muted" style="margin:0;">No Aegis report was stored for this job.</p>');
  }
  const label = engineLabel('aegis');
  if (aegis.status !== 'completed') {
    return reportSection(label, '<span class="badge badge-medium">Failed</span>',
      `<div class="notice warn">Aegis deep static did not complete: ${escapeHtml(aegis.reason || aegis.error || 'unknown error')}. The Kraken static result is still available.</div>`);
  }

  const meta = [];
  meta.push(`<span>Verdict: ${verdictBadge(aegis.verdict)}</span>`);
  meta.push(`<span>Score: <strong>${escapeHtml(aegis.score ?? 0)}/100</strong></span>`);
  if (aegis.detected_format) meta.push(`<span>Format: <strong>${escapeHtml(aegis.detected_format)}</strong></span>`);
  if (aegis.kind) meta.push(`<span>Kind: <strong>${escapeHtml(aegis.kind)}</strong></span>`);
  if (aegis.cached) meta.push('<span class="badge badge-muted">Cached</span>');
  if (aegis.report_id != null) meta.push(`<span>Report ID: <span class="mono">${escapeHtml(aegis.report_id)}</span></span>`);

  const parsers = Array.isArray(aegis.parsers) && aegis.parsers.length
    ? renderChips(aegis.parsers.map((p) => String(p).replace(/_/g, ' ')))
    : '<span class="muted">No format parser was enabled for this sample.</span>';

  const yara = aegis.yara || {};
  let yaraHtml;
  if (yara.enabled) {
    const counts = [];
    if (yara.rules_compiled != null) counts.push(`${escapeHtml(yara.rules_compiled)} compiled`);
    if (yara.rules_total != null) counts.push(`${escapeHtml(yara.rules_total)} total`);
    if (yara.rules_failed) counts.push(`${escapeHtml(yara.rules_failed)} failed`);
    const matches = Array.isArray(yara.matches) ? yara.matches : [];
    const count = yara.matches_count != null ? yara.matches_count : matches.length;
    yaraHtml = `<div class="kv-row"><span>YARA: <strong>${escapeHtml(count)} match${Number(count) === 1 ? '' : 'es'}</strong></span>`
      + `${counts.length ? `<span>${counts.join(' · ')}</span>` : ''}`
      + `${yara.engine ? `<span>Engine: ${escapeHtml(yara.engine)}</span>` : ''}</div>`
      + (matches.length
        ? `<div class="mini-list">${matches.map((m) => `
            <div class="mini-row">
              <span class="mono">${escapeHtml(m.rule || 'rule')}</span>
              ${m.path ? `<span class="muted">${escapeHtml(m.path)}</span>` : ''}
              ${Array.isArray(m.tags) && m.tags.length ? `<span class="muted">${escapeHtml(m.tags.join(', '))}</span>` : ''}
            </div>`).join('')}</div>`
        : '<p class="muted" style="margin:0;">No YARA rule matched.</p>')
      + (yara.error ? `<div class="notice warn">${escapeHtml(yara.error)}</div>` : '');
  } else {
    yaraHtml = `<p class="muted" style="margin:0;">YARA was not enabled${yara.note ? `: ${escapeHtml(yara.note)}` : ''}.</p>`;
  }

  const disasm = aegis.disasm || {};
  const disasmHtml = disasm.enabled
    ? `<div class="kv-row"><span>Disassembly: <strong>enabled</strong></span>${disasm.engine ? `<span>Engine: <span class="mono">${escapeHtml(disasm.engine)}</span></span>` : ''}</div>`
    : `<p class="muted" style="margin:0;">Disassembly not enabled${disasm.reason ? `: ${escapeHtml(disasm.reason)}` : ''}.</p>`;

  const findings = Array.isArray(aegis.findings) ? aegis.findings : [];
  const findingsHtml = findings.length
    ? `<div class="finding-list">${findings.map((f) => `
        <div class="finding">
          <div class="finding-title">
            ${severityBadge(f.severity)}
            <span>${escapeHtml(f.type || 'finding')}</span>
            ${f.mitre ? `<span class="badge badge-info">${escapeHtml(f.mitre)}</span>` : ''}
            ${f.path ? `<span class="mono muted">${escapeHtml(f.path)}</span>` : ''}
          </div>
          ${f.detail ? `<div class="finding-detail">${escapeHtml(f.detail)}</div>` : ''}
        </div>`).join('')}</div>`
    : '<p class="muted" style="margin:0;">No findings reported.</p>';

  const files = Array.isArray(aegis.files) ? aegis.files : [];
  const filesHtml = files.length
    ? `<div class="mini-list">${files.map((f) => `
        <div class="mini-row">
          <span class="mono">${escapeHtml(f.path || 'sample')}</span>
          ${f.format ? `<span>${escapeHtml(f.format)}</span>` : ''}
          ${f.kind ? `<span class="muted">${escapeHtml(f.kind)}</span>` : ''}
          <span class="muted">${escapeHtml(f.findings_count || 0)} findings · score ${escapeHtml(f.score || 0)}</span>
          ${f.note ? `<span class="muted">${escapeHtml(f.note)}</span>` : ''}
        </div>`).join('')}</div>`
    : '<p class="muted" style="margin:0;">No parsed file entries.</p>';

  const content = `
    <div class="kv-row">${meta.join('')}</div>
    <div><div class="section-label" style="margin-bottom:.3rem;">Parsers</div>${parsers}</div>
    <div><div class="section-label" style="margin-bottom:.3rem;">YARA</div>${yaraHtml}</div>
    <div><div class="section-label" style="margin-bottom:.3rem;">Disassembly</div>${disasmHtml}</div>
    <div><div class="section-label" style="margin-bottom:.3rem;">Findings (${findings.length})</div>${findingsHtml}</div>
    <div><div class="section-label" style="margin-bottom:.3rem;">Files (${files.length})</div>${filesHtml}</div>`;
  return reportSection(label, '<span class="badge badge-ok">Completed</span>', content);
}

function objSummary(value) {
  if (value == null) return '';
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value.map(objSummary).filter(Boolean).join(', ');
  if (typeof value === 'object') {
    const preferred = value.action || value.type || value.description || value.name || value.technique || value.id;
    if (preferred && typeof preferred === 'string') {
      const extra = value.detail || value.args || value.command || value.tactic;
      return extra ? `${preferred} — ${typeof extra === 'string' ? extra : JSON.stringify(extra)}` : preferred;
    }
    return JSON.stringify(value);
  }
  return String(value);
}

function renderDetonationSection(report, requested) {
  const det = report.detonation;
  const label = engineLabel('detonation');
  if (!det) {
    return reportSection(label, '<span class="badge badge-muted">No result</span>',
      '<p class="muted" style="margin:0;">No sandbox result was stored for this job.</p>');
  }
  const status = String(det.status || 'unknown');
  if (status === 'completed') {
    const tree = Array.isArray(report.process_tree) ? report.process_tree : [];
    const dns = Array.isArray(report.dns_history) ? report.dns_history : [];
    const behavior = Array.isArray(report.behavior) ? report.behavior : [];
    const mitre = Array.isArray(report.mitre) ? report.mitre : [];
    const meta = [];
    if (det.verdict) meta.push(`<span>Verdict: ${verdictBadge(det.verdict)}</span>`);
    if (det.score != null) meta.push(`<span>Score: <strong>${escapeHtml(det.score)}</strong></span>`);
    if (det.provenance) meta.push(`<span>Provenance: <span class="mono">${escapeHtml(det.provenance)}</span></span>`);

    const treeHtml = tree.length
      ? `<div class="table-wrap"><table class="k-table"><thead><tr><th>PID</th><th>PPID</th><th>Process</th><th>Details</th></tr></thead><tbody>${tree.map((p) => {
        if (!p || typeof p !== 'object') return `<tr><td colspan="4" class="mono">${escapeHtml(p)}</td></tr>`;
        const pid = p.pid ?? p.process_id ?? p.processId ?? '—';
        const ppid = p.ppid ?? p.parent_pid ?? p.parentPid ?? '—';
        const name = p.name ?? p.process_name ?? p.image ?? p.path ?? '—';
        const detail = p.cmdline ?? p.command_line ?? p.command ?? p.args ?? p.details ?? '';
        return `<tr><td class="mono">${escapeHtml(pid)}</td><td class="mono">${escapeHtml(ppid)}</td><td class="mono">${escapeHtml(name)}</td><td class="muted">${escapeHtml(typeof detail === 'string' ? detail : JSON.stringify(detail))}</td></tr>`;
      }).join('')}</tbody></table></div>`
      : '<p class="muted" style="margin:0;">No process tree captured.</p>';

    const dnsHtml = dns.length
      ? `<div class="table-wrap"><table class="k-table"><thead><tr><th>Query</th><th>Answer</th></tr></thead><tbody>${dns.map((entry) => {
        if (!entry || typeof entry !== 'object') return `<tr><td colspan="2" class="mono">${escapeHtml(entry)}</td></tr>`;
        const query = entry.query ?? entry.domain ?? entry.name ?? entry.q ?? '—';
        const answer = entry.answer ?? entry.answers ?? entry.response ?? entry.ip ?? entry.data ?? entry.a ?? '';
        return `<tr><td class="mono">${escapeHtml(typeof query === 'string' ? query : JSON.stringify(query))}</td><td class="mono muted">${escapeHtml(typeof answer === 'string' ? answer : JSON.stringify(answer))}</td></tr>`;
      }).join('')}</tbody></table></div>`
      : '<p class="muted" style="margin:0;">No DNS history captured.</p>';

    const behaviorHtml = behavior.length
      ? `<div class="mini-list">${behavior.slice(0, 100).map((b) => `<div class="mini-row"><span>${escapeHtml(objSummary(b))}</span></div>`).join('')}</div>`
      : '<p class="muted" style="margin:0;">No behaviour actions recorded.</p>';

    const mitreHtml = mitre.length
      ? `<div class="chip-list">${mitre.map((t) => {
        const text = t && typeof t === 'object'
          ? [t.technique || t.id || t.attack_id || '', t.name || t.title || '', t.tactic || ''].filter(Boolean).join(' · ')
          : String(t);
        return `<span class="chip">${escapeHtml(text || 'technique')}</span>`;
      }).join('')}</div>`
      : '<p class="muted" style="margin:0;">No ATT&amp;CK techniques mapped.</p>';

    return reportSection(label, '<span class="badge badge-ok">Completed</span>', `
      <div class="kv-row">${meta.join('')}</div>
      <div><div class="section-label" style="margin-bottom:.3rem;">Process tree (${tree.length})</div>${treeHtml}</div>
      <div><div class="section-label" style="margin-bottom:.3rem;">DNS history (${dns.length})</div>${dnsHtml}</div>
      <div><div class="section-label" style="margin-bottom:.3rem;">Behaviour (${behavior.length})</div>${behaviorHtml}</div>
      <div><div class="section-label" style="margin-bottom:.3rem;">ATT&amp;CK techniques (${mitre.length})</div>${mitreHtml}</div>`);
  }
  if (status === 'failed') {
    return reportSection(label, '<span class="badge badge-critical">Failed</span>',
      `<div class="notice warn">Sandbox analysis failed: ${escapeHtml(det.reason || det.error || 'unknown error')}. Static results are still available.</div>`);
  }
  if (status === 'disabled') {
    return reportSection(label, '<span class="badge badge-muted">Disabled</span>',
      '<p class="muted" style="margin:0;">The sandbox engine is disabled on this deployment. The sample was not executed.</p>');
  }
  if (status === 'not_requested') {
    return reportSection(label, '<span class="badge badge-muted">Not requested</span>',
      '<p class="muted" style="margin:0;">This scan used static engines only. The sample was not executed.</p>');
  }
  return reportSection(label, `<span class="badge badge-muted">${escapeHtml(status)}</span>`,
    `<p class="muted" style="margin:0;">Sandbox result status: ${escapeHtml(status)}.</p>`);
}

function renderStaticTriage(report) {
  const triage = report.static_triage;
  if (!triage || typeof triage !== 'object') return '';
  const findings = Array.isArray(triage.findings) ? triage.findings : [];
  const findingsHtml = findings.length
    ? `<div class="table-wrap"><table class="k-table"><thead><tr><th>Rule</th><th>Severity</th><th class="right">Line</th><th>Evidence</th></tr></thead><tbody>${findings.slice(0, 100).map((f) => `
        <tr><td class="mono">${escapeHtml(f.rule || '—')}</td><td>${severityBadge(f.severity)}</td><td class="right mono">${escapeHtml(f.line ?? '—')}</td><td class="mono" style="font-size:.68rem;">${escapeHtml(f.evidence || '')}</td></tr>`).join('')}</tbody></table></div>`
    : '<p class="muted" style="margin:0;">No indicator in the declared static checks.</p>';
  const checks = Array.isArray((triage.coverage || {}).checks) ? triage.coverage.checks : [];
  const checksHtml = checks.length
    ? `<div class="mini-list">${checks.map((c) => `<div class="mini-row"><span class="mono">${escapeHtml(c.name || '')}</span><span class="muted">${escapeHtml(c.status || '')}</span><span class="muted">${escapeHtml(c.detail || '')}</span></div>`).join('')}</div>`
    : '<p class="muted" style="margin:0;">No coverage detail stored for this job.</p>';
  const structure = triage.structure || {};
  const functions = Array.isArray(structure.functions) ? structure.functions.map((f) => f.name || f) : [];
  const classes = Array.isArray(structure.classes) ? structure.classes.map((c) => c.name || c) : [];
  const includes = Array.isArray(structure.includes) ? structure.includes : [];
  const net = triage.network_literals || {};
  const netValues = [...(net.urls || []), ...(net.domains || []), ...(net.ips || [])];
  const unknowns = Array.isArray(triage.unknowns) ? triage.unknowns : [];
  return `
    <div class="kv-row">
      <span>File type: <strong>${escapeHtml(triage.file_type || report.file_type || '—')}</strong></span>
      <span>Analysis status: ${triageStatusBadge(triage.status)}</span>
      <span>Judgment: ${verdictBadge(triage.verdict)}</span>
      <span>Confidence: <strong>${escapeHtml(triage.confidence || '—')}</strong>${triage.confidence_reason ? ` <span class="muted">(${escapeHtml(triage.confidence_reason)})</span>` : ''}</span>
    </div>
    ${triage.verdict_reason ? `<p style="margin:0;">${escapeHtml(triage.verdict_reason)}</p>` : ''}
    ${triage.next_step ? `<p class="muted" style="margin:0;">Next step: ${escapeHtml(triage.next_step)}</p>` : ''}
    <div><div class="section-label" style="margin-bottom:.3rem;">Static findings (${findings.length})</div>${findingsHtml}</div>
    ${(includes.length || functions.length || classes.length) ? `<div><div class="section-label" style="margin-bottom:.3rem;">Source structure</div><div class="kv-row"><span>Includes: ${escapeHtml(includes.join(', ') || '—')}</span><span>Functions: ${escapeHtml(functions.join(', ') || '—')}</span><span>Classes: ${escapeHtml(classes.join(', ') || '—')}</span><span>Lines: ${escapeHtml(structure.line_count ?? '—')}</span></div></div>` : ''}
    ${netValues.length ? `<div><div class="section-label" style="margin-bottom:.3rem;">Network literals (${netValues.length})</div>${renderChips(netValues, 40)}</div>` : ''}
    <div><div class="section-label" style="margin-bottom:.3rem;">Coverage and checks</div>${checksHtml}</div>
    ${unknowns.length ? `<div><div class="section-label" style="margin-bottom:.3rem;">Unknowns</div><ul style="margin:0;padding-left:1.1rem;color:var(--k-muted-foreground);">${unknowns.map((u) => `<li>${escapeHtml(u)}</li>`).join('')}</ul></div>` : ''}`;
}

function renderReport(row) {
  const report = row.report || {};
  const title = document.getElementById('analysis-report-title');
  const subtitle = document.getElementById('analysis-report-subtitle');
  const body = document.getElementById('analysis-report-body');
  title.textContent = `Report · ${row.filename || row.job_id}`;
  subtitle.textContent = `${row.job_id || ''}${row.sha256 ? ` · SHA-256 ${row.sha256}` : ''}`;

  const requested = requestedEngineIds(report);
  const verdict = reportVerdict(report);
  const score = reportScore(report);
  const iocs = report.iocs || {};
  const zipEntries = Array.isArray(report.zip_entries) ? report.zip_entries : [];
  const limitations = Array.isArray(report.limitations) ? report.limitations : [];

  const staticStatus = report.analysis_status || (report.static_triage || {}).status || 'complete';
  const summaryStats = [
    ['Verdict', verdictBadge(verdict)],
    ['Analysis status', triageStatusBadge(staticStatus)],
    ['File type', escapeHtml(report.file_type || (report.static_triage || {}).file_type || '—')],
    ['Score', score == null ? '—' : `${escapeHtml(score)} / 100`],
    ['Confidence', escapeHtml(report.confidence || '—')],
    ['Engines', escapeHtml(requested.map((id) => engineLabel(id)).join(' + '))],
    ['Provenance', `<span class="mono" style="font-size:.68rem;font-weight:500;">${escapeHtml(report.provenance || '—')}</span>`],
    ['Analysed', `<span style="font-weight:500;">${escapeHtml(fmtDate(report.analyzed_at || row.finished_at))}</span>`],
  ];
  const summaryHtml = `<div class="report-summary">${summaryStats.map(([k, v]) => `
    <div class="report-stat"><div class="k">${k}</div><div class="v">${v}</div></div>`).join('')}</div>`;

  const iocTotal = ['ips', 'domains', 'urls', 'sha256', 'emails']
    .reduce((sum, key) => sum + (Array.isArray(iocs[key]) ? iocs[key].length : 0), 0);
  const iocContent = iocTotal
    ? ['ips', 'domains', 'urls', 'sha256', 'emails'].map((key) => {
      const values = Array.isArray(iocs[key]) ? iocs[key] : [];
      if (!values.length) return '';
      return `<div><div class="section-label" style="margin-bottom:.3rem;">${IOC_LABELS[key]} (${values.length})</div>${renderChips(values, 80)}</div>`;
    }).join('')
    : '<p class="muted" style="margin:0;">No indicators of compromise were extracted.</p>';
  const iocSection = reportSection('Indicators of compromise',
    `<span class="badge badge-muted">${iocTotal} total</span>`, iocContent);

  const zipHtml = zipEntries.length
    ? `<div class="table-wrap"><table class="k-table"><thead><tr><th>Entry</th><th class="right">Size</th><th class="right">Compressed</th></tr></thead><tbody>${zipEntries.slice(0, 100).map((e) => `
        <tr><td class="mono">${escapeHtml(e.name || '—')}</td><td class="right mono">${escapeHtml(fmtBytes(e.size))}</td><td class="right mono">${escapeHtml(fmtBytes(e.compressed_size))}</td></tr>`).join('')}</tbody></table></div>`
    : '<p class="muted" style="margin:0;">Not a ZIP archive, or no entries listed.</p>';

  const sigma = typeof report.candidate_sigma === 'string' ? report.candidate_sigma : '';
  const krakenContent = `
    ${renderStaticTriage(report)}
    <div><div class="section-label" style="margin-bottom:.3rem;">Archive manifest (${zipEntries.length})</div>${zipHtml}</div>
    ${sigma ? `<details><summary>Candidate Sigma rule (requires analyst review)</summary><pre>${escapeHtml(sigma)}</pre></details>` : ''}
    ${limitations.length ? `<div><div class="section-label" style="margin-bottom:.3rem;">Limitations</div><ul style="margin:0;padding-left:1.1rem;color:var(--k-muted-foreground);">${limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul></div>` : ''}`;

  const sections = [
    summaryHtml + verdictExplanation(report),
    iocSection,
    reportSection(engineLabel('kraken'), triageStatusBadge(staticStatus), krakenContent),
    renderAegisSection(report, requested),
    renderDetonationSection(report, requested),
    `<details><summary>Raw JSON report</summary><pre>${escapeHtml(JSON.stringify(report, null, 2))}</pre></details>`,
  ];
  body.innerHTML = sections.join('');
  body.scrollTop = 0;
}

function openReport(jobId) {
  const row = analysisReports.get(jobId);
  if (!row) return;
  renderReport(row);
  const dialog = document.getElementById('analysis-report-dialog');
  if (!dialog.open) dialog.showModal();
}

function renderJobs(rows) {
  analysisReports.clear();
  const tbody = document.getElementById('analysis-body');
  const count = document.getElementById('analysis-count');
  if (count) count.textContent = String(rows.length);
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-row">No analysis jobs yet. Upload a sample to start one.</td></tr>';
    return;
  }
  tbody.innerHTML = rows.map((row) => {
    const report = row.report || {};
    if (row.status !== 'deleted') analysisReports.set(row.job_id, row);
    const status = String(row.status || 'unknown');
    const statusTone = status === 'completed' ? 'badge-ok'
      : status === 'failed' ? 'badge-critical'
        : (status === 'running' || status === 'queued') ? 'badge-info'
          : 'badge-muted';
    const requested = requestedEngineIds(report);
    const enginesHtml = requested.map((id) => `<span class="badge badge-muted">${escapeHtml(engineLabel(id))}</span>`).join(' ');

    let resultHtml;
    if (status === 'deleted') {
      resultHtml = '<span class="muted">Sample deleted (verified)</span>';
    } else if (status === 'failed') {
      resultHtml = `<span class="muted">${escapeHtml(row.error || report.error || 'Analysis failed')}</span>`;
    } else if (status === 'completed') {
      const verdict = reportVerdict(report);
      const score = reportScore(report);
      const staticOnly = !((report.aegis || {}).status === 'completed')
        && !((report.detonation || {}).status === 'completed');
      const hint = verdict === 'unknown' && staticOnly ? 'static triage only' : '';
      resultHtml = `<span class="job-verdict">${verdictBadge(verdict)}${score == null ? '' : `<span class="text-xs muted">score ${escapeHtml(score)}/100</span>`}${hint ? `<span class="text-xs muted">${hint}</span>` : ''}</span>`;
    } else {
      resultHtml = '<span class="muted">Waiting for worker…</span>';
    }

    const hasReport = status === 'completed' && Object.keys(report).length > 0;
    const actions = status === 'deleted' ? '<span class="muted">—</span>' : `
      ${hasReport ? `<button type="button" class="btn-secondary btn-sm view-analysis" data-job="${escapeHtml(row.job_id)}">Report</button>` : ''}
      <button type="button" class="btn-danger btn-sm delete-analysis" data-job="${escapeHtml(row.job_id)}">Delete</button>`;

    return `
      <tr>
        <td>
          <div style="font-weight:550;">${escapeHtml(row.filename || 'upload.bin')}</div>
          <div class="mono muted">${escapeHtml(String(row.sha256 || '').slice(0, 16))}${row.sha256 ? '…' : ''} · ${escapeHtml(fmtBytes(row.size))}</div>
        </td>
        <td><span class="badge ${statusTone}">${escapeHtml(status)}</span></td>
        <td><div class="chip-list">${enginesHtml}</div></td>
        <td>${resultHtml}<div class="text-xs muted" style="margin-top:.15rem;">${escapeHtml(fmtDate(row.created_at))}</div></td>
        <td class="text-xs muted">${row.expires_at ? escapeHtml(fmtDate(row.expires_at)) : (status === 'deleted' ? '—' : '—')}</td>
        <td class="right whitespace-nowrap">${actions}</td>
      </tr>`;
  }).join('');
}

async function loadJobs(showLoading = false) {
  if (jobsLoading) return;
  jobsLoading = true;
  const tbody = document.getElementById('analysis-body');
  if (showLoading && tbody && !analysisReports.size) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-row">Loading analysis jobs…</td></tr>';
  }
  try {
    showJobsError('');
    const rows = await analysisApi('/analysis-jobs');
    renderJobs(Array.isArray(rows) ? rows : []);
    const hasActive = (rows || []).some((row) => ['queued', 'running'].includes(row.status));
    schedulePoll(hasActive ? 3500 : 15000);
  } catch (error) {
    if (error.message !== 'unauthorized') showJobsError(`Could not load analysis jobs: ${error.message}`);
    schedulePoll(15000);
  } finally {
    jobsLoading = false;
  }
}

function schedulePoll(delay) {
  clearTimeout(pollTimer);
  if (document.hidden) return;
  pollTimer = setTimeout(() => loadJobs(), delay);
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) loadJobs();
});

document.getElementById('analysis-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const fileInput = document.getElementById('analysis-file');
  const btn = document.getElementById('analysis-submit');
  if (!fileInput.files || !fileInput.files.length) {
    showUploadMessage('Select a sample file first.', 'error');
    return;
  }
  if (capabilitiesFailed) {
    showUploadMessage('Engine capabilities could not be loaded. Refresh the page and try again.', 'error');
    return;
  }
  const engines = ['kraken'];
  const aegisInput = document.getElementById('engine-aegis');
  const detInput = document.getElementById('engine-detonation');
  if (aegisInput && !aegisInput.disabled && aegisInput.checked) engines.push('aegis');
  if (detInput && !detInput.disabled && detInput.checked) engines.push('detonation');

  const data = new FormData();
  data.append('file', fileInput.files[0]);
  data.append('engines', engines.join(','));

  btn.disabled = true;
  btn.textContent = 'Uploading…';
  showUploadMessage(`Uploading sample and queuing: ${engines.map(engineLabel).join(' + ')}…`, '');
  try {
    const created = await analysisApi('/analysis-jobs', { method: 'POST', body: data });
    fileInput.value = '';
    showUploadMessage(`Queued as ${created.job_id} · engines: ${engines.map(engineLabel).join(' + ')}`, 'ok');
    await loadJobs();
  } catch (error) {
    showUploadMessage(`Upload failed: ${error.message}`, 'error');
  } finally {
    btn.disabled = Boolean(engineCaps.get('kraken') && !engineCaps.get('kraken').available);
    btn.textContent = 'Upload and analyse';
  }
});

document.getElementById('analysis-refresh').addEventListener('click', () => loadJobs(true));
document.getElementById('analysis-body').addEventListener('click', async (event) => {
  const viewBtn = event.target.closest('.view-analysis');
  if (viewBtn) {
    openReport(viewBtn.dataset.job);
    return;
  }
  const deleteBtn = event.target.closest('.delete-analysis');
  if (!deleteBtn) return;
  if (!confirm('Delete this sample and its stored object? The absence is verified after deletion.')) return;
  deleteBtn.disabled = true;
  try {
    const jobId = deleteBtn.dataset.job;
    const result = await analysisApi(`/analysis-jobs/${encodeURIComponent(jobId)}`, { method: 'DELETE' });
    await loadJobs();
    if (result && result.verified === true) {
      showJobsError('');
      showUploadMessage(`Deleted ${jobId} — sample removal verified`, 'ok');
    } else {
      showJobsError(`Deletion of ${jobId} was not verified; retention will retry it.`);
    }
  } catch (error) {
    showJobsError(`Delete failed: ${error.message}`);
    deleteBtn.disabled = false;
  }
});

async function loadRetentionBanner() {
  const el = document.getElementById('analysis-retention');
  if (!el) return;
  try {
    const s = await analysisApi('/storage');
    const p = s.policy || {};
    const fa = s.file_analysis || {};
    const cycle = s.last_cycle || {};
    const errs = (cycle.errors || []).length
      + ((cycle.analysis || {}).errors || []).length
      + ((cycle.reports || {}).errors || []).length
      + ((cycle.partial_uploads || {}).errors || []).length;
    el.className = errs ? 'notice error' : 'notice';
    el.textContent = `Retention: samples and jobs after ${p.file_analysis_retention_days} days; storage ${fmtBytes(fa.used_bytes)} / ${fmtBytes(fa.quota_bytes)}${fa.error ? ' (usage unavailable)' : ''}${errs ? `; ${errs} retention error(s)` : ''}.`;
    el.classList.remove('hidden');
  } catch {
    el.classList.add('hidden');
  }
}

loadRetentionBanner();
loadCapabilities();
loadJobs(true);
