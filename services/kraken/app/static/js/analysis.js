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
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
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
  // Static coverage note from the backend (technical judgment, not an
  // antivirus verdict). Shown only when the backend sends it; textContent,
  // never HTML.
  const krakenNote = kraken.coverage && kraken.coverage.verdict_note
    ? ` ${kraken.coverage.verdict_note}`
    : '';
  const krakenCard = document.getElementById('engine-kraken-card');
  const krakenInput = document.getElementById('engine-kraken');
  const krakenState = document.getElementById('engine-kraken-state');
  const submit = document.getElementById('analysis-submit');
  if (kraken.available) {
    if (krakenInput) { krakenInput.checked = true; krakenInput.disabled = true; }
    if (krakenState) {
      krakenState.textContent = `Available — always included in every scan${krakenNote}`;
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
    setEngineUnavailable('kraken', reason);
    setEngineUnavailable('aegis', reason);
    setEngineUnavailable('detonation', reason);
    const submit = document.getElementById('analysis-submit');
    if (submit) submit.disabled = true;
    showUploadMessage(`Engine availability could not be loaded: ${error.message}`, 'error');
  }
}

function verdictBadge(verdict) {
  const raw = String(verdict || 'unknown').toLowerCase();
  // Legacy reports (no verdict field) say "not assessed". Current static
  // triage reports use technical judgement values that are not antivirus
  // verdicts: render them with their explicit meaning, never as "clean".
  const labels = {
    indicators_observed: 'Indicators observed (technical judgement)',
    no_indicators_in_declared_checks: 'No indicators in declared checks — not a benign verdict',
    inconclusive: 'Inconclusive — not a benign verdict',
    unknown: 'Not assessed',
  };
  const value = labels[raw] || raw;
  const tone = raw === 'malicious' ? 'badge-critical'
    : (raw === 'suspicious' || raw === 'indicators_observed') ? 'badge-medium'
      : (raw === 'clean' || raw === 'benign') ? 'badge-ok'
        : 'badge-muted';
  return `<span class="badge ${tone} badge-verdict">${escapeHtml(value)}</span>`;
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

const STATIC_TRIAGE_VERDICTS = ['indicators_observed', 'no_indicators_in_declared_checks', 'inconclusive'];

function reportVerdict(report) {
  const aegis = report.aegis || {};
  if (aegis.status === 'completed' && aegis.verdict) return aegis.verdict;
  const det = report.detonation || {};
  if (det.status === 'completed' && det.verdict) return det.verdict;
  const st = report.static_triage && typeof report.static_triage === 'object' ? report.static_triage : {};
  const top = String(report.verdict || st.verdict || '').toLowerCase();
  if (STATIC_TRIAGE_VERDICTS.includes(top)) return top;
  return 'unknown';
}

function reportRisk(report) {
  const st = report.static_triage && typeof report.static_triage === 'object' ? report.static_triage : {};
  const risk = report.risk && typeof report.risk === 'object' ? report.risk : st.risk;
  if (risk && typeof risk === 'object') return risk;
  if (report.risk_status) {
    return {
      status: report.risk_status,
      score: report.risk_score,
      experimental: true,
      labeled_corpus: false,
      not_antivirus_verdict: true,
    };
  }
  return null;
}

function reportAnalysisStatus(report) {
  const st = report.static_triage && typeof report.static_triage === 'object' ? report.static_triage : {};
  return String(report.analysis_status || st.status || '').toLowerCase();
}

function reportScore(report) {
  const aegis = report.aegis || {};
  if (aegis.status === 'completed' && Number.isFinite(Number(aegis.score))) return Number(aegis.score);
  const det = report.detonation || {};
  if (det.status === 'completed' && det.score != null && Number.isFinite(Number(det.score))) return Number(det.score);
  const risk = reportRisk(report);
  if (risk && risk.status === 'scored' && risk.score != null && Number.isFinite(Number(risk.score))) return Number(risk.score);
  return null;
}

function htmlList(items) {
  const values = Array.isArray(items) ? items : [];
  if (!values.length) return '';
  return `<ul style="margin:.25rem 0 0;padding-left:1.1rem;">${values.map((item) => {
    if (item && typeof item === 'object') {
      const name = item.name || item.rule || item.id || '';
      const status = item.status ? `[${item.status}] ` : '';
      const detail = item.detail || item.category || item.severity || '';
      return `<li><span class="mono">${escapeHtml(name)}</span> ${escapeHtml(status)}${escapeHtml(detail)}</li>`;
    }
    return `<li>${escapeHtml(String(item))}</li>`;
  }).join('')}</ul>`;
}

function renderStaticTriage(report) {
  const st = report.static_triage && typeof report.static_triage === 'object' ? report.static_triage : {};
  const hasStatic = report.analysis_status || st.status || report.risk || st.risk
    || (report.coverage && typeof report.coverage === 'object');
  if (!hasStatic) return '';

  const status = reportAnalysisStatus(report) || 'unknown';
  const statusTone = status === 'complete' ? 'badge-ok'
    : status === 'partial' ? 'badge-medium'
      : status === 'error' ? 'badge-critical' : 'badge-muted';
  const statusReason = report.status_reason || st.status_reason || '';
  const verdict = reportVerdict(report);
  const verdictReason = report.verdict_reason || st.verdict_reason || '';
  const confidence = report.confidence || st.confidence || '—';
  const confidenceReason = report.confidence_reason || st.confidence_reason || '';
  const nextStep = report.next_step || st.next_step || '';
  const risk = reportRisk(report);
  const coverage = report.coverage && typeof report.coverage === 'object'
    ? report.coverage
    : (st.coverage && typeof st.coverage === 'object' ? st.coverage : {});
  const summary = st.summary && typeof st.summary === 'object' ? st.summary : {};
  const parser = (report.parser && typeof report.parser === 'object' ? report.parser : null)
    || (coverage.parser && typeof coverage.parser === 'object' ? coverage.parser : null)
    || (st.parser && typeof st.parser === 'object' ? st.parser : {});
  const parserKind = parser.kind || '';
  const formats = Array.isArray(coverage.formats) ? coverage.formats : [];
  const checks = Array.isArray(coverage.checks) ? coverage.checks : [];
  const indicators = (report.indicators && typeof report.indicators === 'object' ? report.indicators : null)
    || (st.indicators && typeof st.indicators === 'object' ? st.indicators : null)
    || {};
  const findings = Array.isArray(st.findings) ? st.findings : [];
  const networkLiterals = (st.network_literals && typeof st.network_literals === 'object' ? st.network_literals : null)
    || (report.network_literals && typeof report.network_literals === 'object' ? report.network_literals : null)
    || {};

  const metaRows = [
    `<div class="kv-row"><span>Analysis status: ${triageStatusBadge(status)}</span>${statusReason ? `<span class="muted">${escapeHtml(statusReason)}</span>` : ''}</div>`,
    `<div class="kv-row"><span>Technical judgement: ${verdictBadge(verdict)}</span>${verdictReason ? `<span class="muted">${escapeHtml(verdictReason)}</span>` : ''}</div>`,
    `<div class="kv-row"><span>Confidence: <strong>${escapeHtml(confidence)}</strong></span>${confidenceReason ? `<span class="muted">${escapeHtml(confidenceReason)}</span>` : ''}</div>`,
  ].join('');

  let riskHtml;
  if (!risk) {
    riskHtml = '<p class="muted" style="margin:0;">No risk assessment block returned — not assessed (not zero, not safe).</p>';
  } else if (risk.status === 'scored' && risk.score != null) {
    const contributors = Array.isArray(risk.contributors) ? risk.contributors : [];
    riskHtml = `
      <p style="margin:0;"><strong>Experimental risk score: ${escapeHtml(risk.score)}/100</strong>${risk.scale ? ` <span class="muted">(${escapeHtml(risk.scale)})</span>` : ''}</p>
      <div class="notice warn">Experimental/lab-only risk score: experimental=${escapeHtml(String(risk.experimental ?? false))}; labeled_corpus=${escapeHtml(String(risk.labeled_corpus ?? false))}; not_antivirus_verdict=${escapeHtml(String(risk.not_antivirus_verdict ?? true))}. This is not an antivirus verdict and not a probability of maliciousness.</div>
      ${risk.reason ? `<p class="muted" style="margin:.3rem 0 0;">${escapeHtml(risk.reason)}</p>` : ''}
      ${contributors.length ? `<div class="section-label" style="margin:.4rem 0 .2rem;">Contributors</div>${htmlList(contributors.map((c) => ({
        name: c && (c.rule || c.id) ? (c.rule || c.id) : 'indicator', status: `count=${c && c.count != null ? c.count : '—'}`, detail: `weight=${c && c.weight != null ? c.weight : '—'}${c && c.note ? ` — ${c.note}` : ''}`,
      })))}` : ''}
      ${risk.methodology && typeof risk.methodology === 'object' ? `<p class="muted" style="margin:.3rem 0 0;">Methodology: ${escapeHtml(risk.methodology.id || 'unknown')} v${escapeHtml(risk.methodology.version || '—')}</p>` : ''}`;
  } else {
    riskHtml = `<p style="margin:0;"><strong>Risk: ${escapeHtml(risk.status || 'not_assessed')}</strong> — score=null (not assessed, not zero, not safe)</p>
      <p class="muted" style="margin:.2rem 0 0;">experimental=${escapeHtml(String(risk.experimental ?? false))}; labeled_corpus=${escapeHtml(String(risk.labeled_corpus ?? false))}; not_antivirus_verdict=${escapeHtml(String(risk.not_antivirus_verdict ?? true))}</p>
      ${risk.reason ? `<p class="muted" style="margin:.3rem 0 0;">${escapeHtml(risk.reason)}</p>` : ''}`;
  }

  const coverageBits = [];
  if (formats.length) coverageBits.push(`<div class="kv-row"><span>Formats: ${renderChips(formats)}</span></div>`);
  if (parser && Object.keys(parser).length) {
    const parserText = [parser.kind ? `kind=${parser.kind}` : '', parser.language ? `language=${parser.language}` : '', parser.name ? `name=${parser.name}` : '', parser.version ? `version=${parser.version}` : ''].filter(Boolean).join(' · ');
    if (parserText) coverageBits.push(`<div class="kv-row"><span>Parser: <span class="mono">${escapeHtml(parserText)}</span></span>${parser.note ? `<span class="muted">${escapeHtml(parser.note)}</span>` : ''}</div>`);
  }
  if (checks.length) {
    const ran = checks.filter((c) => c && c.status === 'ran').length;
    const limited = checks.filter((c) => c && c.status === 'limit').length;
    const skipped = checks.filter((c) => c && c.status === 'skipped').length;
    coverageBits.push(`<div><div class="section-label" style="margin-bottom:.2rem;">Checks (${checks.length}: ${ran} ran · ${limited} limited · ${skipped} skipped)</div>${htmlList(checks)}</div>`);
  } else {
    const run = Array.isArray(summary.checks_run) ? summary.checks_run : [];
    const lim = Array.isArray(summary.checks_limited) ? summary.checks_limited : [];
    const skip = Array.isArray(summary.checks_skipped) ? summary.checks_skipped : [];
    if (run.length) coverageBits.push(`<div><div class="section-label">Checks run</div>${renderChips(run)}</div>`);
    if (lim.length) coverageBits.push(`<div><div class="section-label">Checks limited</div>${renderChips(lim)}</div>`);
    if (skip.length) coverageBits.push(`<div><div class="section-label">Checks skipped</div>${renderChips(skip)}</div>`);
  }
  const limits = (coverage.limits && typeof coverage.limits === 'object' ? coverage.limits : null)
    || (report.limits && typeof report.limits === 'object' ? report.limits : null)
    || (st.limits && typeof st.limits === 'object' ? st.limits : null);
  if (limits) {
    coverageBits.push(`<details data-testid="analysis-limits"><summary>Scan limits</summary><pre>${escapeHtml(JSON.stringify(limits, null, 2))}</pre></details>`);
  } else {
    coverageBits.push('<p class="muted" style="margin:.2rem 0 0;">Scan limits not reported by API — unknown.</p>');
  }
  const coverageHtml = coverageBits.length ? coverageBits.join('') : '<p class="muted" style="margin:0;">Coverage not reported by API — unknown.</p>';

  const indicatorRules = Array.isArray(indicators.rules) ? indicators.rules : [];
  const iocsCounts = indicators.iocs_counts && typeof indicators.iocs_counts === 'object' ? indicators.iocs_counts : {};
  const iocCountBits = Object.entries(iocsCounts)
    .filter(([, value]) => value != null)
    .map(([key, value]) => `${key}=${String(value)}`);
  const indicatorsHtml = `
    <p style="margin:0;">findings_count=${escapeHtml(String(indicators.findings_count ?? 'not reported'))} · network_literals_count=${escapeHtml(String(indicators.network_literals_count ?? 'not reported'))}</p>
    ${indicatorRules.length ? `<div class="kv-row"><span>Rules: ${renderChips(indicatorRules)}</span></div>` : '<p class="muted" style="margin:.2rem 0 0;">No indicator rules reported.</p>'}
    ${iocCountBits.length ? `<p class="muted" style="margin:.2rem 0 0;">IOC counts: <span class="mono">${escapeHtml(iocCountBits.join(' · '))}</span></p>` : ''}`;

  const findingsHtml = findings.length
    ? `<div class="finding-list">${findings.map((f) => {
      if (!f || typeof f !== 'object') return `<div class="finding"><div class="finding-detail">${escapeHtml(String(f))}</div></div>`;
      const loc = [];
      if (f.line != null) loc.push(`line ${String(f.line)}${f.column != null ? `:${String(f.column)}` : ''}`);
      if (f.offset != null) loc.push(`offset ${String(f.offset)}${f.end_offset != null ? `–${String(f.end_offset)}` : ''}`);
      const provKind = f.provenance && typeof f.provenance === 'object' ? f.provenance.kind : '';
      return `<div class="finding" data-testid="analysis-finding">
        <div class="finding-title">
          ${severityBadge(f.severity)}
          <span class="mono">${escapeHtml(String(f.rule || f.id || 'finding'))}</span>
          ${f.category ? `<span class="badge badge-info">${escapeHtml(String(f.category))}</span>` : ''}
        </div>
        ${loc.length ? `<div class="mini-row mono muted">${escapeHtml(loc.join(' · '))}</div>` : ''}
        ${f.evidence ? `<div class="finding-detail mono">${escapeHtml(String(f.evidence))}</div>` : ''}
        <div class="text-xs muted">source=${escapeHtml(String(f.source || '—'))}${provKind ? ` · provenance.kind=${escapeHtml(String(provKind))}` : ''}</div>
      </div>`;
    }).join('')}</div>`
    : '<p class="muted" style="margin:0;">No findings reported in static_triage.findings.</p>';

  const literalGroups = ['urls', 'domains', 'ips'].map((key) => {
    const values = Array.isArray(networkLiterals[key]) ? networkLiterals[key].map(String) : [];
    if (!values.length) return '';
    return `<div><div class="section-label" style="margin-bottom:.2rem;">Network literals — ${escapeHtml(key)} (${values.length})</div>${renderChips(values)}</div>`;
  }).filter(Boolean);
  const networkLiteralsHtml = literalGroups.length
    ? literalGroups.join('')
    : '<p class="muted" style="margin:0;">No network literals reported.</p>';

  const content = `
    ${metaRows}
    ${parserKind ? `<div class="kv-row"><span>Parser kind: <span class="mono">${escapeHtml(String(parserKind))}</span>${parser.kind === 'generic' ? ' — generic parser, status partial; language-specific checks skipped' : ''}</span></div>` : ''}
    <div><div class="section-label" style="margin-bottom:.3rem;">Risk (experimental — not an antivirus verdict)</div>${riskHtml}</div>
    <div><div class="section-label" style="margin-bottom:.3rem;">Coverage and checks</div>${coverageHtml}</div>
    <div><div class="section-label" style="margin-bottom:.3rem;">Indicators summary</div>${indicatorsHtml}</div>
    <div><div class="section-label" style="margin-bottom:.3rem;">Static findings (${findings.length})</div>${findingsHtml}</div>
    <div><div class="section-label" style="margin-bottom:.3rem;">Network literals</div>${networkLiteralsHtml}</div>
    <div data-testid="analysis-next-step"><div class="section-label" style="margin-bottom:.3rem;">Next step</div><p style="margin:0;">${escapeHtml(nextStep || 'Next step not provided by API.')}</p></div>`;
  return reportSection('Static triage (Kraken static)', triageStatusBadge(status), content);
}

function requestedEngineIds(report) {
  if (Array.isArray(report.requested_engines) && report.requested_engines.length) {
    return report.requested_engines;
  }
  return ['kraken'];
}

function chipValue(value) {
  if (value && typeof value === 'object') {
    const main = value.format || value.name || value.kind || value.label || value.id || value.rule || '';
    const status = value.status || '';
    if (main || status) return [main, status].filter(Boolean).join(' — ');
    return JSON.stringify(value);
  }
  return String(value);
}

function renderChips(values, max = 60) {
  if (!Array.isArray(values) || !values.length) return '';
  const shown = values.slice(0, max);
  const extra = values.length - shown.length;
  return `<div class="chip-list">${shown.map((v) => `<span class="chip">${escapeHtml(chipValue(v))}</span>`).join('')}`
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

function detonationAuxHtml(det) {
  const bits = [];
  const rows = [];
  if (det.adapter_status != null) rows.push(`adapter_status=${escapeHtml(String(det.adapter_status))}`);
  if (det.status != null) rows.push(`status=${escapeHtml(String(det.status))}`);
  if (typeof det.partial === 'boolean') rows.push(`partial=${escapeHtml(String(det.partial))}`);
  if (det.run_id != null) rows.push(`run_id=<span class="mono">${escapeHtml(String(det.run_id))}</span>`);
  if (det.timeout_s != null) rows.push(`timeout_s=${escapeHtml(String(det.timeout_s))}`);
  if (det.reason) rows.push(`reason=${escapeHtml(String(det.reason))}`);
  if (det.error) rows.push(`error=${escapeHtml(String(det.error))}`);
  if (rows.length) {
    bits.push(`<div class="kv-row"><span class="mono">${rows.join(' · ')}</span></div>`);
  }
  if (det.lifecycle && Array.isArray(det.lifecycle) && det.lifecycle.length) {
    const events = det.lifecycle.slice(0, 30).map((ev) => {
      if (!ev || typeof ev !== 'object') return escapeHtml(String(ev));
      const safe = ['http_status', 'state', 'poll', 'run_id', 'bytes']
        .filter((k) => ev[k] != null)
        .map((k) => `${k}=${String(ev[k])}`)
        .join(', ');
      return `<li><span class="mono">${escapeHtml(String(ev.stage || 'event'))}</span> ${escapeHtml(String(ev.status || ''))}${ev.at ? ` · ${escapeHtml(String(ev.at))}` : ''}${safe ? ` <span class="muted">${escapeHtml(safe)}</span>` : ''}</li>`;
    }).join('');
    bits.push(`<div><div class="section-label" style="margin-bottom:.2rem;">Lifecycle (${det.lifecycle.length})</div><ul style="margin:0;padding-left:1.1rem;">${events}</ul></div>`);
  }
  if (det.artifacts && typeof det.artifacts === 'object') {
    const entries = Object.entries(det.artifacts);
    if (entries.length) {
      const artifactHtml = entries.map(([key, value]) => {
        if (!value || typeof value !== 'object') return `<div class="mini-row"><span class="mono">${escapeHtml(key)}</span>: ${escapeHtml(String(value))}</div>`;
        const detailKeys = ['run_id', 'source', 'provenance', 'sha256', 'sample_sha256', 'size', 'bounded', 'executed_in_web_process'];
        const detail = detailKeys.filter((k) => value[k] != null).map((k) => `${k}=${String(value[k])}`).join(' · ');
        return `<div class="mini-row"><span class="mono">${escapeHtml(key)}</span>${detail ? ` <span class="muted">${escapeHtml(detail)}</span>` : ''}</div>`;
      }).join('');
      bits.push(`<div><div class="section-label" style="margin-bottom:.2rem;">Artifacts (${entries.length})</div><div class="mini-list">${artifactHtml}</div></div>`);
    }
  }
  if (det.report_summary && typeof det.report_summary === 'object') {
    const summaryKeys = ['processes', 'dns_queries', 'behaviors', 'mitre_techniques', 'report_sha256'];
    const summary = summaryKeys.filter((k) => det.report_summary[k] != null).map((k) => `${k}=${typeof det.report_summary[k] === 'object' ? JSON.stringify(det.report_summary[k]) : String(det.report_summary[k])}`).join(' · ');
    if (summary) bits.push(`<p class="muted" style="margin:.2rem 0 0;">Report summary: <span class="mono">${escapeHtml(summary)}</span></p>`);
  }
  return bits.join('');
}

function renderDetonationSection(report, requested) {
  const det = report.detonation;
  const label = engineLabel('detonation');
  if (!det) {
    return reportSection(label, '<span class="badge badge-muted">No result</span>',
      '<p class="muted" style="margin:0;">No sandbox result was stored for this job.</p>');
  }
  const status = String(det.status || 'unknown');
  const aux = detonationAuxHtml(det);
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
      ${aux}
      <div><div class="section-label" style="margin-bottom:.3rem;">Process tree (${tree.length})</div>${treeHtml}</div>
      <div><div class="section-label" style="margin-bottom:.3rem;">DNS history (${dns.length})</div>${dnsHtml}</div>
      <div><div class="section-label" style="margin-bottom:.3rem;">Behaviour (${behavior.length})</div>${behaviorHtml}</div>
      <div><div class="section-label" style="margin-bottom:.3rem;">ATT&amp;CK techniques (${mitre.length})</div>${mitreHtml}</div>`);
  }
  if (status === 'partial') {
    return reportSection(label, '<span class="badge badge-medium">Partial — not completed</span>', `
      <div class="notice warn">Sandbox detonation did not complete (partial=true): ${escapeHtml(det.reason || det.error || 'reason not reported')}. Dynamic results are incomplete and must not be treated as a completed detonation. Static results are still available.</div>
      ${aux}`);
  }
  if (status === 'error') {
    return reportSection(label, '<span class="badge badge-critical">Error — not detonated</span>', `
      <div class="notice warn">Sandbox detonation returned an error: ${escapeHtml(det.reason || det.error || 'unknown error')}. No dynamic result is available; static results are still available.</div>
      ${aux}`);
  }
  if (status === 'failed') {
    return reportSection(label, '<span class="badge badge-critical">Failed</span>', `
      <div class="notice warn">Sandbox analysis failed: ${escapeHtml(det.reason || det.error || 'unknown error')}. Static results are still available.</div>
      ${aux}`);
  }
  if (status === 'disabled' || status === 'unavailable' || status === 'not_configured') {
    const reason = det.reason || det.adapter_status || 'not configured';
    return reportSection(label, `<span class="badge badge-muted">${status === 'unavailable' ? 'Unavailable' : 'Disabled'}</span>`,
      `<div class="notice warn">Sandbox/detonation is not available on this deployment: ${escapeHtml(reason)}. It is not ready and the sample was not executed. Static results are still available.</div>${aux}`);
  }
  if (status === 'not_run') {
    return reportSection(label, '<span class="badge badge-muted">Not run</span>',
      `<p class="muted" style="margin:0;">Sandbox detonation was not run${det.reason ? `: ${escapeHtml(det.reason)}` : ''}. Static results are still available.</p>${aux}`);
  }
  if (status === 'not_requested') {
    return reportSection(label, '<span class="badge badge-muted">Not requested</span>',
      `<p class="muted" style="margin:0;">This scan used static engines only. The sample was not executed.</p>${aux}`);
  }
  return reportSection(label, `<span class="badge badge-muted">${escapeHtml(status)}</span>`,
    `<p class="muted" style="margin:0;">Sandbox result status: ${escapeHtml(status)}.</p>${aux}`);
}

function renderArchiveSection(report) {
  const st = report.static_triage && typeof report.static_triage === 'object' ? report.static_triage : {};
  const archive = report.archive && typeof report.archive === 'object'
    ? report.archive
    : (st.archive && typeof st.archive === 'object' ? st.archive : null);
  if (!archive) return '';
  const status = String(archive.status || 'unknown').toLowerCase();
  const tone = status === 'complete' ? 'badge-ok' : status === 'partial' ? 'badge-medium' : status === 'error' ? 'badge-critical' : 'badge-muted';
  const reasons = Array.isArray(archive.reasons) ? archive.reasons : [];
  const rows = [
    ['format', archive.format != null ? String(archive.format) : 'not reported'],
    ['status', archive.status != null ? String(archive.status) : 'not reported'],
    ['entries_seen', archive.entries_seen != null ? String(archive.entries_seen) : 'not reported'],
    ['extracted_to_disk', archive.extracted_to_disk != null ? String(archive.extracted_to_disk) : 'not reported'],
    ['bomb_suspected', archive.bomb_suspected != null ? String(archive.bomb_suspected) : 'not reported'],
    ['nested_archives', archive.nested_archives != null ? String(archive.nested_archives) : 'not reported'],
  ];
  if (archive.encrypted_entries != null) rows.push(['encrypted_entries', String(archive.encrypted_entries)]);
  if (archive.malformed != null) rows.push(['malformed', String(archive.malformed)]);
  const content = `
    <div class="kv-row">${rows.map(([k, v]) => `<span><span class="muted">${escapeHtml(k)}=</span><span class="mono">${escapeHtml(v)}</span></span>`).join('')}</div>
    ${archive.extracted_to_disk === false ? '<p class="muted" style="margin:.2rem 0 0;">Archive entries are inspected in memory only; nothing is extracted to disk by Kraken.</p>' : ''}
    ${archive.bomb_suspected === true ? '<div class="notice warn">Compression-ratio bomb suspected; decompression was bounded and the report may be partial.</div>' : ''}
    <div class="section-label" style="margin:.4rem 0 .2rem;">Reasons (${reasons.length})</div>
    ${reasons.length ? `<ul style="margin:0;padding-left:1.1rem;">${reasons.map((r) => `<li>${escapeHtml(String(r))}</li>`).join('')}</ul>` : '<p class="muted" style="margin:0;">No archive reason reported.</p>'}`;
  return reportSection('Archive (bounded, in memory)', `<span class="badge ${tone}">${escapeHtml(status)}</span>`, content);
}

function sandboxAwarenessHtml(sa) {
  if (!sa || typeof sa !== 'object') {
    return '<p class="muted" style="margin:0;">sandbox_awareness not reported — not assessed, not safe.</p>';
  }
  const rawStatus = String(sa.status || 'unknown').toLowerCase();
  let label;
  if (rawStatus === 'not_assessed') label = 'not assessed — inconclusive (never safe)';
  else if (rawStatus === 'inconclusive') label = 'inconclusive — not safe';
  else if (rawStatus === 'possible_evasion') label = 'possible evasion (requires validated guest telemetry)';
  else label = `${rawStatus} — not treated as safe`;
  const fields = Array.isArray(sa.observable_evidence_fields) ? sa.observable_evidence_fields.map(String) : [];
  const guest = sa.guest_telemetry && typeof sa.guest_telemetry === 'object' ? sa.guest_telemetry : {};
  return `
    <p style="margin:0;"><strong>Sandbox awareness:</strong> <span data-testid="analysis-sandbox-awareness">${escapeHtml(label)}</span></p>
    ${sa.reason ? `<p class="muted" style="margin:.2rem 0 0;">${escapeHtml(String(sa.reason))}</p>` : ''}
    <p class="muted" style="margin:.2rem 0 0;">no_activity_is_not_safe=${escapeHtml(String(sa.no_activity_is_not_safe ?? true))} · detection_guaranteed=${escapeHtml(String(sa.detection_guaranteed ?? false))} · guest_telemetry.connected=${escapeHtml(String(guest.connected ?? false))}${guest.source ? ` · source=${escapeHtml(String(guest.source))}` : ''}</p>
    ${fields.length ? `<div class="kv-row"><span>Observable evidence fields: ${renderChips(fields)}</span></div>` : ''}`;
}

function renderAegisSummarySection(report) {
  const summary = report.aegis_summary && typeof report.aegis_summary === 'object' ? report.aegis_summary : null;
  if (!summary) return '';
  const schema = String(summary.schema || 'not reported');
  const risk = summary.risk && typeof summary.risk === 'object' ? summary.risk : null;
  const indicators = summary.indicators && typeof summary.indicators === 'object' ? summary.indicators : null;
  const coverage = summary.coverage && typeof summary.coverage === 'object' ? summary.coverage : null;
  const provenance = summary.provenance && typeof summary.provenance === 'object' ? summary.provenance : null;
  const provenanceBits = provenance
    ? ['engine', 'version', 'method', 'report_provenance', 'analyzed_at'].filter((k) => provenance[k] != null).map((k) => `${k}=${String(provenance[k])}`).join(' · ')
    : '';
  const coverageBits = coverage
    ? [
      Array.isArray(coverage.formats) && coverage.formats.length ? `formats=${coverage.formats.map(chipValue).join(',')}` : '',
      Array.isArray(coverage.checks_run) ? `checks_run=${coverage.checks_run.length}` : '',
      Array.isArray(coverage.checks_limited) ? `checks_limited=${coverage.checks_limited.length}` : '',
      Array.isArray(coverage.checks_skipped) ? `checks_skipped=${coverage.checks_skipped.length}` : '',
      coverage.parser && typeof coverage.parser === 'object' ? `parser=${[coverage.parser.kind, coverage.parser.name, coverage.parser.version].filter(Boolean).join('/')}` : '',
    ].filter(Boolean).join(' · ')
    : '';
  const indicatorBits = indicators
    ? `findings_count=${indicators.findings_count ?? 'not reported'} · network_literals_count=${indicators.network_literals_count ?? 'not reported'}`
    : '';
  const rules = indicators && Array.isArray(indicators.rules) ? indicators.rules.map(String) : [];
  const content = `
    <div class="kv-row"><span>Schema: <span class="mono">${escapeHtml(schema)}</span></span>${summary.run_id != null ? `<span>run_id: <span class="mono">${escapeHtml(String(summary.run_id))}</span></span>` : ''}${summary.status ? `<span>status: <span class="mono">${escapeHtml(String(summary.status))}</span></span>` : ''}</div>
    <p class="muted" style="margin:.2rem 0 0;">Local Kraken report summary (proposal schema kraken.analysis_summary.v1; not a live outbox/interop claim). sample_bytes_included=${escapeHtml(String(summary.sample_bytes_included ?? false))} · secrets_included=${escapeHtml(String(summary.secrets_included ?? false))} · not_antivirus_verdict=${escapeHtml(String(summary.not_antivirus_verdict ?? true))}</p>
    <div class="kv-row"><span>Verdict: ${verdictBadge(summary.verdict)}</span>${summary.verdict_reason ? `<span class="muted">${escapeHtml(String(summary.verdict_reason))}</span>` : ''}</div>
    <div class="kv-row"><span>Confidence: <strong>${escapeHtml(String(summary.confidence || 'not reported'))}</strong></span>${summary.confidence_reason ? `<span class="muted">${escapeHtml(String(summary.confidence_reason))}</span>` : ''}</div>
    ${risk ? `<p style="margin:.2rem 0 0;">Risk: <strong>${escapeHtml(String(risk.status || 'not_assessed'))}</strong> · score=${escapeHtml(String(risk.score == null ? 'null' : risk.score))} · experimental=${escapeHtml(String(risk.experimental ?? false))} · labeled_corpus=${escapeHtml(String(risk.labeled_corpus ?? false))}${risk.methodology_id ? ` · methodology=${escapeHtml(String(risk.methodology_id))} v${escapeHtml(String(risk.methodology_version || '—'))}` : ''}${risk.reason ? ` — ${escapeHtml(String(risk.reason))}` : ''}</p>` : ''}
    ${coverageBits ? `<p class="muted" style="margin:.2rem 0 0;">Coverage: <span class="mono">${escapeHtml(coverageBits)}</span></p>` : ''}
    ${indicatorBits ? `<p class="muted" style="margin:.2rem 0 0;">Indicators: <span class="mono">${escapeHtml(indicatorBits)}</span></p>` : ''}
    ${rules.length ? `<div class="kv-row"><span>Rules: ${renderChips(rules)}</span></div>` : ''}
    ${provenanceBits ? `<p class="muted" style="margin:.2rem 0 0;">Provenance: <span class="mono">${escapeHtml(provenanceBits)}</span></p>` : ''}
    <div style="margin-top:.3rem;"><div class="section-label" style="margin-bottom:.2rem;">Sandbox awareness (never safe)</div>${sandboxAwarenessHtml(summary.sandbox_awareness)}</div>`;
  return reportSection('Aegis summary (kraken.analysis_summary.v1)', '<span class="badge badge-muted">Additive local summary</span>', content);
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
  const stForLimits = report.static_triage && typeof report.static_triage === 'object' ? report.static_triage : {};
  const limitations = Array.isArray(report.limitations) ? report.limitations
    : (Array.isArray(stForLimits.limitations) ? stForLimits.limitations : []);

  const risk = reportRisk(report);
  const analysisStatus = reportAnalysisStatus(report);
  const statusTone = analysisStatus === 'complete' ? 'badge-ok'
    : analysisStatus === 'partial' ? 'badge-medium'
      : analysisStatus === 'error' ? 'badge-critical' : 'badge-muted';
  let scoreCardLabel = 'Score';
  let scoreCardValue = score == null ? '—' : `${escapeHtml(score)} / 100`;
  if (risk) {
    scoreCardLabel = 'Risk score (experimental)';
    if (risk.status === 'scored' && risk.score != null) {
      scoreCardValue = `${escapeHtml(risk.score)} / 100 <span class="muted">experimental; not an antivirus verdict; labeled_corpus=${escapeHtml(String(risk.labeled_corpus ?? false))}</span>`;
    } else {
      scoreCardValue = `<span class="muted">Not assessed (score=null, not zero)</span>`;
    }
  }
  const summaryStats = [
    ['Verdict', verdictBadge(verdict)],
    ['Analysis status', analysisStatus ? `<span class="badge ${statusTone}">${escapeHtml(analysisStatus)}</span>` : '—'],
    [scoreCardLabel, scoreCardValue],
    ['Confidence', escapeHtml(report.confidence || '—')],
    ['Engines', escapeHtml(requested.map((id) => engineLabel(id)).join(' + '))],
    ['Provenance', `<span class="mono" style="font-size:.68rem;font-weight:500;">${escapeHtml(report.provenance || '—')}</span>`],
    ['Analysed', `<span style="font-weight:500;">${escapeHtml(fmtDate(report.analyzed_at || row.finished_at))}</span>`],
  ];
  const summaryHtml = `<div class="report-summary">${summaryStats.map(([k, v]) => `
    <div class="report-stat"><div class="k">${escapeHtml(k)}</div><div class="v">${v}</div></div>`).join('')}</div>`;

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
    <div><div class="section-label" style="margin-bottom:.3rem;">Archive manifest (${zipEntries.length})</div>${zipHtml}</div>
    ${sigma ? `<details><summary>Candidate Sigma rule (requires analyst review)</summary><pre>${escapeHtml(sigma)}</pre></details>` : ''}
    ${limitations.length ? `<div><div class="section-label" style="margin-bottom:.3rem;">Limitations</div><ul style="margin:0;padding-left:1.1rem;color:var(--k-muted-foreground);">${limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul></div>` : ''}`;

  const krakenBadge = analysisStatus
    ? `<span class="badge ${statusTone}">${escapeHtml(analysisStatus)}</span>`
    : '<span class="badge badge-ok">Completed</span>';
  const sections = [
    summaryHtml + verdictExplanation(report),
    renderStaticTriage(report),
    renderArchiveSection(report),
    iocSection,
    reportSection(engineLabel('kraken'), krakenBadge, krakenContent),
    renderAegisSection(report, requested),
    renderDetonationSection(report, requested),
    renderAegisSummarySection(report),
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
    tbody.innerHTML = '<tr><td colspan="5" class="empty-row">No analysis jobs yet. Upload a sample to start one.</td></tr>';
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
      const risk = reportRisk(report);
      const score = reportScore(report);
      const analysisStatus = reportAnalysisStatus(report);
      const staticOnly = !((report.aegis || {}).status === 'completed')
        && !((report.detonation || {}).status === 'completed');
      const hints = [];
      if (staticOnly) hints.push('static triage only');
      if (analysisStatus && analysisStatus !== 'complete') hints.push(`analysis ${analysisStatus}`);
      let scoreText = '';
      if (risk) {
        scoreText = risk.status === 'scored' && risk.score != null
          ? `risk ${escapeHtml(risk.score)}/100 (experimental)`
          : 'risk not assessed';
      } else if (score != null) {
        scoreText = `score ${escapeHtml(score)}/100`;
      }
      resultHtml = `<span class="job-verdict">${verdictBadge(verdict)}${scoreText ? `<span class="text-xs muted">${scoreText}</span>` : ''}${hints.length ? `<span class="text-xs muted">${escapeHtml(hints.join(' · '))}</span>` : ''}</span>`;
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
        <td class="right whitespace-nowrap">${actions}</td>
      </tr>`;
  }).join('');
}

async function loadJobs(showLoading = false) {
  if (jobsLoading) return;
  jobsLoading = true;
  const tbody = document.getElementById('analysis-body');
  if (showLoading && tbody && !analysisReports.size) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-row">Loading analysis jobs…</td></tr>';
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
    await analysisApi(`/analysis-jobs/${encodeURIComponent(deleteBtn.dataset.job)}`, { method: 'DELETE' });
    await loadJobs();
  } catch (error) {
    showJobsError(`Delete failed: ${error.message}`);
    deleteBtn.disabled = false;
  }
});

loadCapabilities();
loadJobs(true);
