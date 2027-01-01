requireAuth();

const analysisReports = new Map();
const engineCaps = new Map();
let engineDefaults = ['kraken'];
let capabilitiesLoaded = false;
let capabilitiesFailed = false;
let jobsRequestId = 0;
let jobsPage = 1;
let jobsTotal = 0;
let jobsPageSize = 50;
const JOBS_PAGE_SIZE = 50;
let pollTimer = null;
let currentReportJob = null;
let currentReportDigest = null;
const compareSelection = new Set();
const EXPORT_LABELS = {
  json: 'JSON', markdown: 'Markdown', 'ioc-csv': 'IOC CSV', stix: 'STIX 2.1',
};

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

async function analysisRequest(path, options = {}) {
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
  return res;
}

async function analysisApi(path, options = {}) {
  const res = await analysisRequest(path, options);
  return res.status === 204 ? null : res.json();
}

async function analysisApiWithMeta(path, options = {}) {
  const res = await analysisRequest(path, options);
  const data = res.status === 204 ? null : await res.json();
  const intHeader = (name) => {
    const raw = res.headers.get(name);
    if (raw == null || raw === '') return null;
    const value = Number(raw);
    return Number.isInteger(value) && value >= 0 ? value : null;
  };
  return {
    data,
    total: intHeader('X-Total-Count'),
    page: intHeader('X-Page'),
    pageSize: intHeader('X-Page-Size'),
  };
}

function fmtBytes(value) {
  if (value == null || value === '') return '—';
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtDate(value) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short' });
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

function showBundleMessage(message, tone) {
  const el = document.getElementById('analysis-bundle-msg');
  if (!el) return;
  el.textContent = message || '';
  if (!message) {
    el.className = 'field-hint hidden';
    return;
  }
  el.className = tone === 'error' ? 'notice error' : tone === 'ok' ? 'notice ok' : 'field-hint';
  el.setAttribute('role', tone === 'error' ? 'alert' : 'status');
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
    const profiles = managed && managed.profiles ? managed.profiles : {};
    const activeProfile = profile || null;
    const deceptionProfile = profiles.high_interaction || null;
    const deceptionActive = Boolean(deceptionProfile && deceptionProfile.status === 'available');
    if (activeProfile && activeProfile.status !== 'available') {
      const reason = activeProfile.reason || (managed && managed.runtime_implemented
        ? 'dynamic analysis profile is not available'
        : 'VM runtime not implemented');
      const separation = deceptionActive
        ? ' The two managed VM profiles are separate: Deception does not enable sample detonation.'
        : '';
      managedVmEl.textContent = `Managed VM profiles are unavailable on this host: ${reason}.${separation} Static analysis remains available; the retired lab is not a VM sandbox and is not used as fallback; no in-process sandbox fallback is used.`;
    } else if (activeProfile && activeProfile.status === 'available') {
      managedVmEl.textContent = '';
      managedVmEl.textContent = '';
    } else if (managed && (managed.status === 'blocked' || (managed.egress_policy && managed.egress_policy.verified === false))) {
      const reason = (profile && profile.reason) || (managed.egress_policy && managed.egress_policy.reason) || 'egress deny-by-default is not verified';
      managedVmEl.textContent = `Managed VM profiles are blocked: ${reason}. Static analysis remains available; the native lab is an in-process simulation, not a VM sandbox.`;
    } else if (managed) {
      const reason = (profile && profile.reason) || (Array.isArray(managed.reasons) && managed.reasons[0]) || 'approved golden image or KVM host is not ready';
      managedVmEl.textContent = `Managed VM profiles are unavailable on this host: ${reason}. Static analysis remains available; the native lab is an in-process simulation, not a VM sandbox.`;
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
  const retry = document.getElementById('analysis-capabilities-retry');
  if (retry) retry.disabled = true;
  try {
    applyCapabilities(await analysisApi('/analysis-capabilities'));
    if (retry) {
      retry.classList.add('hidden');
      retry.disabled = false;
    }
    const msg = document.getElementById('analysis-upload-msg');
    if (msg && /^Engine availability could not be loaded:/.test(msg.textContent || '')) {
      showUploadMessage('', '');
    }
  } catch (error) {
    capabilitiesFailed = true;
    const reason = 'engine capabilities could not be loaded';
    setEngineUnavailable('kraken', reason);
    setEngineUnavailable('aegis', reason);
    setEngineUnavailable('detonation', reason);
    const submit = document.getElementById('analysis-submit');
    if (submit) submit.disabled = true;
    showUploadMessage(`Engine availability could not be loaded: ${error.message}. Use Retry engine availability.`, 'error');
    if (retry) {
      retry.classList.remove('hidden');
      retry.disabled = false;
    }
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
    clean: 'clean — not a safety verdict',
    benign: 'benign — not a safety verdict',
    unknown: 'Not assessed (legacy/missing verdict)',
  };
  const value = labels[raw] || raw;
  // A verdict is never green: clean/benign legacy values are not safety
  // verdicts, and only malicious/suspicious carry stronger tones.
  const tone = raw === 'malicious' ? 'badge-critical'
    : (raw === 'suspicious' || raw === 'indicators_observed') ? 'badge-medium'
      : (raw === 'clean' || raw === 'benign') ? 'badge-medium'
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
  const st = report.static_triage && typeof report.static_triage === 'object' ? report.static_triage : {};
  const technicalReason = String(report.verdict_reason || st.verdict_reason || '');
  const reason = technicalReason
    ? `No top-level malicious/benign verdict was returned; technical judgement: ${technicalReason}`
    : staticOnly
      ? 'Legacy report without a technical judgement (no verdict field). Kraken static triage reports extracted indicators, coverage and limits, not a malicious/benign verdict. Re-run the file to generate the current static_triage verdict and explanation.'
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

// Analysis state is not a verdict: never use the green "ok" tone here.
function triageStatusBadge(status) {
  const value = String(status || 'not reported').toLowerCase();
  const tone = value === 'complete' ? 'badge-info'
    : value === 'partial' ? 'badge-medium'
      : value === 'error' ? 'badge-critical'
        : 'badge-muted';
  return `<span class="badge ${tone}">${escapeHtml(value)}</span>`;
}

function severityBadge(severity) {
  if (severity == null || String(severity).trim() === '') {
    return '<span class="badge badge-muted">not reported</span>';
  }
  const value = String(severity).toLowerCase();
  const tone = ['critical', 'high', 'medium', 'low', 'info'].includes(value)
    ? `badge-${value}`
    : 'badge-muted';
  return `<span class="badge ${tone}">${escapeHtml(value)}</span>`;
}

const STATIC_TRIAGE_VERDICTS = ['indicators_observed', 'no_indicators_in_declared_checks', 'inconclusive'];

function reportVerdict(report) {
  const aegis = report.aegis || {};
  if (aegis.status === 'completed' && aegis.verdict) return aegis.verdict;
  const hybrid = report.hybrid_assessment && typeof report.hybrid_assessment === 'object' ? report.hybrid_assessment : null;
  if (hybrid && hybrid.verdict && hybrid.dynamic && hybrid.dynamic.status === 'completed') return hybrid.verdict;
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

  const status = reportAnalysisStatus(report) || 'not reported';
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
  const statement = String(summary.statement || report.explanation || '');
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
      <p style="margin:0;"><strong>Experimental risk score: ${escapeHtml(risk.score)}/100</strong>${risk.band ? ` <span class="badge badge-info" data-testid="analysis-risk-band">band ${escapeHtml(String(risk.band))}</span>` : ''}${risk.scale ? ` <span class="muted">(${escapeHtml(risk.scale)})</span>` : ''}</p>
      <div class="notice warn">Experimental/lab-only risk score: experimental=${escapeHtml(String(risk.experimental ?? false))}; labeled_corpus=${escapeHtml(String(risk.labeled_corpus ?? false))}; not_antivirus_verdict=${escapeHtml(String(risk.not_antivirus_verdict ?? true))}. This is not an antivirus verdict and not a probability of maliciousness.</div>
      ${risk.reason ? `<p class="muted" style="margin:.3rem 0 0;">${escapeHtml(risk.reason)}</p>` : ''}
      ${Array.isArray(risk.explanation) && risk.explanation.length ? `<ul class="muted" data-testid="analysis-risk-explanation" style="margin:.3rem 0 0;padding-left:1.1rem;">${risk.explanation.map((line) => `<li>${escapeHtml(String(line))}</li>`).join('')}</ul>` : ''}
      ${(risk.formula || (risk.methodology && risk.methodology.formula)) ? `<p class="muted" style="margin:.3rem 0 0;">Formula: <span class="mono">${escapeHtml(String(risk.formula || risk.methodology.formula))}</span>${risk.raw_score != null ? ` · raw_score=${escapeHtml(String(risk.raw_score))} · capped=${escapeHtml(String(risk.capped ?? false))}` : ''}</p>` : ''}
      ${contributors.length ? `<div class="section-label" style="margin:.4rem 0 .2rem;">Contributors</div>${htmlList(contributors.map((c) => ({
        name: c && (c.rule || c.id) ? (c.rule || c.id) : 'indicator', status: `count=${c && c.count != null ? c.count : '—'}`, detail: `weight=${c && c.weight != null ? c.weight : '—'}${c && c.severity ? ` severity=${c.severity}` : ''}${c && c.note ? ` — ${c.note}` : ''}`,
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
        ${f.description ? `<div class="finding-detail">${escapeHtml(String(f.description))}</div>` : ''}
        ${f.explanation ? `<div class="finding-detail muted">${escapeHtml(String(f.explanation))}</div>` : ''}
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
    ${statement ? `<div class="notice" data-testid="analysis-explanation" style="margin:.4rem 0;"><strong>Explanation:</strong> ${escapeHtml(statement)}</div>` : ''}
    ${parserKind ? `<div class="kv-row"><span>Parser kind: <span class="mono">${escapeHtml(String(parserKind))}</span>${parser.kind === 'generic' ? ' — legacy/generic parser; re-run the analysis for format-specific checks' : ''}</span></div>` : ''}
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
  meta.push(`<span>Score: <strong>${aegis.score != null ? `${escapeHtml(aegis.score)}/100` : 'not reported'}</strong></span>`);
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
          <span class="muted">${f.findings_count != null ? `${escapeHtml(f.findings_count)} findings` : 'findings not reported'} · score ${f.score != null ? escapeHtml(f.score) : 'not reported'}</span>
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
  return reportSection(label, '<span class="badge badge-info">Completed</span>', content);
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
  if (det.provider != null) rows.push(`provider=${escapeHtml(String(det.provider))}`);
  if (det.adapter_status != null) rows.push(`adapter_status=${escapeHtml(String(det.adapter_status))}`);
  if (det.status != null) rows.push(`status=${escapeHtml(String(det.status))}`);
  if (typeof det.partial === 'boolean') rows.push(`partial=${escapeHtml(String(det.partial))}`);
  if (det.run_id != null) rows.push(`run_id=<span class="mono">${escapeHtml(String(det.run_id))}</span>`);
  if (det.timeout_s != null) rows.push(`timeout_s=${escapeHtml(String(det.timeout_s))}`);
  if (typeof det.executed_in_web_process === 'boolean') rows.push(`executed_in_web_process=${escapeHtml(String(det.executed_in_web_process))}`);
  if (det.reason) rows.push(`reason=${escapeHtml(String(det.reason))}`);
  if (det.error) rows.push(`error=${escapeHtml(String(det.error))}`);
  if (det.cleanup && typeof det.cleanup === 'object') {
    const residuals = Array.isArray(det.cleanup.residuals) ? det.cleanup.residuals : [];
    rows.push(`cleanup.status=${escapeHtml(String(det.cleanup.status || 'unknown'))}`);
    rows.push(`cleanup.verified=${escapeHtml(String(det.cleanup.verified ?? false))}`);
    rows.push(`cleanup.residuals=${escapeHtml(String(residuals.length))}`);
  }
  if (rows.length) {
    bits.push(`<div class="kv-row"><span class="mono">${rows.join(' · ')}</span></div>`);
  }
  if (det.preflight && typeof det.preflight === 'object') {
    const pre = det.preflight;
    const preRows = ['status', 'available', 'runtime_implemented', 'host_ready', 'reason']
      .filter((k) => pre[k] != null)
      .map((k) => `${k}=${String(pre[k])}`)
      .join(' · ');
    if (preRows) {
      bits.push(`<p class="muted" style="margin:.2rem 0 0;">Preflight: <span class="mono">${escapeHtml(preRows)}</span></p>`);
    }
  }
  const obs = det.observations && typeof det.observations === 'object' ? det.observations : {};
  const runtimeObs = det.runtime_observations && typeof det.runtime_observations === 'object'
    ? det.runtime_observations
    : (obs.runtime_observations && typeof obs.runtime_observations === 'object' ? obs.runtime_observations : null);
  const isolation = det.isolation && typeof det.isolation === 'object'
    ? det.isolation
    : (obs.isolation && typeof obs.isolation === 'object' ? obs.isolation : null);
  const isolationSource = isolation || runtimeObs;
  if (isolationSource) {
    const devices = Array.isArray(isolationSource.guest_network_devices) ? isolationSource.guest_network_devices.join(', ') : 'not reported';
    const probes = Array.isArray(isolationSource.egress_probes) ? isolationSource.egress_probes : [];
    const blocked = probes.filter((p) => p && p.blocked === true).length;
    const isoBits = [
      isolationSource.qemu_network != null ? `qemu_network=${String(isolationSource.qemu_network)}` : '',
      isolation ? `deny_by_default=${String(isolation.deny_by_default === true)}` : '',
      `guest_network_devices=${devices || 'none reported'}`,
      `egress_probes=${blocked}/${probes.length} blocked`,
    ].filter(Boolean).join(' · ');
    bits.push(`<p class="muted" style="margin:.2rem 0 0;">Isolation: <span class="mono">${escapeHtml(isoBits)}</span></p>`);
  }
  if (det.cleanup && typeof det.cleanup === 'object' && Array.isArray(det.cleanup.residuals) && det.cleanup.residuals.length) {
    const residualText = det.cleanup.residuals.map((r) => String(r)).join('; ');
    bits.push(`<div class="notice warn">Cleanup residuals: ${escapeHtml(residualText)}</div>`);
  }
  const obsBits = [];
  if (Array.isArray(obs.process_tree)) obsBits.push(`process_tree=${obs.process_tree.length}`);
  if (Array.isArray(obs.dns_history)) obsBits.push(`dns_history=${obs.dns_history.length}`);
  if (Array.isArray(obs.behavior)) obsBits.push(`behavior=${obs.behavior.length}`);
  if (Array.isArray(obs.mitre)) obsBits.push(`mitre=${obs.mitre.length}`);
  if (obs.verdict != null) obsBits.push(`observations.verdict=${String(obs.verdict)}`);
  if (obsBits.length) {
    bits.push(`<p class="muted" style="margin:.2rem 0 0;">Observations: <span class="mono">${escapeHtml(obsBits.join(' · '))}</span></p>`);
  }
  if (det.lifecycle && Array.isArray(det.lifecycle) && det.lifecycle.length) {
    const events = det.lifecycle.slice(0, 30).map((ev) => {
      if (!ev || typeof ev !== 'object') return escapeHtml(String(ev));
      const safe = ['http_status', 'state', 'poll', 'run_id', 'bytes', 'stage', 'reason', 'detail']
        .filter((k) => ev[k] != null)
        .map((k) => `${k}=${String(ev[k])}`)
        .join(', ');
      return `<li><span class="mono">${escapeHtml(String(ev.stage || 'event'))}</span> ${escapeHtml(String(ev.status || ''))}${ev.at ? ` · ${escapeHtml(String(ev.at))}` : ''}${safe ? ` <span class="muted">${escapeHtml(safe)}</span>` : ''}</li>`;
    }).join('');
    bits.push(`<div><div class="section-label" style="margin-bottom:.2rem;">Lifecycle (${det.lifecycle.length})</div><ul style="margin:0;padding-left:1.1rem;">${events}</ul></div>`);
  }
  let artifactEntries = [];
  if (Array.isArray(det.artifacts)) {
    artifactEntries = det.artifacts.map((item, index) => [String((item && item.kind) || `artifact_${index + 1}`), item]);
  } else if (det.artifacts && typeof det.artifacts === 'object') {
    artifactEntries = Object.entries(det.artifacts);
  }
  if (artifactEntries.length) {
    const artifactHtml = artifactEntries.map(([key, value]) => {
      if (!value || typeof value !== 'object') return `<div class="mini-row"><span class="mono">${escapeHtml(key)}</span>: ${escapeHtml(String(value))}</div>`;
      const kind = value.kind || key;
      const detailKeys = ['run_id', 'source', 'provenance', 'sha256', 'sample_sha256', 'size', 'verified', 'bounded', 'executed_in_web_process'];
      const detail = detailKeys.filter((k) => value[k] != null).map((k) => `${k}=${String(value[k])}`).join(' · ');
      return `<div class="mini-row"><span class="mono">${escapeHtml(String(kind))}</span>${detail ? ` <span class="muted">${escapeHtml(detail)}</span>` : ''}</div>`;
    }).join('');
    bits.push(`<div><div class="section-label" style="margin-bottom:.2rem;">Artifacts (${artifactEntries.length})</div><div class="mini-list">${artifactHtml}</div></div>`);
  }
  if (det.report_summary && typeof det.report_summary === 'object') {
    const summaryKeys = ['processes', 'dns_queries', 'behaviors', 'mitre_techniques', 'report_sha256'];
    const summary = summaryKeys.filter((k) => det.report_summary[k] != null).map((k) => `${k}=${typeof det.report_summary[k] === 'object' ? JSON.stringify(det.report_summary[k]) : String(det.report_summary[k])}`).join(' · ');
    if (summary) bits.push(`<p class="muted" style="margin:.2rem 0 0;">Report summary: <span class="mono">${escapeHtml(summary)}</span></p>`);
  }
  return bits.join('');
}

function dynamicAssessmentHtml(det, hybrid) {
  const bits = [];
  const assessment = det && det.assessment && typeof det.assessment === 'object' ? det.assessment : null;
  if (assessment) {
    const sig = assessment.signatures && typeof assessment.signatures === 'object' ? assessment.signatures : {};
    const beh = assessment.behavior && typeof assessment.behavior === 'object' ? assessment.behavior : {};
    const counts = beh.counts && typeof beh.counts === 'object' ? beh.counts : {};
    const summary = [
      `verdict=${String(assessment.verdict ?? 'unknown')}`,
      `confidence=${String(assessment.confidence ?? 'low')} (${String(assessment.confidence_score ?? '—')}/100)`,
      assessment.raw_verdict && assessment.raw_verdict !== assessment.verdict ? `raw_verdict=${String(assessment.raw_verdict)}` : '',
      assessment.adjusted ? `adjusted=${String(assessment.adjusted)}` : '',
      `behavioral_signatures=${String(sig.behavioral ?? 0)} (medium=${String(sig.behavioral_medium ?? 0)}, high=${String(sig.behavioral_high ?? 0)})`,
      `artifact_only_signatures=${String(sig.artifact_only ?? 0)}`,
      `commands=${String(beh.commands ?? 0)}`,
      `dns_records=${String(beh.dns_records ?? 0)}`,
      `mitre_techniques=${String(beh.mitre_techniques ?? 0)}`,
      `api_calls=${String(beh.api_calls ?? 0)}`,
      `files_written=${String(counts.files_written ?? 0)}`,
      `registry_keys_written=${String(counts.registry_keys_written ?? 0)}`,
      `services_started=${String(counts.services_started ?? 0)}`,
      `mutexes=${String(counts.mutexes ?? 0)}`,
    ].filter(Boolean).join(' · ');
    const rows = [`<div class="kv-row"><span>Dynamic assessment: <span class="mono">${escapeHtml(summary)}</span></span></div>`];
    const reasons = Array.isArray(assessment.explanation) ? assessment.explanation : [];
    if (reasons.length) {
      rows.push(`<div class="muted" style="margin:.25rem 0 0;">Assessment explanation</div>${htmlList(reasons.map((r) => String(r)))}`);
    }
    const limits = Array.isArray(assessment.limits) ? assessment.limits : [];
    if (limits.length) {
      rows.push(`<div class="muted" style="margin:.25rem 0 0;">Assessment limits</div>${htmlList(limits.map((r) => String(r)))}`);
    }
    bits.push(`<div class="notice" style="margin-top:.5rem;">${rows.join('')}</div>`);
  }
  const h = hybrid && typeof hybrid === 'object' ? hybrid : null;
  if (h) {
    const signals = Array.isArray(h.signals) ? h.signals : [];
    const limits = Array.isArray(h.limits) ? h.limits : [];
    const rows = [`<div class="kv-row"><span>Hybrid assessment: ${verdictBadge(h.verdict)} <span class="muted">confidence=${escapeHtml(String(h.confidence || 'not reported'))} (${escapeHtml(String(h.confidence_score ?? '—'))}/100)</span></span></div>`];
    if (signals.length) {
      rows.push(`<div class="muted" style="margin:.25rem 0 0;">Signals</div>${htmlList(signals.map((s) => String(s)))}`);
    }
    if (limits.length) {
      rows.push(`<div class="muted" style="margin:.25rem 0 0;">Limits</div>${htmlList(limits.map((s) => String(s)))}`);
    }
    bits.push(`<div class="notice" style="margin-top:.5rem;">${rows.join('')}</div>`);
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
    const hybridAssessment = report.hybrid_assessment && typeof report.hybrid_assessment === 'object' ? report.hybrid_assessment : null;
    if (det.verdict) meta.push(`<span>Verdict: ${verdictBadge(det.verdict)}</span>`);
    if (det.confidence) meta.push(`<span>Confidence: <strong>${escapeHtml(det.confidence)}</strong> (<span class="mono">${escapeHtml(det.confidence_score ?? '—')}/100</span>)</span>`);
    if (det.raw_verdict && det.raw_verdict !== det.verdict) meta.push(`<span>Raw CAPE mapping: <span class="mono">${escapeHtml(det.raw_verdict)}</span></span>`);
    if (det.score != null) meta.push(`<span>Score: <strong>${escapeHtml(det.score)}</strong></span>`);
    if (det.provenance) meta.push(`<span>Provenance: <span class="mono">${escapeHtml(det.provenance)}</span></span>`);
    const assessmentHtml = dynamicAssessmentHtml(det, hybridAssessment);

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

    return reportSection(label, '<span class="badge badge-info">Completed</span>', `
      <div class="kv-row">${meta.join('')}</div>
      ${assessmentHtml}
      ${aux}
      <div><div class="section-label" style="margin-bottom:.3rem;">Process tree (${tree.length})</div>${treeHtml}</div>
      <div><div class="section-label" style="margin-bottom:.3rem;">DNS history (${dns.length})</div>${dnsHtml}</div>
      <div><div class="section-label" style="margin-bottom:.3rem;">Behaviour (${behavior.length})</div>${behaviorHtml}</div>
      <div><div class="section-label" style="margin-bottom:.3rem;">ATT&amp;CK techniques (${mitre.length})</div>${mitreHtml}</div>`);
  }
  if (status === 'not_available') {
    const reason = det.reason || det.adapter_status || 'runtime not available';
    return reportSection(label, '<span class="badge badge-muted">Not available — not detonated</span>', `
      <div class="notice warn">Kraken native dynamic analysis is not available: ${escapeHtml(reason)}. The sample was not executed and no dynamic verdict exists. Static results are still available.</div>
      ${aux}`);
  }
  if (status === 'blocked') {
    const reason = det.reason || det.adapter_status || 'preflight blocked';
    return reportSection(label, '<span class="badge badge-medium">Blocked — not detonated</span>', `
      <div class="notice warn">Dynamic analysis is blocked by preflight: ${escapeHtml(reason)}. The sample was not executed, no dynamic verdict exists, and this is not a safe result. Static results are still available.</div>
      ${aux}`);
  }
  if (status === 'queued' || status === 'running') {
    const inFlight = status === 'queued' ? 'Queued — not completed' : 'Running — not completed';
    return reportSection(label, `<span class="badge badge-info">${inFlight}</span>`, `
      <div class="notice" role="status">Dynamic analysis is ${escapeHtml(status)} and has not completed. No dynamic verdict is available yet; static results are still available.</div>
      ${aux}`);
  }
  if (status === 'cancelled') {
    return reportSection(label, '<span class="badge badge-medium">Cancelled — no dynamic verdict</span>', `
      <div class="notice warn">Dynamic analysis was cancelled${det.reason ? `: ${escapeHtml(det.reason)}` : ''}. No dynamic verdict exists and cancellation is not a safe result. Static results are still available.</div>
      ${aux}`);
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
    const badgeLabel = status === 'disabled' ? 'Disabled' : 'Unavailable';
    return reportSection(label, `<span class="badge badge-muted">${badgeLabel}</span>`,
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
  const status = String(archive.status || 'not reported').toLowerCase();
  const tone = status === 'complete' ? 'badge-info' : status === 'partial' ? 'badge-medium' : status === 'error' ? 'badge-critical' : 'badge-muted';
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
  const tree = archive.folder_tree && typeof archive.folder_tree === 'object' ? archive.folder_tree : null;
  let treeHtml = '';
  if (tree) {
    const root = tree.root && typeof tree.root === 'object' ? tree.root : {};
    const folders = Array.isArray(tree.folders) ? tree.folders : [];
    const files = Array.isArray(tree.files) ? tree.files : [];
    const folderRows = folders.slice(0, 100).map((f) => `
      <div class="mini-row">
        <span class="mono">${escapeHtml(String(f.path || ''))}/</span>
        <span>${escapeHtml(String(f.files ?? 0))} files</span>
        <span>${escapeHtml(String(f.bytes ?? 0))} bytes</span>
        <span class="badge badge-muted">${escapeHtml(String(f.verdict || 'not_assessed'))}</span>
        ${f.max_member_score != null ? `<span class="muted">max_member_score=${escapeHtml(String(f.max_member_score))}</span>` : ''}
        ${Array.isArray(f.rules) && f.rules.length ? `<span class="muted">${escapeHtml(f.rules.join(', '))}</span>` : ''}
      </div>`).join('');
    const fileRows = files.slice(0, 100).map((f) => `
      <div class="mini-row">
        <span class="mono">${escapeHtml(String(f.path || ''))}</span>
        <span class="muted">${escapeHtml(String(f.member_type || 'unknown-type'))}</span>
        <span>${escapeHtml(String(f.size ?? 0))} B</span>
        <span class="badge badge-muted">${escapeHtml(String(f.verdict || 'not_assessed'))}</span>
        ${f.score != null ? `<span>score=${escapeHtml(String(f.score))}</span>` : ''}
        ${Array.isArray(f.rules) && f.rules.length ? `<span class="muted">${escapeHtml(f.rules.join(', '))}</span>` : ''}
        ${f.deep_scan ? `<span class="muted">scan=${escapeHtml(String(f.deep_scan))}</span>` : ''}
      </div>`).join('');
    treeHtml = `<div class="section-label" style="margin:.5rem 0 .2rem;">Folder tree (${escapeHtml(String(root.files ?? files.length))} files, ${escapeHtml(String(root.members_deep_scanned ?? tree.members_deep_scanned ?? 0))} deep-scanned)</div>
      <p class="muted" style="margin:0 0 .2rem;">Folder verdict: <strong>${escapeHtml(String(root.verdict || 'not assessed'))}</strong>${root.max_member_score != null ? ` · max member score=${escapeHtml(String(root.max_member_score))}` : ''}${Array.isArray(root.rules) && root.rules.length ? ` · rules=${escapeHtml(root.rules.join(', '))}` : ''}</p>
      ${folderRows ? `<div class="mini-list" data-testid="analysis-folder-tree">${folderRows}</div>` : ''}
      ${fileRows ? `<div class="mini-list" data-testid="analysis-folder-files">${fileRows}</div>` : '<p class="muted" style="margin:0;">No file entries in folder tree.</p>'}`;
  }
  const content = `
    <div class="kv-row">${rows.map(([k, v]) => `<span><span class="muted">${escapeHtml(k)}=</span><span class="mono">${escapeHtml(v)}</span></span>`).join('')}</div>
    ${archive.extracted_to_disk === false ? '<p class="muted" style="margin:.2rem 0 0;">Archive entries are inspected in memory only; nothing is extracted to disk by Kraken.</p>' : ''}
    ${archive.bomb_suspected === true ? '<div class="notice warn">Compression-ratio bomb suspected; decompression was bounded and the report may be partial.</div>' : ''}
    <div class="section-label" style="margin:.4rem 0 .2rem;">Reasons (${reasons.length})</div>
    ${reasons.length ? `<ul style="margin:0;padding-left:1.1rem;">${reasons.map((r) => `<li>${escapeHtml(String(r))}</li>`).join('')}</ul>` : '<p class="muted" style="margin:0;">No archive reason reported.</p>'}
    ${treeHtml}`;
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

function digestLooksValid(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}

function exportIntegrityText(format, expectedDigest, headerDigest) {
  const label = EXPORT_LABELS[format] || String(format || 'report');
  const header = String(headerDigest || '').toLowerCase();
  const expected = String(expectedDigest || '').toLowerCase();
  if (!digestLooksValid(header)) {
    return { ok: false, message: `${label} export downloaded, but the response did not include a valid SHA-256 digest. Treat the file as unverified.` };
  }
  if (!digestLooksValid(expected)) {
    return { ok: false, message: `${label} export downloaded (response digest ${header}), but the report digest was not available. Verify it manually against the source report.` };
  }
  if (header !== expected) {
    return { ok: false, message: `${label} export downloaded, but the integrity check FAILED: response digest ${header} does not match the report digest ${expected}. Do not trust this file.` };
  }
  return { ok: true, message: `${label} export downloaded; response digest matches the report SHA-256 ${header}.` };
}

const dialogOpeners = new WeakMap();

function dialogFocusable(dialog) {
  if (!dialog || typeof dialog.querySelectorAll !== 'function') return [];
  return Array.from(dialog.querySelectorAll(
    'button, [href], input, select, textarea, summary, [tabindex]:not([tabindex="-1"])',
  )).filter((el) => !el.disabled && !el.hidden && el.getAttribute('tabindex') !== '-1');
}

function restoreDialogFocus(dialog) {
  if (!dialog) return;
  const opener = dialogOpeners.get(dialog);
  dialogOpeners.delete(dialog);
  if (opener && (!document.contains || document.contains(opener)) && typeof opener.focus === 'function') {
    opener.focus();
  }
}

function openAnalysisDialog(dialog, opener = null) {
  if (!dialog) return false;
  if (!dialog.open) {
    const active = opener || (document.activeElement && document.activeElement !== document.body ? document.activeElement : null);
    if (active && typeof active.focus === 'function') dialogOpeners.set(dialog, active);
    if (typeof dialog.showModal === 'function') dialog.showModal();
    else dialog.setAttribute('open', '');
  }
  if (typeof dialog.focus === 'function') dialog.focus();
  return true;
}

function closeAnalysisDialog(dialog) {
  if (!dialog) return;
  if (dialog.open) {
    if (typeof dialog.close === 'function') dialog.close();
    else dialog.removeAttribute('open');
  }
  restoreDialogFocus(dialog);
}

function initAnalysisDialog(dialog) {
  if (!dialog) return;
  dialog.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      closeAnalysisDialog(dialog);
      return;
    }
    if (event.key !== 'Tab') return;
    const items = dialogFocusable(dialog);
    if (!items.length) {
      event.preventDefault();
      if (typeof dialog.focus === 'function') dialog.focus();
      return;
    }
    const first = items[0];
    const last = items[items.length - 1];
    const active = document.activeElement;
    const inside = active && typeof dialog.contains === 'function' && dialog.contains(active);
    if (event.shiftKey) {
      if (active === first || active === dialog || !inside) {
        event.preventDefault();
        last.focus();
      }
    } else if (active === last || active === dialog || !inside) {
      event.preventDefault();
      first.focus();
    }
  });
  dialog.addEventListener('cancel', (event) => {
    event.preventDefault();
    closeAnalysisDialog(dialog);
  });
  dialog.addEventListener('close', () => restoreDialogFocus(dialog));
}

async function loadReportDigest(jobId) {
  const el = document.getElementById('analysis-report-digest');
  const copy = document.getElementById('analysis-copy-digest');
  currentReportDigest = null;
  if (copy) copy.disabled = true;
  if (el) el.textContent = 'Loading…';
  if (!jobId) return;
  try {
    const data = await analysisApi(`/analysis-jobs/${encodeURIComponent(jobId)}/integrity`);
    if (currentReportJob !== jobId) return;
    const digest = String((data && data.report_sha256) || '').toLowerCase();
    if (!digestLooksValid(digest)) throw new Error('API returned an invalid report digest');
    currentReportDigest = digest;
    if (el) el.textContent = digest;
    if (copy) copy.disabled = false;
  } catch (error) {
    if (currentReportJob !== jobId) return;
    if (error.message === 'unauthorized') return;
    if (el) el.textContent = `Unavailable: ${error.message || 'request failed'}`;
    if (copy) copy.disabled = true;
  }
}

function renderReport(row) {
  currentReportJob = row.job_id || null;
  currentReportDigest = null;
  const exportMsg = document.getElementById('analysis-export-msg');
  if (exportMsg) {
    exportMsg.textContent = '';
    exportMsg.className = 'field-hint';
    exportMsg.setAttribute('role', 'status');
  }
  const digestEl = document.getElementById('analysis-report-digest');
  const copyDigest = document.getElementById('analysis-copy-digest');
  if (digestEl) digestEl.textContent = 'Loading…';
  if (copyDigest) copyDigest.disabled = true;
  if (currentReportJob) void loadReportDigest(currentReportJob);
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
  const statusTone = analysisStatus === 'complete' ? 'badge-info'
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
  const hybridSummary = report.hybrid_assessment && typeof report.hybrid_assessment === 'object' ? report.hybrid_assessment : null;
  const summaryStats = [
    ['Verdict', verdictBadge(verdict)],
    ...(hybridSummary ? [['Hybrid assessment', `${verdictBadge(hybridSummary.verdict)} <span class="muted">confidence=${escapeHtml(String(hybridSummary.confidence || 'not reported'))}</span>`]] : []),
    ['Analysis status', analysisStatus ? `<span class="badge ${statusTone}">${escapeHtml(analysisStatus)}</span>` : '—'],
    [scoreCardLabel, scoreCardValue],
    ['Confidence', escapeHtml(report.confidence || '—')],
    ['File type', `<span class="mono">${escapeHtml(report.file_type || '—')}</span>`],
    ['SHA-256', `<span class="mono" style="font-size:.68rem;font-weight:500;word-break:break-all;">${escapeHtml(report.sha256 || row.sha256 || '—')}</span>`],
    ['Size', escapeHtml(fmtBytes(report.size ?? row.size))],
    ['Executed in web process', escapeHtml(report.executed_in_web_process === false ? 'No' : 'not reported')],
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
    : '<span class="badge badge-muted">not reported</span>';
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

function hasFinishedReport(row) {
  return Boolean(row && (row.status === 'completed' || row.status === 'failed')
    && row.report && typeof row.report === 'object'
    && Object.keys(row.report).length > 0);
}

function openReport(jobId, opener = null) {
  const row = analysisReports.get(jobId);
  if (!row) return;
  renderReport(row);
  syncJobParam(row.job_id || jobId);
  const dialog = document.getElementById('analysis-report-dialog');
  openAnalysisDialog(dialog, opener || document.activeElement);
}

function syncJobParam(jobId) {
  const url = new URL(window.location.href);
  if (url.searchParams.get('job') === jobId) return;
  url.searchParams.set('job', jobId);
  window.history.pushState({ job: jobId }, '', `${url.pathname}${url.search}${url.hash}`);
}

function clearJobParam() {
  const url = new URL(window.location.href);
  if (!url.searchParams.has('job')) return;
  url.searchParams.delete('job');
  window.history.replaceState({}, '', `${url.pathname}${url.search}${url.hash}`);
}

function linkedJobId() {
  return new URLSearchParams(window.location.search || '').get('job') || '';
}

async function openLinkedReport(jobId = null) {
  const id = jobId || linkedJobId();
  if (!id) return;
  const dialog = document.getElementById('analysis-report-dialog');
  if (dialog && dialog.open && currentReportJob === id) return;
  showJobsError('');
  try {
    let row = analysisReports.get(id);
    if (!hasFinishedReport(row)) {
      const fetched = await analysisApi(`/analysis-jobs/${encodeURIComponent(id)}`);
      if (!hasFinishedReport(fetched)) throw new Error('linked analysis job has no finished report');
      row = fetched;
      analysisReports.set(row.job_id || id, row);
    }
    openReport(row.job_id || id, null);
  } catch (error) {
    if (error.message !== 'unauthorized') showJobsError(`Could not open linked report: ${error.message}`);
  }
}

function downloadBlob(blob, disposition, fallback) {
  const match = /filename="([^"]+)"/.exec(disposition || '');
  const filename = match ? match[1].replace(/[^A-Za-z0-9._-]/g, '_') : fallback;
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return filename;
}

async function analysisDownload(jobId, format) {
  const res = await apiFetch(`api/v1/ops/analysis-jobs/${encodeURIComponent(jobId)}/export?format=${encodeURIComponent(format)}`, {});
  if (res.status === 401) {
    window.location.href = 'login';
    throw new Error('unauthorized');
  }
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body && body.detail) detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
    } catch { /* keep default detail */ }
    throw new Error(detail);
  }
  const digest = String(res.headers.get('X-Kraken-Report-SHA256') || '').trim().toLowerCase();
  const blob = await res.blob();
  const suffix = format === 'markdown' ? 'md'
    : format === 'ioc-csv' ? 'iocs.csv' : format === 'stix' ? 'stix.json' : 'json';
  const filename = downloadBlob(blob, res.headers.get('Content-Disposition') || '', `kraken-analysis-${suffix}`);
  return { filename, digest };
}

function updateCompareButton() {
  const btn = document.getElementById('analysis-compare-btn');
  if (!btn) return;
  btn.textContent = `Compare selected (${compareSelection.size}/2)`;
  btn.disabled = compareSelection.size !== 2;
  btn.title = compareSelection.size === 2
    ? 'Compare the two selected analyses'
    : 'Select exactly two finished analyses to compare.';
  const bundleBtn = document.getElementById('analysis-bundle-btn');
  if (bundleBtn) {
    bundleBtn.textContent = `Export bundle (${compareSelection.size}/10)`;
    bundleBtn.disabled = compareSelection.size < 2 || compareSelection.size > 10;
  }
}

function diffValueText(value) {
  if (value == null || value === '') return '—';
  if (typeof value === 'boolean') return value ? 'yes' : 'no';
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : '—';
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value.length ? value.join(', ') : 'none';
  if (typeof value === 'object') {
    try { return JSON.stringify(value); } catch { return '[unserialisable]'; }
  }
  return String(value);
}

function diffRowsHtml(diff) {
  const pick = (obj, key) => (obj && typeof obj === 'object' ? obj[key] : undefined);
  const riskText = (risk) => {
    if (!risk || typeof risk !== 'object') return '—';
    const parts = [risk.status || 'not_reported'];
    if (risk.score != null) parts.push(`score=${risk.score}`);
    if (risk.band) parts.push(`band=${risk.band}`);
    return parts.join(' · ');
  };
  const hybridText = (hybrid) => {
    if (!hybrid || typeof hybrid !== 'object') return '—';
    const bits = [hybrid.verdict || 'not reported'];
    if (hybrid.confidence_score != null) bits.push(`confidence_score=${hybrid.confidence_score}`);
    return bits.join(' · ');
  };
  const dynamicText = (dyn) => {
    if (!dyn || typeof dyn !== 'object') return '—';
    const bits = [dyn.status || 'not reported'];
    if (dyn.verdict) bits.push(`verdict=${dyn.verdict}`);
    if (dyn.raw_verdict) bits.push(`raw=${dyn.raw_verdict}`);
    if (dyn.score != null) bits.push(`score=${dyn.score}`);
    return bits.join(' · ');
  };
  const staticText = (st) => {
    if (!st || typeof st !== 'object') return '—';
    const parts = [st.status || 'not reported', st.verdict || 'not reported'];
    if (st.findings_count != null) parts.push(`findings=${st.findings_count}`);
    return parts.join(' · ');
  };
  const row = (label, left, right, changed) => `
    <tr>
      <td>${escapeHtml(label)}</td>
      <td>${escapeHtml(diffValueText(left))}</td>
      <td>${escapeHtml(diffValueText(right))}</td>
      <td>${changed ? '<span class="badge badge-medium">changed</span>' : '<span class="badge badge-muted">same</span>'}</td>
    </tr>`;
  const entries = [
    ['Verdict', pick(diff.verdict, 'left'), pick(diff.verdict, 'right'), pick(diff.verdict, 'changed')],
    ['Analysis status', pick(diff.analysis_status, 'left'), pick(diff.analysis_status, 'right'), pick(diff.analysis_status, 'changed')],
    ['Risk', riskText(pick(diff.risk, 'left')), riskText(pick(diff.risk, 'right')), pick(diff.risk, 'changed')],
    ['Hybrid assessment', hybridText(pick(diff.hybrid, 'left')), hybridText(pick(diff.hybrid, 'right')), pick(diff.hybrid, 'changed')],
    ['Dynamic analysis', dynamicText(pick(diff.dynamic, 'left')), dynamicText(pick(diff.dynamic, 'right')), pick(diff.dynamic, 'changed')],
    ['Static triage', staticText(pick(diff.static, 'left')), staticText(pick(diff.static, 'right')), pick(diff.static, 'changed')],
    ['Findings count', pick(diff.findings, 'left_count'), pick(diff.findings, 'right_count'), pick(diff.findings, 'changed')],
  ];
  return entries.map(([label, left, right, changed]) => row(label, left, right, Boolean(changed))).join('');
}

function diffFindingsHtml(items) {
  const values = Array.isArray(items) ? items : [];
  if (!values.length) return '<p class="muted" style="margin:0;">none</p>';
  return `<ul style="margin:0;padding-left:1.1rem;">${values.map((item) => {
    if (!item || typeof item !== 'object') return `<li>${escapeHtml(String(item))}</li>`;
    const bits = [item.source, item.rule, item.severity ? `[${item.severity}]` : '', item.location, item.evidence].filter(Boolean);
    return `<li><span class="mono">${escapeHtml(bits.join(' · '))}</span></li>`;
  }).join('')}</ul>`;
}

function diffIocHtml(iocs) {
  const added = iocs && typeof iocs.added === 'object' ? iocs.added : {};
  const removed = iocs && typeof iocs.removed === 'object' ? iocs.removed : {};
  const kinds = ['ips', 'domains', 'urls', 'sha256', 'emails'];
  const bits = [];
  kinds.forEach((kind) => {
    const plus = Array.isArray(added[kind]) ? added[kind] : [];
    const minus = Array.isArray(removed[kind]) ? removed[kind] : [];
    if (!plus.length && !minus.length) return;
    bits.push(`<div><div class="section-label">${escapeHtml(kind)} (+${plus.length} / -${minus.length})</div>`
      + `${plus.length ? `<div class="text-xs muted">added</div>${renderChips(plus, 80)}` : ''}`
      + `${minus.length ? `<div class="text-xs muted">removed</div>${renderChips(minus, 80)}` : ''}</div>`);
  });
  return bits.length ? bits.join('') : '<p class="muted" style="margin:0;">No IOC changes.</p>';
}

function renderCompareDialog(diff) {
  const data = diff && typeof diff === 'object' ? diff : {};
  const left = data.left && typeof data.left === 'object' ? data.left : {};
  const right = data.right && typeof data.right === 'object' ? data.right : {};
  const title = document.getElementById('analysis-compare-title');
  const subtitle = document.getElementById('analysis-compare-subtitle');
  const body = document.getElementById('analysis-compare-body');
  if (title) title.textContent = 'Compare analyses';
  if (subtitle) subtitle.textContent = `${left.job_id || '—'} ↔ ${right.job_id || '—'}`;
  const summary = Array.isArray(data.summary) ? data.summary : [];
  const mitre = data.mitre && typeof data.mitre === 'object' ? data.mitre : {};
  const findings = data.findings && typeof data.findings === 'object' ? data.findings : {};
  const content = `
    <div class="kv-row">
      <span>Left: <span class="mono">${escapeHtml(left.job_id || '—')}</span> ${escapeHtml(left.filename || '')}</span>
      <span>Right: <span class="mono">${escapeHtml(right.job_id || '—')}</span> ${escapeHtml(right.filename || '')}</span>
      <span>Sample: <strong>${data.same_sample === true ? 'same SHA-256' : 'different SHA-256'}</strong></span>
    </div>
    <div class="notice"><strong>Summary</strong>${summary.length ? `<ul style="margin:.25rem 0 0;padding-left:1.1rem;">${summary.map((line) => `<li>${escapeHtml(String(line))}</li>`).join('')}</ul>` : '<p class="muted" style="margin:.25rem 0 0;">No summary returned.</p>'}</div>
    <div class="table-wrap"><table class="k-table">
      <thead><tr><th>Field</th><th>Left (${escapeHtml(left.job_id || '—')})</th><th>Right (${escapeHtml(right.job_id || '—')})</th><th>Change</th></tr></thead>
      <tbody>${diffRowsHtml(data)}</tbody>
    </table></div>
    <div><div class="section-label">IOC differences</div>${diffIocHtml(data.iocs)}</div>
    <div><div class="section-label">Findings added (${Array.isArray(findings.added) ? findings.added.length : 0})</div>${diffFindingsHtml(findings.added)}</div>
    <div><div class="section-label">Findings removed (${Array.isArray(findings.removed) ? findings.removed.length : 0})</div>${diffFindingsHtml(findings.removed)}</div>
    <div><div class="section-label">MITRE techniques added</div>${renderChips(Array.isArray(mitre.added) ? mitre.added : [], 80) || '<p class="muted" style="margin:0;">none</p>'}</div>
    <div><div class="section-label">MITRE techniques removed</div>${renderChips(Array.isArray(mitre.removed) ? mitre.removed : [], 80) || '<p class="muted" style="margin:0;">none</p>'}</div>`;
  if (body) body.innerHTML = content;
  const dialog = document.getElementById('analysis-compare-dialog');
  openAnalysisDialog(dialog, document.getElementById('analysis-compare-btn'));
}

function analysisJobQuery() {
  const search = document.getElementById('analysis-search');
  const statusSelect = document.getElementById('analysis-status-filter');
  const verdictSelect = document.getElementById('analysis-verdict-filter');
  const expirySelect = document.getElementById('analysis-expiry-filter');
  const q = search ? String(search.value || '').trim() : '';
  const statusValue = statusSelect ? String(statusSelect.value || '') : '';
  const verdictValue = verdictSelect ? String(verdictSelect.value || '') : '';
  const expiryValue = expirySelect ? String(expirySelect.value || '') : '';
  const params = new URLSearchParams();
  if (statusValue) params.set('status', statusValue);
  if (verdictValue) params.set('verdict', verdictValue);
  if (expiryValue) params.set('expiry', expiryValue);
  if (q) params.set('q', q);
  const text = params.toString();
  return text ? `?${text}` : '';
}

function analysisJobListPath(page = jobsPage) {
  const filterQuery = analysisJobQuery();
  const params = new URLSearchParams(filterQuery ? filterQuery.slice(1) : '');
  params.set('limit', String(JOBS_PAGE_SIZE));
  params.set('offset', String((Math.max(1, page) - 1) * JOBS_PAGE_SIZE));
  return `/analysis-jobs?${params.toString()}`;
}

function renderPagination(pageInfo) {
  const info = document.getElementById('analysis-page-info');
  const prev = document.getElementById('analysis-prev-page');
  const next = document.getElementById('analysis-next-page');
  if (!pageInfo) {
    if (info) info.textContent = 'Page 1 of 1';
    if (prev) prev.disabled = true;
    if (next) next.disabled = true;
    return;
  }
  const total = Number.isInteger(pageInfo.total) ? pageInfo.total : 0;
  const pageSize = Number.isInteger(pageInfo.pageSize) && pageInfo.pageSize > 0 ? pageInfo.pageSize : JOBS_PAGE_SIZE;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  if (info) info.textContent = `Page ${pageInfo.page} of ${pages} · ${total} job${total === 1 ? '' : 's'}`;
  if (prev) prev.disabled = pageInfo.page <= 1;
  if (next) next.disabled = pageInfo.page >= pages;
}

function renderJobs(rows, filtered = false, pageInfo = null) {
  analysisReports.clear();
  const tbody = document.getElementById('analysis-body');
  const count = document.getElementById('analysis-count');
  if (count) count.textContent = String(pageInfo ? pageInfo.total : rows.length);
  renderPagination(pageInfo);
  const selectable = new Set(rows.filter((row) => hasFinishedReport(row)).map((row) => row.job_id));
  Array.from(compareSelection).forEach((jobId) => {
    if (!selectable.has(jobId)) compareSelection.delete(jobId);
  });
  updateCompareButton();
  if (!rows.length) {
    const message = filtered
      ? 'No analysis jobs match these filters.'
      : 'No analysis jobs yet. Upload a sample to start one.';
    tbody.innerHTML = `<tr><td colspan="6" class="empty-row">${message}</td></tr>`;
    return;
  }
  tbody.innerHTML = rows.map((row) => {
    const report = row.report || {};
    if (row.status !== 'deleted') analysisReports.set(row.job_id, row);
    const status = String(row.status || 'unknown');
    const statusTone = status === 'completed' ? 'badge-info'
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

    const hasReport = hasFinishedReport(row);
    const actions = status === 'deleted' ? '<span class="muted">—</span>' : `
      ${hasReport ? `<button type="button" class="btn-secondary btn-sm view-analysis" data-job="${escapeHtml(row.job_id)}">Report</button>` : ''}
      <button type="button" class="btn-danger btn-sm delete-analysis" data-job="${escapeHtml(row.job_id)}">Delete</button>`;
    const comparePick = hasReport
      ? `<input type="checkbox" class="compare-analysis" data-job="${escapeHtml(row.job_id)}" aria-label="Select ${escapeHtml(row.filename || row.job_id)} for comparison or bundle"${compareSelection.has(row.job_id) ? ' checked' : ''} />`
      : '';

    return `
      <tr>
        <td>
          <div style="font-weight:550;display:flex;align-items:center;gap:.4rem;">${comparePick}<span>${escapeHtml(row.filename || 'upload.bin')}</span></div>
          <div class="mono muted">${escapeHtml(String(row.sha256 || '').slice(0, 16))}${row.sha256 ? '…' : ''} · ${escapeHtml(fmtBytes(row.size))}</div>
        </td>
        <td><span class="badge ${statusTone}">${escapeHtml(status)}</span></td>
        <td><div class="chip-list">${enginesHtml}</div></td>
        <td>${resultHtml}<div class="text-xs muted" style="margin-top:.15rem;">${escapeHtml(fmtDate(row.created_at))}</div></td>
        <td class="text-xs muted">${escapeHtml(fmtDate(row.expires_at))}</td>
        <td class="right whitespace-nowrap">${actions}</td>
      </tr>`;
  }).join('');
}

async function loadJobs(showLoading = false) {
  const requestId = ++jobsRequestId;
  const page = jobsPage;
  const filtered = analysisJobQuery() !== '';
  const tbody = document.getElementById('analysis-body');
  const retry = document.getElementById('analysis-jobs-retry');
  if (retry) retry.disabled = true;
  if (showLoading && tbody && !analysisReports.size) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-row">Loading analysis jobs…</td></tr>';
  }
  try {
    showJobsError('');
    const meta = await analysisApiWithMeta(analysisJobListPath(page));
    if (requestId !== jobsRequestId) return;
    const rows = Array.isArray(meta.data) ? meta.data : [];
    const total = Number.isInteger(meta.total) ? meta.total : rows.length;
    const pageSize = Number.isInteger(meta.pageSize) && meta.pageSize > 0 ? meta.pageSize : JOBS_PAGE_SIZE;
    const maxPage = Math.max(1, Math.ceil(total / pageSize));
    if (page > maxPage) {
      jobsPage = maxPage;
      jobsTotal = total;
      jobsPageSize = pageSize;
      await loadJobs(showLoading);
      return;
    }
    jobsTotal = total;
    jobsPageSize = pageSize;
    renderJobs(rows, filtered, { total, page, pageSize });
    if (retry) {
      retry.classList.add('hidden');
      retry.disabled = false;
    }
    const hasActive = rows.some((row) => ['queued', 'running'].includes(row.status));
    schedulePoll(hasActive ? 3500 : 15000);
  } catch (error) {
    if (requestId !== jobsRequestId) return;
    if (retry) retry.disabled = false;
    if (error.message !== 'unauthorized') {
      showJobsError(`Could not load analysis jobs: ${error.message}`);
      if (retry) retry.classList.remove('hidden');
    }
    schedulePoll(15000);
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
    jobsPage = 1;
    await loadJobs();
  } catch (error) {
    showUploadMessage(`Upload failed: ${error.message}`, 'error');
  } finally {
    btn.disabled = Boolean(engineCaps.get('kraken') && !engineCaps.get('kraken').available);
    btn.textContent = 'Upload and analyse';
  }
});

document.getElementById('analysis-refresh').addEventListener('click', () => loadJobs(true));
document.getElementById('analysis-jobs-retry').addEventListener('click', () => loadJobs(true));
document.getElementById('analysis-capabilities-retry').addEventListener('click', () => loadCapabilities());
document.getElementById('analysis-retention-retry').addEventListener('click', () => loadRetentionSummary());
document.getElementById('analysis-prev-page').addEventListener('click', () => {
  if (jobsPage > 1) {
    jobsPage -= 1;
    loadJobs(true);
  }
});
document.getElementById('analysis-next-page').addEventListener('click', () => {
  const pages = Math.max(1, Math.ceil(jobsTotal / Math.max(1, jobsPageSize)));
  if (jobsPage < pages) {
    jobsPage += 1;
    loadJobs(true);
  }
});
document.getElementById('analysis-filter-form').addEventListener('submit', (event) => {
  event.preventDefault();
  jobsPage = 1;
  loadJobs(true);
});
document.getElementById('analysis-filter-clear').addEventListener('click', () => {
  const search = document.getElementById('analysis-search');
  const statusSelect = document.getElementById('analysis-status-filter');
  const verdictSelect = document.getElementById('analysis-verdict-filter');
  const expirySelect = document.getElementById('analysis-expiry-filter');
  if (search) search.value = '';
  if (statusSelect) statusSelect.value = '';
  if (verdictSelect) verdictSelect.value = '';
  if (expirySelect) expirySelect.value = '';
  jobsPage = 1;
  loadJobs(true);
});
document.getElementById('analysis-body').addEventListener('change', (event) => {
  const box = event.target.closest('.compare-analysis');
  if (!box) return;
  const jobId = box.dataset.job;
  if (!jobId) return;
  if (box.checked) {
    if (compareSelection.size >= 10) {
      box.checked = false;
      showJobsError('Select up to 10 finished analyses for a bundle.');
      return;
    }
    compareSelection.add(jobId);
    showJobsError('');
  } else {
    compareSelection.delete(jobId);
  }
  updateCompareButton();
});
document.getElementById('analysis-compare-btn').addEventListener('click', async () => {
  if (compareSelection.size !== 2) {
    showJobsError('Select exactly two finished analyses to compare.');
    return;
  }
  const ids = Array.from(compareSelection);
  const btn = document.getElementById('analysis-compare-btn');
  btn.disabled = true;
  btn.textContent = 'Comparing…';
  try {
    const diff = await analysisApi(`/analysis-jobs/${encodeURIComponent(ids[0])}/compare/${encodeURIComponent(ids[1])}`);
    renderCompareDialog(diff);
    showJobsError('');
  } catch (error) {
    if (error.message !== 'unauthorized') showJobsError(`Compare failed: ${error.message}`);
  } finally {
    updateCompareButton();
  }
});
const bundleBtn = document.getElementById('analysis-bundle-btn');
if (bundleBtn) {
  bundleBtn.addEventListener('click', async () => {
    if (compareSelection.size < 2 || compareSelection.size > 10) return;
    const ids = Array.from(compareSelection);
    showJobsError('');
    showBundleMessage('Preparing bundle…', 'info');
    bundleBtn.disabled = true;
    try {
      const res = await apiFetch('api/v1/ops/analysis-jobs/export-bundle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ job_ids: ids }),
      });
      if (res.status === 401) {
        window.location.href = 'login';
        throw new Error('unauthorized');
      }
      if (!res.ok) {
        let detail = `Request failed (${res.status})`;
        try {
          const body = await res.json();
          if (body && body.detail) detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
        } catch { /* keep default detail */ }
        throw new Error(detail);
      }
      const manifestDigest = String(res.headers.get('X-Kraken-Bundle-Manifest-SHA256') || '').trim().toLowerCase();
      const blob = await res.blob();
      const filename = downloadBlob(blob, res.headers.get('Content-Disposition') || '', 'kraken-analysis-bundle.zip');
      if (!digestLooksValid(manifestDigest)) {
        showBundleMessage(`Bundle ${filename} downloaded, but the response did not include a valid manifest SHA-256 digest. Treat the file as unverified.`, 'error');
      } else {
        showBundleMessage(`Bundle ${filename} downloaded; manifest SHA-256 ${manifestDigest}.`, 'ok');
      }
    } catch (error) {
      if (error.message !== 'unauthorized') showBundleMessage(`Bundle export failed: ${error.message}`, 'error');
    } finally {
      updateCompareButton();
    }
  });
}
for (const [buttonId, format] of [
  ['analysis-export-json', 'json'],
  ['analysis-export-md', 'markdown'],
  ['analysis-export-ioc-csv', 'ioc-csv'],
  ['analysis-export-stix', 'stix'],
]) {
  const button = document.getElementById(buttonId);
  if (!button) continue;
  button.addEventListener('click', async () => {
    const jobId = currentReportJob;
    if (!jobId) return;
    const expectedDigest = currentReportDigest;
    const msg = document.getElementById('analysis-export-msg');
    const label = EXPORT_LABELS[format] || format;
    button.disabled = true;
    if (msg) {
      msg.className = 'field-hint';
      msg.setAttribute('role', 'status');
      msg.textContent = `Preparing ${label} export…`;
    }
    try {
      const result = await analysisDownload(jobId, format);
      if (currentReportJob !== jobId) return;
      const check = exportIntegrityText(format, expectedDigest, result.digest);
      if (msg) {
        msg.textContent = check.message;
        msg.className = check.ok ? 'field-hint' : 'field-hint notice error';
        msg.setAttribute('role', check.ok ? 'status' : 'alert');
      }
    } catch (error) {
      if (error.message !== 'unauthorized' && msg) {
        msg.textContent = `Export failed: ${error.message}`;
        msg.className = 'field-hint notice error';
        msg.setAttribute('role', 'alert');
      }
    } finally {
      button.disabled = false;
    }
  });
}
const copyDigestBtn = document.getElementById('analysis-copy-digest');
if (copyDigestBtn) {
  copyDigestBtn.addEventListener('click', async () => {
    if (!currentReportDigest) return;
    const msg = document.getElementById('analysis-export-msg');
    try {
      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
        throw new Error('Clipboard API unavailable');
      }
      await navigator.clipboard.writeText(currentReportDigest);
      if (msg) {
        msg.textContent = `Copied report SHA-256: ${currentReportDigest}`;
        msg.className = 'field-hint';
        msg.setAttribute('role', 'status');
      }
    } catch (error) {
      if (msg) {
        msg.textContent = `Copy failed: ${error.message || 'clipboard unavailable'}. Select the digest and copy it manually.`;
        msg.className = 'field-hint notice error';
        msg.setAttribute('role', 'alert');
      }
    }
  });
}
document.getElementById('analysis-body').addEventListener('click', async (event) => {
  const viewBtn = event.target.closest('.view-analysis');
  if (viewBtn) {
    openReport(viewBtn.dataset.job, viewBtn);
    return;
  }
  const deleteBtn = event.target.closest('.delete-analysis');
  if (!deleteBtn) return;
  if (!confirm('Delete this sample and its stored object? The absence is verified after deletion.')) return;
  deleteBtn.disabled = true;
  try {
    const deleted = await analysisApi(`/analysis-jobs/${encodeURIComponent(deleteBtn.dataset.job)}`, { method: 'DELETE' });
    await loadJobs();
    if (deleted && deleted.verified === true) {
      showUploadMessage('Sample deleted — absence of the stored object was verified.', 'ok');
    } else {
      showUploadMessage('Delete request completed, but removal could not be verified.', 'error');
    }
  } catch (error) {
    showJobsError(`Delete failed: ${error.message}`);
    deleteBtn.disabled = false;
  }
});

async function loadRetentionSummary() {
  const el = document.getElementById('analysis-retention');
  if (!el) return;
  const retry = document.getElementById('analysis-retention-retry');
  if (retry) retry.disabled = true;
  const setBanner = (message, tone) => {
    el.className = `notice ${tone || ''}`.trim();
    el.textContent = message;
  };
  const setRetry = (show) => {
    if (!retry) return;
    retry.classList.toggle('hidden', !show);
    retry.disabled = false;
  };
  try {
    const s = await analysisApi('/storage');
    const p = s.policy || {};
    const fa = s.file_analysis || {};
    const cycle = s.last_cycle || {};
    const gb = (n) => (n == null ? 'not reported' : `${(n / (1024 ** 3)).toFixed(2)} GiB`);
    const days = (n) => (n == null ? 'not reported' : `${n} days`);
    const errs = (cycle.errors || []).length
      + ((cycle.analysis || {}).errors || []).length
      + ((cycle.reports || {}).errors || []).length
      + ((cycle.partial_uploads || {}).errors || []).length;
    setBanner(`Retention: samples after ${days(p.file_analysis_retention_days)}, jobs/reports after ${days(p.report_retention_days)}, events after ${days(p.event_retention_days)}. Sample storage ${gb(fa.used_bytes)} of ${gb(fa.quota_bytes)}${fa.error ? ' (usage unavailable)' : ''}. Last retention cycle: ${fmtDate(cycle.run_at)}${errs ? ` (${errs} retention error(s))` : ''}.`, errs ? 'error' : '');
    el.classList.remove('hidden');
    setRetry(false);
  } catch (error) {
    if (error.message === 'unauthorized') return;
    setBanner(`Retention status unavailable: ${error.message}. Use Retry retention.`, 'warn');
    el.classList.remove('hidden');
    setRetry(true);
  }
}

for (const dialogId of ['analysis-report-dialog', 'analysis-compare-dialog']) {
  initAnalysisDialog(document.getElementById(dialogId));
}
const reportDialogEl = document.getElementById('analysis-report-dialog');
if (reportDialogEl) reportDialogEl.addEventListener('close', clearJobParam);
window.addEventListener('popstate', () => {
  const id = linkedJobId();
  const dialog = document.getElementById('analysis-report-dialog');
  if (id) {
    void openLinkedReport(id);
  } else if (dialog && dialog.open) {
    closeAnalysisDialog(dialog);
  }
});
Promise.allSettled([loadCapabilities(), loadJobs(true), loadRetentionSummary()]).then(() => {
  if (linkedJobId()) void openLinkedReport();
});
