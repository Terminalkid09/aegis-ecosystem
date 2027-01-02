"""K5 UI checks that do not need a browser (real browser smoke is a script)."""
from pathlib import Path


def _root() -> Path:
    return Path(__file__).resolve().parents[2]


def test_dashboard_has_accessible_chart_tables_and_error_retry():
    html = (_root() / "app" / "templates" / "dashboard.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
    for host in ("timeline-chart-table", "countries-chart-table", "sensors-chart-table"):
        assert f'id="{host}"' in html
        assert host in js
    assert "renderChartTable" in js and "<caption" in js
    assert 'id="dashboard-error"' in html and 'id="dashboard-retry"' in html
    assert "setDashboardError" in js


def test_dashboard_does_not_call_containers_when_broker_is_not_active():
    html = (_root() / "app" / "templates" / "dashboard.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
    assert 'id="stat-sandboxes-hint"' in html
    assert "api/v1/activation" in js
    assert "activation.mode !== 'lab'" in js
    assert "res.status === 503" in js
    assert "sandbox broker unavailable" in js
    # An unavailable broker must not be rendered as zero active sandboxes.
    assert "stat-sandboxes').textContent = '0'" not in js


def test_events_page_has_timeline_dialog_and_redacted_rendering():
    html = (_root() / "app" / "templates" / "events.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "events.js").read_text(encoding="utf-8")
    assert 'id="timeline-dialog"' in html
    assert 'id="timeline-body"' in html
    assert 'aria-labelledby="timeline-title"' in html
    assert "openTimeline" in js and "timeline-btn" in js
    assert "/timeline" in js
    assert "password present:" in js and "ntlm_hash_present" in js
    assert "redacted" in js
    # RDP sensor detail distinguishes the emulated banner from a real xrdp container.
    assert 'command.includes(\'mode="emulated-banner"\')' in js
    assert 'command.includes(\'mode="real-xrdp-container"\')' in js
    assert "not a real RDP session" in js
    assert "high_interaction=false, vm_isolation=false" in js
    # Timeline items must be read from item.data (API contract).
    assert "const d = item.data || {};" in js


def test_events_page_has_per_panel_error_retry_and_busy_state():
    html = (_root() / "app" / "templates" / "events.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "events.js").read_text(encoding="utf-8")
    assert 'id="events-error"' in html and 'role="alert"' in html
    assert 'id="events-error-text"' in html and 'id="events-retry"' in html
    assert "function setEventsError" in js
    assert "events-retry" in js and "loadEvents()" in js
    assert "aria-busy" in js
    assert "Could not load events. Use Retry above." in js


def test_operations_tabs_have_complete_aria_semantics_and_keyboard_support():
    html = (_root() / "app" / "templates" / "operations.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "operations.js").read_text(encoding="utf-8")
    assert 'role="tablist"' in html and 'aria-label="Operations sections"' in html
    for name in ("campaigns", "sensors", "topologies", "lab", "samples"):
        assert f'id="ops-tab-{name}"' in html
        assert f'aria-controls="ops-panel-{name}"' in html
        assert f'id="ops-panel-{name}"' in html
        assert f'aria-labelledby="ops-tab-{name}"' in html
        assert f'id="ops-panel-{name}-error"' in html
        assert f'role="tabpanel"' in html
    assert 'aria-selected="true"' in html and 'aria-selected="false"' in html
    assert 'tabindex="-1"' in html
    for key in ("ArrowRight", "ArrowLeft", "Home", "End"):
        assert key in js
    assert "selectTab(next.dataset.tab, { focus: true })" in js
    assert "button.tabIndex = active ? 0 : -1" in js
    assert "panel.hidden = !active" in js


def test_operations_panels_fail_independently_with_retry():
    html = (_root() / "app" / "templates" / "operations.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "operations.js").read_text(encoding="utf-8")
    assert "function errorMessage(error)" in js
    assert "function setPanelError" in js
    assert "async function runPanel" in js
    assert "Promise.all([" not in js
    assert "Promise.allSettled(tasks.map((task) => task.promise))" in js
    assert "...Object.keys(PANEL_TARGETS).map((name) => ({ name, promise: runPanel(name) }))" in js
    assert "{ name: 'backup status', promise: loadBackupStatus() }" in js
    assert "{ name: 'sensor telemetry', promise: loadSensorTelemetry() }" in js
    assert "Some Operations panels could not be loaded:" in js
    assert "await Promise.all([loadCampaigns(), loadSensors()" not in js
    assert "data-retry-panel" in js and "void runPanel(retry.dataset.retryPanel)" in js
    assert "document.getElementById('sample-filter').addEventListener('click', () => void runPanel('samples'));" in js
    assert "role=\"alert\"" in html
    assert "Use Retry above." in js
    # A failing panel request must not abort sibling loaders.
    assert "loadCampaigns()).catch" not in js
    assert "try {\n    await target.loader();" in js
    # Catch blocks use the null-safe helper instead of reading error.message directly.
    assert "error.message" not in js.replace("if (error && typeof error.message === 'string' && error.message) return error.message;", "")


def test_operations_load_all_isolates_panel_failures_and_retry_recovers(tmp_path):
    import json
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        return
    js_path = _root() / "app" / "static" / "js" / "operations.js"
    harness = r'''
const fs = require('fs');
const vm = require('vm');
class El {
  constructor(id) {
    this.id = id; this.textContent = ''; this.innerHTML = ''; this.className = '';
    this.value = ''; this.dataset = {}; this.hidden = false;
    this._attrs = {}; this._classes = new Set(); this._listeners = {};
    this.classList = {
      add: (c) => this._classes.add(c),
      remove: (c) => this._classes.delete(c),
      toggle: (c, force) => {
        if (force === undefined) { if (this._classes.has(c)) this._classes.delete(c); else this._classes.add(c); }
        else if (force) this._classes.add(c); else this._classes.delete(c);
      },
      contains: (c) => this._classes.has(c),
    };
  }
  addEventListener(type, fn) { (this._listeners[type] ||= []).push(fn); }
  setAttribute(k, v) { this._attrs[k] = String(v); }
  getAttribute(k) { return this._attrs[k]; }
  append(...nodes) {
    this.textContent += nodes.map((n) => typeof n === 'string' ? n : (n.textContent || '')).join('');
  }
  focus() {}
  reset() {}
  querySelector() { return null; }
}
const ids = new Map();
const get = (id) => { if (!ids.has(id)) ids.set(id, new El(id)); return ids.get(id); };
const docListeners = {};
const document = {
  getElementById: get,
  querySelector(sel) { return sel.includes('topology_id') ? get('lab-topology-select') : null; },
  querySelectorAll() { return []; },
  createElement(tag) { return new El('created-' + tag); },
  addEventListener(type, fn) { (docListeners[type] ||= []).push(fn); },
};
const window = { location: { href: '' } };
let campaignFails = true;
const ok = (value) => ({ status: 200, ok: true, json: async () => value });
const responses = {
  '/campaigns': () => campaignFails
    ? { status: 503, ok: false, json: async () => ({ detail: 'Campaigns backend down' }) }
    : ok([{ name: 'Campaign One', status: 'active', fingerprint: 'abc', created_at: '2027-01-01T00:00:00Z' }]),
  '/sensors': () => ok([{ name: 'Node A', node_id: 'node-a', site: 'site-a', status: 'online', config_version: 1, applied_version: 1, last_seen: '2027-01-01T00:00:00Z', revoked: false }]),
  '/topologies': () => ok([]),
  '/lab-runs': () => ok([]),
  '/samples': () => ok([]),
  '/sensors/telemetry': () => ok({ nodes: [] }),
  '/backup-status': () => { throw new Error('backup backend down'); },
};
async function apiFetch(url) {
  const suffix = url.replace(/^api\/v1\/ops/, '').split('?')[0];
  const handler = responses[suffix];
  if (!handler) throw new Error('unexpected url ' + url);
  return handler();
}
const context = {
  document, window, apiFetch, console, setTimeout, clearTimeout,
  requireAuth() {}, confirm: () => true, FormData: class {},
  escapeHtml: (v) => String(v).replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';'),
};
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), context);
const wait = () => new Promise((resolve) => setTimeout(resolve, 25));
(async () => {
  await wait();
  const before = {
    campaignsError: get('ops-panel-campaigns-error').textContent,
    campaignsErrorHidden: get('ops-panel-campaigns-error').classList.contains('hidden'),
    campaignsBody: get('campaigns-body').innerHTML,
    sensorsErrorHidden: get('ops-panel-sensors-error').classList.contains('hidden'),
    sensorsBody: get('sensors-body').innerHTML,
    backupClass: get('ops-backup-status').className,
    backupText: get('ops-backup-status').textContent,
    backupRole: get('ops-backup-status').getAttribute('role'),
    telemetryText: get('sensor-telemetry-body').innerHTML,
    globalError: get('ops-error').textContent,
  };
  campaignFails = false;
  const retry = { dataset: { retryPanel: 'campaigns' } };
  for (const fn of docListeners.click || []) {
    fn({ target: { closest: (sel) => sel === '[data-retry-panel]' ? retry : null } });
  }
  await wait();
  const after = {
    campaignsError: get('ops-panel-campaigns-error').textContent,
    campaignsErrorHidden: get('ops-panel-campaigns-error').classList.contains('hidden'),
    campaignsBody: get('campaigns-body').innerHTML,
  };
  console.log(JSON.stringify({ before, after }));
})().catch((err) => { console.error(err); process.exit(1); });
'''
    harness_path = tmp_path / "ops_harness.js"
    harness_path.write_text(harness, encoding="utf-8")
    proc = subprocess.run(
        [node, str(harness_path), str(js_path)],
        capture_output=True, text=True, timeout=30, check=True,
    )
    result = json.loads(proc.stdout)
    before, after = result["before"], result["after"]
    assert not before["campaignsErrorHidden"]
    assert before["campaignsError"].startswith("campaigns could not be loaded: Campaigns backend down")
    assert before["campaignsError"].endswith("Retry")
    assert "Could not load campaigns. Use Retry above." in before["campaignsBody"]
    assert before["sensorsErrorHidden"] is True
    assert "Node A" in before["sensorsBody"]
    assert before["backupClass"] == "notice error"
    assert before["backupRole"] == "alert"
    assert "Backup status could not be loaded: backup backend down." in before["backupText"]
    assert "Treat backup state as unknown, not healthy." in before["backupText"]
    assert "No runner telemetry reported yet" in before["telemetryText"]
    assert before["globalError"] == ""
    assert after["campaignsErrorHidden"] is True
    assert after["campaignsError"] == ""
    assert "Campaign One" in after["campaignsBody"]
    assert "Could not load campaigns" not in after["campaignsBody"]


def test_operations_backup_status_banner_fails_closed_and_has_no_secrets():
    import shutil
    import subprocess

    html = (_root() / "app" / "templates" / "operations.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "operations.js").read_text(encoding="utf-8")
    assert 'id="ops-backup-status"' in html
    assert 'role="status"' in html and 'aria-live="polite"' in html
    assert "function fmtAge(value)" in js
    assert "function backupStatusSummary(payload)" in js
    assert "function renderBackupStatus(el, payload)" in js
    assert "async function loadBackupStatus()" in js
    assert "opsApi('/backup-status')" in js
    assert "el.textContent = view.text;" in js
    assert "Backup status could not be loaded:" in js
    assert "Treat backup state as unknown, not healthy." in js
    assert "el.textContent = `Backup status could not be loaded: ${message}" in js
    render_fn = js.split("function renderBackupStatus(el, payload)", 1)[1].split("async function loadBackupStatus()", 1)[0]
    assert "innerHTML" not in render_fn
    assert "previousElementSibling" not in render_fn
    assert "badge-ok" not in render_fn
    # Only an explicit healthy answer gets the ok tone; missing/malformed data stays error.
    summary_fn = js.split("function backupStatusSummary(payload)", 1)[1].split("function renderBackupStatus", 1)[0]
    assert "data.alert !== false || state !== 'ok' || data.status_file_present !== true" in summary_fn
    assert "last_success_at" in summary_fn and "age_seconds" in summary_fn
    assert "last_attempt_failed" in summary_fn and "consecutive_failures" in summary_fn
    assert "error_message" not in summary_fn

    node = shutil.which("node")
    if not node:
        return
    fmt_date = js.split("function fmtDate(value)", 1)[1].split("function fmtCounter(value)", 1)[0]
    pure = js.split("function fmtAge(value)", 1)[1].split("async function loadBackupStatus()", 1)[0]
    harness = (
        "function fmtDate(value)" + fmt_date + "\nfunction fmtAge(value)" + pure
        + "\nconst cases = JSON.parse(process.argv[1]);\n"
        + "const out = cases.map((c) => backupStatusSummary(c));\n"
        + "console.log(JSON.stringify(out));\n"
    )
    cases = [
        {"state": "ok", "alert": False, "status_file_present": True,
         "rpo_target_seconds": 86400, "age_seconds": 5.0, "rpo_exceeded": False,
         "last_success_at": "2026-12-26T02:00:10Z", "last_attempt_failed": False,
         "consecutive_failures": 0, "schedule": "0 2 * * *", "alert_reasons": [],
         "validation_errors": []},
        {"state": "never_run", "alert": True, "status_file_present": False,
         "rpo_target_seconds": 86400, "age_seconds": None, "rpo_exceeded": False,
         "last_success_at": None, "last_attempt_failed": False, "consecutive_failures": 0,
         "schedule": "0 2 * * *", "alert_reasons": ["never_run"], "validation_errors": []},
        {"state": "failed", "alert": True, "status_file_present": True,
         "rpo_target_seconds": 86400, "age_seconds": 120.0, "rpo_exceeded": False,
         "last_success_at": "2026-12-26T02:00:10Z", "last_attempt_failed": True,
         "last_attempt": {"error_stage": "s3_export", "error_code": "s3_export_failed",
                          "error_message": "secret-value-should-not-render"},
         "consecutive_failures": 2, "schedule": "0 2 * * *",
         "alert_reasons": ["last_attempt_failed"], "validation_errors": []},
        {"state": "ok", "alert": False},
        {"state": "stale", "alert": True, "status_file_present": True,
         "rpo_target_seconds": 60, "age_seconds": 86401.0, "rpo_exceeded": True,
         "last_success_at": "2026-12-26T02:00:10Z", "last_attempt_failed": False,
         "consecutive_failures": 0, "schedule": "0 2 * * *",
         "alert_reasons": ["rpo_target_exceeded"], "validation_errors": []},
    ]
    import json
    proc = subprocess.run(
        [node, "-e", harness, json.dumps(cases)],
        capture_output=True, text=True, timeout=30, check=True,
    )
    rendered = json.loads(proc.stdout)
    assert rendered[0]["alert"] is False
    assert "Last success:" in rendered[0]["text"] and "Age: 5s" in rendered[0]["text"]
    assert "RPO target: 24h 0m" in rendered[0]["text"]
    for index in (1, 2, 3, 4):
        assert rendered[index]["alert"] is True
    assert "never_run" in rendered[1]["text"] and "status file not confirmed" in rendered[1]["text"]
    assert "Last attempt: failed (s3_export: s3_export_failed); consecutive failures: 2" in rendered[2]["text"]
    assert "secret-value-should-not-render" not in rendered[2]["text"]
    assert "RPO exceeded" in rendered[4]["text"]


def test_skip_link_and_accessible_dialogs():
    base = (_root() / "app" / "templates" / "base.html").read_text(encoding="utf-8")
    css = (_root() / "app" / "static" / "css" / "app.css").read_text(encoding="utf-8")
    analysis = (_root() / "app" / "templates" / "analysis.html").read_text(encoding="utf-8")
    assert 'class="skip-link" href="{{ public_base_path }}/{{ skip_path }}#main-content"' in base
    assert "{% set skip_path = '' if active_page == 'dashboard' else active_page %}" in base
    assert 'id="main-content" tabindex="-1"' in base
    assert ".skip-link:focus" in css
    assert 'aria-labelledby="analysis-report-title"' in analysis
    assert 'aria-describedby="analysis-report-subtitle"' in analysis
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    assert 'id="analysis-managed-vm"' in analysis
    assert "managed_vm_profiles" in js and "no in-process sandbox fallback is used" in js
    assert "not a VM sandbox" in js
    assert "Managed VM profiles are blocked:" in js
    assert "Managed VM profiles are unavailable on this host:" in js
    # dynamic_analysis and high_interaction are separate managed VM profiles;
    # an available Deception profile must not imply sample detonation.
    assert "dynamic_analysis" in js and "high_interaction" in js
    assert "The two managed VM profiles are separate: Deception does not enable sample detonation." in js
    assert "native lab" not in js.lower()
    # Deception high-interaction can be runtime_implemented=true while the
    # Analysis dynamic profile stays not available; its reason must show.
    assert "managed.runtime_implemented === false && profile.status !== 'available'" not in js
    assert "if (profile && profile.status !== 'available')" in js
    assert "profile.reason ||" in js


def test_events_and_analysis_filters_and_totals():
    events_html = (_root() / "app" / "templates" / "events.html").read_text(encoding="utf-8")
    events_js = (_root() / "app" / "static" / "js" / "events.js").read_text(encoding="utf-8")
    analysis_html = (_root() / "app" / "templates" / "analysis.html").read_text(encoding="utf-8")
    analysis_js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    assert 'id="filter-page-size"' in events_html
    assert 'X-Total-Count' in events_js and "Showing " in events_js
    assert "No events match these filters." in events_js
    assert 'id="analysis-filter-form"' in analysis_html
    assert 'id="analysis-search"' in analysis_html and 'id="analysis-status-filter"' in analysis_html
    assert "params.set('status'" in analysis_js and "params.set('q'" in analysis_js
    assert "No analysis jobs match these filters." in analysis_js


def test_browser_smoke_covers_keyboard_paths_without_sleeps():
    script = (_root() / "scripts" / "k5_browser_smoke.cjs").read_text(encoding="utf-8")
    assert "waitForTimeout" not in script
    for key in ("ArrowRight", "ArrowLeft", "Home", "End", "Escape", "Tab"):
        assert f"keyboard.press('{key}')" in script
    assert "skip_link" in script
    assert "operations_tabs_keyboard" in script
    assert "events_timeline_keyboard_close" in script
    assert "analysis_report_keyboard_close" in script
    assert "events_detail_dialog" in script
    assert "events_context_filter" in script
    assert "dashboard_vm_telemetry" in script
    assert "api/v1/ops/deception/vm/telemetry" in script
    assert "events_timeline_vm_candidate_render" in script
    assert "timeline-vm-telemetry" in script
    assert "timeline_vm.png" in script
    assert "Serial excerpt not attached: (no active high-interaction VM|high-interaction VM not available on this host)" in script
    assert "window.renderVmTelemetry" in script


def test_events_page_has_redacted_detail_dialog_and_context_filter():
    html = (_root() / "app" / "templates" / "events.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "events.js").read_text(encoding="utf-8")
    assert 'id="detail-dialog"' in html and 'id="detail-body"' in html
    assert 'aria-labelledby="detail-title"' in html
    assert 'id="detail-close"' in html
    assert 'id="timeline-dialog"' in html
    assert 'id="filter-context"' in html
    assert 'value="sensor"' in html and 'value="lab"' in html
    for token in (
        "openDetail",
        "detail-btn",
        "api/v1/events/${encodeURIComponent(sessionId)}",
        "Credentials (presence only)",
        "Artifacts (metadata only)",
        "malware_samples",
        "Commands are redacted at ingest",
        "password present:",
        "NTLM hash present:",
        "&context=",
    ):
        assert token in js, token
    # Sample paths and credential hashes are never rendered or exposed by the UI.
    assert "s.path" not in js and "password_hash" not in js


def test_events_page_renders_provenance_badges_without_inferring_execution():
    js = (_root() / "app" / "static" / "js" / "events.js").read_text(encoding="utf-8")
    for token in (
        "PROVENANCE_TONE",
        "decoy-engine",
        "broker-sandbox",
        "missing",
        "simulated response/output — not execution evidence",
        "not host execution",
        "renderCommandEvidence",
        "missing = evidence absent (not activity)",
    ):
        assert token in js, token


def test_dashboard_has_vm_telemetry_panel_with_redacted_serial_and_provenance():
    html = (_root() / "app" / "templates" / "dashboard.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
    assert 'id="vm-telemetry-panel"' in html
    assert 'id="vm-telemetry-body"' in html
    assert 'id="vm-telemetry-reload"' in html
    for token in (
        "function loadVmTelemetry",
        "api/v1/ops/deception/vm/telemetry",
        "requires the analyst role",
        "Serial excerpt (redacted)",
        "redaction applied",
        "Correlation:",
        "not linked",
        "Provenance (observed / inferred / not observed)",
        "Not observed",
        "loadVmTelemetry();",
        "vm-telemetry-retry",
    ):
        assert token in js, token


def test_events_timeline_renders_candidate_vm_correlation_and_redacted_serial():
    js = (_root() / "app" / "static" / "js" / "events.js").read_text(encoding="utf-8")
    for token in (
        "renderVmTelemetry(data.vm_telemetry)",
        "function renderVmTelemetry(vm)",
        "timeline-vm-telemetry",
        "High-interaction VM correlation",
        "No VM correlation data reported for this session.",
        "Candidate link only: shared time window and guest-port match.",
        "does not prove the same attacker session",
        "Match basis:",
        "Serial excerpt (redacted)",
        "Serial excerpt not attached:",
        "VM provenance — observed",
        "VM provenance — inferred",
        "VM provenance — not observed",
        "vm.match_basis",
        "vm.serial",
    ):
        assert token in js, token
    # The timeline VM renderer escapes every dynamic field and never renders host paths.
    start = js.index("function renderVmTelemetry(vm)")
    block = js[start:js.index("async function openTimeline", start)]
    for field in ("vm.note", "serial.tail", "serial.reason", "inst.vm_id", "f.guest_port"):
        assert f"escapeHtml({field}" in block, field
    assert "base_image" not in block and "overlay" not in block and "instance_dir" not in block


def test_analysis_engine_shows_static_coverage_verdict_note():
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    assert "kraken.coverage.verdict_note" in js
    assert "always included in every scan${krakenNote}" in js


def test_analysis_ui_renders_finding_description_explanation_and_risk_formula():
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    assert "f.description" in js
    assert "summary.statement" in js
    assert 'data-testid="analysis-explanation"' in js
    assert "risk.methodology.formula" in js
    assert "raw_score=" in js and "capped=" in js
    assert "Legacy report without a technical judgement" in js
    assert "technical judgement: ${technicalReason}" in js
    assert "Not assessed (legacy/missing verdict)" in js


def test_retired_lab_ui_is_cleaned_up():
    root = _root()
    dashboard = (root / "app" / "templates" / "dashboard.html").read_text(encoding="utf-8")
    operations_html = (root / "app" / "templates" / "operations.html").read_text(encoding="utf-8")
    operations_js = (root / "app" / "static" / "js" / "operations.js").read_text(encoding="utf-8")
    activation = (root / "app" / "static" / "js" / "activation.js").read_text(encoding="utf-8")
    assert "native-lab-panel" not in dashboard
    assert "static/js/lab.js" not in dashboard
    assert not (root / "app" / "static" / "js" / "lab.js").exists()
    assert "Start sandbox broker" in dashboard
    assert "Start lab" not in dashboard
    assert "Lab started." not in activation
    assert "Sandbox broker started." in activation
    assert "Lab history" in operations_html
    assert 'id="lab-form"' not in operations_html
    assert "/lab-runs', { method: 'POST'" not in operations_js
    assert "No historical Lab runs." not in operations_js
    assert 'colspan="5" class="empty-row">—' in operations_js


def test_sensor_telemetry_counters_do_not_invent_zero_when_missing():
    js = (_root() / "app" / "static" / "js" / "operations.js").read_text(encoding="utf-8")
    assert "function fmtCounter(value)" in js
    assert "fmtCounter(s.connections)" in js
    assert "fmtCounter(s.events_ingested)" in js
    assert "fmtCounter(s.events_dropped)" in js
    assert "function fmtLatency(value)" in js
    assert "fmtLatency(s.max_ingest_latency_seconds)" in js
    assert "s.connections ?? 0" not in js
    assert "s.events_ingested ?? 0" not in js
    assert "s.events_dropped ?? 0" not in js
    assert "max_ingest_latency_seconds || 0" not in js


def test_operations_telemetry_shows_enabled_reason_last_error_and_absent_sensors():
    html = (_root() / "app" / "templates" / "operations.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "operations.js").read_text(encoding="utf-8")
    assert 'id="sensor-telemetry-body"' in html
    assert "Enabled: <strong>" in js
    assert "const enabled = Array.isArray(node.enabled) && node.enabled.length ? node.enabled.join(', ') : 'none';" in js
    assert "function telemetryReason(s)" in js
    assert "last error:" in js
    assert "KNOWN_SENSORS" in js
    assert "not reported by runner" in js
    assert "aria-busy" in js
    assert "fmtCounter(row.config_version)" in js
    assert "row.size == null ? '—'" in js


def test_analysis_ui_shows_native_states_isolation_cleanup_and_artifacts():
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    html = (_root() / "app" / "templates" / "analysis.html").read_text(encoding="utf-8")
    for status in ("not_available", "blocked", "cancelled"):
        assert f"status === '{status}'" in js
    assert "status === 'queued' || status === 'running'" in js
    assert "Not available — not detonated" in js
    assert "Blocked — not detonated" in js
    assert "Queued — not completed" in js and "Running — not completed" in js
    assert "Cancelled — no dynamic verdict" in js
    assert "cleanup.status=" in js and "cleanup.verified=" in js and "cleanup.residuals=" in js
    assert "Cleanup residuals:" in js
    assert "Array.isArray(det.artifacts)" in js and "value.kind || key" in js
    assert "Preflight:" in js and "preflight" in js
    assert "Isolation:" in js and "deny_by_default" in js and "egress_probes=" in js
    assert "provider=" in js and "executed_in_web_process=" in js
    assert "Observations:" in js and "observations.verdict=" in js
    assert "QEMU/KVM" in html and "golden-image guest" in html
    # No green badge for legacy clean/benign values or non-completed states.
    verdict_fn = js.split("function verdictBadge(verdict)", 1)[1].split("function verdictExplanation", 1)[0]
    assert "badge-ok" not in verdict_fn
    assert "not a safety verdict" in verdict_fn
    assert "const statusTone = status === 'completed' ? 'badge-info'" in js


def test_analysis_report_avoids_invented_scores_status_and_green_triage_badges():
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    # Analysis/triage state is not a verdict: never the green "ok" badge.
    assert "function triageStatusBadge(status)" in js
    assert "const tone = value === 'complete' ? 'badge-info'" in js
    assert "const statusTone = analysisStatus === 'complete' ? 'badge-info'" in js
    assert "<span class=\"badge badge-muted\">not reported</span>" in js
    assert "badge badge-ok\">Completed" not in js
    assert "badge badge-ok\">not reported" not in js
    assert "function severityBadge(severity)" in js
    assert "return '<span class=\"badge badge-muted\">not reported</span>';" in js
    assert "aegis.score ?? 0" not in js
    assert "f.findings_count || 0" not in js
    assert "f.score || 0" not in js
    assert "const n = Number(value || 0);" not in js
    assert "function fmtBytes(value)" in js and "if (value == null || value === '') return '—';" in js
    assert "timeZoneName: 'short'" in js
    assert "dateStyle: 'medium', timeStyle: 'medium', timeZoneName" not in js
    assert "year: 'numeric', month: 'short', day: 'numeric'" in js
    # Report summary exposes provenance fields and the static execution flag.
    for field in ("File type", "SHA-256", "Executed in web process", "report.file_type", "report.executed_in_web_process === false"):
        assert field in js
    assert "report.sha256 || row.sha256" in js


def test_analysis_ui_exposes_report_export_and_two_job_comparison():
    html = (_root() / "app" / "templates" / "analysis.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    assert 'id="analysis-export-json"' in html and 'id="analysis-export-md"' in html
    assert 'id="analysis-export-msg"' in html and 'role="status"' in html
    assert 'id="analysis-compare-btn"' in html and 'disabled' in html
    assert 'id="analysis-compare-dialog"' in html
    assert 'aria-labelledby="analysis-compare-title"' in html
    assert 'id="analysis-compare-body"' in html
    assert "async function analysisDownload(jobId, format)" in js
    assert "/export?format=" in js
    assert "Content-Disposition" in js
    assert "X-Kraken-Report-SHA256" in js
    assert "compareSelection" in js and "updateCompareButton" in js
    assert ".compare-analysis" in js and "/compare/" in js
    assert "function renderCompareDialog(diff)" in js
    assert "function diffRowsHtml(diff)" in js
    assert "escapeHtml" in js.split("function renderCompareDialog(diff)", 1)[1]
    assert "badge-ok" not in js.split("function diffRowsHtml(diff)", 1)[1].split("function diffFindingsHtml", 1)[0]
    assert "badge-ok" not in js.split("function renderCompareDialog(diff)", 1)[1].split("function renderJobs", 1)[0]
    assert "Select exactly two finished analyses to compare." in js
    assert "Export failed:" in js and "Compare failed:" in js


def test_analysis_ui_filters_jobs_and_verifies_export_integrity():
    import shutil
    import subprocess

    html = (_root() / "app" / "templates" / "analysis.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    assert 'id="analysis-filter-form"' in html
    assert 'id="analysis-search"' in html and 'maxlength="128"' in html
    assert 'id="analysis-status-filter"' in html
    for status in ("completed", "failed", "queued", "running", "deleted"):
        assert f'<option value="{status}">' in html
    assert 'id="analysis-verdict-filter"' in html and 'id="analysis-expiry-filter"' in html
    for verdict in ("indicators_observed", "no_indicators_in_declared_checks", "inconclusive", "malicious", "suspicious", "unknown"):
        assert f'<option value="{verdict}">' in html
    for expiry in ("active", "soon", "expired"):
        assert f'<option value="{expiry}">' in html
    assert 'id="analysis-bundle-btn"' in html and 'id="analysis-bundle-msg"' in html
    assert 'id="analysis-filter-clear"' in html and 'id="analysis-filter-apply"' in html
    assert 'id="analysis-export-ioc-csv"' in html and 'id="analysis-export-stix"' in html
    assert 'id="analysis-report-integrity"' in html
    assert 'id="analysis-report-digest"' in html and 'id="analysis-copy-digest"' in html
    assert "function analysisJobQuery()" in js
    assert "params.set('status', statusValue)" in js and "params.set('q', q)" in js
    assert "params.set('verdict', verdictValue)" in js and "params.set('expiry', expiryValue)" in js
    assert "analysisApiWithMeta(analysisJobListPath(page))" in js
    assert "No analysis jobs match these filters." in js
    assert "let jobsRequestId = 0;" in js
    assert "if (requestId !== jobsRequestId) return;" in js
    assert "function digestLooksValid(value)" in js
    assert "function exportIntegrityText(format, expectedDigest, headerDigest)" in js
    assert "async function loadReportDigest(jobId)" in js
    assert "/integrity`" in js
    assert "['analysis-export-ioc-csv', 'ioc-csv']" in js
    assert "['analysis-export-stix', 'stix']" in js
    assert "Copy failed:" in js and "Do not trust this file." in js
    assert "Treat the file as unverified." in js
    assert "Copy digest" in html
    node = shutil.which("node")
    if not node:
        return
    labels = "const EXPORT_LABELS = {" + js.split("const EXPORT_LABELS = {", 1)[1].split("};", 1)[0] + "};"
    digest_fn = "function digestLooksValid" + js.split("function digestLooksValid", 1)[1].split("function exportIntegrityText", 1)[0]
    integrity_fn = "function exportIntegrityText" + js.split("function exportIntegrityText", 1)[1].split("async function loadReportDigest", 1)[0]
    harness = (
        labels + "\n" + digest_fn + "\n" + integrity_fn
        + "\nconst expected = 'a'.repeat(64);\nconst cases = [\n"
        + "  [exportIntegrityText('json', expected, expected), true, 'matches the report SHA-256'],\n"
        + "  [exportIntegrityText('stix', expected, expected.toUpperCase()), true, 'STIX 2.1 export downloaded'],\n"
        + "  [exportIntegrityText('ioc-csv', expected, ''), false, 'unverified'],\n"
        + "  [exportIntegrityText('ioc-csv', expected, 'not-a-digest'), false, 'unverified'],\n"
        + "  [exportIntegrityText('markdown', null, expected), false, 'Verify it manually'],\n"
        + "  [exportIntegrityText('json', expected, 'b'.repeat(64)), false, 'integrity check FAILED'],\n"
        + "];\n"
        + "for (const [result, ok, needle] of cases) { if (result.ok !== ok || !result.message.includes(needle)) { console.error(JSON.stringify(result)); process.exit(1); } }\n"
        + "console.log('ok');\n"
    )
    proc = subprocess.run(
        [node, "-e", harness], capture_output=True, text=True, timeout=30, check=True,
    )
    assert proc.stdout.strip() == "ok"
    query_fn = "function analysisJobQuery" + js.split("function analysisJobQuery", 1)[1].split("function analysisJobListPath", 1)[0]
    query_harness = (
        query_fn
        + "\nfunction run(search, status, verdict, expiry) { const values = { 'analysis-search': search, 'analysis-status-filter': status, 'analysis-verdict-filter': verdict, 'analysis-expiry-filter': expiry }; global.document = { getElementById: (id) => id in values ? { value: values[id] } : null }; return analysisJobQuery(); }\n"
        + "const cases = [\n"
        + "  [run('', '', '', ''), ''],\n"
        + "  [run('  Invoice  ', 'failed', '', ''), '?status=failed&q=Invoice'],\n"
        + "  [run('a b', '', 'malicious', ''), '?verdict=malicious&q=a+b'],\n"
        + "  [run('', 'completed', 'indicators_observed', 'soon'), '?status=completed&verdict=indicators_observed&expiry=soon'],\n"
        + "  [run('100%', 'completed', '', 'expired'), '?status=completed&expiry=expired&q=100%25'],\n"
        + "];\n"
        + "for (const [got, want] of cases) { if (got !== want) { console.error(got + ' !== ' + want); process.exit(1); } }\n"
        + "console.log('ok');\n"
    )
    query_proc = subprocess.run(
        [node, "-e", query_harness], capture_output=True, text=True, timeout=30, check=True,
    )
    assert query_proc.stdout.strip() == "ok"


def test_analysis_ui_bundle_export_and_dialog_accessibility():
    import shutil
    import subprocess

    html = (_root() / "app" / "templates" / "analysis.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    assert 'id="analysis-bundle-btn"' in html and 'Export bundle (0/10)' in html
    assert 'id="analysis-bundle-msg"' in html and 'role="status"' in html
    assert 'id="analysis-report-dialog"' in html and 'tabindex="-1"' in html
    assert 'id="analysis-compare-dialog"' in html
    assert "function downloadBlob(blob, disposition, fallback)" in js
    assert "api/v1/ops/analysis-jobs/export-bundle" in js
    assert "X-Kraken-Bundle-Manifest-SHA256" in js
    assert "function showBundleMessage(message, tone)" in js
    assert "Bundle export failed:" in js and "Treat the file as unverified." in js
    assert "compareSelection.size >= 10" in js and "Select up to 10 finished analyses for a bundle." in js
    assert "bundleBtn.textContent = `Export bundle (${compareSelection.size}/10)`" in js
    assert "for comparison or bundle" in js
    assert "const dialogOpeners = new WeakMap();" in js
    assert "function dialogFocusable(dialog)" in js
    assert "textarea, summary, [tabindex]" in js
    assert "function restoreDialogFocus(dialog)" in js
    assert "function openAnalysisDialog(dialog, opener = null)" in js
    assert "function closeAnalysisDialog(dialog)" in js
    assert "function initAnalysisDialog(dialog)" in js
    assert "event.key === 'Escape'" in js and "event.key !== 'Tab'" in js
    assert "dialog.addEventListener('cancel'" in js and "dialog.addEventListener('close'" in js
    assert "openReport(viewBtn.dataset.job, viewBtn)" in js
    assert "openAnalysisDialog(dialog, document.getElementById('analysis-compare-btn'))" in js
    assert "initAnalysisDialog(document.getElementById(dialogId))" in js
    assert "function openReport(jobId, opener = null)" in js
    node = shutil.which("node")
    if not node:
        return
    dialog_code = "const dialogOpeners = new WeakMap();" + js.split("const dialogOpeners = new WeakMap();", 1)[1].split("async function loadReportDigest", 1)[0]
    harness = (
        dialog_code
        + "\nconst document = { activeElement: null, body: {}, contains: () => true };\n"
        + "const opener = { name: 'opener', focus() { document.activeElement = this; } };\n"
        + "const first = { name: 'first', disabled: false, hidden: false, getAttribute: () => null, focus() { document.activeElement = this; } };\n"
        + "const last = { name: 'last', disabled: false, hidden: false, getAttribute: () => null, focus() { document.activeElement = this; } };\n"
        + "const dialog = { open: false, listeners: {}, selector: '', addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }, querySelectorAll(selector) { this.selector = selector; return [first, last]; }, contains(node) { return node === this || node === first || node === last; }, showModal() { this.open = true; }, close() { this.open = false; }, focus() { document.activeElement = this; }, removeAttribute() { this.open = false; } };\n"
        + "initAnalysisDialog(dialog);\n"
        + "document.activeElement = opener;\n"
        + "if (!openAnalysisDialog(dialog, opener) || !dialog.open || document.activeElement !== dialog) process.exit(1);\n"
        + "function fire(type, event) { for (const fn of dialog.listeners[type] || []) fn(event); }\n"
        + "let prevented = 0;\n"
        + "fire('keydown', { key: 'Tab', shiftKey: false, preventDefault() { prevented++; } });\n"
        + "if (document.activeElement !== first || prevented !== 1) process.exit(2);\n"
        + "if (!dialog.selector.includes('summary')) process.exit(8);\n"
        + "fire('keydown', { key: 'Tab', shiftKey: false, preventDefault() { prevented++; } });\n"
        + "if (prevented !== 1) process.exit(3);\n"
        + "document.activeElement = last;\n"
        + "fire('keydown', { key: 'Tab', shiftKey: false, preventDefault() { prevented++; } });\n"
        + "if (document.activeElement !== first || prevented !== 2) process.exit(4);\n"
        + "fire('keydown', { key: 'Tab', shiftKey: true, preventDefault() { prevented++; } });\n"
        + "if (document.activeElement !== last || prevented !== 3) process.exit(5);\n"
        + "fire('keydown', { key: 'Escape', preventDefault() { prevented++; } });\n"
        + "if (dialog.open || document.activeElement !== opener || prevented !== 4) process.exit(6);\n"
        + "if (!openAnalysisDialog(dialog, opener) || !dialog.open) process.exit(7);\n"
        + "const cancelEvent = { preventDefault() { prevented++; } };\n"

        + "fire('cancel', cancelEvent);\n"
        + "if (dialog.open || document.activeElement !== opener || prevented !== 5) process.exit(7);\n"
        + "console.log('ok');\n"
    )
    proc = subprocess.run(
        [node, "-e", harness], capture_output=True, text=True, timeout=30, check=True,
    )
    assert proc.stdout.strip() == "ok"


def test_analysis_ui_deep_link_pagination_and_independent_retries():
    import shutil
    import subprocess

    html = (_root() / "app" / "templates" / "analysis.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    for element_id in (
        "analysis-pagination", "analysis-page-info", "analysis-prev-page", "analysis-next-page",
        "analysis-jobs-retry", "analysis-capabilities-retry", "analysis-retention-retry",
    ):
        assert f'id="{element_id}"' in html
    assert 'aria-label="Analysis jobs pagination"' in html
    assert "const JOBS_PAGE_SIZE = 50;" in js
    assert "async function analysisApiWithMeta(path, options = {})" in js
    assert "intHeader('X-Total-Count')" in js and "intHeader('X-Page')" in js and "intHeader('X-Page-Size')" in js
    assert "function analysisJobListPath(page = jobsPage)" in js
    assert "params.set('limit', String(JOBS_PAGE_SIZE))" in js
    assert "params.set('offset', String((Math.max(1, page) - 1) * JOBS_PAGE_SIZE))" in js
    assert "function renderPagination(pageInfo)" in js
    assert "Page ${pageInfo.page} of ${pages}" in js
    assert "if (page > maxPage) {" in js and "jobsPage = maxPage;" in js and "await loadJobs(showLoading);" in js
    assert "document.getElementById('analysis-next-page').addEventListener('click'" in js
    assert "const pages = Math.max(1, Math.ceil(jobsTotal / Math.max(1, jobsPageSize)));" in js
    assert "jobsPage = 1;\n    await loadJobs();" in js
    for source in (
        "function syncJobParam(jobId)", "function clearJobParam()", "function linkedJobId()",
        "async function openLinkedReport(jobId = null)", "window.history.pushState({ job: jobId }",
        "window.history.replaceState({}, '',", "window.addEventListener('popstate'",
        "reportDialogEl.addEventListener('close', clearJobParam)",
        "openReport(row.job_id || id, null);", "linked analysis job has no finished report",
        "if (!hasFinishedReport(row))",
        "Could not open linked report:", "Promise.allSettled([loadCapabilities(), loadJobs(true), loadRetentionSummary()])",
        "if (linkedJobId()) void openLinkedReport();",
        "document.getElementById('analysis-jobs-retry').addEventListener('click', () => loadJobs(true))",
        "document.getElementById('analysis-capabilities-retry').addEventListener('click', () => loadCapabilities())",
        "document.getElementById('analysis-retention-retry').addEventListener('click', () => loadRetentionSummary())",
        "Retry engine availability.", "Use Retry retention.",
        "retry.classList.toggle('hidden', !show);", "retry.classList.remove('hidden');",
    ):
        assert source in js, source
    node = shutil.which("node")
    if not node:
        return

    def run_harness(source):
        proc = subprocess.run([node, "-e", source], capture_output=True, text=True, timeout=30, check=True)
        assert proc.stdout.strip() == "ok"

    query_fn = "function analysisJobQuery" + js.split("function analysisJobQuery", 1)[1].split("function analysisJobListPath", 1)[0]
    list_fn = "function analysisJobListPath" + js.split("function analysisJobListPath", 1)[1].split("function renderPagination", 1)[0]
    pagination_fn = "function renderPagination" + js.split("function renderPagination", 1)[1].split("function renderJobs", 1)[0]
    run_harness(
        "const JOBS_PAGE_SIZE = 50;\n" + query_fn + list_fn + pagination_fn
        + "\nfunction run(search, status, verdict, expiry, page) { const values = { 'analysis-search': search, 'analysis-status-filter': status, 'analysis-verdict-filter': verdict, 'analysis-expiry-filter': expiry }; global.document = { getElementById: (id) => id in values ? { value: values[id] } : null }; return analysisJobListPath(page); }\n"
        + "const cases = [\n"
        + "  [run('', '', '', '', 1), '/analysis-jobs?limit=50&offset=0'],\n"
        + "  [run('', 'completed', '', '', 2), '/analysis-jobs?status=completed&limit=50&offset=50'],\n"
        + "  [run('a b', '', 'malicious', 'soon', 3), '/analysis-jobs?verdict=malicious&expiry=soon&q=a+b&limit=50&offset=100'],\n"
        + "  [run('100%', 'completed', '', '', 2), '/analysis-jobs?status=completed&q=100%25&limit=50&offset=50'],\n"
        + "];\n"
        + "for (const [got, want] of cases) { if (got !== want) { console.error(got + ' !== ' + want); process.exit(1); } }\n"
        + "const info = { textContent: '' }, prev = { disabled: false }, next = { disabled: false };\n"
        + "global.document = { getElementById: (id) => id === 'analysis-page-info' ? info : id === 'analysis-prev-page' ? prev : id === 'analysis-next-page' ? next : null };\n"
        + "renderPagination({ total: 120, page: 2, pageSize: 50 });\n"
        + "if (info.textContent !== 'Page 2 of 3 · 120 jobs' || prev.disabled !== false || next.disabled !== false) process.exit(2);\n"
        + "renderPagination({ total: 120, page: 1, pageSize: 50 });\n"
        + "if (prev.disabled !== true || next.disabled !== false) process.exit(3);\n"
        + "renderPagination({ total: 120, page: 3, pageSize: 50 });\n"
        + "if (prev.disabled !== false || next.disabled !== true) process.exit(4);\n"
        + "renderPagination({ total: 0, page: 1, pageSize: 50 });\n"
        + "if (info.textContent !== 'Page 1 of 1 · 0 jobs' || prev.disabled !== true || next.disabled !== true) process.exit(5);\n"
        + "console.log('ok');\n"
    )

    url_fn = "function syncJobParam" + js.split("function syncJobParam", 1)[1].split("async function openLinkedReport", 1)[0]
    run_harness(
        url_fn
        + "\nlet current = new URL('https://kraken.test/analysis?x=1');\n"
        + "let pushes = 0, replaces = 0;\n"
        + "const window = { location: { get href() { return current.href; }, get search() { return current.search; } }, history: { pushState(state, title, url) { pushes++; current = new URL(url, current); }, replaceState(state, title, url) { replaces++; current = new URL(url, current); } } };\n"
        + "if (linkedJobId() !== '') process.exit(1);\n"
        + "syncJobParam('job-a');\n"
        + "if (current.pathname !== '/analysis' || current.searchParams.get('x') !== '1' || current.searchParams.get('job') !== 'job-a' || pushes !== 1) process.exit(2);\n"
        + "syncJobParam('job-a');\n"
        + "if (pushes !== 1) process.exit(3);\n"
        + "syncJobParam('job-b');\n"
        + "if (current.searchParams.get('job') !== 'job-b' || pushes !== 2) process.exit(4);\n"
        + "clearJobParam();\n"
        + "if (current.searchParams.has('job') || current.searchParams.get('x') !== '1' || replaces !== 1 || linkedJobId() !== '') process.exit(5);\n"
        + "clearJobParam();\n"
        + "if (replaces !== 1) process.exit(6);\n"
        + "console.log('ok');\n"
    )

    linked_fn = (
        "function hasFinishedReport"
        + js.split("function hasFinishedReport", 1)[1].split("async function openLinkedReport", 1)[0]
        + "async function openLinkedReport"
        + js.split("async function openLinkedReport", 1)[1].split("function downloadBlob", 1)[0]
    )
    run_harness(
        linked_fn
        + "\nlet currentReportJob = 'j1'; let fetchCount = 0; let mode = 'ok'; const analysisReports = new Map(); const errors = []; const opened = []; const dialog = { open: false };\n"
        + "function showJobsError(message) { errors.push(message); }\n"
        + "function openReport(id, opener) { opened.push({ id, opener }); }\n"
        + "async function analysisApi(path) { fetchCount++; if (mode === 'fail') throw new Error('not found'); if (mode === 'queued') return { job_id: 'j3', status: 'queued', report: {} }; if (path !== '/analysis-jobs/j2') throw new Error('unexpected path'); return { job_id: 'j2', status: 'completed', report: { ok: true } }; }\n"
        + "global.document = { getElementById: (id) => id === 'analysis-report-dialog' ? dialog : null };\n"
        + "(async () => {\n"
        + "  analysisReports.set('j1', { job_id: 'j1', status: 'completed', report: { ok: true } });\n"
        + "  await openLinkedReport('j1');\n"
        + "  if (fetchCount !== 0 || opened.length !== 1 || opened[0].id !== 'j1' || opened[0].opener !== null) process.exit(1);\n"
        + "  await openLinkedReport('j2');\n"
        + "  if (fetchCount !== 1 || opened.length !== 2 || opened[1].id !== 'j2' || !analysisReports.has('j2')) process.exit(2);\n"
        + "  analysisReports.set('j3', { job_id: 'j3', status: 'queued', report: {} });\n"
        + "  mode = 'queued';\n"
        + "  await openLinkedReport('j3');\n"
        + "  if (fetchCount !== 2 || opened.length !== 2 || !errors[errors.length - 1].includes('linked analysis job has no finished report')) process.exit(3);\n"
        + "  mode = 'fail';\n"
        + "  await openLinkedReport('j4');\n"
        + "  if (fetchCount !== 3 || opened.length !== 2 || !errors[errors.length - 1].includes('Could not open linked report: not found')) process.exit(4);\n"        + "  dialog.open = true; const before = fetchCount;\n"
        + "  await openLinkedReport('j1');\n"
        + "  if (fetchCount !== before || opened.length !== 2) process.exit(5);\n"
        + "  console.log('ok');\n"
        + "})().catch((err) => { console.error(err); process.exit(99); });\n"
    )

    load_jobs_fn = "async function loadJobs(showLoading = false)" + js.split("async function loadJobs(showLoading = false)", 1)[1].split("function schedulePoll", 1)[0]
    run_harness(
        "const JOBS_PAGE_SIZE = 50; let jobsRequestId = 0; let jobsPage = 3; let jobsTotal = 0; let jobsPageSize = 50; const analysisReports = new Map();\n"
        + "const retry = { disabled: false, classes: new Set(['hidden']), classList: { add(c) { retry.classes.add(c); }, remove(c) { retry.classes.delete(c); } } };\n"
        + "const tbody = { innerHTML: '' }; const calls = []; const rendered = []; const polls = []; const errors = []; let mode = 'fail';\n"
        + "function showJobsError(message) { errors.push(message); }\n"
        + "function renderJobs(rows, filtered, info) { rendered.push({ rows: rows.length, filtered, info }); }\n"
        + "function schedulePoll(ms) { polls.push(ms); }\n"
        + "function analysisJobQuery() { return ''; }\n"
        + "function analysisJobListPath(page) { return '/analysis-jobs?limit=50&offset=' + ((page - 1) * 50); }\n"
        + "async function analysisApiWithMeta(path) { calls.push(path); if (mode === 'fail') throw new Error('offline'); if (mode === 'clamp' && calls.length === 1) return { data: [], total: 50, page: 3, pageSize: 50 }; return { data: [{ job_id: 'j1', status: 'completed' }], total: 50, page: 1, pageSize: 50 }; }\n"
        + "global.document = { getElementById: (id) => id === 'analysis-jobs-retry' ? retry : id === 'analysis-body' ? tbody : null };\n"
        + load_jobs_fn
        + "\n(async () => {\n"
        + "  await loadJobs(false);\n"
        + "  if (!errors.some((e) => e.includes('Could not load analysis jobs: offline'))) process.exit(1);\n"
        + "  if (retry.classes.has('hidden') || retry.disabled) process.exit(2);\n"
        + "  mode = 'clamp'; calls.length = 0; rendered.length = 0; polls.length = 0;\n"
        + "  await loadJobs(false);\n"
        + "  if (calls.length !== 2 || !calls[0].includes('offset=100') || !calls[1].includes('offset=0')) process.exit(3);\n"
        + "  if (jobsPage !== 1) process.exit(4);\n"
        + "  if (rendered.length !== 1 || rendered[0].info.page !== 1 || rendered[0].info.total !== 50) process.exit(5);\n"
        + "  if (!retry.classes.has('hidden') || retry.disabled) process.exit(6);\n"
        + "  if (polls.length !== 1 || polls[0] !== 15000) process.exit(7);\n"
        + "  console.log('ok');\n"
        + "})().catch((err) => { console.error(err); process.exit(99); });\n"
    )

    caps_fn = "async function loadCapabilities()" + js.split("async function loadCapabilities()", 1)[1].split("function verdictBadge", 1)[0]
    retention_fn = "async function loadRetentionSummary()" + js.split("async function loadRetentionSummary()", 1)[1].split("for (const dialogId", 1)[0]
    run_harness(
        "let capabilitiesFailed = false; let unavailable = 0; let applied = 0;\n"
        +         "function makeRetry() { const retry = { disabled: false, classes: new Set(['hidden']), classList: { add(c) { retry.classes.add(c); }, remove(c) { retry.classes.delete(c); }, toggle(c, show) { if (show) retry.classes.add(c); else retry.classes.delete(c); } } }; return retry; }\n"
        + "const capsRetry = makeRetry(); const retentionRetry = makeRetry();\n"
        + "const uploadMsg = { textContent: '', className: '' }; const submit = { disabled: false };\n"
        + "const retentionEl = { textContent: '', className: '', classes: new Set(['hidden']), classList: { add(c) { retentionEl.classes.add(c); }, remove(c) { retentionEl.classes.delete(c); } } };\n"
        + "let storageMode = 'fail';\n"
        + "function setEngineUnavailable() { unavailable++; }\n"
        +         "function applyCapabilities() { applied++; capabilitiesFailed = false; }\n"
        + "function showUploadMessage(message) { uploadMsg.textContent = message || ''; }\n"
        + "function fmtDate() { return 'Jan 1, 2027'; }\n"
        + "async function analysisApi(path) { if (path === '/analysis-capabilities') { if (storageMode === 'caps-fail') throw new Error('boom'); return { engines: [] }; } if (path === '/storage') { if (storageMode === 'retention-fail') throw new Error('storage down'); return { policy: {}, file_analysis: {}, last_cycle: {} }; } throw new Error('unexpected'); }\n"
        + "global.document = { getElementById: (id) => id === 'analysis-capabilities-retry' ? capsRetry : id === 'analysis-upload-msg' ? uploadMsg : id === 'analysis-submit' ? submit : id === 'analysis-retention' ? retentionEl : id === 'analysis-retention-retry' ? retentionRetry : null };\n"
        + caps_fn + "\n" + retention_fn + "\n"
        + "(async () => {\n"
        + "  storageMode = 'caps-fail'; await loadCapabilities();\n"
        + "  if (capsRetry.classes.has('hidden') || capsRetry.disabled || !capabilitiesFailed) process.exit(1);\n"
        + "  if (unavailable !== 3 || !submit.disabled || !uploadMsg.textContent.includes('Retry engine availability.')) process.exit(2);\n"
        + "  storageMode = 'caps-ok'; await loadCapabilities();\n"
        + "  if (!capsRetry.classes.has('hidden') || capsRetry.disabled || capabilitiesFailed || applied !== 1 || uploadMsg.textContent !== '') process.exit(3);\n"
        + "  storageMode = 'retention-fail'; await loadRetentionSummary();\n"
        + "  if (retentionRetry.classes.has('hidden') || retentionRetry.disabled || retentionEl.classes.has('hidden') || !retentionEl.textContent.includes('Retention status unavailable: storage down. Use Retry retention.')) process.exit(4);\n"
        + "  storageMode = 'retention-ok'; await loadRetentionSummary();\n"
        + "  if (!retentionRetry.classes.has('hidden') || retentionRetry.disabled || !retentionEl.textContent.startsWith('Retention:')) process.exit(5);\n"
        + "  console.log('ok');\n"
        + "})().catch((err) => { console.error(err); process.exit(99); });\n"
    )


def test_analysis_ui_shows_report_for_failed_jobs_with_structured_error_report():
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    assert "function hasFinishedReport(row)" in js
    assert "const hasReport = hasFinishedReport(row);" in js
    assert "if (row.status !== 'deleted') analysisReports.set(row.job_id, row);" in js
    assert "row.error || report.error || 'Analysis failed'" in js


def test_analysis_jobs_show_expiry_retention_and_verified_delete():
    html = (_root() / "app" / "templates" / "analysis.html").read_text(encoding="utf-8")
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    assert "<th>Expires</th>" in html
    assert 'id="analysis-retention"' in html
    assert "fmtDate(row.expires_at)" in js
    assert 'colspan="6"' in js and 'colspan="5"' not in js
    assert "loadRetentionSummary" in js and "analysisApi('/storage')" in js
    assert "analysis-retention" in js
    assert "deleted.verified === true" in js
    assert "absence of the stored object was verified" in js
    assert "Retention status unavailable" in js
    assert "not reported" in js


def test_dashboard_and_reports_do_not_invent_zero_or_strip_timezone():
    dash = (_root() / "app" / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
    events = (_root() / "app" / "static" / "js" / "events.js").read_text(encoding="utf-8")
    reports = (_root() / "app" / "static" / "js" / "reports.js").read_text(encoding="utf-8")
    assert "function fmtCount(value)" in dash
    assert "setStat('stat-total', d.total_attacks)" in dash
    assert "d.total_attacks || 0" not in dash
    assert "d.attacks_today || 0" not in dash
    assert "d.unique_ips || 0" not in dash
    assert "x.count || 0" not in dash
    assert "resetStats()" in dash and "el.textContent = '—'" in dash
    assert "Chart data unavailable: statistics could not be loaded." in dash
    assert "markers.clearLayers();" in dash
    assert "loadStats(); loadSandboxes();" in dash
    ops = (_root() / "app" / "static" / "js" / "operations.js").read_text(encoding="utf-8")
    assert "function fmtTimestamp(value)" in events
    assert "timeZoneName: 'short'" in events
    assert "dateStyle: 'medium', timeStyle: 'medium', timeZoneName" not in events
    assert "dateStyle: 'medium', timeStyle: 'medium', timeZoneName" not in ops
    assert ".slice(0, 19)" not in events
    assert "size not reported" in events and "size ?? 0" not in events
    assert "timeline-retry" in events
    assert "function fmtTimestamp(value)" in reports
    assert "function fmtCount(value)" in reports
    assert "r.event_count || 0" not in reports
    assert "r.total_attacks || 0" not in reports
    assert "r.unique_ips || 0" not in reports
    assert "reports-retry" in reports
    assert "Retention status unavailable" in reports
