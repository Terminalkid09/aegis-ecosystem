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
    assert "function setPanelError" in js
    assert "async function runPanel" in js
    assert "Promise.all([" in js and "...Object.keys(PANEL_TARGETS).map((name) => runPanel(name))" in js
    assert "loadSensorTelemetry(),\n  ]);" in js
    assert "await Promise.all([loadCampaigns(), loadSensors()" not in js
    assert "data-retry-panel" in js and "runPanel(retry.dataset.retryPanel)" in js
    assert "role=\"alert\"" in html
    assert "Use Retry above." in js
    # A failing panel request must not abort sibling loaders.
    assert "loadCampaigns()).catch" not in js
    assert "try {\n    await target.loader();" in js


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
    assert "managed_vm_profiles" in js and "not a VM sandbox" in js


def test_browser_smoke_covers_keyboard_paths_without_sleeps():
    script = (_root() / "scripts" / "k5_browser_smoke.cjs").read_text(encoding="utf-8")
    assert "waitForTimeout" not in script
    for key in ("ArrowRight", "ArrowLeft", "Home", "End", "Escape", "Tab"):
        assert f"keyboard.press('{key}')" in script
    assert "skip_link" in script
    assert "operations_tabs_keyboard" in script
    assert "events_timeline_keyboard_close" in script
    assert "analysis_report_keyboard_close" in script


def test_analysis_engine_shows_static_coverage_verdict_note():
    js = (_root() / "app" / "static" / "js" / "analysis.js").read_text(encoding="utf-8")
    assert "kraken.coverage.verdict_note" in js
    assert "always included in every scan${krakenNote}" in js


def test_sensor_telemetry_counters_do_not_invent_zero_when_missing():
    js = (_root() / "app" / "static" / "js" / "operations.js").read_text(encoding="utf-8")
    assert "s.connections ?? '—'" in js
    assert "s.events_ingested ?? '—'" in js
    assert "s.events_dropped ?? '—'" in js
    assert "function fmtLatency(value)" in js
    assert "fmtLatency(s.max_ingest_latency_seconds)" in js
    assert "s.connections ?? 0" not in js
    assert "s.events_ingested ?? 0" not in js
    assert "s.events_dropped ?? 0" not in js
    assert "max_ingest_latency_seconds || 0" not in js
