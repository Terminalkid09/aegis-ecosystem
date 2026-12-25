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
