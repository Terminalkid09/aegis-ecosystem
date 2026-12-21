"""SK-02 regression: attacker-controlled report fields must not become HTML."""
from app.services.report_pro import ReportProService


def test_render_report_html_escapes_attacker_fields():
    service = ReportProService()
    report = {
        "id": "r1",
        "title": "<script>alert(1)</script>",
        "created_at": "2026-12-18T00:00:00",
        "event_count": 1,
        "branding": {
            "primary_color": "red;background:url(javascript:alert(1))",
            "secondary_color": "#0f172a",
            "footer_text": "<img src=x onerror=alert(2)>",
        },
        "executive_summary": {
            "organization": "<b>org</b>",
            "risk_level": "Low",
            "report_period": "<i>period</i>",
            "key_findings": ["<script>finding()</script>"],
            "threat_ips": [],
        },
        "findings_matrix": [{
            "finding": "<svg onload=alert(3)>",
            "severity": "High",
            "count": 1,
            "details": "<iframe src=x></iframe>",
        }],
        "recommendations": ["<img src=x onerror=alert(4)>"],
        "attack_timeline": [],
        "geo_summary": [{"country": "<b>IT</b>", "count": 1, "percentage": 1}],
        "sensor_breakdown": [{"sensor": "<b>ssh</b>", "count": 1, "percentage": 1}],
        "events": [{
            "sensor_type": "ssh",
            "timestamp_start": "2026-12-18T00:00:00",
            "attacker_ip": "<script>ip</script>",
            "country": "<i>country</i>",
            "city": "<b>city</b>",
            "is_known_threat": False,
        }],
        "stats": {"total_attacks": 1, "attacks_today": 0, "unique_ips": 1},
    }

    html = service.render_report_html(report)

    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "javascript:alert(1)" not in html
    assert "#6366f1" in html
    for payload in (
        "<script>finding()</script>",
        "<script>ip</script>",
        "<svg onload=alert(3)>",
        "<iframe src=x></iframe>",
        "<img src=x onerror=alert(4)>",
        "<img src=x onerror=alert(2)>",
        "<b>org</b>",
        "<i>period</i>",
        "<b>IT</b>",
        "<b>ssh</b>",
        "<i>country</i>",
        "<b>city</b>",
    ):
        assert payload not in html
    assert "&lt;img src=x onerror=alert(4)&gt;" in html


def test_render_report_html_has_no_external_or_inline_scripts():
    """Report HTML must work offline and under Caddy CSP (no CDN/inline JS)."""
    service = ReportProService()
    report = {
        "id": "r2",
        "title": "Report",
        "created_at": "2026-12-18T00:00:00",
        "event_count": 0,
        "branding": {},
        "executive_summary": None,
        "findings_matrix": [],
        "recommendations": [],
        "attack_timeline": [],
        "geo_summary": [],
        "sensor_breakdown": [],
        "events": [],
        "stats": {"total_attacks": 0, "attacks_today": 0, "unique_ips": 0},
    }

    html = service.render_report_html(report)

    assert "cdn.tailwindcss.com" not in html
    assert "https://" not in html and "http://" not in html
    assert "<script>" not in html
    assert "onclick=" not in html
    assert "static/report.css" in html
    assert "static/js/report.js" in html
    assert "id='print-report'" in html
