"""Regression tests for Kraken PDF reports after removing ReportLab/Pillow."""
import re
import subprocess
import sys
from pathlib import Path

from app.services.report import generate_report_pdf
from app.services.report_pro import ReportProService


def _assert_valid_pdf(pdf: bytes) -> None:
    assert pdf.startswith(b"%PDF-1.4\n")
    assert pdf.rstrip().endswith(b"%%EOF")
    match = re.search(rb"startxref\n(\d+)\n%%EOF", pdf)
    assert match, "missing startxref"
    xref_pos = int(match.group(1))
    assert pdf[xref_pos:xref_pos + 5] == b"xref\n"
    section = pdf[xref_pos:].split(b"trailer", 1)[0]
    lines = section.splitlines()
    assert lines[0] == b"xref"
    start, count = (int(part) for part in lines[1].split())
    assert start == 0
    entries = lines[2:2 + count]
    assert len(entries) == count
    assert entries[0].endswith(b"65535 f ")
    for obj_id in range(1, count):
        offset = int(entries[obj_id].split()[0])
        marker = f"{obj_id} 0 obj".encode("ascii")
        assert pdf[offset:offset + len(marker)] == marker, f"bad xref for object {obj_id}"


def _page_count(pdf: bytes) -> int:
    match = re.search(rb"/Type /Pages /Kids \[[^\]]*\] /Count (\d+)", pdf)
    assert match, "missing page tree"
    return int(match.group(1))


def _sample_report(events_count: int = 35) -> dict:
    events = [
        {
            "timestamp_start": f"2026-12-28T10:{i // 60:02d}:{i % 60:02d}",
            "attacker_ip": f"203.0.113.{i}",
            "sensor_type": "ssh" if i % 2 == 0 else "http",
            "country": "IT" if i % 3 else "—",
            "city": "<script>city</script>" if i == 0 else "Rome",
            "is_known_threat": i % 4 == 0,
        }
        for i in range(events_count)
    ]
    return {
        "id": "r1",
        "title": "Q4 (Kraken) \\ Report — 🦑",
        "created_at": "2026-12-28T10:00:00",
        "event_count": events_count,
        "branding": {
            "primary_color": "not-a-color",
            "secondary_color": "#0f172a",
            "accent_color": "#22d3ee",
            "footer_text": "Confidential Footer",
        },
        "executive_summary": {
            "organization": "Kraken Security",
            "risk_level": "High",
            "report_period": "Last 30 days",
            "key_findings": ["Finding one — long " + "word " * 30],
            "threat_ips": ["203.0.113.1"],
        },
        "findings_matrix": [{
            "finding": "Attack Volume",
            "severity": "High",
            "count": events_count,
            "details": "Details " * 20,
        }],
        "recommendations": ["◆ Review access → restrict shell"],
        "attack_timeline": [],
        "geo_summary": [{"country": "IT", "count": events_count, "percentage": 100.0}],
        "sensor_breakdown": [
            {"sensor": "ssh", "count": events_count, "percentage": 50.0},
            {"sensor": "http", "count": events_count, "percentage": 50.0},
        ],
        "events": events,
        "stats": {"total_attacks": 1234, "attacks_today": 12, "unique_ips": 42},
    }


def test_generate_report_pdf_is_valid_and_contains_summary_and_events():
    stats = {
        "total_attacks": 1234,
        "attacks_today": 12,
        "unique_ips": 42,
        "top_countries": [{"country": "IT", "count": 10}, {"country": "US", "count": 2}],
        "top_sensors": [{"sensor": "ssh", "count": 11}],
    }
    events = [{
        "timestamp_start": "2026-12-28T10:00:00",
        "attacker_ip": "203.0.113.5",
        "sensor_type": "ssh",
        "country": "IT",
        "city": "Rome",
    }]
    pdf = generate_report_pdf(stats, events)
    _assert_valid_pdf(pdf)
    assert _page_count(pdf) == 1
    assert b"Executive Summary" in pdf
    assert b"203.0.113.5" in pdf
    assert b"Kraken Honeypot Intelligence Report" in pdf


def test_generate_report_pdf_handles_empty_events_and_long_values():
    stats = {
        "total_attacks": 0,
        "attacks_today": 0,
        "unique_ips": 0,
        "top_countries": [],
        "top_sensors": [{"sensor": "x" * 300, "count": 1}],
    }
    events = [{
        "timestamp_start": "x" * 100,
        "attacker_ip": "1.2.3.4",
        "sensor_type": "http",
        "country": "A" * 200,
        "city": "B" * 200,
    }]
    pdf = generate_report_pdf(stats, events)
    _assert_valid_pdf(pdf)
    assert b"No attack events recorded yet." not in pdf


def test_render_report_pdf_paginates_and_draws_footer():
    service = ReportProService()
    pdf = service.render_report_pdf(_sample_report(events_count=35))
    _assert_valid_pdf(pdf)
    assert _page_count(pdf) >= 2
    assert pdf.count(b"Confidential Footer") >= 2
    assert b"Page 1" in pdf
    assert b"Page 2" in pdf
    assert b"Q4 \\(Kraken\\) \\\\ Report" in pdf


def test_render_report_pdf_without_events_is_valid():
    service = ReportProService()
    report = _sample_report(events_count=0)
    report["events"] = []
    report["findings_matrix"] = []
    report["recommendations"] = []
    report["geo_summary"] = []
    report["sensor_breakdown"] = []
    pdf = service.render_report_pdf(report)
    _assert_valid_pdf(pdf)
    assert _page_count(pdf) == 1


def test_pdf_generation_does_not_import_reportlab_or_pillow():
    script = (
        "import sys\n"
        "from app.services.report import generate_report_pdf\n"
        "from app.services.report_pro import ReportProService\n"
        "pdf = generate_report_pdf({'total_attacks': 1, 'top_countries': [], 'top_sensors': []}, [])\n"
        "assert pdf.startswith(b'%PDF-1.4')\n"
        "assert 'reportlab' not in sys.modules, 'reportlab imported'\n"
        "assert 'PIL' not in sys.modules, 'PIL imported'\n"
        "print('ok')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ok"
