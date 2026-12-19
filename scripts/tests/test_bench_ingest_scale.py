"""Focused tests for the sustained 100x5000 load model; no real stack needed."""
from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts import bench_ingest


def _plan(argv: list[str]) -> dict:
    args = bench_ingest.build_parser().parse_args(argv)
    return bench_ingest.build_plan(args)


def test_documented_100x5000_command_is_valid() -> None:
    plan = _plan([
        "--hosts", "100", "--events-per-second", "5000",
        "--duration-minutes", "60", "--batch-size", "10",
    ])
    assert plan["mode"] == "sustained"
    assert plan["path"] == "/api/v1/telemetry/report/batch"
    assert plan["hosts"] == 100
    assert plan["planned_events"] == 18_000_000
    assert plan["events_per_host_per_s"] == 50.0
    assert plan["requests_per_s"] == 500.0
    assert plan["per_host_interval_s"] == 0.2
    assert plan["concurrency"] == 100


def test_fixed_mode_and_path_resolution_are_backward_compatible() -> None:
    plan = _plan(["--events", "1000"])
    assert plan["mode"] == "fixed"
    assert plan["path"] == "/api/v1/telemetry/report"
    assert plan["requested_requests"] == 1000
    batch_plan = _plan(["--events", "100", "--batch-size", "10"])
    assert batch_plan["path"] == "/api/v1/telemetry/report/batch"
    with pytest.raises(SystemExit):
        _plan(["--events", "100", "--batch-size", "10",
               "--path", "/api/v1/telemetry/report"])


def test_sustained_validation_fails_closed() -> None:
    with pytest.raises(SystemExit):
        _plan(["--events-per-second", "5000"])
    with pytest.raises(SystemExit):
        _plan(["--duration-minutes", "60"])
    with pytest.raises(SystemExit):
        _plan(["--hosts", "100"])
    with pytest.raises(SystemExit):
        _plan(["--hosts", "100", "--events-per-second", "5000",
               "--duration-minutes", "60", "--batch-size", "101"])


def test_latency_histogram_quantiles_are_accurate_to_bucket() -> None:
    hist = bench_ingest.LatencyHistogram(max_ms=1000.0, bucket_ms=1.0)
    for value in range(1, 101):
        hist.add(float(value))
    assert hist.count == 100
    assert 49 <= hist.quantile(50) <= 51
    assert 94 <= hist.quantile(95) <= 96
    assert 98 <= hist.quantile(99) <= 100
    assert hist.max_ms == 100.0
    hist.add(5000.0)
    assert hist.quantile(100) == 1000.0  # overflow in the last bin


def test_parse_metrics_sums_labels_and_ignores_bad_lines() -> None:
    parsed = bench_ingest.parse_metrics(
        '# HELP aegis_events_lost_total lost\n'
        'aegis_events_lost_total{reason="consumer"} 2\n'
        'aegis_events_lost_total{reason="other"} 3\n'
        'aegis_queue_depth 7.5\n'
        'broken line\n'
        'ignored_nan NaN\n'
    )
    assert parsed["aegis_events_lost_total"] == 5.0
    assert parsed["aegis_queue_depth"] == 7.5
    assert "ignored_nan" not in parsed


def test_dry_run_does_not_touch_network(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", [
        "bench_ingest.py", "--hosts", "100", "--events-per-second", "5000",
        "--duration-minutes", "60", "--batch-size", "10", "--dry-run",
    ])
    assert bench_ingest.main() == 0
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True
    assert out["mode"] == "sustained"
    assert out["planned_events"] == 18_000_000


class _Handler(BaseHTTPRequestHandler):
    requests_seen: list[tuple[str, str, int]] = []

    def log_message(self, fmt, *args):  # noqa: A003
        return

    def _json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        type(self).requests_seen.append(("GET", self.path, 0))
        if self.path == "/health/live":
            self._json(200, {"status": "ok"})
        elif self.path == "/metrics":
            text = (
                'aegis_events_lost_total 0\n'
                'aegis_events_accepted_total 0\n'
                'aegis_queue_depth 0\n'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(text)))
            self.end_headers()
            self.wfile.write(text)
        else:
            self._json(404, {"detail": "not found"})

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        payload = json.loads(raw or b"null")
        type(self).requests_seen.append(
            ("POST", self.path, len(payload) if isinstance(payload, list) else 1))
        if self.path == "/api/v1/telemetry/report/batch":
            self._json(200, {
                "status": "ok",
                "accepted": len(payload),
                "rejected": 0,
                "duplicates": 0,
            })
        elif self.path == "/api/v1/telemetry/report":
            self._json(200, {"status": "ok"})
        else:
            self._json(404, {"detail": "not found"})


def test_scrape_metrics_sends_explicit_host_header() -> None:
    class _HostHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # noqa: A003
            return

        def do_GET(self):  # noqa: N802
            if self.headers.get("Host") != "aegis.local":
                self.send_response(400)
                self.end_headers()
                return
            body = b"aegis_queue_depth 3\naegis_events_lost_total 0\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _HostHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        ok = bench_ingest.scrape_metrics(base, 5.0, host_header="aegis.local")
        missing = bench_ingest.scrape_metrics(base, 5.0)
    finally:
        server.shutdown()
        server.server_close()
    assert ok["aegis_queue_depth"] == 3.0
    assert ok["aegis_events_lost_total"] == 0.0
    assert "error" in missing


def test_sustained_mode_runs_two_hosts_against_stub(tmp_path) -> None:
    agents_file = tmp_path / "agents.json"
    agents_file.write_text(json.dumps([
        {"agent_id": "00000000-0000-0000-0000-000000000001", "secret": "s1"},
        {"agent_id": "00000000-0000-0000-0000-000000000002", "secret": "s2"},
    ]), encoding="utf-8")
    _Handler.requests_seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        argv = [
            "--base", f"http://127.0.0.1:{server.server_address[1]}",
            "--hosts", "2", "--events-per-second", "40",
            "--duration-minutes", "0.01", "--batch-size", "2",
            "--agents-file", str(agents_file), "--warmup", "0",
            "--report-interval", "0.3", "--timeout", "5",
        ]
        args = bench_ingest.build_parser().parse_args(argv)
        result = bench_ingest.run(args)
    finally:
        server.shutdown()
        server.server_close()
    assert result["mode"] == "sustained"
    assert result["hosts"] == 2
    assert result["passed"] is True, (result["failures"], result["errors"])
    assert result["requests"] > 0
    assert result["events_accepted"] == result["requests"] * 2
    assert result["codes"] == {"200": result["requests"]}
    assert result["rejected"] == 0
    batch_posts = [
        item for item in _Handler.requests_seen
        if item[0] == "POST" and item[1] == "/api/v1/telemetry/report/batch"
    ]
    assert batch_posts and all(item[2] == 2 for item in batch_posts)
    assert "aegis_queue_depth" in result["metrics_start"]
    assert result["queue_depth_last"] == 0


def test_sustained_fails_when_throughput_misses_target(tmp_path) -> None:
    class _SlowHandler(_Handler):
        def do_POST(self):  # noqa: N802
            time.sleep(0.05)
            super().do_POST()

    agents_file = tmp_path / "agents.json"
    agents_file.write_text(json.dumps([
        {"agent_id": "00000000-0000-0000-0000-000000000001", "secret": "s1"},
        {"agent_id": "00000000-0000-0000-0000-000000000002", "secret": "s2"},
    ]), encoding="utf-8")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        argv = [
            "--base", f"http://127.0.0.1:{server.server_address[1]}",
            "--hosts", "2", "--events-per-second", "200",
            "--duration-minutes", "0.01", "--batch-size", "2",
            "--agents-file", str(agents_file), "--warmup", "0",
            "--report-interval", "0.3", "--timeout", "5",
        ]
        args = bench_ingest.build_parser().parse_args(argv)
        result = bench_ingest.run(args)
    finally:
        server.shutdown()
        server.server_close()
    assert result["achieved_ratio"] < result["min_achieved_ratio"]
    assert result["passed"] is False
    assert any("achieved" in item for item in result["failures"])
