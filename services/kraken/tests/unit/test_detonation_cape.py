import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.core.config import settings
from app.services.detonation import (
    DetonationError,
    detonate_sample,
    normalize_cape_report,
)


def test_normalize_cape_report_maps_bounded_fields():
    payload = {
        "target": {"file": {"sha256": "a" * 64}},
        "malscore": 7.4,
        "behavior": {
            "processes": [
                {"process_id": 100, "parent_id": 4, "process_name": "sample.exe",
                 "module_path": "C:\\Users\\x\\sample.exe"},
                {"process_id": 200, "parent_id": 100, "process_name": "cmd.exe"},
            ],
        },
        "network": {
            "domains": [
                {"domain": "c2.example", "ip": "203.0.113.9"},
                "beacon.example",
            ],
            "hosts": [{"ip": "203.0.113.9"}],
            "http": [{"uri": "http://c2.example/gate.php"}],
        },
        "signatures": [
            {"name": "persistence_registry", "description": "Run key", "severity": 3,
             "confidence": 80, "ttp": "T1547.001"},
        ],
        "ttps": [{"ttp": "T1071.001", "name": "Application Layer Protocol"}],
    }
    result = normalize_cape_report(payload, "a" * 64, task_id="77")
    assert result["status"] == "completed"
    assert result["verdict"] == "malicious"
    assert result["score"] == 74
    assert result["provenance"] == "detonation:cape:77"
    assert result["process_tree"][0] == {
        "pid": 100, "ppid": 4, "name": "sample.exe",
        "path": "C:\\Users\\x\\sample.exe",
    }
    assert result["dns_history"][0] == {"query": "c2.example", "answer": "203.0.113.9"}
    assert result["dns_history"][1] == {"query": "beacon.example"}
    assert result["iocs"]["ips"] == ["203.0.113.9"]
    assert result["iocs"]["domains"] == ["beacon.example", "c2.example"]
    assert result["iocs"]["urls"] == ["http://c2.example/gate.php"]
    assert {x["technique"] for x in result["mitre"]} == {"T1071.001", "T1547.001"}
    assert result["behavior"][0]["action"] == "persistence_registry"


def test_normalize_cape_report_rejects_sha_mismatch_and_handles_verdicts():
    with pytest.raises(DetonationError):
        normalize_cape_report({"target": {"file": {"sha256": "b" * 64}}}, "a" * 64)
    assert normalize_cape_report({"malscore": 0}, "a" * 64)["verdict"] == "benign"
    assert normalize_cape_report({"malscore": 1.0}, "a" * 64)["verdict"] == "unknown"
    assert normalize_cape_report({"malscore": 3.0}, "a" * 64)["verdict"] == "suspicious"


class _CapeHandler(BaseHTTPRequestHandler):
    calls: list[tuple[str, str, dict]] = []
    status_calls = 0
    report: dict = {}
    final_state = "reported"

    def _json(self, body: dict, code: int = 200):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length)
        type(self).calls.append((self.command, self.path, {
            "authorization": self.headers.get("authorization", ""),
            "body": body,
        }))
        if self.path == "/apiv2/tasks/create/file/":
            self._json({"error": [], "data": {"task_ids": [77]}})
        else:
            self._json({"error": True, "error_value": "unexpected path"}, 404)

    def do_GET(self):
        type(self).calls.append((self.command, self.path, {
            "authorization": self.headers.get("authorization", ""),
        }))
        if self.path == "/apiv2/tasks/status/77/":
            type(self).status_calls += 1
            state = "running" if type(self).status_calls == 1 else type(self).final_state
            self._json({"error": False, "data": state})
        elif self.path == "/apiv2/tasks/get/report/77/json/":
            self._json(type(self).report)
        else:
            self._json({"error": True, "error_value": "unexpected path"}, 404)

    def log_message(self, *args):
        pass


@pytest.mark.asyncio
async def test_detonate_sample_cape_submits_polls_and_normalizes(tmp_path, monkeypatch):
    sha = hashlib.sha256(b"cape sample").hexdigest()
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"cape sample")
    _CapeHandler.calls = []
    _CapeHandler.status_calls = 0
    _CapeHandler.final_state = "reported"
    _CapeHandler.report = {
        "target": {"file": {"sha256": sha}},
        "malscore": 4.2,
        "behavior": {"processes": [{"process_id": 5, "parent_id": 1, "process_name": "sample.bin"}]},
        "network": {"domains": [{"domain": "c2.example"}]},
    }
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CapeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setattr(settings, "DETONATION_ENABLED", True)
        monkeypatch.setattr(settings, "DETONATION_PROVIDER", "cape")
        monkeypatch.setattr(settings, "CAPE_URL", f"http://127.0.0.1:{server.server_port}")
        monkeypatch.setattr(settings, "CAPE_API_TOKEN", "secret-token")
        monkeypatch.setattr(settings, "CAPE_MACHINE", "win10")
        monkeypatch.setattr(settings, "CAPE_POLL_INTERVAL_S", 0.01)
        monkeypatch.setattr(settings, "DETONATION_TIMEOUT_S", 5.0)
        result = await detonate_sample(str(sample), "sample.bin", sha)
    finally:
        server.shutdown()
        server.server_close()

    assert result["verdict"] == "suspicious"
    assert result["score"] == 42
    assert result["provenance"] == "detonation:cape:77"
    assert result["dns_history"] == [{"query": "c2.example"}]
    paths = [call[1] for call in _CapeHandler.calls]
    assert paths == [
        "/apiv2/tasks/create/file/",
        "/apiv2/tasks/status/77/",
        "/apiv2/tasks/status/77/",
        "/apiv2/tasks/get/report/77/json/",
    ]
    assert all(call[2]["authorization"] == "Token secret-token" for call in _CapeHandler.calls)
    upload_body = _CapeHandler.calls[0][2]["body"]
    assert b"win10" in upload_body and b"sample.bin" in upload_body


@pytest.mark.asyncio
async def test_detonate_sample_cape_reports_failed_state(tmp_path, monkeypatch):
    sha = hashlib.sha256(b"failed sample").hexdigest()
    sample = tmp_path / "failed.bin"
    sample.write_bytes(b"failed sample")
    _CapeHandler.calls = []
    _CapeHandler.status_calls = 0
    _CapeHandler.final_state = "failed_analysis"
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CapeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setattr(settings, "DETONATION_ENABLED", True)
        monkeypatch.setattr(settings, "DETONATION_PROVIDER", "cape")
        monkeypatch.setattr(settings, "CAPE_URL", f"http://127.0.0.1:{server.server_port}")
        monkeypatch.setattr(settings, "CAPE_API_TOKEN", "")
        monkeypatch.setattr(settings, "CAPE_MACHINE", "")
        monkeypatch.setattr(settings, "CAPE_POLL_INTERVAL_S", 0.01)
        monkeypatch.setattr(settings, "DETONATION_TIMEOUT_S", 5.0)
        with pytest.raises(DetonationError, match="failed_analysis"):
            await detonate_sample(str(sample), "failed.bin", sha)
    finally:
        server.shutdown()
        server.server_close()
    assert _CapeHandler.calls[0][2]["authorization"] == ""
