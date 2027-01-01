"""CAPEv2 adapter protocol-level tests and Kraken -> Aegis summary proposal tests.

No real detonation or KVM is used.  A local fake HTTP server emulates the
CAPEv2 API contract; the sample is never executed by the adapter or tests.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import delete, select

from app.core.config import settings
from app.models.models import AnalysisJob
from app.services.aegis_ingest import enqueue_detonation_event
from app.services.file_analysis import analyze_sample, run_analysis_job, run_cape_v2_adapter
from tests.unit.static_fixtures import fixture_bytes


class _CapeAdapterHandler(BaseHTTPRequestHandler):
    calls: list[tuple[str, str, dict]] = []
    task_id = "77"
    status_sequence = ["running", "reported"]
    status_calls = 0
    status_code = 200
    status_fail_sequence: list[int] = []
    status_raw: bytes | None = None
    status_payload: dict | None = None
    submit_status = 200
    submit_raw: bytes | None = None
    submit_payload: dict | None = None
    report_code = 200
    report_calls = 0
    report_raw: bytes | None = None
    report_payload: dict | None = None
    report_sent: bytes = b""
    status_seen = threading.Event()

    @classmethod
    def reset(cls) -> None:
        cls.calls = []
        cls.task_id = "77"
        cls.status_sequence = ["running", "reported"]
        cls.status_calls = 0
        cls.status_code = 200
        cls.status_fail_sequence = []
        cls.status_raw = None
        cls.status_payload = None
        cls.submit_status = 200
        cls.submit_raw = None
        cls.submit_payload = None
        cls.report_code = 200
        cls.report_calls = 0
        cls.report_raw = None
        cls.report_payload = None
        cls.report_sent = b""
        cls.status_seen = threading.Event()

    def _send(self, code: int, raw: bytes, content_type: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _json(self, body: object, code: int = 200) -> None:
        self._send(code, json.dumps(body).encode("utf-8"))

    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length)
        cls = type(self)
        cls.calls.append((self.command, self.path, {
            "authorization": self.headers.get("authorization", ""),
            "body": body,
        }))
        if self.path != "/apiv2/tasks/create/file/":
            self._json({"error": True, "error_value": "unexpected path"}, 404)
            return
        if cls.submit_status != 200:
            raw = cls.submit_raw if cls.submit_raw is not None else b'{"error": true}'
            self._send(cls.submit_status, raw)
            return
        if cls.submit_raw is not None:
            self._send(200, cls.submit_raw)
            return
        payload = cls.submit_payload or {"error": [], "data": {"task_ids": [int(cls.task_id)]}}
        self._json(payload)

    def _task_state(self, cls) -> str:
        sequence = cls.status_sequence or ["running"]
        index = min(max(cls.status_calls - 1, 0), len(sequence) - 1)
        return str(sequence[index])

    def do_GET(self):
        cls = type(self)
        cls.calls.append((self.command, self.path, {
            "authorization": self.headers.get("authorization", ""),
        }))
        if self.path == f"/apiv2/tasks/status/{cls.task_id}/":
            cls.status_calls += 1
            cls.status_seen.set()
            if cls.status_fail_sequence:
                code = cls.status_fail_sequence.pop(0)
                self._send(code, b"transient status error", "text/plain")
                return
            if cls.status_code != 200:
                raw = cls.status_raw if cls.status_raw is not None else b"status error"
                self._send(cls.status_code, raw, "text/plain")
                return
            if cls.status_raw is not None:
                self._send(200, cls.status_raw)
                return
            payload = cls.status_payload or {"error": False, "data": self._task_state(cls)}
            self._json(payload)
            return
        if self.path == f"/apiv2/tasks/get/report/{cls.task_id}/json/":
            cls.report_calls += 1
            if cls.report_code != 200:
                raw = cls.report_raw if cls.report_raw is not None else b"report error"
                self._send(cls.report_code, raw, "text/plain")
                return
            if cls.report_raw is not None:
                cls.report_sent = cls.report_raw
                self._send(200, cls.report_raw)
                return
            raw = json.dumps(cls.report_payload or {}).encode("utf-8")
            cls.report_sent = raw
            self._send(200, raw)
            return
        self._json({"error": True, "error_value": "unexpected path"}, 404)

    def log_message(self, *args):
        pass


@pytest.fixture
def cape_server():
    _CapeAdapterHandler.reset()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CapeAdapterHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield _CapeAdapterHandler, f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def _configure_cape(monkeypatch, url: str, *, enabled: bool = True,
                    provider: str = "cape", token: str = "secret-token",
                    machine: str = "win10") -> None:
    monkeypatch.setattr(settings, "DETONATION_ENABLED", enabled)
    monkeypatch.setattr(settings, "DETONATION_PROVIDER", provider)
    monkeypatch.setattr(settings, "CAPE_URL", url)
    monkeypatch.setattr(settings, "CAPE_API_TOKEN", token)
    monkeypatch.setattr(settings, "CAPE_MACHINE", machine)
    monkeypatch.setattr(settings, "CAPE_POLL_INTERVAL_S", 0.01)
    monkeypatch.setattr(settings, "DETONATION_TIMEOUT_S", 5.0)
    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_BYTES", 1024 * 1024)


def _closed_port_url() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}"


def _sample(tmp_path: Path, raw: bytes = b"cape synthetic sample") -> tuple[str, str, str]:
    path = tmp_path / "sample.bin"
    path.write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()
    return str(path), "sample.bin", sha


def _cape_report(sha: str, **overrides) -> dict:
    report = {
        "target": {"file": {"sha256": sha}},
        "malscore": 4.2,
        "behavior": {
            "processes": [
                {"process_id": 100, "parent_id": 4, "process_name": "sample.bin",
                 "module_path": "C:\\samples\\sample.bin"},
                {"process_id": 200, "parent_id": 100, "process_name": "cmd.exe"},
            ],
        },
        "network": {
            "domains": [{"domain": "cape.example", "ip": "203.0.113.9"}],
            "hosts": [{"ip": "203.0.113.9"}],
            "http": [{"uri": "http://cape.example/gate.php"}],
        },
        "signatures": [
            {"name": "suspicious_api", "description": "Synthetic signature",
             "severity": 3, "confidence": 80, "ttp": "T1055"},
        ],
        "ttps": [{"ttp": "T1071.001", "name": "Application Layer Protocol"}],
    }
    report.update(overrides)
    return report


@pytest.mark.asyncio
async def test_cape_adapter_completed_has_run_id_lifecycle_artifacts_and_sha(tmp_path, monkeypatch, cape_server):
    handler, url = cape_server
    marker = tmp_path / "executed.marker"
    script = (
        "import pathlib\n"
        f"pathlib.Path({str(marker)!r}).write_text('executed', encoding='utf-8')\n"
    ).encode("utf-8")
    path, filename, sha = _sample(tmp_path, script)
    handler.task_id = "77"
    handler.status_sequence = ["running", "reported"]
    handler.report_payload = _cape_report(sha)
    _configure_cape(monkeypatch, url)

    result = await run_cape_v2_adapter(path, filename, sha, timeout_s=5.0, poll_interval_s=0.01)

    assert not marker.exists(), "the adapter must never execute the sample"
    assert result["status"] == "completed"
    assert result["adapter_status"] == "completed"
    assert result["provider"] == "capev2"
    assert result["sha256"] == result["sample_sha256"] == sha
    assert result["run_id"] == "77"
    assert result["last_state"] == "reported"
    assert result["verdict"] == "suspicious"
    assert result["score"] == 42
    assert result["provenance"] == "detonation:cape:77"
    assert result["reason"] is None
    assert result["cancel_requested"] is False
    assert result["process_tree"][0]["name"] == "sample.bin"
    assert result["dns_history"][0]["query"] == "cape.example"
    assert "203.0.113.9" in result["iocs"]["ips"]
    assert "cape.example" in result["iocs"]["domains"]
    assert "http://cape.example/gate.php" in result["iocs"]["urls"]
    assert result["mitre"]
    assert result["behavior"]
    adapter = result["adapter"]
    assert adapter["name"] == "kraken-capev2-adapter"
    assert adapter["executes_sample_in_web_process"] is False
    stages = [(event["stage"], event["status"]) for event in result["lifecycle"]]
    assert ("configure", "ok") in stages
    assert ("read_sample", "ok") in stages
    assert ("submit", "ok") in stages
    assert ("report", "received") in stages
    assert ("normalize", "ok") in stages
    assert ("complete", "ok") in stages
    assert all("at" in event for event in result["lifecycle"])
    artifacts = {item["kind"]: item for item in result["artifacts"]}
    assert set(artifacts) == {"cape_task_submission", "cape_report_json"}
    submit = artifacts["cape_task_submission"]
    assert submit["run_id"] == "77"
    assert submit["sample_sha256"] == sha
    assert submit["source"] == "cape:/apiv2/tasks/create/file/"
    assert submit["executed_in_web_process"] is False
    report_artifact = artifacts["cape_report_json"]
    assert report_artifact["run_id"] == "77"
    assert report_artifact["sha256"] == hashlib.sha256(handler.report_sent).hexdigest()
    assert report_artifact["size"] == len(handler.report_sent)
    assert report_artifact["bounded"] is True
    assert report_artifact["source"] == "cape:/apiv2/tasks/get/report/77/json/"
    assert report_artifact["provenance"] == "detonation:cape:77"
    paths = [call[1] for call in handler.calls]
    assert paths == [
        "/apiv2/tasks/create/file/",
        "/apiv2/tasks/status/77/",
        "/apiv2/tasks/status/77/",
        "/apiv2/tasks/get/report/77/json/",
    ]
    assert all(call[2]["authorization"] == "Token secret-token" for call in handler.calls)
    upload = handler.calls[0][2]["body"]
    assert b"sample.bin" in upload and script in upload
    assert b"win10" in upload


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("enabled", "provider", "url", "expected_reason"),
    [
        (False, "cape", "http://127.0.0.1:9", "DETONATION_ENABLED is false"),
        (True, "http", "http://127.0.0.1:9", "not 'cape'"),
        (True, "cape", "", "CAPE_URL is empty"),
    ],
)
async def test_cape_adapter_unavailable_states(tmp_path, monkeypatch, enabled, provider, url, expected_reason):
    path, filename, sha = _sample(tmp_path)
    _configure_cape(monkeypatch, url, enabled=enabled, provider=provider)

    result = await run_cape_v2_adapter(path, filename, sha)

    assert result["status"] == "unavailable"
    assert result["adapter_status"] == "unavailable"
    assert result["run_id"] is None
    assert result["artifacts"] == []
    assert result["adapter"]["executes_sample_in_web_process"] is False
    assert expected_reason in result["reason"]
    assert result["lifecycle"] and result["lifecycle"][-1]["status"] == "unavailable"


@pytest.mark.asyncio
async def test_cape_adapter_input_validation_errors(tmp_path, monkeypatch):
    path, filename, sha = _sample(tmp_path)
    _configure_cape(monkeypatch, "http://127.0.0.1:9")

    result = await run_cape_v2_adapter(path, filename, "not-a-sha256")
    assert result["status"] == "error"
    assert "invalid or missing sample SHA-256" in result["reason"]

    result = await run_cape_v2_adapter(str(tmp_path / "missing.bin"), filename, sha)
    assert result["status"] == "error"
    assert "could not read sample" in result["reason"]

    result = await run_cape_v2_adapter(path, filename, "a" * 64)
    assert result["status"] == "error"
    assert "does not match the expected hash" in result["reason"]

    monkeypatch.setattr(settings, "FILE_ANALYSIS_MAX_BYTES", 4)
    result = await run_cape_v2_adapter(path, filename, sha)
    assert result["status"] == "error"
    assert "size limit" in result["reason"]
    assert result["artifacts"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("scenario", "expected_reason", "expect_run_id", "expect_report_artifact"),
    [
        ("submit_http_500", "HTTP 500", False, False),
        ("submit_error", "bad sample", False, False),
        ("submit_no_task", "no task id", False, False),
        ("submit_non_json", "not JSON", False, False),
        ("status_http_500", "CAPE status returned HTTP 500", True, False),
        ("task_failed", "failed_analysis", True, False),
        ("report_http_500", "CAPE report returned HTTP 500", True, False),
        ("report_error", "CAPE report failed", True, True),
        ("report_sha_mismatch", "SHA-256", True, True),
        ("report_non_json", "not JSON", True, True),
    ],
)
async def test_cape_adapter_error_states(
    tmp_path, monkeypatch, cape_server, scenario, expected_reason,
    expect_run_id, expect_report_artifact,
):
    handler, url = cape_server
    path, filename, sha = _sample(tmp_path)
    _configure_cape(monkeypatch, url)
    handler.task_id = "77"
    handler.report_payload = _cape_report(sha)
    handler.status_sequence = ["reported"]
    if scenario == "submit_http_500":
        handler.submit_status = 500
    elif scenario == "submit_error":
        handler.submit_payload = {"error": True, "error_value": "bad sample"}
    elif scenario == "submit_no_task":
        handler.submit_payload = {"error": [], "data": {}}
    elif scenario == "submit_non_json":
        handler.submit_raw = b"<html>not json</html>"
    elif scenario == "status_http_500":
        handler.status_code = 500
        handler.status_sequence = ["running"]
    elif scenario == "task_failed":
        handler.status_sequence = ["running", "failed_analysis"]
    elif scenario == "report_http_500":
        handler.report_code = 500
    elif scenario == "report_error":
        handler.report_payload = {"error": True, "error_value": "report missing"}
    elif scenario == "report_sha_mismatch":
        handler.report_payload = _cape_report("b" * 64)
    elif scenario == "report_non_json":
        handler.report_raw = b"not json"

    result = await run_cape_v2_adapter(path, filename, sha, timeout_s=5.0, poll_interval_s=0.01)

    assert result["status"] == "error"
    assert result["adapter_status"] == "error"
    assert expected_reason in result["reason"]
    if expect_run_id:
        assert result["run_id"] == "77"
        assert any(item["kind"] == "cape_task_submission" for item in result["artifacts"])
    else:
        assert result["run_id"] is None
    kinds = {item["kind"] for item in result["artifacts"]}
    assert ("cape_report_json" in kinds) is expect_report_artifact
    assert result["lifecycle"]
    assert result["cancel_requested"] is False
    if scenario in ("task_failed", "status_http_500"):
        assert handler.report_calls == 0
    if scenario == "submit_http_500":
        assert [call[1] for call in handler.calls] == ["/apiv2/tasks/create/file/"]
    if scenario == "report_sha_mismatch":
        assert handler.report_calls == 1


@pytest.mark.asyncio
async def test_cape_adapter_partial_on_timeout(tmp_path, monkeypatch, cape_server):
    handler, url = cape_server
    path, filename, sha = _sample(tmp_path)
    _configure_cape(monkeypatch, url)
    handler.status_sequence = ["running"]
    result = await run_cape_v2_adapter(path, filename, sha, timeout_s=1.0, poll_interval_s=0.2)

    assert result["status"] == "partial"
    assert result["adapter_status"] == "partial"
    assert result["run_id"] == "77"
    assert result["timeout"] is True
    assert result["timeout_s"] == 1.0
    assert result["cancel_requested"] is False
    assert result["last_state"] == "running"
    assert "timed out" in result["reason"]
    assert any(event["stage"] == "timeout" for event in result["lifecycle"])
    assert {item["kind"] for item in result["artifacts"]} == {"cape_task_submission"}
    assert handler.report_calls == 0


@pytest.mark.asyncio
async def test_cape_adapter_partial_on_cancel_after_submit_and_before_submit(tmp_path, monkeypatch, cape_server):
    handler, url = cape_server
    path, filename, sha = _sample(tmp_path)
    _configure_cape(monkeypatch, url)
    handler.status_sequence = ["running"]
    cancel_event = asyncio.Event()
    task = asyncio.create_task(
        run_cape_v2_adapter(
            path, filename, sha, cancel_event=cancel_event,
            timeout_s=5.0, poll_interval_s=1.0,
        )
    )
    assert await asyncio.to_thread(handler.status_seen.wait, 2.0), "adapter did not poll status"
    cancel_event.set()
    result = await asyncio.wait_for(task, timeout=3.0)
    assert result["status"] == "partial"
    assert result["adapter_status"] == "partial"
    assert result["run_id"] == "77"
    assert result["cancel_requested"] is True
    assert result["partial"] is True
    assert result["last_state"] == "running"
    assert "cancelled after submission" in result["reason"]
    assert any(event["stage"] == "cancel" for event in result["lifecycle"])
    assert {item["kind"] for item in result["artifacts"]} == {"cape_task_submission"}
    assert handler.report_calls == 0

    handler.calls.clear()
    before = asyncio.Event()
    before.set()
    result = await run_cape_v2_adapter(
        path, filename, sha, cancel_event=before,
        timeout_s=5.0, poll_interval_s=0.01,
    )
    assert result["status"] == "partial"
    assert result["adapter_status"] == "partial"
    assert result["run_id"] is None
    assert result["cancel_requested"] is True
    assert "cancelled before submission" in result["reason"]
    assert result["artifacts"] == []
    assert handler.calls == []


@pytest.mark.asyncio
async def test_cape_adapter_partial_when_report_lacks_target_sha(tmp_path, monkeypatch, cape_server):
    handler, url = cape_server
    path, filename, sha = _sample(tmp_path)
    _configure_cape(monkeypatch, url)
    handler.status_sequence = ["reported"]
    handler.report_payload = _cape_report(sha)
    handler.report_payload.pop("target")
    result = await run_cape_v2_adapter(path, filename, sha, timeout_s=5.0, poll_interval_s=0.01)

    assert result["status"] == "partial"
    assert result["adapter_status"] == "partial"
    assert result["run_id"] == "77"
    assert result["partial"] is True
    assert result["last_state"] == "reported"
    assert "no target SHA-256" in result["reason"]
    assert result["verdict"] == "suspicious"
    assert result["score"] == 42
    assert result["provenance"] == "detonation:cape:77"
    assert "cape.example" in result["iocs"]["domains"]
    assert {item["kind"] for item in result["artifacts"]} == {
        "cape_task_submission", "cape_report_json",
    }
    assert any(event["stage"] == "normalize" and event["status"] == "partial"
               for event in result["lifecycle"])


class _FakeLease:
    async def set(self, *args, **kwargs):
        return True

    async def delete(self, *args, **kwargs):
        return True


@pytest.mark.asyncio
async def test_worker_cape_completed_merges_report_and_updates_aegis_summary(
    tmp_path, monkeypatch, cape_server, test_session_factory
):
    handler, url = cape_server
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "AEGIS_INGEST_ENABLED", False)
    _configure_cape(monkeypatch, url)
    raw = fixture_bytes("benign_pe")
    sha = hashlib.sha256(raw).hexdigest()
    sample = tmp_path / "sample.exe"
    sample.write_bytes(raw)
    handler.task_id = "88"
    handler.status_sequence = ["running", "reported"]
    handler.report_payload = _cape_report(sha)
    job_id = "k5-cape-completed"
    async with test_session_factory() as db:
        await db.execute(delete(AnalysisJob).where(AnalysisJob.job_id == job_id))
        db.add(AnalysisJob(
            job_id=job_id, sha256=sha, filename="sample.exe", size=len(raw),
            storage_path=str(sample), status="queued",
            report={"requested_engines": ["kraken", "detonation"]},
        ))
        await db.commit()

    assert await run_analysis_job(job_id, test_session_factory, _FakeLease()) is True
    async with test_session_factory() as db:
        row = (await db.execute(
            select(AnalysisJob).where(AnalysisJob.job_id == job_id)
        )).scalars().first()
        assert row.status == "completed"
        report = row.report
        detonation = report["detonation"]
        assert detonation["status"] == "completed"
        assert detonation["adapter_status"] == "completed"
        assert detonation["run_id"] == "88"
        assert detonation["sample_sha256"] == sha
        assert detonation["adapter"]["executes_sample_in_web_process"] is False
        assert {item["kind"] for item in detonation["artifacts"]} == {
            "cape_task_submission", "cape_report_json",
        }
        assert detonation["lifecycle"]
        assert report["provenance"] == "static+detonation:cape:88"
        assert report["process_tree"][0]["name"] == "sample.bin"
        assert report["dns_history"][0]["query"] == "cape.example"
        assert "cape.example" in report["iocs"]["domains"]
        assert "203.0.113.9" in report["iocs"]["ips"]
        assert report["mitre"] and report["behavior"]
        assert report["static_triage"]["status"] == "complete"
        summary = report["aegis_summary"]
        assert summary["schema"] == "kraken.analysis_summary.v1"
        assert summary["run_id"] == job_id
        assert summary["sha256"] == sha
        assert summary["links"]["report"] == f"/api/v1/ops/analysis-jobs/{job_id}"
        assert summary["provenance"]["report_provenance"] == "static+detonation:cape:88"
        assert summary["provenance"]["detonation"]["status"] == "completed"
        assert summary["provenance"]["detonation"]["run_id"] == "88"
        assert summary["provenance"]["detonation"]["verdict"] == "suspicious"
        assert summary["sandbox_awareness"]["status"] == "inconclusive"
        assert summary["sandbox_awareness"]["guest_telemetry"]["connected"] is False
        assert summary["sandbox_awareness"]["no_activity_is_not_safe"] is True
        assert summary["sandbox_awareness"]["detection_guaranteed"] is False
        assert summary["sample_bytes_included"] is False
        assert summary["secrets_included"] is False
        await db.delete(row)
        await db.commit()
    assert [call[1] for call in handler.calls][0] == "/apiv2/tasks/create/file/"
    assert handler.report_calls == 1


@pytest.mark.asyncio
async def test_worker_cape_unavailable_keeps_kraken_standalone_report(
    tmp_path, monkeypatch, test_session_factory
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "AEGIS_INGEST_ENABLED", False)
    _configure_cape(monkeypatch, "", enabled=True, provider="cape")
    raw = fixture_bytes("benign_cpp_calculator")
    sha = hashlib.sha256(raw).hexdigest()
    sample = tmp_path / "calculator.cpp"
    sample.write_bytes(raw)
    job_id = "k5-cape-unavailable"
    async with test_session_factory() as db:
        await db.execute(delete(AnalysisJob).where(AnalysisJob.job_id == job_id))
        db.add(AnalysisJob(
            job_id=job_id, sha256=sha, filename="calculator.cpp", size=len(raw),
            storage_path=str(sample), status="queued",
            report={"requested_engines": ["kraken", "detonation"]},
        ))
        await db.commit()

    assert await run_analysis_job(job_id, test_session_factory, _FakeLease()) is True
    async with test_session_factory() as db:
        row = (await db.execute(
            select(AnalysisJob).where(AnalysisJob.job_id == job_id)
        )).scalars().first()
        assert row.status == "completed"
        report = row.report
        assert report["analysis_status"] == "complete"
        assert report["static_triage"]["verdict"] == "no_indicators_in_declared_checks"
        assert report["file_type"] == "source_cpp"
        detonation = report["detonation"]
        assert detonation["status"] == "unavailable"
        assert detonation["adapter_status"] == "unavailable"
        assert "CAPE_URL is empty" in detonation["reason"]
        assert report["limitations"][0].startswith("static-only: detonation unavailable")
        assert report["provenance"].startswith("static-only")
        assert report["process_tree"] == [] and report["dns_history"] == []
        summary = report["aegis_summary"]
        assert summary["status"] == "complete"
        assert summary["run_id"] == job_id
        assert summary["provenance"]["detonation"]["status"] == "unavailable"
        assert summary["sandbox_awareness"]["status"] == "not_assessed"
        assert summary["sandbox_awareness"]["no_activity_is_not_safe"] is True
        await db.delete(row)
        await db.commit()


def test_aegis_summary_standalone_contains_no_sample_or_secret():
    raw = fixture_bytes("suspicious_pe")
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "suspicious.exe"
        path.write_bytes(raw)
        report = analyze_sample(str(path), "suspicious.exe")
    summary = report["aegis_summary"]
    assert summary["schema"] == "kraken.analysis_summary.v1"
    assert summary["run_id"] is None
    assert summary["sha256"] == hashlib.sha256(raw).hexdigest()
    assert summary["status"] == "complete"
    assert summary["verdict"] == "indicators_observed"
    assert summary["risk"]["status"] == "scored"
    assert 1 <= summary["risk"]["score"] <= 100
    assert summary["risk"]["experimental"] is True
    assert summary["risk"]["labeled_corpus"] is False
    assert summary["risk"]["methodology_id"] == "kraken-static-evidence-v2"
    assert summary["confidence"] == "medium"
    assert summary["coverage"]["formats"] == ["pe"]
    assert summary["coverage"]["parser"]["kind"] == "specific"
    assert "pe_import_scan" in summary["coverage"]["checks_run"]
    assert summary["indicators"]["findings_count"] >= 1
    assert summary["indicators"]["rules"]
    assert summary["indicators"]["iocs_counts"]["urls"] >= 1
    assert summary["provenance"]["engine"] == "kraken-static"
    assert summary["provenance"]["engine_version"] == static_engine_version()
    assert summary["provenance"]["report_provenance"].startswith("static-only")
    assert summary["links"] == {"report": None}
    assert summary["limits"]
    assert summary["sample_bytes_included"] is False
    assert summary["secrets_included"] is False
    assert summary["not_antivirus_verdict"] is True
    awareness = summary["sandbox_awareness"]
    assert awareness["status"] == "not_assessed"
    assert awareness["guest_telemetry"] == {"connected": False, "source": None}
    assert awareness["no_activity_is_not_safe"] is True
    assert awareness["detection_guaranteed"] is False
    assert set(awareness["observable_evidence_fields"]) >= {
        "declared_environment_checks", "delay_or_absence_of_expected_behavior",
        "expected_processes", "observed_processes",
        "expected_connections", "observed_connections",
    }
    serialized = json.dumps(summary)
    assert hashlib.sha256(raw).hexdigest() in serialized
    assert "sample_bytes" not in summary
    assert "secrets" not in summary
    assert "password" not in serialized.lower()
    assert "token" not in serialized.lower()


def static_engine_version() -> str:
    from app.services import static_triage
    return static_triage.ENGINE_VERSION


def test_proposed_aegis_summary_is_additive_and_preserves_existing_outbox_contract(monkeypatch):
    monkeypatch.setattr(settings, "AEGIS_INGEST_ENABLED", True)
    monkeypatch.setattr(settings, "AEGIS_INGEST_ANALYSIS_SUMMARY_ENABLED", False)
    job = SimpleNamespace(
        job_id="job-summary-1",
        sha256="a" * 64,
        filename="sample.exe",
        finished_at=datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc),
    )
    report = {
        "sha256": "a" * 64,
        "provenance": "static+detonation:cape:77",
        "mitre": [{"technique": "T1055"}],
        "behavior": [{"action": "synthetic"}],
        "iocs": {"ips": ["203.0.113.9"], "domains": ["cape.example"], "urls": [],
                 "sha256": [], "emails": []},
        "detonation": {
            "status": "completed", "verdict": "suspicious", "score": 42,
            "provenance": "detonation:cape:77", "run_id": "77",
        },
        "aegis_summary": {
            "schema": "kraken.analysis_summary.v1",
            "sha256": "a" * 64,
            "run_id": "job-summary-1",
            "status": "complete",
            "verdict": "indicators_observed",
            "sample_bytes_included": False,
            "secrets_included": False,
        },
    }
    db = SimpleNamespace(entries=[])
    db.add = db.entries.append
    entry = enqueue_detonation_event(db, job, report)
    assert entry is not None
    payload = entry.payload
    event = payload["events"][0]
    assert event["source"] == "kraken"
    assert event["category"] == "malware_analysis"
    assert event["action"] == "detonation_completed"
    assert event["file_hash"] == "a" * 64
    assert event["severity"] == "HIGH"
    assert event["raw"]["detonation"]["provenance"] == "detonation:cape:77"
    assert event["raw"]["sample_sha256"] == "a" * 64
    assert event["raw"]["report_provenance"] == "static+detonation:cape:77"
    assert event["raw"]["mitre"] and event["raw"]["behavior"]
    assert "analysis_summary" not in event["raw"], (
        "existing outbox contract is unchanged; analysis_summary is a proposal"
    )
    assert "sample_bytes_included" not in json.dumps(payload)
    assert entry.status == "pending"

    report_non_completed = dict(report, detonation={"status": "partial"})
    assert enqueue_detonation_event(db, job, report_non_completed) is None

    # Opt-in additive field: raw.analysis_summary appears only when enabled.
    monkeypatch.setattr(settings, "AEGIS_INGEST_ANALYSIS_SUMMARY_ENABLED", True)
    summary_entry = enqueue_detonation_event(db, job, report)
    assert summary_entry is not None
    summary_raw = summary_entry.payload["events"][0]["raw"]
    assert summary_raw["analysis_summary"] == report["aegis_summary"]
    assert "sample_bytes_included" not in json.dumps(summary_raw["analysis_summary"]).replace(
        '"sample_bytes_included": false', ""
    )
    assert summary_entry.payload["events"][0]["file_hash"] == "a" * 64

    monkeypatch.setattr(settings, "AEGIS_INGEST_ANALYSIS_SUMMARY_ENABLED", False)
    monkeypatch.setattr(settings, "AEGIS_INGEST_ENABLED", False)
    assert enqueue_detonation_event(db, job, report) is None


def test_aegis_brain_parser_accepts_proposed_raw_analysis_summary_additively():
    """Compatibility check against the real aegis-brain Kraken parser.

    The proposed field is nested under ``raw.analysis_summary``; the current
    parser must keep it in ``raw`` without breaking known fields.
    """
    workflow_root = Path(__file__).resolve().parents[4]
    brain_dir = workflow_root / "aegis-brain"
    wire = {
        "events": [{
            "event_id": "kraken:detonation:compat-1",
            "occurred_at": "2026-12-27T12:00:00+00:00",
            "host": {"hostname": "kraken-sandbox", "os": "linux"},
            "source": "kraken",
            "category": "malware_analysis",
            "action": "detonation_completed",
            "outcome": "suspicious",
            "severity": "HIGH",
            "file_hash": "a" * 64,
            "message": "Detonation suspicious for sample.exe (score 42, provider detonation:cape:77)",
            "raw": {
                "sensor": "capev2",
                "session_id": "detonation:compat-1",
                "context": "sensor",
                "threat_level": "suspicious",
                "sample_sha256": "a" * 64,
                "sample_filename": "sample.exe",
                "detonation": {
                    "status": "completed", "verdict": "suspicious",
                    "score": 42, "provenance": "detonation:cape:77",
                },
                "mitre": [{"technique": "T1055"}],
                "behavior": [],
                "iocs": {"domains": ["cape.example"]},
                "report_provenance": "static+detonation:cape:77",
                "analysis_summary": {
                    "schema": "kraken.analysis_summary.v1",
                    "sha256": "a" * 64,
                    "run_id": "compat-1",
                    "status": "complete",
                    "risk": {"status": "scored", "score": 42, "experimental": True},
                    "sample_bytes_included": False,
                    "secrets_included": False,
                },
            },
            "tags": ["deception", "kraken", "detonation"],
        }],
    }
    script = (
        "import json, sys\n"
        "from app.ingest.parsers.kraken import KrakenParser\n"
        "wire = json.load(sys.stdin)\n"
        "event = KrakenParser().parse(wire, {})[0]\n"
        "out = {\n"
        "  'event_id': event.event_id,\n"
        "  'file_hash': event.file_hash,\n"
        "  'raw': event.raw,\n"
        "  'extra': event.extra,\n"
        "}\n"
        "print(json.dumps(out, default=str))\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(brain_dir)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(brain_dir),
        input=json.dumps(wire),
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout)
    assert parsed["event_id"] == "kraken:detonation:compat-1"
    assert parsed["file_hash"] == "a" * 64
    raw = json.loads(parsed["raw"])
    assert raw["raw"]["analysis_summary"]["schema"] == "kraken.analysis_summary.v1"
    assert raw["raw"]["analysis_summary"]["run_id"] == "compat-1"
    assert raw["raw"]["analysis_summary"]["sample_bytes_included"] is False
    assert parsed["extra"]["kraken"]["detonation"]["status"] == "completed"
    assert parsed["extra"]["kraken"]["detonation"]["provenance"] == "detonation:cape:77"
    assert parsed["extra"]["kraken"]["sample_sha256"] == "a" * 64


@pytest.mark.asyncio
async def test_cape_adapter_provider_down_is_explicit_error(tmp_path, monkeypatch):
    path, filename, sha = _sample(tmp_path)
    _configure_cape(monkeypatch, _closed_port_url())

    result = await run_cape_v2_adapter(path, filename, sha, timeout_s=2.0, poll_interval_s=0.01)

    assert result["status"] == "error"
    assert result["adapter_status"] == "error"
    assert result["run_id"] is None
    assert result["artifacts"] == []
    assert "CAPE submission request failed" in result["reason"]
    assert result["adapter"]["executes_sample_in_web_process"] is False
    assert result["cancel_requested"] is False
    assert "verdict" not in result and "score" not in result
    stages = [(event["stage"], event["status"]) for event in result["lifecycle"]]
    assert ("configure", "ok") in stages
    assert ("read_sample", "ok") in stages
    assert ("submit", "error") in stages
    assert not any(stage in ("complete", "report") for stage, _ in stages)


@pytest.mark.asyncio
async def test_worker_cape_provider_down_keeps_static_report_without_clean_fallback(
    tmp_path, monkeypatch, test_session_factory
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "AEGIS_INGEST_ENABLED", False)
    _configure_cape(monkeypatch, _closed_port_url())
    raw = fixture_bytes("benign_cpp_calculator")
    sha = hashlib.sha256(raw).hexdigest()
    sample = tmp_path / "calculator.cpp"
    sample.write_bytes(raw)
    job_id = "k5-cape-provider-down"
    async with test_session_factory() as db:
        await db.execute(delete(AnalysisJob).where(AnalysisJob.job_id == job_id))
        db.add(AnalysisJob(
            job_id=job_id, sha256=sha, filename="calculator.cpp", size=len(raw),
            storage_path=str(sample), status="queued",
            report={"requested_engines": ["kraken", "detonation"]},
        ))
        await db.commit()

    assert await run_analysis_job(job_id, test_session_factory, _FakeLease()) is True
    async with test_session_factory() as db:
        row = (await db.execute(
            select(AnalysisJob).where(AnalysisJob.job_id == job_id)
        )).scalars().first()
        assert row.status == "completed"
        report = row.report
        assert report["analysis_status"] == "complete"
        assert report["static_triage"]["status"] == "complete"
        assert report["static_triage"]["verdict"] == "no_indicators_in_declared_checks"
        assert report["verdict"] == "no_indicators_in_declared_checks"
        assert report["verdict"] not in ("clean", "benign")
        assert report["executed_in_web_process"] is False
        detonation = report["detonation"]
        assert detonation["status"] == "error"
        assert detonation["adapter_status"] == "error"
        assert "CAPE submission request failed" in detonation["reason"]
        assert report["provenance"].startswith("static-only")
        assert report["limitations"][0].startswith("static-only: detonation error")
        assert report["process_tree"] == [] and report["dns_history"] == []
        summary = report["aegis_summary"]
        assert summary["provenance"]["detonation"]["status"] == "error"
        assert summary["sandbox_awareness"]["status"] == "not_assessed"
        assert summary["sandbox_awareness"]["no_activity_is_not_safe"] is True
        await db.delete(row)
        await db.commit()


@pytest.mark.asyncio
async def test_cape_adapter_retries_transient_status_5xx(tmp_path, monkeypatch, cape_server):
    handler, url = cape_server
    _configure_cape(monkeypatch, url)
    path, filename, sha = _sample(tmp_path)
    handler.task_id = "77"
    handler.status_sequence = ["running", "reported"]
    handler.status_fail_sequence = [503, 503]
    handler.report_payload = _cape_report(sha)
    result = await run_cape_v2_adapter(
        path, filename, sha, timeout_s=5.0, poll_interval_s=0.01
    )
    assert result["status"] == "completed"
    assert result["run_id"] == "77"
    retries = [
        event for event in result["lifecycle"]
        if event.get("stage") == "status" and event.get("status") == "retry"
    ]
    assert len(retries) == 2
    assert result["verdict"] == "suspicious"
    assert result["signature_names"] == ["suspicious_api"]
    assert result["malscore"] == 4.2
    assert result["score_methodology"]["source"] == "capev2_malscore"
    assert "CAPEv2 malscore 4.2/10" in result["verdict_reason"]
    assert result["explanation"]
