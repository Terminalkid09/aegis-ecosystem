"""Tests for the redacted operational corpus builder."""
from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "build_operational_corpus.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("build_operational_corpus", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def _jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_redactor_removes_identity_and_profile_paths():
    module = _load_module()
    redactor = module.Redactor("TESTHOST", "TESTHOST\\alice")
    value = (
        "TESTHOST\\alice C:\\Users\\alice\\evil.ps1 alice@example.test "
        "S-1-5-21-111-222-333-1001 192.0.2.44 TESTHOST"
    )
    out = redactor.text(value)
    assert "alice" not in out.lower()
    assert "example.test" not in out
    assert "S-1-5-21-111-222-333-1001" not in out
    assert "192.0.2.44" not in out
    assert "TESTHOST" not in out
    assert "C:\\Users\\opcap-user\\evil.ps1" in out


def test_builder_labels_descendant_redacts_and_writes_manifest(tmp_path, monkeypatch):
    module = _load_module()
    raw = tmp_path / "raw"
    raw.mkdir()
    out = tmp_path / "out"
    now = datetime.now(timezone.utc)
    past = now - timedelta(hours=1)
    sim_start = past + timedelta(minutes=10)
    sim_end = sim_start + timedelta(seconds=2)

    (raw / "capture-meta.json").write_text(json.dumps({
        "capture_id": "test-capture",
        "schema": "aegis.operational.windows_event_log.v1",
        "host": "TESTHOST",
        "user": "TESTHOST\\alice",
        "started_utc": past.isoformat(),
        "planned_end_utc": (past + timedelta(minutes=30)).isoformat(),
    }), encoding="utf-8")
    (raw / "etw-meta.json").write_text(json.dumps({
        "capture_id": "test-etw",
        "schema": "aegis.operational.etw.v2",
        "host": "TESTHOST",
        "user": "TESTHOST\\alice",
        "started_utc": past.isoformat(),
        "planned_end_utc": (past + timedelta(minutes=30)).isoformat(),
        "helper_sha256": "0" * 64,
    }), encoding="utf-8")
    (raw / "capture-status.json").write_text(json.dumps({"running": False}), encoding="utf-8")
    (raw / "etw-status.json").write_text(json.dumps({"running": False}), encoding="utf-8")
    (raw / "simulation-labels.json").write_text(json.dumps({
        "schema": "aegis.operational.simulation_labels.v1",
        "records": [{
            "scenario": "test_discovery",
            "label": "malicious",
            "expected_rule": "AEGIS-S018",
            "marker": "TESTMARKER",
            "action": {
                "script_path": "C:\\Users\\alice\\sim-scripts\\test-discovery.ps1",
                "started_utc": sim_start.isoformat(),
                "ended_utc": sim_end.isoformat(),
            },
        }],
    }), encoding="utf-8")

    def event_4688(stamp: datetime, pid: str, ppid: str, image: str, cmd: str, user: str = "alice") -> dict:
        return {
            "Id": 4688,
            "Channel": "Security",
            "Computer": "TESTHOST",
            "TimeCreated": stamp.isoformat().replace("+00:00", "Z"),
            "EventData": {
                "NewProcessId": pid,
                "ProcessId": ppid,
                "NewProcessName": image,
                "ParentProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": cmd,
                "SubjectUserName": user,
                "SubjectDomainName": "TESTHOST",
            },
        }

    _jsonl(raw / "windows-events.jsonl", [
        event_4688(sim_start, "0x10", "0x1",
                   "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                   "powershell.exe -File C:\\Users\\alice\\sim-scripts\\test-discovery.ps1"),
        event_4688(sim_start + timedelta(milliseconds=200), "0x11", "0x10",
                   "C:\\Windows\\System32\\whoami.exe", "\"C:\\Windows\\System32\\whoami.exe\" /all"),
        event_4688(sim_start - timedelta(minutes=2), "0x20", "0x1",
                   "C:\\Program Files\\Demo\\demo.exe",
                   "demo.exe --contact alice@example.test S-1-5-21-111-222-333-1001"),
    ])

    etw_ns_in = int((sim_start + timedelta(milliseconds=100)).timestamp() * 1_000_000_000)
    etw_ns_out = int((sim_start - timedelta(minutes=2)).timestamp() * 1_000_000_000)
    _jsonl(raw / "etw-events.jsonl", [
        {
            "ts_wall_ns": etw_ns_in,
            "pid": 99,
            "ppid": 1,
            "comm": "whoami.exe",
            "filename": "\\Device\\HarddiskVolume3\\Windows\\System32\\whoami.exe",
            "event_type": "PROCESS_CREATED",
        },
        {
            "ts_wall_ns": etw_ns_out,
            "pid": 42,
            "ppid": 1,
            "comm": "tool.exe",
            "filename": "\\Device\\HarddiskVolume3\\Users\\alice\\AppData\\Local\\Temp\\tool.exe",
            "event_type": "PROCESS_CREATED",
        },
        {
            "ts_wall_ns": etw_ns_out,
            "pid": 42,
            "ppid": 1,
            "comm": "tool.exe",
            "event_type": "PROCESS_EXITED",
        },
    ])

    monkeypatch.setattr(module, "_validate_event", lambda event: event)
    monkeypatch.setattr(sys, "argv", [
        "build_operational_corpus.py", "--raw-dir", str(raw), "--out", str(out),
    ])
    assert module.main() == 0

    suspicious = [json.loads(line) for line in (out / "suspicious.jsonl").read_text(encoding="utf-8").splitlines()]
    benign = [json.loads(line) for line in (out / "benign.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(suspicious) == 1
    assert suspicious[0]["scenario"] == "test_discovery"
    assert suspicious[0]["event"]["process_name"] == "whoami.exe"
    assert suspicious[0]["event"]["command_line"].endswith("/all")
    assert len(benign) == 3  # harness row + background 4688 + one ETW row outside the simulation window

    all_text = (out / "benign.jsonl").read_text(encoding="utf-8") + (out / "suspicious.jsonl").read_text(encoding="utf-8")
    assert "alice" not in all_text.lower()
    assert "example.test" not in all_text
    assert "S-1-5-21-111-222-333-1001" not in all_text
    assert "C:\\\\Users\\\\opcap-user\\\\AppData\\\\Local\\\\Temp\\\\tool.exe" in all_text

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["capture_complete"] is True
    assert manifest["corpus"]["samples"] == 4
    assert manifest["corpus"]["malicious"] == 1
    assert manifest["labels"]["scenarios"][0]["matched_rows"] == 1
    assert manifest["processing"]["stats"]["excluded_simulation_window"] == 1
    assert manifest["processing"]["stats"]["eventlog_4688"] == 3
    assert manifest["redaction"]["counts"]
    assert manifest["corpus"]["sha256"]
