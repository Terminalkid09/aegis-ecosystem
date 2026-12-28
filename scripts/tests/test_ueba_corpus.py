"""U0/U4 tests: exporter manifest and evaluator scoring (no DB required)."""
import asyncio
import hashlib
import json
from pathlib import Path

from scripts.eval_ueba_corpus import evaluate
from scripts.export_ueba_corpus import export


def test_exporter_writes_format_manifest_and_labels(tmp_path):
    raw = tmp_path / "raw.jsonl"
    raw.write_text("\n".join([
        json.dumps({"ts": "2026-12-18T09:00:00Z", "host": "pc-01", "user": "alice",
                    "session_id": "s1", "process_name": "cmd.exe",
                    "process_path": "C:\\\\Windows\\\\cmd.exe", "command_line": "cmd /c dir"}),
        json.dumps({"ts": "2026-12-18T09:01:00Z", "host": "pc-01", "user": None,
                    "session_id": None, "process_name": "evil.exe", "label": "malicious"}),
    ]) + "\n", encoding="utf-8")
    labels = tmp_path / "labels.jsonl"
    labels.write_text(json.dumps({"host": "pc-01", "start": "2026-12-18T09:00:00Z",
                                  "end": "2026-12-18T09:00:30Z", "label": "benign"}) + "\n", encoding="utf-8")
    out, manifest_path = tmp_path / "corpus.jsonl", tmp_path / "manifest.json"
    manifest = export(str(raw), None, str(out), str(manifest_path), str(labels))
    assert manifest["rows"] == 2
    assert manifest["labels"] == {"benign": 1, "malicious": 1}
    assert manifest["degraded_identity_rows"] == 1
    assert manifest["sha256"] == hashlib.sha256(out.read_bytes()).hexdigest()
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["kind"] == "PROCESS_CREATED" and rows[0]["label"] == "benign"
    assert rows[1]["label"] == "malicious"
    assert json.loads(manifest_path.read_text(encoding="utf-8"))["sha256"] == manifest["sha256"]


def test_evaluator_scores_tp_fp_fn_and_unlabeled(tmp_path):
    rows = []
    for minute in range(4):
        rows.append({"ts": f"2026-12-18T09:0{minute}:00Z", "host": "pc-01", "user": "alice",
                     "session_id": "s1", "kind": "PROCESS_CREATED", "process_name": "cmd.exe",
                     "process_path": "cmd.exe", "command_line": "cmd /c dir", "label": "benign"})
    rows.append({"ts": "2026-12-18T10:00:00Z", "host": "pc-01", "user": "alice",
                 "session_id": "s2", "kind": "PROCESS_CREATED", "process_name": "evil.exe",
                 "process_path": "evil.exe", "command_line": "evil", "label": "malicious"})
    rows.append({"ts": "2026-12-18T10:01:00Z", "host": "pc-01", "user": "alice",
                 "session_id": "s2", "kind": "PROCESS_CREATED", "process_name": "tool.exe",
                 "process_path": "tool.exe", "command_line": "tool", "label": "unlabeled"})
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    report = asyncio.run(evaluate(str(corpus), "lab", min_samples=3,
                                  threshold=3.5, cold_start_events=3))
    assert report["tp"] == 1 and report["fn"] == 0
    assert report["unlabeled_rows"] == 1
    assert report["corpus_kind"] == "lab"
    assert "lab-only" in report["claim"]
    assert report["corpus_sha256"] == hashlib.sha256(corpus.read_bytes()).hexdigest()
