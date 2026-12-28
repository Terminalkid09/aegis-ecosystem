"""Tests for the AP-127 corpus provenance gate."""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ap127_evidence.py"
LAB = ROOT / "docs" / "benchmarks" / "5.0" / "corpus" / "lab-v1" / "validation"


def _load_module():
    spec = importlib.util.spec_from_file_location("ap127_evidence", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module


def test_lab_run_is_explicitly_not_a_production_claim(tmp_path, capsys):
    module = _load_module()
    out = tmp_path / "lab.json"
    rc = module.main([
        "--corpus", str(LAB), "--lab-only", "--enforce", "--json-out", str(out),
    ])
    assert rc == 0
    import json
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["lab_only"] is True
    assert report["production_claim"] is False
    assert report["corpus_sha256"]
    assert report["misses"] is not None
    assert "synthetic" in report["provenance"]["label_source"]


def test_production_claim_refused_without_provenance(capsys):
    module = _load_module()
    rc = module.main(["--corpus", str(LAB), "--enforce"])
    assert rc == 2
    assert "production corpus gate refused" in capsys.readouterr().err


def test_checksum_mismatch_is_rejected(tmp_path, capsys):
    module = _load_module()
    rc = module.main([
        "--corpus", str(LAB), "--lab-only", "--expected-sha256", "0" * 64,
        "--json-out", str(tmp_path / "no.json"),
    ])
    assert rc == 2
    assert "SHA-256 mismatch" in capsys.readouterr().err
    assert not (tmp_path / "no.json").exists()


def test_production_digest_match_records_provenance(tmp_path):
    module = _load_module()
    _, meta = module._load(LAB)
    rc = module.main([
        "--corpus", str(LAB), "--expected-sha256", meta["sha256"],
        "--label-source", "operator SOC", "--label-rule", "analyst review v1",
        "--json-out", str(tmp_path / "prod.json"),
    ])
    assert rc == 0
    import json
    report = json.loads((tmp_path / "prod.json").read_text(encoding="utf-8"))
    assert report["production_claim"] is True
    assert report["provenance"]["label_source"] == "operator SOC"
    assert report["provenance"]["label_rule"] == "analyst review v1"
