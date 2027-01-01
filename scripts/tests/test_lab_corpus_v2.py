"""Synthetic lab-v2 corpus: provenance, checksums, disjoint splits and dimensions."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "docs" / "benchmarks" / "5.0" / "corpus" / "lab-v2"


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_manifest_claims_license_provenance_and_checksums():
    manifest = _load(LAB / "manifest.json")
    provenance = manifest["provenance"]
    assert manifest["dataset_version"] == "lab-corpus-v2"
    assert provenance["kind"] == "synthetic-lab-generated"
    assert provenance["production_claim"] is False
    assert manifest["generated_at"] == "2026-12-30T00:00:00+00:00"
    assert "AGPL-3.0-only" in manifest["license"]
    assert "synthetic" in provenance["redaction_notes"].lower()
    assert "rfc 5737" in provenance["redaction_notes"].lower()
    assert manifest["dataset_sha256"]
    for split_name, split in manifest["splits"].items():
        assert split_name in {"training", "validation", "regression"}
        split_dir = LAB / split_name
        split_manifest = _load(split_dir / "manifest.json")
        assert split_manifest["license"] == manifest["license"]
        assert split_manifest["provenance"]["production_claim"] is False
        for name, meta in split["files"].items():
            raw = (split_dir / name).read_bytes()
            assert hashlib.sha256(raw).hexdigest() == meta["sha256"]
            assert len(raw) == meta["bytes"]
            assert sum(1 for line in raw.decode("utf-8").splitlines() if line.strip()) == meta["lines"]


def test_splits_are_disjoint_and_cover_realistic_benign_scenarios():
    manifest = _load(LAB / "manifest.json")
    days = [tuple(manifest["splits"][s]["days"]) for s in ("training", "validation", "regression")]
    seeds = [manifest["disjointness"]["seeds"][s] for s in ("training", "validation", "regression")]
    assert all(_load(LAB / s / "manifest.json")["seed"] == manifest["disjointness"]["seeds"][s]
               for s in ("training", "validation", "regression"))
    assert len({day for group in days for day in group}) == sum(len(group) for group in days)
    assert len(set(seeds)) == 3
    host_sets = []
    for split_name in ("training", "validation", "regression"):
        hosts = set()
        for line in (LAB / split_name / "benign.jsonl").read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            hosts.add(row["event"]["hostname"])
            assert row["label"] == "benign" and isinstance(row.get("scenario"), str)
        host_sets.append(hosts)
    for i in range(len(host_sets)):
        for j in range(i + 1, len(host_sets)):
            assert not (host_sets[i] & host_sets[j]), "host leakage between splits"
    scenarios = manifest["benign_scenario_counts_per_split"]
    required = {
        "windows_localhost_loopback", "windows_dev_tools", "windows_system_activity",
        "windows_cpu_ram_burst", "windows_repeated_events", "windows_sensor_degraded",
        "windows_incomplete_telemetry",
        "linux_localhost_loopback", "linux_dev_tools", "linux_system_activity",
        "linux_cpu_ram_burst", "linux_repeated_events", "linux_sensor_degraded",
        "linux_incomplete_telemetry",
        "network_dns_resolver_test", "network_firewall_policy_test",
        "network_localhost_loopback", "network_repeated_events",
        "network_sensor_degraded", "network_incomplete_telemetry",
    }
    assert required <= set(scenarios)
    assert manifest["counts_per_split"]["malformed"] == 24
    assert manifest["counts_per_split"]["benign"] == 242
    assert manifest["counts_per_split"]["malicious"] == 120
    for split_name in ("training", "validation", "regression"):
        malformed = (LAB / split_name / "malformed.jsonl").read_text(encoding="utf-8").splitlines()
        assert len([line for line in malformed if line.strip()]) == 24


def test_validation_report_has_reproducible_gate_and_dimension_breakdown():
    report = _load(LAB / "validation-report.json")
    assert report["schema"] == "aegis-detection-quality-corpus-v1"
    metrics = report["metrics"]
    assert metrics["recall"] >= 0.95
    assert metrics["false_positive_rate"] <= 0.05
    assert metrics["tp"] + metrics["fn"] == 120
    assert metrics["tn"] + metrics["fp"] == 242
    assert report["per_rule_family"]["static"]["malicious_triggered"] > 0
    assert set(report["dimensions"]) == {"os", "sensor_family", "sensor_quality"}
    assert report["dimensions"]["os"]["windows"]["samples"] > 0
    assert report["dimensions"]["sensor_family"]["network"]["samples"] > 0
    assert report["dimensions"]["sensor_quality"]["degraded_sensor"]["samples"] == 12
    assert report["dimensions"]["sensor_quality"]["incomplete_telemetry"]["samples"] == 12
    assert report["corpus_files"]["benign.jsonl"]["lines"] == 242
    assert report["corpus_files"]["suspicious.jsonl"]["lines"] == 120
    # Regression: node.exe loopback network telemetry no longer trips S009.
    assert report["per_rule"].get("AEGIS-S009", {}).get("benign_fired", 0) == 0
    assert metrics["fp"] == 0
    assert report["corpus_sha256"]
