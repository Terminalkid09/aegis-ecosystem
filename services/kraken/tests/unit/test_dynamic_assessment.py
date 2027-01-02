"""Tests for Kraken dynamic assessment, hybrid fusion and enriched CAPE mapping."""
from __future__ import annotations

import json

from app.services.detonation import normalize_cape_report
from app.services.dynamic_assessment import (
    assess_dynamic_evidence,
    build_hybrid_assessment,
    classify_signature_item,
)


def _sig(name, *, categories=None, severity=1, confidence=50, alert=False):
    item = {"name": name, "severity": severity, "confidence": confidence, "alert": alert}
    if categories is not None:
        item["categories"] = categories
    return item


def test_classifies_static_artifact_signatures_from_behavioural_ones():
    assert classify_signature_item({"name": "static_pe_pdbpath", "categories": ["static"]})["artifact_only"] is True
    assert classify_signature_item({"name": "packer_unknown_pe_section_name", "categories": ["packer"]})["artifact_only"] is True
    assert classify_signature_item({"name": "pe_compile_timestomping", "categories": ["generic"], "severity": 3})["artifact_only"] is True
    assert classify_signature_item({"name": "invalid_authenticode_signature", "categories": ["static"]})["artifact_only"] is True
    info = classify_signature_item({"name": "antidebug_setunhandledexceptionfilter", "categories": ["anti-debug"], "severity": 1})
    assert info["artifact_only"] is False
    assert info["behavioral"] is True
    assert info["severity"] == 1
    assert classify_signature_item({"name": "language_check_registry", "categories": ["location_discovery"], "severity": 1})["behavioral"] is True
    alerted_static = classify_signature_item({
        "name": "static_pe_alerting", "categories": ["static"], "severity": 3, "alert": True,
    })
    assert alerted_static["artifact_only"] is False
    assert alerted_static["behavioral"] is True


def test_non_finite_provider_numbers_are_unavailable_not_benign_or_max():
    assert classify_signature_item({"name": "nan", "severity": float("nan")})["severity"] == 0
    assert classify_signature_item({"name": "inf", "severity": "inf"})["severity"] == 0

    sha = "c" * 64
    for bad_score in (float("nan"), float("inf"), float("-inf")):
        result = normalize_cape_report(
            {
                "target": {"file": {"sha256": sha}},
                "malscore": bad_score,
                "info": {
                    "machine": {"status": "completed", "name": "cuckoo1"},
                    "duration": bad_score,
                    "timeout": bad_score,
                },
                "signatures": [{
                    "name": "sig_non_finite",
                    "severity": bad_score,
                    "confidence": bad_score,
                    "weight": bad_score,
                    "categories": ["static"],
                }],
            },
            sha,
        )
        assert result["raw_verdict"] == "unknown"
        assert result["verdict"] == "unknown"
        assert result["score"] == 0
        assert result["score_available"] is False
        assert result["malscore"] is None
        assert result["duration_s"] is None
        assert result["cape_timeout_s"] is None
        assert result["behavior"][0]["artifact_only"] is True
        for key in ("severity", "confidence", "weight"):
            assert key not in result["behavior"][0]
        json.dumps(result, allow_nan=False)


def test_dynamic_assessment_failed_zero_process_is_unknown_not_benign():
    assessment = assess_dynamic_evidence(
        source="capev2",
        raw_verdict="benign",
        raw_malscore=0.0,
        score=0,
        score_available=True,
        machine_status="failed",
        machine_failed=True,
        process_count=0,
        signature_items=[_sig("invalid_authenticode_signature", categories=["static"], severity=2)],
        signature_categories={"static": 1},
    )
    assert assessment["verdict"] == "unknown"
    assert assessment["raw_verdict"] == "benign"
    assert assessment["adjusted"] == "benign->unknown"
    assert assessment["confidence"] == "low"
    assert assessment["confidence_score"] < 40
    assert any("does not demonstrate benign behaviour" in item for item in assessment["explanation"])
    assert any("failed" in item for item in assessment["limits"])


def test_dynamic_assessment_unknown_band_with_execution_and_only_artifact_or_low_signals_is_benign():
    signatures = [
        _sig("static_pe_pdbpath", categories=["static"], severity=1),
        _sig("pe_tls_callbacks", categories=["packer", "anti-debug", "static"], severity=2),
        _sig("packer_unknown_pe_section_name", categories=["packer"], severity=2),
        _sig("invalid_authenticode_signature", categories=["static"], severity=2),
        _sig("pe_compile_timestomping", categories=["generic"], severity=3),
        _sig("antidebug_setunhandledexceptionfilter", categories=["anti-debug"], severity=1),
        _sig("language_check_registry", categories=["location_discovery"], severity=1),
    ]
    assessment = assess_dynamic_evidence(
        source="capev2",
        raw_verdict="unknown",
        raw_malscore=2.7,
        score=27,
        score_available=True,
        machine_status="completed",
        machine_failed=False,
        process_count=1,
        signature_items=signatures,
        signature_categories={"static": 2, "packer": 2, "anti-debug": 2, "generic": 1, "location_discovery": 1},
        behavior_counts={"files_written": 1},
        commands_count=1,
    )
    assert assessment["verdict"] == "benign"
    assert assessment["raw_verdict"] == "unknown"
    assert assessment["adjusted"] == "unknown->benign"
    assert assessment["signatures"]["behavioral"] == 2
    assert assessment["signatures"]["artifact_only"] == 5
    assert assessment["signatures"]["behavioral_high"] == 0
    assert assessment["signatures"]["behavioral_medium"] == 0
    assert assessment["confidence"] in ("medium", "high")


def test_dynamic_assessment_unknown_band_with_medium_behavioural_signature_is_suspicious():
    assessment = assess_dynamic_evidence(
        source="capev2",
        raw_verdict="unknown",
        raw_malscore=2.0,
        score=20,
        score_available=True,
        machine_status="completed",
        machine_failed=False,
        process_count=2,
        signature_items=[_sig("persistence_autorun", categories=["persistence"], severity=2)],
    )
    assert assessment["verdict"] == "suspicious"
    assert assessment["adjusted"] == "unknown->suspicious"
    assert assessment["signatures"]["behavioral_medium"] == 1


def test_hybrid_uses_assessed_verdict_over_inconsistent_caller_verdict():
    suspicious = assess_dynamic_evidence(
        source="capev2", raw_verdict="unknown", raw_malscore=2.0, score=20,
        score_available=True, machine_status="completed", machine_failed=False,
        process_count=2,
        signature_items=[_sig("persistence_autorun", categories=["persistence"], severity=2)],
    )
    assert suspicious["verdict"] == "suspicious"
    hybrid = build_hybrid_assessment(
        static_verdict="no_indicators_in_declared_checks", static_score=None, static_band=None,
        detonation_status="completed", dynamic_verdict="benign",
        dynamic_assessment=suspicious, dynamic_score=20,
    )
    assert hybrid["verdict"] == "suspicious"
    assert hybrid["confidence"] in ("medium", "high")
    assert hybrid["dynamic"]["verdict"] == "suspicious"

    failed = assess_dynamic_evidence(
        source="capev2", raw_verdict="benign", raw_malscore=0.0, score=0,
        score_available=True, machine_status="failed", machine_failed=True,
        process_count=0, signature_items=[],
    )
    assert failed["verdict"] == "unknown"
    hybrid = build_hybrid_assessment(
        static_verdict="no_indicators_in_declared_checks", static_score=None, static_band=None,
        detonation_status="completed", dynamic_verdict="malicious",
        dynamic_assessment=failed, dynamic_score=0,
    )
    assert hybrid["verdict"] == "unknown"
    assert hybrid["confidence"] == "low"
    assert hybrid["dynamic"]["verdict"] == "unknown"


def test_hybrid_inconclusive_static_with_benign_dynamic_is_unknown():
    benign = assess_dynamic_evidence(
        source="capev2", raw_verdict="benign", raw_malscore=0.0, score=0,
        score_available=True, machine_status="completed", machine_failed=False,
        process_count=1, signature_items=[],
    )
    hybrid = build_hybrid_assessment(
        static_verdict="inconclusive", static_score=None, static_band=None,
        detonation_status="completed", dynamic_verdict="benign",
        dynamic_assessment=benign, dynamic_score=0,
    )
    assert hybrid["verdict"] == "unknown"
    assert hybrid["confidence"] == "low"
    assert any("static verdict is inconclusive" in item for item in hybrid["signals"])

    no_static = build_hybrid_assessment(
        static_verdict=None, static_score=None, static_band=None,
        detonation_status="completed", dynamic_verdict="benign",
        dynamic_assessment=benign, dynamic_score=0,
    )
    assert no_static["verdict"] == "benign"
    assert no_static["confidence"] == "medium"


def test_hybrid_fusion_matrix_and_fail_closed():
    malicious = assess_dynamic_evidence(
        source="capev2", raw_verdict="malicious", raw_malscore=8.0, score=80,
        score_available=True, machine_status="completed", machine_failed=False,
        process_count=3, signature_items=[_sig("behavior_dropper", categories=["execution"], severity=3, alert=True)],
    )
    hybrid = build_hybrid_assessment(
        static_verdict="indicators_observed", static_score=94, static_band="critical",
        detonation_status="completed", dynamic_verdict="malicious",
        dynamic_assessment=malicious, dynamic_score=80,
    )
    assert hybrid["verdict"] == "malicious"
    assert hybrid["confidence"] == "high"
    assert any("corroborate" in item for item in hybrid["signals"])

    benign = assess_dynamic_evidence(
        source="capev2", raw_verdict="benign", raw_malscore=0.0, score=0,
        score_available=True, machine_status="completed", machine_failed=False,
        process_count=1, signature_items=[],
    )
    clean = build_hybrid_assessment(
        static_verdict="no_indicators_in_declared_checks", static_score=None, static_band=None,
        detonation_status="completed", dynamic_verdict="benign",
        dynamic_assessment=benign, dynamic_score=0,
    )
    assert clean["verdict"] == "benign"
    assert clean["confidence"] == "medium"
    assert any("not a guarantee of safety" in item for item in clean["limits"])

    conflict = build_hybrid_assessment(
        static_verdict="indicators_observed", static_score=94, static_band="critical",
        detonation_status="completed", dynamic_verdict="benign",
        dynamic_assessment=benign, dynamic_score=0,
    )
    assert conflict["verdict"] == "suspicious"
    assert conflict["confidence"] == "medium"
    assert any("not erased" in item for item in conflict["signals"])

    no_execution = assess_dynamic_evidence(
        source="capev2", raw_verdict="benign", raw_malscore=0.0, score=0,
        score_available=True, machine_status="completed", machine_failed=False,
        process_count=0, signature_items=[],
    )
    uncertain = build_hybrid_assessment(
        static_verdict="no_indicators_in_declared_checks", static_score=None, static_band=None,
        detonation_status="completed", dynamic_verdict="benign",
        dynamic_assessment=no_execution, dynamic_score=0,
    )
    assert uncertain["verdict"] == "unknown"
    assert uncertain["confidence"] == "low"

    incomplete = build_hybrid_assessment(
        static_verdict="indicators_observed", static_score=94, static_band="critical",
        detonation_status="failed", dynamic_verdict=None, dynamic_assessment=None,
    )
    assert incomplete["verdict"] == "suspicious"
    assert incomplete["confidence"] == "low"
    missing = build_hybrid_assessment(
        static_verdict="no_indicators_in_declared_checks", static_score=None, static_band=None,
        detonation_status="not_configured", dynamic_verdict=None, dynamic_assessment=None,
    )
    assert missing["verdict"] == "unknown"


def _enriched_cape_payload(sha: str) -> dict:
    return {
        "target": {"file": {"sha256": sha}},
        "malscore": 2.7,
        "info": {"machine": {"status": "completed", "name": "cuckoo1"}, "duration": 12.5, "timeout": 200},
        "signatures": [
            {"name": "static_pe_pdbpath", "severity": 1, "confidence": 80, "categories": ["static"]},
            {"name": "antidebug_setunhandledexceptionfilter", "severity": 1, "confidence": 40, "categories": ["anti-debug"]},
            {"name": "pe_compile_timestomping", "severity": 3, "confidence": 100, "categories": ["generic"]},
            {"name": "behavior_persistence", "severity": 2, "confidence": 70, "categories": ["persistence"], "alert": False,
             "ttp": "T1547.001", "families": ["runkey"], "references": ["https://example.invalid/ref"]},
        ],
        "ttps": [{"signature": "behavior_persistence", "ttps": ["T1547.001", "T1059.003"]}],
        "behavior": {
            "processtree": [
                {"pid": 10, "name": "cmd.exe", "children": [
                    {"pid": 11, "name": "powershell.exe", "command_line": "powershell -enc SQBFAFgA",
                     "calls": [
                         {"api": "RegSetValueExW", "category": "registry", "arguments": []},
                         {"api": "CreateProcessW", "category": "process", "arguments": []},
                     ]},
                ]},
            ],
            "processes": [
                {"process_id": 11, "parent_id": 10, "process_name": "powershell.exe", "module_path": "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
                 "calls": [
                     {"api": "RegSetValueExW", "category": "registry", "arguments": []},
                     {"api": "CreateProcessW", "category": "process", "arguments": []},
                     {"api": "VirtualAllocEx", "category": "memory", "arguments": []},
                 ]},
            ],
            "summary": {
                "executed_commands": ["cmd.exe /K echo hi", "powershell -enc SQBFAFgA"],
                "files": ["C:/Windows/Temp/a.txt"],
                "write_files": ["C:/Windows/Temp/a.txt"],
                "delete_files": [],
                "keys": ["HKCU/Software/Microsoft/Windows/CurrentVersion/Run"],
                "write_keys": ["HKCU/Software/Microsoft/Windows/CurrentVersion/Run"],
                "delete_keys": [],
                "mutexes": ["KrakenBenchMutex"],
                "resolved_apis": ["RegSetValueExW"],
                "started_services": [],
                "created_services": [],
            },
        },
        "network": {
            "dns": [{"request": "example.com", "answers": ["93.184.216.34", "93.184.216.35"]}],
            "domains": [{"domain": "example.com", "ip": "93.184.216.34"}],
            "hosts": [{"ip": "93.184.216.34"}],
            "http": [{"uri": "http://example.com/", "method": "GET"}],
            "tcp": [{"dst": "93.184.216.34:80"}],
            "udp": [{"dst": "8.8.8.8:53"}],
        },
        "dropped": [{"name": ["dropped.exe"]}],
    }


def test_normalize_cape_report_enriches_behavior_assessment_and_hybrid_inputs():
    sha = "a" * 64
    result = normalize_cape_report(_enriched_cape_payload(sha), sha, task_id="99")
    assert result["raw_verdict"] == "unknown"
    assert result["verdict"] == "suspicious"
    assert result["assessment"]["adjusted"] == "unknown->suspicious"
    assert result["assessment"]["signatures"]["behavioral_medium"] == 1
    assert result["assessment"]["signatures"]["artifact_only"] == 2
    assert result["confidence"] in ("medium", "high")
    assert result["behavior_summary"]["files_written"] == 1
    assert result["behavior_summary"]["registry_keys_written"] == 1
    assert result["behavior_summary"]["mutexes"] == 1
    assert result["commands"] == ["cmd.exe /K echo hi", "powershell -enc SQBFAFgA"]
    assert result["api_call_count"] == 3
    assert result["api_categories"]["registry"] == 1
    assert "RegSetValueExW" in result["high_signal_apis"]
    assert result["dropped_files"] == ["dropped.exe"]
    assert result["signature_categories"]["static"] == 1
    assert result["mitre"] == [{"technique": "T1547.001", "name": "behavior_persistence"},
                               {"technique": "T1059.003", "name": "behavior_persistence"}]
    assert result["evidence_counts"]["processes"] == 2
    assert result["evidence_counts"]["commands"] == 2
    assert result["dns_history"] == [
        {"query": "example.com", "answer": "93.184.216.34"},
        {"query": "example.com", "answer": "93.184.216.35"},
    ]
    assert result["iocs"]["domains"] == ["example.com"]
    assert result["iocs"]["urls"] == ["http://example.com/"]
    assert result["iocs"]["ips"] == ["93.184.216.34"]
    assert result["process_tree"][0]["command_line"] == "powershell -enc SQBFAFgA"
    assert result["process_tree"][0]["api_calls_count"] == 3
    assert result["score_methodology"]["derived_by_kraken"] is True
    assert result["not_safety_verdict"] is True

    hybrid = build_hybrid_assessment(
        static_verdict="indicators_observed", static_score=94, static_band="critical",
        detonation_status="completed", dynamic_verdict=result["verdict"],
        dynamic_assessment=result["assessment"], dynamic_score=result["score"],
    )
    assert hybrid["dynamic"]["verdict"] == "suspicious"
    assert hybrid["dynamic"]["raw_verdict"] == "unknown"
    assert hybrid["dynamic"]["adjusted"] == "unknown->suspicious"
    assert hybrid["verdict"] == "suspicious"


def test_normalize_cape_report_downgrades_failed_zero_process_benign_mapping():
    sha = "b" * 64
    payload = {
        "target": {"file": {"sha256": sha}},
        "malscore": 0.0,
        "info": {"machine": {"status": "failed", "name": "cuckoo1"}},
        "signatures": [{"name": "invalid_authenticode_signature", "severity": 2, "categories": ["static"]}],
        "behavior": {"processes": [], "summary": {}},
    }
    result = normalize_cape_report(payload, sha, task_id="7")
    assert result["raw_verdict"] == "benign"
    assert result["verdict"] == "unknown"
    assert result["assessment"]["adjusted"] == "benign->unknown"
    assert "downgraded from benign to unknown" in result["verdict_reason"]
    assert any("does not demonstrate benign behaviour" in item for item in result["explanation"])
    assert result["confidence"] == "low"
    assert "machine status=failed" in result["verdict_reason"]
