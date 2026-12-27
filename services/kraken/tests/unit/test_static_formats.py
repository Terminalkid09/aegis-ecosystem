"""Kraken 5.0 static triage matrix: sources, PE/ELF and bounded archives.

All samples are deterministic synthetic fixtures from ``static_fixtures.py``;
no real malware, no external service and no sample execution are involved.
"""
from __future__ import annotations

import hashlib
import io
import json
import struct
import zipfile
from pathlib import Path

import pytest

from app.services import static_triage
from app.services.file_analysis import analyze_sample
from tests.unit import static_fixtures
from tests.unit.static_fixtures import FIXTURES, fixture_bytes

MANIFEST_PATH = (
    Path(__file__).resolve().parents[1] / "fixtures" / "file_analysis" / "manifest.json"
)


def _analyze(tmp_path: Path, name: str, *, filename: str | None = None) -> dict:
    meta = FIXTURES[name]
    extension = str(meta.get("extension") or "bin")
    path = tmp_path / (filename or f"{name}.{extension}")
    path.write_bytes(fixture_bytes(name))
    return analyze_sample(str(path), path.name)


def _analyze_bytes(tmp_path: Path, data: bytes, filename: str) -> dict:
    path = tmp_path / filename
    path.write_bytes(data)
    return analyze_sample(str(path), filename)


def test_fixture_manifest_records_hashes_size_and_provenance():
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert manifest["schema"] == "kraken.static_fixtures.v1"
    assert manifest["provenance"] == static_fixtures.PROVENANCE
    rows = {row["name"]: row for row in manifest["fixtures"]}
    assert set(rows) == set(FIXTURES)
    categories = {row["category"] for row in rows.values()}
    assert {
        "source_benign", "source_positive", "source_malformed",
        "binary_benign", "binary_positive", "binary_malformed",
        "archive_benign", "archive_positive", "archive_bomb",
        "archive_nested", "archive_limit", "archive_borderline",
        "archive_malformed", "source_generic_positive", "unsupported",
    } <= categories
    for name, meta in FIXTURES.items():
        data = fixture_bytes(name)
        assert fixture_bytes(name) == data, f"fixture {name} is not deterministic"
        row = rows[name]
        assert row["category"] == meta["category"]
        assert row["extension"] == meta["extension"]
        assert row["size"] == len(data)
        assert row["sha256"] == hashlib.sha256(data).hexdigest()
        assert "no real malware" in row["provenance"]


def test_zip_fixture_metadata_is_host_independent():
    checked = 0
    for name, meta in FIXTURES.items():
        if meta["extension"] != "zip" or name == "malformed_zip":
            continue
        with zipfile.ZipFile(io.BytesIO(fixture_bytes(name))) as archive:
            for info in archive.infolist():
                assert info.create_system == 3, (name, info.filename)
                assert info.date_time == (2020, 1, 1, 0, 0, 0), (name, info.filename)
                checked += 1
    assert checked >= 8


def test_capability_matrix_declares_fields_checks_limits_and_tests_for_every_format():
    summary = static_triage.capability_summary()
    assert summary["engine"]["version"] == static_triage.ENGINE_VERSION
    statuses = {"supported", "partial", "unsupported"}
    assert summary["formats"]
    for entry in summary["formats"]:
        assert entry["format"]
        assert entry["status"] in statuses
        assert isinstance(entry["fields"], list)
        assert isinstance(entry["checks"], list)
        assert isinstance(entry["limits"], list)
        assert isinstance(entry["tests"], list)
        assert entry["tests"], entry["format"]
        if entry["status"] != "unsupported":
            assert entry["fields"] and entry["checks"] and entry["limits"], entry["format"]
    by_status = {entry["status"] for entry in summary["formats"]}
    assert by_status == statuses
    formats = {entry["format"]: entry for entry in summary["formats"]}
    assert formats["pe"]["status"] == "supported"
    assert formats["elf"]["status"] == "supported"
    assert formats["zip"]["status"] == "supported"
    assert formats["tar"]["status"] == "supported"
    assert formats["empty"]["status"] == "unsupported"
    assert "pdf" in formats and formats["pdf"]["status"] == "partial"
    assert "gzip/bzip2/xz" in formats
    assert "source_c/source_cpp (incl. headers)" in formats
    assert "source_python/javascript/typescript/shell/powershell/html" in formats
    for skipped in ("compilation", "execution", "extraction", "disassembly"):
        assert skipped in summary["skipped"]
    limits = summary["limits"]
    assert limits["max_archive_entries"] == static_triage.ARCHIVE_MAX_ENTRIES
    assert limits["max_archive_member_bytes"] == static_triage.ARCHIVE_MAX_MEMBER_BYTES
    assert limits["max_archive_expanded_bytes"] == static_triage.ARCHIVE_MAX_EXPANDED_BYTES
    assert limits["max_archive_seconds"] == static_triage.ARCHIVE_MAX_SECONDS
    assert limits["max_archive_compression_ratio"] == static_triage.ARCHIVE_MAX_RATIO
    methodology = summary["risk_methodology"]
    assert methodology["id"] == "kraken-static-evidence-v1"
    assert methodology["version"] == "1.0"
    assert methodology["experimental"] is True
    assert methodology["labeled_corpus"] is False
    assert methodology["not_assessed_when_no_indicators"] is True
    assert "not an antivirus" in summary["verdict_note"]


def test_content_first_detection_overrides_misleading_extensions(tmp_path):
    cases = [
        ("benign_python", "payload.txt", "source_python"),
        ("suspicious_pe", "payload.txt", "pe"),
        ("benign_elf", "payload.bin", "elf"),
        ("suspicious_html", "payload.txt", "source_html"),
        ("benign_zip", "payload.dat", "zip"),
        ("benign_shell", "payload.txt", "source_shell"),
        ("benign_powershell", "payload.log", "source_powershell"),
    ]
    for fixture_name, filename, expected in cases:
        report = _analyze(tmp_path, fixture_name, filename=filename)
        assert report["file_type"] == expected, (fixture_name, report["file_type"])
        assert report["static_triage"]["file_type"] == expected
        assert report["sha256"] == hashlib.sha256(fixture_bytes(fixture_name)).hexdigest()


def test_content_first_detection_recognizes_generic_data_languages(tmp_path):
    cases = [
        (b'{"name": "demo", "enabled": true}\n', "source_json"),
        (b'<?xml version="1.0"?><root><item>value</item></root>\n', "source_xml"),
        (b"<root><item>value</item></root>\n", "source_xml"),
        (b"name: demo\nitems:\n  - one\n", "source_yaml"),
        (b"body { color: red; margin: 0; }\n", "source_css"),
        (b"SELECT id FROM users WHERE active = 1;\n", "source_sql"),
        (b"@echo off\necho hello\n", "source_batch"),
        (b"[main]\nname=demo\n", "source_config"),
    ]
    for index, (content, expected) in enumerate(cases):
        report = _analyze_bytes(tmp_path, content, f"payload-{index}.txt")
        assert report["file_type"] == expected, (index, report["file_type"])
        triage = report["static_triage"]
        assert triage["status"] == "partial"
        assert triage["verdict"] == "inconclusive"
        assert triage["parser"]["kind"] == "generic"
        assert triage["risk"]["status"] == "not_assessed"
        assert triage["limits"] == triage["coverage"]["limits"]
        assert report["limits"] == triage["limits"]
        assert report["indicators"] == triage["indicators"]
        assert triage["indicators"]["iocs_counts"]


def test_declared_source_language_keeps_typescript_and_malformed_cpp(tmp_path):
    report = _analyze(tmp_path, "benign_typescript")
    assert report["file_type"] == "source_typescript"
    assert report["static_triage"]["parser"]["kind"] == "specific"
    assert report["static_triage"]["status"] == "complete"

    report = _analyze(tmp_path, "malformed_cpp")
    assert report["file_type"] == "source_cpp"
    assert report["static_triage"]["status"] == "partial"
    assert report["static_triage"]["verdict"] == "inconclusive"


@pytest.mark.parametrize(
    ("fixture_name", "expected_type", "language"),
    [
        ("benign_python", "source_python", "python"),
        ("benign_javascript", "source_javascript", "javascript"),
        ("benign_typescript", "source_typescript", "typescript"),
        ("benign_shell", "source_shell", "shell"),
        ("benign_powershell", "source_powershell", "powershell"),
        ("benign_html", "source_html", "html"),
    ],
)
def test_declared_benign_sources_have_specific_parser_and_explain_absence(
    tmp_path, fixture_name, expected_type, language
):
    report = _analyze(tmp_path, fixture_name)
    triage = report["static_triage"]
    assert report["file_type"] == expected_type
    assert triage["language"] == language
    parser = triage["parser"]
    assert parser["kind"] == "specific"
    assert parser["language"] == language
    assert parser["version"] == static_triage.ENGINE_VERSION
    assert triage["status"] == "complete"
    assert triage["verdict"] == "no_indicators_in_declared_checks"
    assert "not a benign verdict" in triage["verdict_reason"]
    assert triage["findings"] == []
    assert triage["risk"]["status"] == "not_assessed"
    assert triage["risk"]["score"] is None
    assert triage["risk"]["experimental"] is True
    assert triage["risk"]["labeled_corpus"] is False
    assert triage["risk"]["not_antivirus_verdict"] is True
    assert triage["next_step"]
    checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
    assert checks["language_structure_scan"] == "ran"
    assert checks["execution"] == "skipped"
    assert expected_type in triage["coverage"]["formats"]
    assert triage["structure"]["line_count"] >= 1
    assert triage["structure"]["truncated"] is False
    assert triage["provenance"]["engine"]["version"] == static_triage.ENGINE_VERSION


def test_source_structure_and_generic_parser_are_distinct(tmp_path):
    triage = _analyze(tmp_path, "benign_python")["static_triage"]
    assert {item["name"] for item in triage["structure"]["functions"]} == {"add", "multiply"}
    assert [item["name"] for item in triage["structure"]["classes"]] == ["Calculator"]

    triage = _analyze(tmp_path, "benign_javascript")["static_triage"]
    assert {item["name"] for item in triage["structure"]["functions"]} >= {"add", "multiply"}

    triage = _analyze(tmp_path, "suspicious_html")["static_triage"]
    assert triage["structure"]["scripts"] and triage["structure"]["scripts"][0]["inline"] is True
    assert triage["structure"]["event_handlers"][0]["name"] == "onerror"
    assert triage["structure"]["links"][0]["href"].startswith("javascript:")

    triage = _analyze(tmp_path, "benign_json")["static_triage"]
    assert triage["parser"]["kind"] == "generic"
    assert "generic" in triage["parser"]["note"].lower()
    assert triage["status"] == "partial"
    assert triage["verdict"] == "inconclusive"
    assert triage["risk"]["status"] == "not_assessed"
    assert triage["risk"]["score"] is None
    checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
    assert checks["language_specific_scan"] == "skipped"
    assert checks["strings_ioc_extract"] == "ran"
    assert triage["coverage"]["formats"] == ["source_json"]


def test_generic_source_extracts_iocs_without_claiming_specific_checks(tmp_path):
    triage = _analyze(tmp_path, "suspicious_json")["static_triage"]
    assert triage["parser"]["kind"] == "generic"
    assert triage["status"] == "partial"
    assert triage["verdict"] == "indicators_observed"
    assert triage["findings"] == []
    assert "https://json.example.net/x" in triage["network_literals"]["urls"]
    assert "203.0.113.44" in triage["network_literals"]["ips"]
    assert triage["risk"]["status"] == "scored"
    assert 1 <= triage["risk"]["score"] <= 100
    assert triage["risk"]["methodology"]["experimental"] is True
    assert triage["risk"]["contributors"]


@pytest.mark.parametrize(
    ("fixture_name", "expected_type", "required_rules"),
    [
        ("suspicious_python", "source_python", {"command_exec", "dynamic_code_exec", "network_api"}),
        ("suspicious_javascript", "source_javascript", {"command_exec", "dynamic_code_exec", "network_api"}),
        ("suspicious_shell", "source_shell", {"command_exec", "download", "persistence_api"}),
        ("suspicious_powershell", "source_powershell", {"command_exec", "network_api", "persistence_api"}),
        ("suspicious_html", "source_html", {"dynamic_code_exec", "html_event_handler", "html_javascript_url"}),
    ],
)
def test_suspicious_sources_produce_findings_and_experimental_risk(
    tmp_path, fixture_name, expected_type, required_rules
):
    report = _analyze(tmp_path, fixture_name)
    triage = report["static_triage"]
    assert report["file_type"] == expected_type
    assert triage["parser"]["kind"] == "specific"
    assert triage["status"] == "complete"
    assert triage["verdict"] == "indicators_observed"
    assert required_rules <= {row["rule"] for row in triage["findings"]}
    assert triage["confidence"] == "medium"
    assert triage["risk"]["status"] == "scored"
    assert 1 <= triage["risk"]["score"] <= 100
    risk = triage["risk"]
    assert risk["experimental"] is True and risk["labeled_corpus"] is False
    assert risk["not_antivirus_verdict"] is True
    assert risk["methodology"]["id"] == "kraken-static-evidence-v1"
    assert risk["reason"]
    assert risk["contributors"]
    assert "not an antivirus" in report["limitations"][-1].lower()
    for finding in triage["findings"]:
        assert finding["severity"] in {"low", "medium", "high", "critical"}
        assert finding["evidence"]
        assert finding["provenance"]["kind"] == "observed"


def test_malformed_sources_are_partial_inconclusive_with_next_step(tmp_path):
    for fixture_name in ("malformed_cpp", "malformed_python"):
        triage = _analyze(tmp_path, fixture_name)["static_triage"]
        assert triage["status"] == "partial"
        assert triage["verdict"] == "inconclusive"
        assert triage["risk"]["status"] == "not_assessed"
        assert triage["risk"]["score"] is None
        assert triage["structure"]["malformed"]
        assert triage["verdict_reason"]
        assert "do not treat as benign" in triage["next_step"].lower()


def test_benign_pe_structure_metadata_imports_and_no_false_findings(tmp_path):
    report = _analyze(tmp_path, "benign_pe")
    triage = report["static_triage"]
    assert report["file_type"] == "pe"
    assert triage["parser"]["kind"] == "specific"
    assert triage["parser"]["name"] == "kraken-pe-parser"
    assert triage["status"] == "complete"
    assert triage["verdict"] == "no_indicators_in_declared_checks"
    assert triage["findings"] == []
    assert triage["risk"]["status"] == "not_assessed"
    structure = triage["structure"]
    assert structure["pe_format"] == "PE32"
    assert structure["metadata"]["machine"] == "x86"
    assert structure["metadata"]["entry_point_rva"] == 4096
    assert structure["sections"][0]["name"] == ".text"
    assert 0.0 <= structure["sections"][0]["entropy"] <= 8.0
    assert {row["name"] for row in structure["directories"]} >= {"import", "export"}
    assert structure["imports"] == []
    assert structure["malformed"] == []
    checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
    assert checks["pe_header_parse"] == "ran"
    assert checks["pe_section_scan"] == "ran"
    assert checks["execution"] == "skipped"


def test_suspicious_pe_imports_mapped_to_indicators_with_provenance(tmp_path):
    report = _analyze(tmp_path, "suspicious_pe")
    triage = report["static_triage"]
    assert report["file_type"] == "pe"
    assert triage["status"] == "complete"
    assert triage["verdict"] == "indicators_observed"
    structure = triage["structure"]
    imported = {(row["dll"], row["name"]) for row in structure["imports"]}
    assert ("KERNEL32.dll", "VirtualAllocEx") in imported
    assert ("KERNEL32.dll", "CreateRemoteThread") in imported
    assert ("KERNEL32.dll", "URLDownloadToFileA") in imported
    assert all(row["thunk_offset"] >= 0 for row in structure["imports"])
    rules = {row["rule"] for row in triage["findings"]}
    assert {"process_injection", "command_exec", "dynamic_loading", "network_api",
            "debugger_or_vm_check", "suspicious_literal"} <= rules
    assert "http://c2.example.net/dropper.bin" in triage["network_literals"]["urls"]
    assert triage["risk"]["status"] == "scored"
    assert 1 <= triage["risk"]["score"] <= 100
    assert any(row["rule"] == "process_injection" and row["severity"] == "high"
               for row in triage["findings"])
    assert all(row["provenance"]["kind"] == "observed" for row in triage["findings"])


def test_high_entropy_pe_section_is_reported_but_not_antivirus_verdict(tmp_path):
    triage = _analyze(tmp_path, "high_entropy_pe")["static_triage"]
    assert triage["status"] == "complete"
    assert triage["verdict"] == "indicators_observed"
    assert [row["rule"] for row in triage["findings"]].count("high_entropy_section") >= 1
    section = triage["structure"]["sections"][0]
    assert section["entropy"] > 7.0
    assert triage["risk"]["status"] == "scored"
    assert triage["risk"]["labeled_corpus"] is False


def test_malformed_pe_is_partial_and_never_a_clean_claim(tmp_path):
    triage = _analyze(tmp_path, "malformed_pe")["static_triage"]
    assert triage["status"] == "partial"
    assert triage["verdict"] in ("indicators_observed", "inconclusive")
    assert triage["verdict"] != "no_indicators_in_declared_checks"
    assert triage["structure"]["malformed"]
    assert "PE" in triage["verdict_reason"]
    assert triage["next_step"]

    silent = _analyze_bytes(tmp_path, b"MZ" + b"\x00" * 64, "silent.exe")
    triage = silent["static_triage"]
    assert silent["file_type"] == "pe"
    assert triage["status"] == "partial"
    assert triage["verdict"] == "inconclusive"
    assert triage["risk"]["status"] == "not_assessed"
    assert triage["risk"]["score"] is None
    assert "do not treat as benign" in triage["next_step"].lower()


def test_benign_elf_headers_segments_sections_dynamic_and_no_false_domains(tmp_path):
    report = _analyze(tmp_path, "benign_elf")
    triage = report["static_triage"]
    assert report["file_type"] == "elf"
    assert triage["parser"]["kind"] == "specific"
    assert triage["parser"]["name"] == "kraken-elf-parser"
    assert triage["status"] == "complete"
    assert triage["verdict"] == "no_indicators_in_declared_checks"
    assert triage["findings"] == []
    assert triage["risk"]["status"] == "not_assessed"
    assert triage["network_literals"] == {"urls": [], "domains": [], "ips": []}
    assert report["iocs"]["domains"] == []
    structure = triage["structure"]
    assert structure["metadata"]["format"] == "ELF"
    assert structure["metadata"]["class"] == "ELF64"
    assert structure["metadata"]["endianness"] == "little"
    assert structure["metadata"]["machine"] == "x86_64"
    assert structure["interpreter"] == "/lib64/ld-linux-x86-64.so.2"
    assert structure["libraries"] == ["libc.so.6"]
    assert structure["segments"][0]["flags"] == "R-X"
    assert structure["segments"][1]["flags"] == "RW-"
    sections = {row["name"]: row for row in structure["sections"]}
    assert sections[".interp"]["flags"] == "R--"
    assert sections[".dynamic"]["flags"] == "RW-"
    assert structure["malformed"] == []
    checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
    assert checks["elf_header_parse"] == "ran"
    assert checks["elf_segment_scan"] == "ran"
    assert checks["elf_dynamic_scan"] == "ran"
    assert checks["disassembly"] == "skipped"
    assert checks["execution"] == "skipped"


def test_suspicious_elf_reports_wx_segment_and_ld_preload(tmp_path):
    triage = _analyze(tmp_path, "suspicious_elf")["static_triage"]
    assert triage["status"] == "complete"
    assert triage["verdict"] == "indicators_observed"
    assert triage["structure"]["segments"][0]["flags"] == "RWX"
    by_rule = {row["rule"]: row for row in triage["findings"]}
    assert "elf_wx_segment" in by_rule
    assert "ld_preload_reference" in by_rule
    wx = by_rule["elf_wx_segment"]
    assert wx["provenance"]["kind"] == "observed"
    assert wx["provenance"]["method"] == "elf_program_header"
    preload = by_rule["ld_preload_reference"]
    assert preload["source"] == "elf_content"
    assert preload["offset"] >= 0
    assert "http://elf.example.net/payload" in triage["network_literals"]["urls"]
    assert triage["risk"]["status"] == "scored"
    assert 1 <= triage["risk"]["score"] <= 100


def test_malformed_elf_is_partial_inconclusive(tmp_path):
    triage = _analyze(tmp_path, "malformed_elf")["static_triage"]
    assert triage["status"] == "partial"
    assert triage["verdict"] == "inconclusive"
    assert triage["risk"]["status"] == "not_assessed"
    assert triage["structure"]["malformed"]
    assert "ELF" in triage["verdict_reason"]
    assert "do not treat as benign" in triage["next_step"].lower()


def test_benign_zip_and_tar_are_inspected_without_extraction(tmp_path):
    triage = _analyze(tmp_path, "benign_zip")["static_triage"]
    assert triage["status"] == "complete"
    assert triage["verdict"] == "no_indicators_in_declared_checks"
    assert triage["risk"]["status"] == "not_assessed"
    archive = triage["archive"]
    assert archive["format"] == "zip"
    assert archive["extracted_to_disk"] is False
    assert archive["entries_seen"] == 1
    assert archive["entries"][0]["name"] == "readme.txt"
    assert archive["entries"][0]["analyzed"] is True
    assert archive["limits"]["max_archive_entries"] == static_triage.ARCHIVE_MAX_ENTRIES

    triage = _analyze(tmp_path, "benign_tar_gz")["static_triage"]
    assert triage["status"] == "complete"
    assert triage["verdict"] == "no_indicators_in_declared_checks"
    assert triage["archive"]["format"] == "gzip"
    assert triage["archive"]["container"]["format"] == "gzip(tar)"
    assert triage["archive"]["container"]["container"]["payload_type"] == "tar"
    assert triage["archive"]["entries"][0]["name"] == "readme.txt"
    assert triage["archive"]["extracted_to_disk"] is False


def test_zip_traversal_and_symlink_are_findings_and_never_written(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    path = work / "malicious.zip"
    path.write_bytes(fixture_bytes("malicious_zip_traversal_symlink"))
    report = analyze_sample(str(path), path.name)
    triage = report["static_triage"]
    assert triage["status"] == "complete"
    assert triage["verdict"] == "indicators_observed"
    rules = {row["rule"] for row in triage["findings"]}
    assert {"archive_path_traversal", "archive_symlink"} <= rules
    entries = {entry["name"]: entry for entry in triage["archive"]["entries"]}
    assert entries["../escape.txt"]["traversal"] is True
    assert entries["../escape.txt"]["unsafe"] is True
    assert entries["link"]["symlink"] is True
    assert triage["archive"]["extracted_to_disk"] is False
    assert "http://203.0.113.50/x" in triage["network_literals"]["urls"]
    assert "203.0.113.50" in triage["network_literals"]["ips"]
    assert not (work / "escape.txt").exists()
    assert not (work.parent / "escape.txt").exists()
    assert sorted(p.name for p in work.iterdir()) == ["malicious.zip"]
    assert not any(entry["name"] == "link" and entry.get("analyzed") for entry in triage["archive"]["entries"])
    assert [e["name"] for e in report["zip_entries"]] == ["readme.txt", "../escape.txt", "link"]


def test_tar_traversal_and_symlink_are_findings(tmp_path):
    triage = _analyze(tmp_path, "malicious_tar")["static_triage"]
    assert triage["status"] == "complete"
    rules = {row["rule"] for row in triage["findings"]}
    assert {"archive_path_traversal", "archive_symlink"} <= rules
    entries = {entry["name"]: entry for entry in triage["archive"]["entries"]}
    assert entries["../escape.txt"]["traversal"] is True
    assert entries["link"]["symlink"] is True


def test_nested_archives_are_scanned_bounded_with_archive_path(tmp_path):
    triage = _analyze(tmp_path, "nested_zip")["static_triage"]
    assert triage["status"] == "complete"
    assert triage["verdict"] == "indicators_observed"
    assert "archive_path_traversal" in {row["rule"] for row in triage["findings"]}
    assert triage["archive"]["nested_archives"] >= 1
    assert "http://nested.example.net/x" in triage["network_literals"]["urls"]
    assert any(entry.get("archive_path") == "inner.zip" for entry in triage["archive"]["entries"])

    limited = _analyze(tmp_path, "nested_zip_depth_limit")["static_triage"]
    assert limited["status"] == "partial"
    assert limited["verdict"] == "inconclusive"
    assert limited["risk"]["status"] == "not_assessed"
    assert limited["findings"] == []
    assert limited["network_literals"] == {"urls": [], "domains": [], "ips": []}
    assert any("depth" in reason.lower() for reason in limited["archive"]["reasons"])
    assert any("depth" in item.lower() for item in limited["verdict_reason"].split(";"))


def test_zip_bomb_ratio_gzip_bomb_and_limits_are_partial_with_typed_reasons(tmp_path, monkeypatch):
    bomb = _analyze(tmp_path, "zip_bomb_ratio")["static_triage"]
    assert bomb["status"] == "partial"
    assert bomb["verdict"] == "indicators_observed"
    assert "archive_compression_ratio" in {row["rule"] for row in bomb["findings"]}
    assert bomb["archive"]["bomb_suspected"] is True

    gz_bomb = _analyze(tmp_path, "gzip_bomb_ratio")["static_triage"]
    assert gz_bomb["status"] == "partial"
    assert gz_bomb["verdict"] == "indicators_observed"
    assert "archive_compression_ratio" in {row["rule"] for row in gz_bomb["findings"]}

    entry_limit = _analyze(tmp_path, "zip_entry_limit")["static_triage"]
    assert entry_limit["status"] == "partial"
    assert entry_limit["verdict"] == "inconclusive"
    assert entry_limit["findings"] == []
    assert entry_limit["risk"]["status"] == "not_assessed"
    assert entry_limit["risk"]["score"] is None
    assert any("entry count" in reason.lower() for reason in entry_limit["archive"]["reasons"])


def test_archive_member_expanded_nested_and_time_limits(tmp_path, monkeypatch):
    monkeypatch.setattr(static_triage, "ARCHIVE_MAX_MEMBER_BYTES", 8)
    member = _analyze(tmp_path, "benign_zip")["static_triage"]
    assert member["status"] == "partial"
    assert member["verdict"] == "inconclusive"
    assert member["findings"] == []
    assert member["risk"]["status"] == "not_assessed"
    assert any("member" in reason.lower() for reason in member["archive"]["reasons"])
    monkeypatch.undo()

    two_files = static_fixtures._zip_bytes([("a.txt", b"x" * 15), ("b.txt", b"y" * 15)])
    monkeypatch.setattr(static_triage, "ARCHIVE_MAX_EXPANDED_BYTES", 20)
    expanded = _analyze_bytes(tmp_path, two_files, "expanded.zip")["static_triage"]
    assert expanded["status"] == "partial"
    assert expanded["verdict"] == "inconclusive"
    assert expanded["findings"] == []
    assert expanded["risk"]["status"] == "not_assessed"
    assert any("expanded" in reason.lower() for reason in expanded["archive"]["reasons"])
    monkeypatch.undo()

    monkeypatch.setattr(static_triage, "ARCHIVE_MAX_NESTED", 0)
    nested = _analyze(tmp_path, "nested_zip")["static_triage"]
    assert nested["status"] == "partial"
    assert nested["verdict"] == "inconclusive"
    assert nested["findings"] == []
    assert nested["network_literals"] == {"urls": [], "domains": [], "ips": []}
    assert nested["risk"]["status"] == "not_assessed"
    assert any("nested" in reason.lower() for reason in nested["archive"]["reasons"])
    monkeypatch.undo()

    monkeypatch.setattr(static_triage, "ARCHIVE_MAX_SECONDS", 0.0)
    timed = _analyze(tmp_path, "benign_zip")["static_triage"]
    assert timed["status"] == "partial"
    assert timed["verdict"] == "inconclusive"
    assert timed["risk"]["status"] == "not_assessed"
    assert any("time budget" in reason.lower() for reason in timed["archive"]["reasons"])
    checks = {row["name"]: row["status"] for row in timed["coverage"]["checks"]}
    assert checks.get("time_budget") == "limit"


def test_encrypted_and_malformed_archives_are_partial_inconclusive(tmp_path):
    encrypted = _analyze(tmp_path, "encrypted_zip")["static_triage"]
    assert encrypted["status"] == "partial"
    assert encrypted["verdict"] == "inconclusive"
    assert encrypted["findings"] == []
    assert encrypted["risk"]["status"] == "not_assessed"
    assert encrypted["archive"]["encrypted_entries"] == 1
    assert any("encrypted" in reason.lower() for reason in encrypted["archive"]["reasons"])

    for fixture_name in ("malformed_zip", "malformed_tar", "malformed_gzip"):
        triage = _analyze(tmp_path, fixture_name)["static_triage"]
        assert triage["status"] == "partial", fixture_name
        assert triage["verdict"] == "inconclusive", fixture_name
        assert triage["findings"] == [], fixture_name
        assert triage["risk"]["status"] == "not_assessed", fixture_name
        assert triage["risk"]["score"] is None, fixture_name
        assert triage["archive"]["malformed"] is True or triage["archive"]["reasons"], fixture_name
        assert triage["verdict_reason"], fixture_name
        assert triage["next_step"], fixture_name


def test_single_stream_containers_are_partial_but_extract_bounded_indicators(tmp_path):
    gz = _analyze(tmp_path, "gzip_single_stream")["static_triage"]
    assert gz["status"] == "partial"
    assert gz["verdict"] == "indicators_observed"
    assert "https://single.example.net/x" in gz["network_literals"]["urls"]
    assert gz["archive"]["container"]["payload_type"] == "text"
    assert gz["archive"]["extracted_to_disk"] is False

    for fixture_name in ("bzip2_single_stream", "xz_single_stream"):
        triage = _analyze(tmp_path, fixture_name)["static_triage"]
        assert triage["status"] == "partial"
        assert triage["verdict"] == "inconclusive"
        assert triage["risk"]["status"] == "not_assessed"
        assert triage["archive"]["container"]["format"] in ("bzip2", "xz")
        assert "single-stream" in triage["verdict_reason"] or "single-stream" in " ".join(
            triage["archive"]["reasons"]
        )


def test_pdf_and_unsupported_types_explain_limits_and_next_step(tmp_path):
    benign_pdf = _analyze(tmp_path, "benign_pdf")["static_triage"]
    assert benign_pdf["status"] == "partial"
    assert benign_pdf["verdict"] == "inconclusive"
    assert benign_pdf["risk"]["status"] == "not_assessed"
    assert any("format-specific" in item.lower() or "pdf" in item.lower()
               for item in benign_pdf["verdict_reason"].split(";"))
    assert benign_pdf["next_step"]

    suspicious_pdf = _analyze(tmp_path, "suspicious_pdf")["static_triage"]
    assert suspicious_pdf["status"] == "partial"
    assert suspicious_pdf["verdict"] == "indicators_observed"
    assert {"pdf_javascript", "pdf_openaction"} <= {row["rule"] for row in suspicious_pdf["findings"]}
    assert suspicious_pdf["risk"]["status"] == "scored"

    for fixture_name, expected_type in (
        ("seven_zip_magic", "7z"), ("rar_magic", "rar"),
        ("ole_magic", "ole"), ("binary_blob", "binary"),
    ):
        triage = _analyze(tmp_path, fixture_name)["static_triage"]
        assert triage["file_type"] == expected_type
        assert triage["status"] == "partial"
        assert triage["parser"]["kind"] == "generic"
        assert triage["next_step"]
        checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
        assert checks["execution"] == "skipped"

    empty = _analyze(tmp_path, "empty_file")["static_triage"]
    assert empty["file_type"] == "empty"
    assert empty["status"] == "unsupported"
    assert empty["verdict"] == "inconclusive"
    assert empty["risk"]["status"] == "not_assessed"
    assert empty["risk"]["score"] is None
    assert "empty file" in empty["verdict_reason"]


def test_risk_status_score_confidence_and_coverage_are_distinct_across_all_fixtures(tmp_path):
    allowed_statuses = {"complete", "partial", "unsupported", "error"}
    allowed_verdicts = {
        "indicators_observed", "no_indicators_in_declared_checks", "inconclusive",
    }
    for name in sorted(FIXTURES):
        report = _analyze(tmp_path, name)
        triage = report["static_triage"]
        assert report["analysis_status"] == triage["status"] in allowed_statuses, name
        assert report["verdict"] == triage["verdict"] in allowed_verdicts, name
        assert triage["verdict"] not in ("clean", "safe", "unknown", "benign"), name
        assert triage["error"] is None, name
        assert triage["confidence"] in ("low", "medium", "high"), name
        assert triage["confidence_reason"], name
        assert triage["coverage"]["checks"], name
        assert triage["limits"] == triage["coverage"]["limits"], name
        assert report["limits"] == triage["limits"], name
        assert report["indicators"] == triage["indicators"], name
        assert triage["verdict_reason"], name
        assert triage["next_step"], name
        risk = triage["risk"]
        assert risk["status"] in ("scored", "not_assessed"), name
        assert risk["experimental"] is True and risk["labeled_corpus"] is False, name
        assert risk["not_antivirus_verdict"] is True, name
        assert risk["methodology"]["id"] == "kraken-static-evidence-v1", name
        assert risk["methodology"]["version"] == "1.0", name
        if risk["status"] == "scored":
            assert isinstance(risk["score"], int) and 1 <= risk["score"] <= 100, name
            assert triage["risk_score"] == risk["score"], name
            assert risk["contributors"], name
            assert triage["verdict"] == "indicators_observed", name
        else:
            assert risk["score"] is None and triage["risk_score"] is None, name
            assert triage["verdict"] != "indicators_observed", name
            assert risk["reason"], name
        if triage["status"] == "unsupported":
            assert report["verdict"] == "inconclusive", name
        if triage["verdict"] == "inconclusive" and triage["status"] != "unsupported":
            assert "not a benign verdict" in triage["verdict_reason"].lower() or \
                "not treat as benign" in triage["next_step"].lower(), name
        if name.startswith("benign_"):
            assert triage["status"] in ("complete", "partial", "unsupported"), name
            assert triage["verdict"] != "indicators_observed", name
            assert triage["risk"]["status"] == "not_assessed", name


def test_reports_are_deterministic_and_json_safe_across_formats(tmp_path):
    def normalized(report):
        item = json.loads(json.dumps(report, allow_nan=False))
        item.pop("analyzed_at", None)
        summary = item.get("aegis_summary")
        if isinstance(summary, dict):
            provenance = summary.get("provenance")
            if isinstance(provenance, dict):
                provenance.pop("analyzed_at", None)
        return item

    for name in (
        "benign_cpp_calculator", "suspicious_pe", "suspicious_elf",
        "malicious_zip_traversal_symlink", "encrypted_zip", "malformed_pe",
        "suspicious_pdf", "empty_file",
    ):
        first = _analyze(tmp_path, name)
        second = _analyze(tmp_path, name)
        assert normalized(first) == normalized(second), name
        assert first["sha256"] == hashlib.sha256(fixture_bytes(name)).hexdigest(), name
        assert first["engine"]["name"] == "kraken-static", name
        assert first["engine"]["version"] == static_triage.ENGINE_VERSION, name
        assert first["static_triage"]["provenance"]["engine"]["version"] == static_triage.ENGINE_VERSION, name


def test_source_masking_raw_strings_and_invalid_encoding_are_bounded():
    comment_only = static_triage.triage_sample(
        b'// system("http://comment.example.net/x");\nint main(){return 0;}\n',
        "comment.cpp",
    )
    assert comment_only["status"] == "complete"
    assert comment_only["verdict"] == "no_indicators_in_declared_checks"
    assert comment_only["findings"] == []
    assert comment_only["network_literals"] == {"urls": [], "domains": [], "ips": []}

    raw_cpp = static_triage.triage_sample(
        b'#include <string>\nint main(){ const char* s = R"(http://raw.example.net/x)"; return 0; }\n',
        "raw.cpp",
    )
    assert raw_cpp["status"] == "complete"
    assert "http://raw.example.net/x" in raw_cpp["network_literals"]["urls"]

    raw_python = static_triage.triage_sample(
        b'url = r"http://rawpy.example.net/x"\nprint(url)\n', "raw.py"
    )
    assert raw_python["status"] == "complete"
    assert "http://rawpy.example.net/x" in raw_python["network_literals"]["urls"]

    invalid_cases = [
        (b'print("caf\xe9")\n', "invalid-utf8.py", "invalid UTF-8"),
        (b"\xff\xfe" + "int main(){return 0;}\n".encode("utf-16-le"), "utf16.cpp", "UTF-16"),
        (b"int main(){\x00 return 0; }\n", "nul.cpp", "null bytes"),
    ]
    for raw, filename, reason in invalid_cases:
        triage = static_triage.triage_sample(raw, filename)
        assert triage["status"] == "partial", filename
        assert triage["verdict"] == "inconclusive", filename
        assert triage["risk"]["status"] == "not_assessed", filename
        assert triage["risk"]["score"] is None, filename
        assert any(reason in item for item in triage["structure"]["malformed"]), filename


def test_nested_archive_limit_never_scans_raw_archive_bytes_for_iocs(tmp_path, monkeypatch):
    url = "http://nested-sentinel.example.net/x"
    inner = static_fixtures._zip_bytes([("../inner.txt", (url + "\n").encode())])
    outer = static_fixtures._zip_bytes([("inner.zip", inner)])

    normal = _analyze_bytes(tmp_path, outer, "outer.zip")["static_triage"]
    assert normal["verdict"] == "indicators_observed"
    assert url in normal["network_literals"]["urls"]

    monkeypatch.setattr(static_triage, "ARCHIVE_MAX_NESTED", 0)
    limited = _analyze_bytes(tmp_path, outer, "outer-limited.zip")["static_triage"]
    assert limited["status"] == "partial"
    assert limited["verdict"] == "inconclusive"
    assert limited["findings"] == []
    assert limited["network_literals"] == {"urls": [], "domains": [], "ips": []}
    assert limited["risk"]["status"] == "not_assessed"
    assert any("nested" in item.lower() for item in limited["archive"]["reasons"])
    assert {path.name for path in tmp_path.iterdir()} == {"outer.zip", "outer-limited.zip"}


def test_user_controlled_names_are_sanitized_without_html_execution(tmp_path):
    evil_name = "evil\n\x1b[31m<script>alert(1)</script>.zip"
    member = "../escape\n\x1b[31m<script>alert(1)</script>.txt"
    archive = static_fixtures._zip_bytes([(member, b"hello")])
    path = tmp_path / "payload.zip"
    path.write_bytes(archive)

    report = analyze_sample(str(path), evil_name)
    assert "\n" not in report["filename"] and "\x1b" not in report["filename"]
    assert "<script>" in report["filename"]
    assert "\n" not in report["aegis_summary"]["filename"]
    assert "\x1b" not in report["aegis_summary"]["filename"]
    assert "<" not in report["candidate_sigma"]
    assert "\x1b" not in report["candidate_sigma"]
    json.dumps(report, allow_nan=False)

    traversal = [
        item for item in report["static_triage"]["findings"]
        if item["rule"] == "archive_path_traversal"
    ]
    assert traversal
    for finding in traversal:
        assert "\n" not in finding["evidence"]
        assert "\x1b" not in finding["evidence"]
        assert len(finding["evidence"]) <= static_triage.EVIDENCE_MAX_CHARS
        raw_name = finding["provenance"]["raw_name"]
        assert "\n" not in raw_name and "\x1b" not in raw_name
        assert finding["member"] == "../escape??[31m<script>alert(1)</script>.txt"

    long_name = "a" * 400 + ".zip"
    long_report = analyze_sample(str(path), long_name)
    assert len(long_report["filename"]) == 255
    assert long_report["static_triage"]["file_type"] == "zip"


def test_extreme_binary_and_archive_headers_are_bounded(tmp_path):
    pe = bytearray(1024)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x40)
    pe[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 0x44, 0x14C, 999, 0, 0, 0, 0xE0, 0x2022)
    struct.pack_into("<H", pe, 0x44 + 16, 0x10B)
    struct.pack_into("<I", pe, 0x44 + 20 + 0x5C, 0xFFFFFFFF)
    struct.pack_into("<I", pe, 0x44 + 20 + 0x3C, 0xFFFFFFFF)
    pe_report = _analyze_bytes(tmp_path, bytes(pe), "hostile.exe")
    pe_triage = pe_report["static_triage"]
    assert pe_triage["status"] == "partial"
    assert pe_triage["verdict"] == "inconclusive"
    assert pe_triage["risk"]["status"] == "not_assessed"
    assert pe_triage["error"] is None
    assert len(pe_triage["structure"]["sections"]) <= static_triage.BINARY_MAX_SECTIONS
    json.dumps(pe_report, allow_nan=False)

    elf = bytearray(128)
    elf[0:4] = b"\x7fELF"
    elf[4], elf[5], elf[6] = 2, 1, 1
    struct.pack_into(
        "<HHIQQQIHHHHHH", elf, 16,
        2, 62, 1, 0, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF,
        0, 64, 56, 0xFFFF, 64, 0xFFFF, 0xFFFF,
    )
    elf_report = _analyze_bytes(tmp_path, bytes(elf), "hostile.elf")
    elf_triage = elf_report["static_triage"]
    assert elf_triage["status"] == "partial"
    assert elf_triage["verdict"] == "inconclusive"
    assert elf_triage["risk"]["status"] == "not_assessed"
    assert elf_triage["error"] is None
    assert len(elf_triage["structure"]["segments"]) <= static_triage.BINARY_MAX_SEGMENTS
    assert len(elf_triage["structure"]["sections"]) <= static_triage.BINARY_MAX_SECTIONS
    json.dumps(elf_report, allow_nan=False)

    many = static_fixtures._zip_bytes([(f"f{i}.txt", b"x" * 10) for i in range(250)])
    many_triage = _analyze_bytes(tmp_path, many, "many.zip")["static_triage"]
    assert many_triage["status"] == "partial"
    assert many_triage["verdict"] == "inconclusive"
    assert len(many_triage["archive"]["entries"]) <= static_triage.ARCHIVE_MAX_ENTRIES
    assert any("entry count" in item.lower() for item in many_triage["archive"]["reasons"])

    deep = b"deep.txtdeep"
    for _ in range(6):
        deep = static_fixtures._zip_bytes([("level.zip", deep)])
    deep_triage = _analyze_bytes(tmp_path, deep, "deep.zip")["static_triage"]
    assert deep_triage["status"] == "partial"
    assert deep_triage["verdict"] == "inconclusive"
    assert deep_triage["findings"] == []
    assert deep_triage["network_literals"] == {"urls": [], "domains": [], "ips": []}
    assert deep_triage["archive"]["nested_archives"] <= static_triage.ARCHIVE_MAX_NESTED
