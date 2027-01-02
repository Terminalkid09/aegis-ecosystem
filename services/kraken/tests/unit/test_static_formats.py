"""Kraken 5.0 static triage matrix: sources, PE/ELF and bounded archives.

All samples are deterministic synthetic fixtures from ``static_fixtures.py``;
no real malware, no external service and no sample execution are involved.
"""
from __future__ import annotations

import bz2
import hashlib
import io
import json
import lzma
import struct
import tarfile
import zipfile
import zlib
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
    assert formats["pdf"]["status"] == "supported"
    assert formats["ole"]["status"] == "supported"
    assert formats["macho"]["status"] == "supported"
    assert formats["ooxml (docx/xlsx/pptx)"]["status"] == "supported"
    assert formats["source_json/yaml/xml/css/sql/batch/config"]["status"] == "supported"
    assert formats["gzip/bzip2/xz"]["status"] == "supported"
    assert formats["7z"]["status"] == "partial"
    assert formats["rar"]["status"] == "partial"
    assert formats["binary"]["status"] == "partial"
    assert "source_c/source_cpp (incl. headers)" in formats
    assert "source_python/javascript/typescript/shell/powershell/html" in formats
    for skipped in ("compilation", "execution", "extraction", "disassembly", "7z_entry_decompression", "rar_entry_decompression"):
        assert skipped in summary["skipped"]
    limits = summary["limits"]
    assert limits["max_archive_entries"] == static_triage.ARCHIVE_MAX_ENTRIES
    assert limits["max_archive_member_bytes"] == static_triage.ARCHIVE_MAX_MEMBER_BYTES
    assert limits["max_archive_expanded_bytes"] == static_triage.ARCHIVE_MAX_EXPANDED_BYTES
    assert limits["max_archive_seconds"] == static_triage.ARCHIVE_MAX_SECONDS
    assert limits["max_archive_compression_ratio"] == static_triage.ARCHIVE_MAX_RATIO
    assert limits["max_pdf_bytes"] == static_triage.PDF_MAX_BYTES
    assert limits["max_ole_streams"] == static_triage.OLE_MAX_STREAMS
    assert limits["max_macho_commands"] == static_triage.MACHO_MAX_COMMANDS
    assert limits["max_structured_nodes"] == static_triage.STRUCTURED_MAX_NODES
    methodology = summary["risk_methodology"]
    assert methodology["id"] == "kraken-static-evidence-v2"
    assert methodology["version"] == "2.0"
    assert methodology["experimental"] is True
    assert methodology["labeled_corpus"] is False
    assert methodology["not_assessed_when_no_indicators"] is True
    assert "min(100" in methodology["formula"]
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


def test_content_first_detection_recognizes_structured_data_languages(tmp_path):
    cases = [
        (b'{"name": "demo", "enabled": true}\n', "source_json", "kraken-json-parser"),
        (b'<?xml version="1.0"?><root><item>value</item></root>\n', "source_xml", "kraken-xml-parser"),
        (b"<root><item>value</item></root>\n", "source_xml", "kraken-xml-parser"),
        (b"name: demo\nitems:\n  - one\n", "source_yaml", "kraken-yaml-parser"),
        (b"body { color: red; margin: 0; }\n", "source_css", "kraken-css-lexical"),
        (b"SELECT id FROM users WHERE active = 1;\n", "source_sql", "kraken-sql-lexical"),
        (b"@echo off\necho hello\n", "source_batch", "kraken-batch-lexical"),
        (b"[main]\nname=demo\n", "source_config", "kraken-config-parser"),
    ]
    for index, (content, expected, parser_name) in enumerate(cases):
        report = _analyze_bytes(tmp_path, content, f"payload-{index}.txt")
        assert report["file_type"] == expected, (index, report["file_type"])
        triage = report["static_triage"]
        assert triage["status"] == "complete"
        assert triage["verdict"] == "no_indicators_in_declared_checks"
        assert triage["parser"]["kind"] == "specific"
        assert triage["parser"]["name"] == parser_name
        assert triage["risk"]["status"] == "not_assessed"
        assert triage["limits"] == triage["coverage"]["limits"]
        assert report["limits"] == triage["limits"]
        assert report["indicators"] == triage["indicators"]
        assert triage["indicators"]["iocs_counts"]
        assert any(check["name"] == "format_parse" and check["status"] == "ran" for check in triage["coverage"]["checks"])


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
    assert triage["parser"]["kind"] == "specific"
    assert triage["parser"]["name"] == "kraken-json-parser"
    assert triage["status"] == "complete"
    assert triage["verdict"] == "no_indicators_in_declared_checks"
    assert triage["risk"]["status"] == "not_assessed"
    assert triage["risk"]["score"] is None
    assert triage["risk"]["raw_score"] is None
    assert triage["risk"]["formula"]
    asserts = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
    assert asserts["format_parse"] == "ran"
    assert asserts["structured_rule_scan"] == "ran"
    assert asserts["strings_ioc_extract"] == "ran"
    assert triage["coverage"]["formats"] == ["source_json"]


def test_structured_json_parses_findings_iocs_and_risk_formula(tmp_path):
    triage = _analyze(tmp_path, "suspicious_json")["static_triage"]
    assert triage["parser"]["kind"] == "specific"
    assert triage["status"] == "complete"
    assert triage["verdict"] == "indicators_observed"
    rules = {row["rule"] for row in triage["findings"]}
    assert {"structured_command_value", "structured_execution_key", "suspicious_literal"} <= rules
    assert "https://json.example.net/x" in triage["network_literals"]["urls"]
    assert "203.0.113.44" in triage["network_literals"]["ips"]
    assert triage["risk"]["status"] == "scored"
    risk = triage["risk"]
    assert risk["score"] == min(100, sum(item["weight"] for item in risk["contributors"]))
    assert risk["raw_score"] == 71
    assert risk["capped"] is False
    assert "min(100" in risk["formula"]
    assert "category_spread_cap" in risk["formula"]
    assert risk["methodology"]["formula"] == risk["formula"]
    assert "min(100, 71)" in risk["reason"]
    assert risk["band"] in {"low", "moderate", "high", "critical"}
    assert risk["explanation"] and any("Multi-signal bonus" in item for item in risk["explanation"])
    assert any(item["rule"] == "category_spread_bonus" and item["weight"] == 5 for item in risk["contributors"])
    assert all(finding.get("explanation") for finding in triage["findings"])
    assert risk["methodology"]["experimental"] is True
    assert all({"rule", "count", "weight"} <= set(item) for item in risk["contributors"])
    assert "top findings:" in triage["verdict_reason"]
    assert any(finding["description"] in triage["verdict_reason"] for finding in triage["findings"])
    assert triage["summary"]["statement"].startswith(triage["verdict_reason"])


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
    assert risk["methodology"]["id"] == "kraken-static-evidence-v2"
    assert risk["band"] in {"low", "moderate", "high", "critical"}
    assert risk["explanation"]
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


def test_single_stream_containers_complete_but_extract_bounded_indicators(tmp_path):
    gz = _analyze(tmp_path, "gzip_single_stream")["static_triage"]
    assert gz["status"] == "complete"
    assert gz["verdict"] == "indicators_observed"
    assert "https://single.example.net/x" in gz["network_literals"]["urls"]
    assert gz["archive"]["container"]["payload_type"] == "text"
    assert gz["archive"]["container"]["status"] == "complete"
    assert gz["archive"]["extracted_to_disk"] is False

    for fixture_name in ("bzip2_single_stream", "xz_single_stream"):
        triage = _analyze(tmp_path, fixture_name)["static_triage"]
        assert triage["status"] == "complete"
        assert triage["verdict"] == "no_indicators_in_declared_checks"
        assert triage["risk"]["status"] == "not_assessed"
        assert triage["archive"]["container"]["format"] in ("bzip2", "xz")
        assert triage["archive"]["container"]["status"] == "complete"
        assert "strings/IOC" in triage["archive"]["container"]["note"]


def test_pdf_and_partial_formats_explain_limits_and_next_step(tmp_path):
    benign_pdf = _analyze(tmp_path, "benign_pdf")["static_triage"]
    assert benign_pdf["status"] == "complete"
    assert benign_pdf["verdict"] == "no_indicators_in_declared_checks"
    assert benign_pdf["parser"]["kind"] == "specific"
    assert benign_pdf["parser"]["name"] == "kraken-pdf-parser"
    assert benign_pdf["risk"]["status"] == "not_assessed"
    assert benign_pdf["structure"]["parsed"] is True
    assert benign_pdf["structure"]["pages"] == 1
    assert benign_pdf["structure"]["encrypted"] is False
    assert "not a benign verdict" in benign_pdf["verdict_reason"]
    assert benign_pdf["next_step"]

    suspicious_pdf = _analyze(tmp_path, "suspicious_pdf")["static_triage"]
    assert suspicious_pdf["status"] == "complete"
    assert suspicious_pdf["verdict"] == "indicators_observed"
    assert {"pdf_javascript", "pdf_openaction"} <= {row["rule"] for row in suspicious_pdf["findings"]}
    assert suspicious_pdf["risk"]["status"] == "scored"
    assert suspicious_pdf["structure"]["parsed"] is True
    assert suspicious_pdf["structure"]["open_action"] is True
    assert suspicious_pdf["structure"]["javascript"] is True
    assert "top findings:" in suspicious_pdf["verdict_reason"]

    partial_expectations = {
        "seven_zip_magic": ("7z", "specific"),
        "rar_magic": ("rar", "specific"),
        "ole_magic": ("ole", "specific"),
        "binary_blob": ("binary", "generic"),
    }
    for fixture_name, (expected_type, expected_kind) in partial_expectations.items():
        triage = _analyze(tmp_path, fixture_name)["static_triage"]
        assert triage["file_type"] == expected_type
        assert triage["status"] == "partial"
        assert triage["parser"]["kind"] == expected_kind
        assert triage["next_step"]
        checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
        assert checks["execution"] == "skipped"
        assert triage["verdict"] in ("indicators_observed", "inconclusive")
        if fixture_name == "ole_magic":
            assert "https://ole.example.net/x" in triage["network_literals"]["urls"]
            assert triage["verdict"] == "indicators_observed"
        else:
            assert triage["verdict"] == "inconclusive"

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
        assert report["executed_in_web_process"] is False, name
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
        assert risk["methodology"]["id"] == "kraken-static-evidence-v2", name
        assert risk["methodology"]["version"] == "2.0", name
        assert triage["risk_band"] == risk.get("band"), name
        assert risk["explanation"], name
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


def test_bzip2_xz_malformed_and_bombs_are_bounded_without_clean_claim(tmp_path):
    for filename, data, expected_type in (
        ("malformed.bz2", b"BZh9" + b"\x00" * 32, "bzip2"),
        ("malformed.xz", b"\xfd7zXZ\x00" + b"\x00" * 32, "xz"),
    ):
        report = _analyze_bytes(tmp_path, data, filename)
        triage = report["static_triage"]
        assert triage["file_type"] == expected_type, filename
        assert triage["status"] == "partial", filename
        assert triage["verdict"] == "inconclusive", filename
        assert triage["verdict"] not in ("clean", "safe", "benign", "unknown"), filename
        assert triage["archive"]["malformed"] is True, filename
        assert triage["archive"]["extracted_to_disk"] is False, filename
        assert triage["archive"]["reasons"], filename
        assert triage["risk"]["status"] == "not_assessed", filename
        assert triage["risk"]["score"] is None, filename
        assert triage["verdict_reason"] and triage["next_step"], filename
        checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
        assert checks.get("execution") == "skipped", filename
        assert report["executed_in_web_process"] is False, filename

    for filename, data, expected_type in (
        ("bomb.bz2", bz2.compress(b"A" * 2_000_000), "bzip2"),
        ("bomb.xz", lzma.compress(b"A" * 2_000_000), "xz"),
    ):
        report = _analyze_bytes(tmp_path, data, filename)
        triage = report["static_triage"]
        assert triage["file_type"] == expected_type, filename
        assert triage["status"] == "partial", filename
        assert triage["verdict"] == "indicators_observed", filename
        assert triage["archive"]["bomb_suspected"] is True, filename
        assert "archive_compression_ratio" in {row["rule"] for row in triage["findings"]}, filename
        assert triage["archive"]["extracted_to_disk"] is False, filename
        assert triage["verdict"] not in ("clean", "safe", "benign", "unknown"), filename
        assert any(
            "limit" in reason.lower() or "ratio" in reason.lower()
            for reason in triage["archive"]["reasons"]
        ), filename
        assert report["executed_in_web_process"] is False, filename


def test_tar_entry_limit_malformed_and_member_limit_are_explicit(tmp_path, monkeypatch):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for index in range(static_triage.ARCHIVE_MAX_ENTRIES + 5):
            info = tarfile.TarInfo(name=f"f{index:03d}.txt")
            info.size = 1
            info.mtime = 0
            archive.addfile(info, io.BytesIO(b"x"))
    report = _analyze_bytes(tmp_path, buffer.getvalue(), "many.tar")
    triage = report["static_triage"]
    assert triage["file_type"] == "tar"
    assert triage["status"] == "partial"
    assert triage["verdict"] == "inconclusive"
    assert triage["verdict"] not in ("clean", "safe", "benign", "unknown")
    assert len(triage["archive"]["entries"]) <= static_triage.ARCHIVE_MAX_ENTRIES
    assert triage["archive"]["entries_seen"] <= static_triage.ARCHIVE_MAX_ENTRIES
    assert any("entry count" in reason.lower() for reason in triage["archive"]["reasons"])
    assert triage["risk"]["status"] == "not_assessed"
    assert report["executed_in_web_process"] is False

    malformed = _analyze(tmp_path, "malformed_tar")["static_triage"]
    assert malformed["status"] == "partial"
    assert malformed["verdict"] == "inconclusive"
    assert malformed["archive"]["malformed"] is True or malformed["archive"]["reasons"]
    assert malformed["verdict"] not in ("clean", "safe", "benign", "unknown")

    monkeypatch.setattr(static_triage, "ARCHIVE_MAX_MEMBER_BYTES", 8)
    member = _analyze(tmp_path, "benign_tar")["static_triage"]
    assert member["status"] == "partial"
    assert member["verdict"] == "inconclusive"
    assert member["risk"]["status"] == "not_assessed"
    assert any("member" in reason.lower() for reason in member["archive"]["reasons"])
    assert member["archive"]["extracted_to_disk"] is False
    assert member["verdict"] not in ("clean", "safe", "benign", "unknown")


def test_corrupt_and_nested_7z_rar_pdf_ole_have_explicit_limits(tmp_path):
    corrupt_cases = (
        ("corrupt.7z", b"7z\xbc\xaf'\x1c" + b"\x00" * 8, "7z"),
        ("corrupt.rar", b"Rar!\x1a\x07\x00" + b"\x00" * 8, "rar"),
        ("truncated.pdf", b"%PDF-1.7\n", "pdf"),
        ("truncated.ole", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    )
    for filename, data, expected_type in corrupt_cases:
        report = _analyze_bytes(tmp_path, data, filename)
        triage = report["static_triage"]
        assert triage["file_type"] == expected_type, filename
        assert triage["status"] == "partial", filename
        assert triage["verdict"] == "inconclusive", filename
        assert triage["verdict"] not in ("clean", "safe", "benign", "unknown"), filename
        assert triage["parser"]["kind"] == "specific", filename
        assert triage["verdict_reason"] and triage["next_step"], filename
        assert triage["risk"]["status"] == "not_assessed", filename
        assert triage["risk"]["score"] is None, filename
        assert triage["coverage"]["checks"], filename
        checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
        assert checks.get("execution") == "skipped", filename
        assert report["executed_in_web_process"] is False, filename

    nested_bytes = static_fixtures._zip_bytes([
        ("inner.7z", b"7z\xbc\xaf'\x1c" + b"\x00" * 8),
        ("inner.rar", b"Rar!\x1a\x07\x00" + b"\x00" * 8),
        ("inner.pdf", b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"),
        ("inner.ole", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64),
    ])
    nested_report = _analyze_bytes(tmp_path, nested_bytes, "nested_formats.zip")
    nested = nested_report["static_triage"]
    assert nested["file_type"] == "zip"
    assert nested["status"] in ("complete", "partial")
    assert nested["verdict"] in (
        "indicators_observed", "no_indicators_in_declared_checks", "inconclusive",
    )
    assert nested["verdict"] not in ("clean", "safe", "benign", "unknown")
    assert nested["archive"]["extracted_to_disk"] is False
    assert nested["archive"]["entries_seen"] == 4
    entry_names = {entry["name"] for entry in nested["archive"]["entries"]}
    assert {"inner.7z", "inner.rar", "inner.pdf", "inner.ole"} <= entry_names
    assert nested["verdict_reason"] and nested["next_step"]
    checks = {row["name"]: row["status"] for row in nested["coverage"]["checks"]}
    assert checks.get("execution") == "skipped"
    assert nested_report["executed_in_web_process"] is False


@pytest.mark.parametrize(
    ("fixture_name", "expected_type", "required_rules"),
    [
        ("suspicious_css", "source_css", {"css_javascript_url", "css_behavior_binding"}),
        ("suspicious_sql", "source_sql", {"sql_xp_cmdshell"}),
        ("suspicious_batch", "source_batch", {"batch_powershell_encoded", "batch_download_execute", "batch_lolbin", "suspicious_literal"}),
        ("suspicious_config", "source_config", {"config_command_value", "config_execution_key", "suspicious_literal"}),
        ("suspicious_yaml", "source_yaml", {"structured_command_value", "structured_execution_key", "suspicious_literal"}),
        ("suspicious_xml", "source_xml", {"structured_command_value", "suspicious_literal"}),
    ],
)
def test_structured_sources_have_specific_parsers_rules_and_descriptions(
    tmp_path, fixture_name, expected_type, required_rules
):
    report = _analyze(tmp_path, fixture_name)
    triage = report["static_triage"]
    assert report["file_type"] == expected_type
    assert triage["parser"]["kind"] == "specific"
    assert triage["status"] == "complete"
    assert triage["verdict"] == "indicators_observed"
    assert required_rules <= {row["rule"] for row in triage["findings"]}
    assert triage["risk"]["status"] == "scored"
    assert "top findings:" in triage["verdict_reason"]
    assert all(row["description"] and row["provenance"]["kind"] == "observed" for row in triage["findings"])
    checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
    assert checks["format_parse"] == "ran"
    assert checks["structured_rule_scan"] == "ran"
    assert checks["execution"] == "skipped"


@pytest.mark.parametrize(
    ("filename", "content"),
    [
        ("bad.json", b'{"a": }'),
        ("bad.yaml", b"name: [one, two\n"),
        ("bad.xml", b"<root><item></root>"),
        ("bad.ini", b"name=value\n"),
        ("bad.css", b"body { color: red;\n"),
        ("bad.sql", b"SELECT 'unterminated FROM t;\n"),
    ],
)
def test_malformed_structured_sources_are_partial_inconclusive(tmp_path, filename, content):
    triage = _analyze_bytes(tmp_path, content, filename)["static_triage"]
    assert triage["file_type"].startswith("source_")
    assert triage["status"] == "partial"
    assert triage["verdict"] == "inconclusive"
    assert triage["risk"]["status"] == "not_assessed"
    assert triage["parser"]["kind"] == "specific"
    assert triage["verdict_reason"].startswith("analysis partial")
    checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
    assert checks["format_parse"] == "limit"


def test_xml_doctype_entity_is_blocked_and_reported(tmp_path):
    content = (
        b'<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b"<root>&xxe;</root>"
    )
    triage = _analyze_bytes(tmp_path, content, "evil.xml")["static_triage"]
    assert triage["file_type"] == "source_xml"
    assert triage["status"] == "partial"
    assert triage["verdict"] == "indicators_observed"
    assert "xml_doctype_or_entity" in {row["rule"] for row in triage["findings"]}
    assert triage["risk"]["status"] == "scored"
    assert triage["risk"]["score"] >= static_triage.RISK_SEVERITY_WEIGHTS["high"]
    assert "DOCTYPE" in (triage["summary"]["statement"] + triage["verdict_reason"])


def test_macho_parser_headers_commands_segments_and_suspicious_paths(tmp_path):
    report = _analyze(tmp_path, "benign_macho")
    triage = report["static_triage"]
    assert report["file_type"] == "macho"
    assert triage["parser"]["kind"] == "specific"
    assert triage["parser"]["name"] == "kraken-macho-parser"
    assert triage["status"] == "complete"
    assert triage["verdict"] == "no_indicators_in_declared_checks"
    assert triage["findings"] == []
    assert triage["risk"]["status"] == "not_assessed"
    structure = triage["structure"]
    assert structure["metadata"]["class"] == "Mach-O 64"
    assert structure["metadata"]["cpu_name"] == "x86_64"
    assert structure["metadata"]["file_type_name"] == "execute"
    assert structure["libraries"] == ["/usr/lib/libSystem.B.dylib"]
    assert structure["interpreter"] == "/usr/lib/dyld"
    assert structure["segments"][0]["name"] == "__TEXT"
    assert structure["code_signature"] is False
    assert structure["malformed"] == []
    checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
    assert checks["macho_header_parse"] == "ran"
    assert checks["macho_load_command_scan"] == "ran"
    assert checks["macho_segment_scan"] == "ran"
    assert checks["disassembly"] == "skipped"
    assert checks["execution"] == "skipped"

    suspicious = _analyze(tmp_path, "suspicious_macho")["static_triage"]
    assert suspicious["status"] == "complete"
    assert suspicious["verdict"] == "indicators_observed"
    rules = {row["rule"] for row in suspicious["findings"]}
    assert {"macho_wx_segment", "macho_suspicious_dylib_path", "macho_suspicious_rpath"} <= rules
    assert suspicious["structure"]["code_signature"] is True
    assert "http://macho.example.net/payload" in suspicious["network_literals"]["urls"]
    assert suspicious["risk"]["status"] == "scored"
    assert "top findings:" in suspicious["verdict_reason"]

    truncated = _analyze_bytes(tmp_path, b"\xcf\xfa\xed\xfe", "truncated.macho")["static_triage"]
    assert truncated["file_type"] == "macho"
    assert truncated["status"] == "partial"
    assert truncated["verdict"] == "inconclusive"
    assert truncated["risk"]["status"] == "not_assessed"
    assert truncated["structure"]["malformed"]


def test_ooxml_macro_project_is_detected_inside_zip(tmp_path):
    triage = _analyze(tmp_path, "ooxml_macro_docm")["static_triage"]
    assert triage["file_type"] == "zip"
    assert triage["status"] == "complete"
    assert triage["verdict"] == "indicators_observed"
    assert triage["archive"]["container"]["ooxml"]["document_type"] == "docx"
    assert triage["archive"]["container"]["ooxml"]["has_macros"] is True
    finding = next(row for row in triage["findings"] if row["rule"] == "ooxml_macro_present")
    assert finding["severity"] == "high"
    assert "vbaProject.bin" in finding["evidence"]
    assert triage["risk"]["status"] == "scored"
    assert triage["risk"]["score"] >= static_triage.RISK_SEVERITY_WEIGHTS["high"]
    assert triage["archive"]["extracted_to_disk"] is False


def test_7z_header_verify_and_rar_metadata_are_explicit(tmp_path):
    valid = _analyze(tmp_path, "seven_zip_header_valid")["static_triage"]
    assert valid["file_type"] == "7z"
    assert valid["status"] == "partial"
    assert valid["verdict"] == "inconclusive"
    assert valid["parser"]["kind"] == "specific"
    assert valid["parser"]["name"] == "kraken-7z-header-parser"
    assert valid["structure"]["header_valid"] is True
    assert valid["structure"]["start_header_crc_valid"] is True
    assert valid["structure"]["malformed"] == []
    assert any("entry table" in item.lower() for item in valid["verdict_reason"].split(";"))
    checks = {row["name"]: row["status"] for row in valid["coverage"]["checks"]}
    assert checks["7z_header_verify"] == "ran"
    assert checks["7z_entry_decompression"] == "skipped"
    assert checks["extraction"] == "skipped"

    corrupt = _analyze(tmp_path, "seven_zip_magic")["static_triage"]
    assert corrupt["structure"]["header_valid"] is False
    assert corrupt["structure"]["malformed"]

    rar = _analyze(tmp_path, "rar_magic")["static_triage"]
    assert rar["file_type"] == "rar"
    assert rar["status"] == "partial"
    assert rar["verdict"] == "inconclusive"
    assert rar["parser"]["kind"] == "specific"
    assert rar["parser"]["name"] == "kraken-rar-header-parser"
    assert rar["archive"]["format"] == "rar"
    assert rar["archive"]["extracted_to_disk"] is False
    assert any("member contents are not decompressed" in item for item in rar["archive"]["reasons"])
    rar_checks = {row["name"]: row["status"] for row in rar["coverage"]["checks"]}
    assert rar_checks["rar_entry_decompression"] == "skipped"
    assert rar_checks["execution"] == "skipped"


def test_risk_block_caps_raw_score_and_keeps_all_rule_terms():
    findings = [
        {"rule": f"rule_{index:02d}", "category": "test", "severity": "critical"}
        for index in range(25)
    ]
    risk = static_triage._risk_block(
        findings=findings, status="complete", verdict="indicators_observed",
        checks=[], reasons=[], ioc_count=3, network_count=3,
    )
    assert risk["status"] == "scored"
    assert risk["score"] == 100
    assert risk["raw_score"] == 25 * 40 + 6
    assert risk["capped"] is True
    assert len(risk["contributors"]) == 21
    assert risk["band"] == "critical"
    assert "min(100, 1006)" in risk["reason"]
    assert risk["methodology"]["formula"] == risk["formula"]

    not_assessed = static_triage._risk_block(
        findings=[], status="complete", verdict="no_indicators_in_declared_checks",
        checks=[], reasons=[], ioc_count=0, network_count=0,
    )
    assert not_assessed["status"] == "not_assessed"
    assert not_assessed["score"] is None
    assert not_assessed["raw_score"] is None
    assert not_assessed["band"] is None
    assert not_assessed["contributors"] == []
    assert not_assessed["explanation"]


def _zip_with_files(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.external_attr = 0o100644 << 16
            info.create_system = 3
            archive.writestr(info, data)
    return buffer.getvalue()


def test_folder_tree_aggregates_directories_and_member_code_triage():
    nested = _zip_with_files({
        "docs/readme.txt": b"hello calculator\n",
        "scripts/run.py": b"import os\nos.system('id')\neval('1+1')\n",
        "scripts/sub/helper.js": b"function add(a, b) { return a + b; }\n",
        "benign/notes.md": b"no indicators here\n",
    })
    triage = static_triage.triage_sample(nested, "folder.zip")
    assert triage["status"] == "complete"
    assert triage["verdict"] == "indicators_observed"
    archive = triage["archive"]
    tree = archive["folder_tree"]
    assert tree["schema"] == "kraken.archive_tree.v1"
    assert tree["root"]["files"] == 4
    assert tree["root"]["members_deep_scanned"] >= 2
    assert tree["members_deep_scanned"] >= 2
    folder_paths = {folder["path"]: folder for folder in tree["folders"]}
    assert {"docs", "scripts", "scripts/sub", "benign"} <= set(folder_paths)
    assert folder_paths["scripts"]["files"] == 2
    assert folder_paths["scripts/sub"]["files"] == 1
    assert folder_paths["scripts"]["members_with_indicators"] == 1
    assert folder_paths["scripts"]["verdict"] == "indicators_observed"
    assert folder_paths["scripts"]["max_member_score"] > 0
    assert "command_exec" in folder_paths["scripts"]["rules"]
    files = {item["path"]: item for item in tree["files"]}
    assert files["scripts/run.py"]["deep_scan"] == "format_triage"
    assert files["scripts/run.py"]["verdict"] == "indicators_observed"
    assert files["scripts/run.py"]["member_type"] == "source_python"
    assert files["docs/readme.txt"]["deep_scan"] == "bounded_strings_ioc"
    member_findings = [f for f in triage["findings"] if f.get("member") == "scripts/run.py"]
    assert any(f["rule"] == "command_exec" for f in member_findings)
    assert all(f["provenance"]["member"] == "scripts/run.py" for f in member_findings)
    assert any(f.get("explanation") for f in member_findings)
    assert any(
        check["name"] == "member_format_triage" and check["status"] == "ran"
        for check in triage["coverage"]["checks"]
    )
    assert triage["risk"]["status"] == "scored"
    assert archive["max_member_score"] == folder_paths["scripts"]["max_member_score"]


def test_tar_folder_tree_and_gzip_single_stream_member_triage():
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w") as archive:
        payload = b"import subprocess\nsubprocess.Popen(['sh','-c','whoami'])\n"
        info = tarfile.TarInfo("pkg/bin/worker.py")
        info.size = len(payload)
        info.mtime = 0
        archive.addfile(info, io.BytesIO(payload))
        note = tarfile.TarInfo("pkg/README.txt")
        note_data = b"package notes\n"
        note.size = len(note_data)
        note.mtime = 0
        archive.addfile(note, io.BytesIO(note_data))
    triage = static_triage.triage_sample(tar_buffer.getvalue(), "bundle.tar")
    tree = triage["archive"]["folder_tree"]
    paths = {item["path"] for item in tree["folders"]}
    assert {"pkg", "pkg/bin"} <= paths
    files = {item["path"]: item for item in tree["files"]}
    assert files["pkg/bin/worker.py"]["deep_scan"] == "format_triage"
    assert files["pkg/bin/worker.py"]["verdict"] == "indicators_observed"
    assert any(
        f["rule"] == "command_exec" and f.get("member") == "pkg/bin/worker.py"
        for f in triage["findings"]
    )
    gz = static_fixtures.benign_tar_gz()
    gz_triage = static_triage.triage_sample(gz, "archive.tar.gz")
    gz_tree = gz_triage["archive"]["folder_tree"]
    assert gz_tree["root"]["files"] >= 1
    assert gz_triage["archive"]["extracted_to_disk"] is False


def test_eicar_test_string_is_detected_with_explanation_and_band():
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    triage = static_triage.triage_sample(eicar, "eicar.com")
    assert triage["file_type"] in {"text", "binary"}
    assert triage["verdict"] == "indicators_observed"
    finding = next(f for f in triage["findings"] if f["rule"] == "eicar_test_string")
    assert finding["category"] == "test_artifact"
    assert finding["explanation"]
    assert triage["risk"]["status"] == "scored"
    assert triage["risk"]["score"] == 10
    assert triage["risk"]["band"] == "low"
    assert "not malware" in triage["verdict_reason"]
    assert any(
        check["name"] == "eicar_test_string_scan" and check["status"] == "ran"
        for check in triage["coverage"]["checks"]
    )


def test_additional_code_rules_cover_collection_persistence_and_evasion():
    python_sample = (
        b"import pynput\nfrom PIL import ImageGrab\nimport winreg\n"
        b"pynput.keyboard.Listener(on_press=print)\n"
        b"winreg.SetValueEx(key, 'x', 0, 1, 'y')\n"
        b"import impacket\n"
    )
    triage = static_triage.triage_sample(python_sample, "collector.py")
    rules = {f["rule"] for f in triage["findings"]}
    assert {"input_capture", "screenshot_capture", "registry_persistence", "credential_access"} <= rules
    assert all(f["explanation"] for f in triage["findings"])

    powershell_sample = static_triage.triage_sample(
        b"Set-MpPreference -DisableRealtimeMonitoring $true\n"
        b"Set-ExecutionPolicy Bypass -Scope Process\n"
        b"$c = Get-Credential\n",
        "drop.ps1",
    )
    powershell_rules = {f["rule"] for f in powershell_sample["findings"]}
    assert {"defense_evasion", "credential_access"} <= powershell_rules

    shell_sample = static_triage.triage_sample(
        b"#!/bin/sh\nrm -rf /tmp/x\nhistory -c\nsudo id\n", "clean.sh"
    )
    shell_rules = {f["rule"] for f in shell_sample["findings"]}
    assert {"destructive_command", "defense_evasion", "privilege_change"} <= shell_rules

    js_sample = static_triage.triage_sample(
        b"document.body.innerHTML = x;\nvar c = document.cookie;\nnew ActiveXObject('WScript.Shell');\n",
        "page.js",
    )
    js_rules = {f["rule"] for f in js_sample["findings"]}
    assert {"html_injection", "cookie_or_storage_access", "activex_or_wscript"} <= js_rules

    c_sample = static_triage.triage_sample(
        b"#include <windows.h>\nint main(){ AdjustTokenPrivileges(0,0,0,0,0,0); "
        b"CryptUnprotectData(0,0,0,0,0,0); GetAsyncKeyState(1); }\n",
        "main.c",
    )
    c_rules = {f["rule"] for f in c_sample["findings"]}
    assert {"privilege_api", "credential_access"} <= c_rules


def _seven_zip_with_uncompressed_header(names: list[str]) -> bytes:
    text = ("\x00".join(names) + "\x00").encode("utf-16-le")
    header = bytes([0x01, 0x05, len(names), 0x11, 1 + len(text), 0x00]) + text + bytes([0x00, 0x00])
    start_tail = struct.pack("<QQI", 0, len(header), zlib.crc32(header) & 0xFFFFFFFF)
    start_crc = zlib.crc32(start_tail) & 0xFFFFFFFF
    prefix = b"7z\xbc\xaf'\x1c" + bytes([0, 4]) + struct.pack("<I", start_crc) + start_tail
    return prefix + header


def test_7z_uncompressed_header_lists_entries_and_flags_traversal():
    raw = _seven_zip_with_uncompressed_header(["dir/ok.txt", "../evil.txt"])
    triage = static_triage.triage_sample(raw, "entries.7z")
    assert triage["file_type"] == "7z"
    assert triage["status"] == "partial"
    assert triage["structure"]["header_valid"] is True
    assert triage["structure"]["header_parsed"] is True
    assert triage["archive"]["header_parsed"] is True
    names = {entry["name"]: entry for entry in triage["archive"]["entries"]}
    assert set(names) == {"dir/ok.txt", "../evil.txt"}
    assert names["../evil.txt"]["traversal"] is True
    assert any(
        f["rule"] == "archive_path_traversal" and f.get("member") == "../evil.txt"
        for f in triage["findings"]
    )
    assert triage["verdict"] == "indicators_observed"
    checks = {row["name"]: row["status"] for row in triage["coverage"]["checks"]}
    assert checks["7z_entry_table_parse"] == "ran"
    assert checks["7z_entry_decompression"] == "skipped"
    assert triage["archive"]["extracted_to_disk"] is False


def test_pe_low_specificity_imports_need_corroboration(tmp_path):
    utility = static_fixtures.build_pe32(imports={
        "ADVAPI32.dll": ["AdjustTokenPrivileges", "OpenProcessToken"],
        "KERNEL32.dll": ["GetTickCount", "QueryPerformanceCounter"],
    })
    triage = _analyze_bytes(tmp_path, utility, "utility.exe")["static_triage"]
    assert triage["verdict"] == "no_indicators_in_declared_checks"
    assert triage["findings"] == []

    repeated = static_fixtures.build_pe32(imports={
        "ADVAPI32.dll": ["AdjustTokenPrivileges", "OpenToken"],
    })
    repeated_triage = _analyze_bytes(tmp_path, repeated, "repeated.exe")["static_triage"]
    assert any(f["rule"] == "privilege_api" for f in repeated_triage["findings"])

    corroborated = static_fixtures.build_pe32(imports={
        "KERNEL32.dll": ["IsDebuggerPresent", "CreateProcessA"],
    })
    corroborated_triage = _analyze_bytes(tmp_path, corroborated, "corroborated.exe")["static_triage"]
    rules = {f["rule"] for f in corroborated_triage["findings"]}
    assert {"command_exec", "debugger_or_vm_check"} <= rules


def test_binary_scan_ignores_version_quad_pdb_and_manifest_domains(tmp_path):
    raw = static_fixtures.build_pe32(
        strings=b"whoami.pdb\x005.1.0.0\x00Microsoft.Windows.Filesystem.WhoAmI\x00"
    )
    triage = _analyze_bytes(tmp_path, raw, "utility.exe")["static_triage"]
    assert triage["network_literals"] == {"urls": [], "domains": [], "ips": []}
    assert triage["verdict"] == "no_indicators_in_declared_checks"
    assert triage["risk"]["status"] == "not_assessed"

    with_indicators = static_fixtures.build_pe32(
        strings=b"http://c2.example.net/x\x00203.0.113.9\x00"
    )
    indicator_triage = _analyze_bytes(tmp_path, with_indicators, "network.exe")["static_triage"]
    assert "c2.example.net" in indicator_triage["network_literals"]["domains"]
    assert "203.0.113.9" in indicator_triage["network_literals"]["ips"]
    assert indicator_triage["verdict"] == "indicators_observed"
