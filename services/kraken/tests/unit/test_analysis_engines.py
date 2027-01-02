import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.models.models import AnalysisJob
from app.services import file_analysis
from app.services.file_analysis import normalize_engines, run_analysis_job


class FakeAegisHandler(BaseHTTPRequestHandler):
    upload_payload = {}
    report_payload = {}
    post_status = 200
    seen = []

    def _send(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length)
        type(self).seen.append((
            "POST", self.path, self.headers.get("X-Api-Key"),
            b'name="accept_disclaimer"' in body and b"true" in body,
        ))
        if type(self).post_status >= 400:
            self._send({"detail": "engine unavailable"}, type(self).post_status)
            return
        self._send(type(self).upload_payload)

    def do_GET(self):
        type(self).seen.append(("GET", self.path, self.headers.get("X-Api-Key"), True))
        self._send(type(self).report_payload)

    def log_message(self, *args):
        pass


class FakeLease:
    def __init__(self):
        self.keys = set()

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.keys:
            return None
        self.keys.add(key)
        return True

    async def delete(self, key):
        self.keys.discard(key)
        return 1


def _payload(sha, **overrides):
    report = {
        "sha256": sha,
        "cached": False,
        "score": 72,
        "verdict": "malicious",
        "kind": "file",
        "detected_format": "PE",
        "report_id": 7,
        "files": [{
            "path": "x.exe",
            "format": "PE",
            "kind": "binary",
            "score": 72,
            "note": "suspicious imports",
            "findings": [{
                "type": "suspicious_import",
                "severity": "high",
                "detail": "Creates a remote thread",
                "mitre": "T1055",
            }],
        }],
        "engines": {
            "pe_parser": {"enabled": True},
            "strings_scan": {"enabled": True},
            "yara": {
                "enabled": True,
                "rules_total": 5,
                "rules_compiled": 5,
                "matches": [{"rule": "TestRule", "path": "x.exe"}],
            },
            "iocs_found": {
                "ipv4": ["203.0.113.9"],
                "domain": ["aegis.example"],
            },
            "disasm": {"enabled": True, "engine": "capstone"},
        },
    }
    report.update(overrides)
    return report


def _start_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeAegisHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def test_normalize_engines_requires_kraken_and_rejects_unknown():
    assert normalize_engines("kraken,aegis,kraken") == ["kraken", "aegis"]
    assert normalize_engines("kraken") == ["kraken"]
    with pytest.raises(ValueError):
        normalize_engines("")
    with pytest.raises(ValueError):
        normalize_engines("aegis")
    with pytest.raises(ValueError):
        normalize_engines("kraken,unknown")


def test_normalize_engines_default_includes_detonation_only_when_configured(monkeypatch):
    monkeypatch.setattr(settings, "DETONATION_ENABLED", False)
    assert normalize_engines(None) == ["kraken"]
    monkeypatch.setattr(settings, "DETONATION_ENABLED", True)
    monkeypatch.setattr(settings, "DETONATION_PROVIDER", "http")
    monkeypatch.setattr(settings, "DETONATION_URL", "")
    # Enabled alone is not enough: a disabled/unconfigured provider must not be
    # silently added to every uploaded job.
    assert normalize_engines(None) == ["kraken"]
    monkeypatch.setattr(settings, "DETONATION_URL", "http://127.0.0.1:9/detonate")
    assert normalize_engines(None) == ["kraken", "detonation"]


@pytest.mark.asyncio
async def test_analysis_capabilities_and_engine_validation(client, admin_auth_headers, monkeypatch):
    monkeypatch.setattr(settings, "AEGIS_TOTAL_URL", "")
    monkeypatch.setattr(settings, "AEGIS_TOTAL_KEY", "")
    monkeypatch.setattr(settings, "DETONATION_ENABLED", False)
    caps = await client.get("/api/v1/ops/analysis-capabilities", headers=admin_auth_headers)
    assert caps.status_code == 200, caps.text
    engines = {row["id"]: row for row in caps.json()["engines"]}
    assert engines["kraken"]["required"] is True and engines["kraken"]["available"] is True
    coverage = engines["kraken"]["coverage"]
    assert "source_cpp" in coverage["complete"] and "text" in coverage["complete"]
    assert ".cpp" in coverage["source_extensions"] and ".c" in coverage["source_extensions"]
    assert set(coverage["partial_strings_only"]) == {"7z", "binary", "rar"}
    assert coverage["unsupported"] == ["empty"]
    assert {
        "pe", "elf", "macho", "pdf", "ole", "zip", "tar", "gzip", "bzip2", "xz",
        "source_json", "source_yaml", "source_xml", "source_css", "source_sql",
        "source_batch", "source_config",
    } <= set(coverage["complete"])
    assert coverage["formats"]
    assert coverage["risk_methodology"]["experimental"] is True
    assert "min(100" in coverage["risk_methodology"]["formula"]
    assert "preprocessor_expansion" in coverage["skipped"]
    assert "7z_entry_decompression" in coverage["skipped"]
    assert "not an antivirus verdict" in coverage["verdict_note"]
    assert "C/C++" in engines["kraken"]["description"]
    assert "PDF" in engines["kraken"]["description"] and "Mach-O" in engines["kraken"]["description"]
    assert engines["aegis"]["available"] is False and engines["aegis"]["reason"]
    assert engines["detonation"]["available"] is False and engines["detonation"]["reason"]
    assert "Managed VM profiles are not available" in engines["detonation"]["reason"]
    assert "No fallback to an in-process simulation or static mode" in engines["detonation"]["reason"]
    assert engines["detonation"]["managed_vm_profile"] == "dynamic_analysis"
    assert engines["detonation"]["managed_vm_status"] == "not available"
    assert engines["detonation"]["managed_vm_reason"]
    managed = caps.json()["managed_vm_profiles"]
    assert managed["runtime_implemented"] is False
    assert managed["profiles"]["high_interaction"]["status"] == "not available"
    assert managed["profiles"]["dynamic_analysis"]["status"] == "not available"
    assert "no in-process sandbox fallback is provided" in managed["fallback"]
    assert caps.json()["default"] == ["kraken"]

    bad_base = await client.post(
        "/api/v1/ops/analysis-jobs",
        files={"file": ("a.txt", b"hello", "text/plain")},
        data={"engines": "aegis"},
        headers=admin_auth_headers,
    )
    assert bad_base.status_code == 422
    unavailable = await client.post(
        "/api/v1/ops/analysis-jobs",
        files={"file": ("a.txt", b"hello", "text/plain")},
        data={"engines": "kraken,aegis"},
        headers=admin_auth_headers,
    )
    assert unavailable.status_code == 400
    assert "Aegis" in unavailable.json()["detail"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("provider", "detonation_url", "cape_url"),
    [
        ("http", "http://127.0.0.1:9/detonate", ""),
        ("cape", "", "http://127.0.0.1:9"),
    ],
)
async def test_external_detonation_keeps_managed_vm_profiles_not_available(
    client, admin_auth_headers, monkeypatch, provider, detonation_url, cape_url,
):
    monkeypatch.setattr(settings, "DETONATION_ENABLED", True)
    monkeypatch.setattr(settings, "DETONATION_PROVIDER", provider)
    monkeypatch.setattr(settings, "DETONATION_URL", detonation_url)
    monkeypatch.setattr(settings, "CAPE_URL", cape_url)

    caps = await client.get("/api/v1/ops/analysis-capabilities", headers=admin_auth_headers)
    assert caps.status_code == 200, caps.text
    body = caps.json()
    engines = {row["id"]: row for row in body["engines"]}
    assert engines["detonation"]["available"] is True
    assert engines["detonation"]["reason"] is None
    assert body["default"] == ["kraken", "detonation"]
    assert engines["detonation"]["managed_vm_profile"] == "dynamic_analysis"
    assert engines["detonation"]["managed_vm_status"] == "not available"
    assert engines["detonation"]["managed_vm_reason"]

    managed = body["managed_vm_profiles"]
    assert managed["runtime_implemented"] is False
    assert managed["fallback"].startswith("none:")
    assert "no in-process sandbox fallback is provided" in managed["fallback"]
    assert set(managed["profiles"]) == {"high_interaction", "dynamic_analysis"}
    for profile_name, profile in managed["profiles"].items():
        assert profile["status"] == "not available", profile_name
        assert profile["reason"], profile_name

    preflight = await client.get("/api/v1/ops/runtime/vm-preflight", headers=admin_auth_headers)
    assert preflight.status_code == 200
    assert preflight.json()["runtime_implemented"] is False
    assert preflight.json()["profiles"]["dynamic_analysis"]["status"] == "not available"


@pytest.mark.asyncio
async def test_worker_merges_aegis_deep_static_report(tmp_path, monkeypatch, test_session_factory):
    server = _start_server()
    try:
        FakeAegisHandler.seen = []
        FakeAegisHandler.post_status = 200
        FakeAegisHandler.report_payload = {}
        raw = b"sample bytes contact c2.example.com"
        sha = hashlib.sha256(raw).hexdigest()
        FakeAegisHandler.upload_payload = _payload(sha)
        monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
        monkeypatch.setattr(settings, "AEGIS_TOTAL_URL", f"http://127.0.0.1:{server.server_port}/api/v1/total")
        monkeypatch.setattr(settings, "AEGIS_TOTAL_KEY", "service-key")
        monkeypatch.setattr(settings, "DETONATION_ENABLED", False)
        sample = tmp_path / "x.exe"
        sample.write_bytes(raw)
        async with test_session_factory() as db:
            db.add(AnalysisJob(
                job_id="analysis-aegis", sha256="0" * 64, filename="x.exe",
                size=len(raw), storage_path=str(sample), status="queued",
                report={"requested_engines": ["kraken", "aegis"]},
            ))
            await db.commit()
        await run_analysis_job("analysis-aegis", test_session_factory, FakeLease())
    finally:
        server.shutdown()
        server.server_close()

    async with test_session_factory() as db:
        row = (await db.execute(
            select(AnalysisJob).where(AnalysisJob.job_id == "analysis-aegis")
        )).scalars().first()
    assert row.status == "completed"
    assert row.report["requested_engines"] == ["kraken", "aegis"]
    aegis = row.report["aegis"]
    assert aegis["status"] == "completed"
    assert aegis["verdict"] == "malicious" and aegis["score"] == 72
    assert aegis["parsers"] == ["pe_parser", "strings_scan"]
    assert aegis["findings"][0]["mitre"] == "T1055"
    assert aegis["yara"]["matches"][0]["rule"] == "TestRule"
    assert row.report["iocs"]["ips"] == ["203.0.113.9"]
    assert "aegis.example" in row.report["iocs"]["domains"]
    assert row.report["provenance"] == "static+aegis-static"
    assert row.report["detonation"]["status"] == "not_requested"
    assert FakeAegisHandler.seen == [
        ("POST", "/api/v1/total/upload", "service-key", True)
    ]


@pytest.mark.asyncio
async def test_worker_fetches_stored_aegis_report_on_cache_hit(
    tmp_path, monkeypatch, test_session_factory
):
    server = _start_server()
    try:
        FakeAegisHandler.seen = []
        FakeAegisHandler.post_status = 200
        raw = b"cached sample"
        sha = hashlib.sha256(raw).hexdigest()
        FakeAegisHandler.upload_payload = {
            "sha256": sha, "cached": True, "score": 10, "verdict": "clean", "report_id": 9,
        }
        FakeAegisHandler.report_payload = _payload(sha, cached=True, score=10, verdict="clean")
        monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
        monkeypatch.setattr(settings, "AEGIS_TOTAL_URL", f"http://127.0.0.1:{server.server_port}/api/v1/total")
        monkeypatch.setattr(settings, "AEGIS_TOTAL_KEY", "service-key")
        monkeypatch.setattr(settings, "DETONATION_ENABLED", False)
        sample = tmp_path / "cached.bin"
        sample.write_bytes(raw)
        async with test_session_factory() as db:
            db.add(AnalysisJob(
                job_id="analysis-aegis-cache", sha256="0" * 64, filename="cached.bin",
                size=len(raw), storage_path=str(sample), status="queued",
                report={"requested_engines": ["kraken", "aegis"]},
            ))
            await db.commit()
        await run_analysis_job("analysis-aegis-cache", test_session_factory, FakeLease())
    finally:
        server.shutdown()
        server.server_close()

    async with test_session_factory() as db:
        row = (await db.execute(
            select(AnalysisJob).where(AnalysisJob.job_id == "analysis-aegis-cache")
        )).scalars().first()
    assert row.status == "completed"
    assert row.report["aegis"]["status"] == "completed"
    assert row.report["aegis"]["findings"][0]["type"] == "suspicious_import"
    assert [entry[0] for entry in FakeAegisHandler.seen] == ["POST", "GET"]
    assert FakeAegisHandler.seen[1][1] == f"/api/v1/total/reports/{sha}"


@pytest.mark.asyncio
async def test_worker_records_aegis_failure_but_keeps_static_report(
    tmp_path, monkeypatch, test_session_factory
):
    server = _start_server()
    try:
        FakeAegisHandler.seen = []
        FakeAegisHandler.post_status = 503
        raw = b"still statically analysed 198.51.100.4"
        sample = tmp_path / "fail.bin"
        sample.write_bytes(raw)
        monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
        monkeypatch.setattr(settings, "AEGIS_TOTAL_URL", f"http://127.0.0.1:{server.server_port}/api/v1/total")
        monkeypatch.setattr(settings, "AEGIS_TOTAL_KEY", "service-key")
        monkeypatch.setattr(settings, "DETONATION_ENABLED", False)
        async with test_session_factory() as db:
            db.add(AnalysisJob(
                job_id="analysis-aegis-fail", sha256="0" * 64, filename="fail.bin",
                size=len(raw), storage_path=str(sample), status="queued",
                report={"requested_engines": ["kraken", "aegis"]},
            ))
            await db.commit()
        await run_analysis_job("analysis-aegis-fail", test_session_factory, FakeLease())
    finally:
        server.shutdown()
        server.server_close()

    async with test_session_factory() as db:
        row = (await db.execute(
            select(AnalysisJob).where(AnalysisJob.job_id == "analysis-aegis-fail")
        )).scalars().first()
    assert row.status == "completed"
    assert row.report["aegis"]["status"] == "failed"
    assert "HTTP 503" in row.report["aegis"]["reason"]
    assert "198.51.100.4" in row.report["iocs"]["ips"]
    assert row.report["provenance"].startswith("static-only")


@pytest.mark.asyncio
async def test_explicit_engine_list_skips_unlisted_detonation(
    tmp_path, monkeypatch, test_session_factory
):
    monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "DETONATION_ENABLED", True)
    called = []

    async def fake_detonate(*args):
        called.append(True)
        raise AssertionError("detonation must not run when not requested")

    monkeypatch.setattr(file_analysis, "detonate_sample", fake_detonate)
    sample = tmp_path / "static-only.bin"
    sample.write_bytes(b"static only")
    async with test_session_factory() as db:
        db.add(AnalysisJob(
            job_id="analysis-kraken-only", sha256="0" * 64, filename="static-only.bin",
            size=sample.stat().st_size, storage_path=str(sample), status="queued",
            report={"requested_engines": ["kraken"]},
        ))
        await db.commit()
    await run_analysis_job("analysis-kraken-only", test_session_factory, FakeLease())
    async with test_session_factory() as db:
        row = (await db.execute(
            select(AnalysisJob).where(AnalysisJob.job_id == "analysis-kraken-only")
        )).scalars().first()
    assert row.status == "completed"
    assert called == []
    assert row.report["detonation"]["status"] == "not_requested"


@pytest.mark.asyncio
async def test_aegis_and_detonation_provenance_are_combined(
    tmp_path, monkeypatch, test_session_factory
):
    server = _start_server()
    try:
        FakeAegisHandler.seen = []
        FakeAegisHandler.post_status = 200
        raw = b"aegis plus detonation"
        sha = hashlib.sha256(raw).hexdigest()
        FakeAegisHandler.upload_payload = _payload(sha)
        monkeypatch.setattr(settings, "FILE_ANALYSIS_STORAGE_DIR", str(tmp_path))
        monkeypatch.setattr(settings, "AEGIS_TOTAL_URL", f"http://127.0.0.1:{server.server_port}/api/v1/total")
        monkeypatch.setattr(settings, "AEGIS_TOTAL_KEY", "service-key")
        monkeypatch.setattr(settings, "DETONATION_ENABLED", True)
        monkeypatch.setattr(settings, "DETONATION_PROVIDER", "http")

        async def fake_detonate(path, filename, digest):
            return {
                "status": "completed", "sha256": digest, "process_tree": [],
                "dns_history": [], "iocs": {"domains": ["cape.example"]},
                "mitre": [], "behavior": [], "verdict": "suspicious", "score": 60,
                "provenance": "detonation:cape",
            }

        monkeypatch.setattr(file_analysis, "detonate_sample", fake_detonate)
        sample = tmp_path / "both.bin"
        sample.write_bytes(raw)
        async with test_session_factory() as db:
            db.add(AnalysisJob(
                job_id="analysis-both", sha256="0" * 64, filename="both.bin",
                size=len(raw), storage_path=str(sample), status="queued",
                report={"requested_engines": ["kraken", "aegis", "detonation"]},
            ))
            await db.commit()
        await run_analysis_job("analysis-both", test_session_factory, FakeLease())
    finally:
        server.shutdown()
        server.server_close()
    async with test_session_factory() as db:
        row = (await db.execute(
            select(AnalysisJob).where(AnalysisJob.job_id == "analysis-both")
        )).scalars().first()
    assert row.status == "completed"
    assert row.report["detonation"]["status"] == "completed"
    assert row.report["provenance"] == "static+aegis-static+detonation:cape"
    assert "cape.example" in row.report["iocs"]["domains"]


@pytest.mark.asyncio
async def test_kvm_ready_host_without_approved_golden_image_still_blocks_profiles(
    client, admin_auth_headers, monkeypatch,
):
    """Host readiness alone must never unlock profiles or fall back to an in-process simulation."""
    from app.services import vm_preflight

    monkeypatch.setattr(settings, "DETONATION_ENABLED", False)
    monkeypatch.setattr(settings, "DETONATION_PROVIDER", "native")
    monkeypatch.setattr(settings, "DETONATION_URL", "")
    monkeypatch.setattr(settings, "CAPE_URL", "")
    monkeypatch.setattr(
        vm_preflight,
        "run_vm_preflight",
        lambda: {
            "platform": "linux",
            "status": "not_available",
            "available": False,
            "host_ready": True,
            "runtime_implemented": True,
            "reasons": ["KRAKEN_NATIVE_VM_BASE_IMAGE is not configured; an approved golden snapshot is required"],
            "profiles": {
                "dynamic_analysis": {
                    "status": "not available",
                    "reason": "KRAKEN_NATIVE_VM_BASE_IMAGE is not configured; an approved golden snapshot is required",
                },
                "high_interaction": {
                    "status": "not available",
                    "reason": "high-interaction desktop profile is not implemented by the native VM runtime",
                },
            },
            "limits": {},
            "provisioning": "golden image preflight only",
            "egress_policy": {"mode": "deny_by_default", "verified": False},
            "snapshot_id": None,
        },
    )

    caps = await client.get("/api/v1/ops/analysis-capabilities", headers=admin_auth_headers)
    assert caps.status_code == 200, caps.text
    body = caps.json()
    managed = body["managed_vm_profiles"]
    assert managed["host_ready"] is True
    assert managed["runtime_implemented"] is True
    assert managed["fallback"].startswith("none:")
    assert "no in-process sandbox fallback is provided" in managed["fallback"]
    assert set(managed["profiles"]) == {"high_interaction", "dynamic_analysis"}
    for profile_name, profile in managed["profiles"].items():
        assert profile["status"] == "not available", profile_name
        assert profile["reason"], profile_name
    assert "golden snapshot" in managed["profiles"]["dynamic_analysis"]["reason"]
    engines = {row["id"]: row for row in body["engines"]}
    assert engines["detonation"]["available"] is False
    assert engines["detonation"]["managed_vm_status"] == "not available"
    assert "No fallback to an in-process simulation or static mode is used" in engines["detonation"]["reason"]

    # Requesting the dynamic engine without a ready golden image must be
    # rejected instead of silently running in-process lab or static analysis.
    rejected = await client.post(
        "/api/v1/ops/analysis-jobs",
        files={"file": ("a.txt", b"not executed", "text/plain")},
        data={"engines": "kraken,detonation"},
        headers=admin_auth_headers,
    )
    assert rejected.status_code == 400, rejected.text
    assert "not available" in rejected.json()["detail"]
