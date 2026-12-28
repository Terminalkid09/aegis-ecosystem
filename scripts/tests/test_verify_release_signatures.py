"""Tests for scripts/verify_release_signatures.py (no network, no real keys)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "verify_release_signatures", ROOT / "scripts" / "verify_release_signatures.py"
)
assert SPEC and SPEC.loader
verify_release_signatures = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify_release_signatures)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_sums(root: Path, files: dict[str, bytes]) -> None:
    lines = [f"{_sha(data)}  {name}" for name, data in sorted(files.items())]
    (root / "SHA256SUMS.txt").write_bytes(("\n".join(lines) + "\n").encode("utf-8"))


def test_checksums_accept_matching_assets(tmp_path: Path) -> None:
    (tmp_path / "frontend.zip").write_bytes(b"frontend")
    _write_sums(tmp_path, {"frontend.zip": b"frontend"})
    entries, problems = verify_release_signatures.verify_checksums(tmp_path)
    assert problems == []
    assert entries["frontend.zip"] == _sha(b"frontend")


def test_corrupted_sha256sums_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "frontend.zip").write_bytes(b"frontend")
    _write_sums(tmp_path, {"frontend.zip": b"frontend"})
    sums = (tmp_path / "SHA256SUMS.txt").read_text(encoding="utf-8")
    corrupted = sums.replace(_sha(b"frontend"), "0" * 64)
    (tmp_path / "SHA256SUMS.txt").write_text(corrupted, encoding="utf-8")
    _, problems = verify_release_signatures.verify_checksums(tmp_path)
    assert any("checksum mismatch: frontend.zip" in p for p in problems)


def test_missing_asset_and_crlf_are_rejected(tmp_path: Path) -> None:
    (tmp_path / "SHA256SUMS.txt").write_bytes(
        f"{_sha(b'x')}  frontend.zip\r\n".encode("utf-8")
    )
    _, problems = verify_release_signatures.verify_checksums(tmp_path)
    assert any("CR" in p for p in problems)
    assert any("missing asset: frontend.zip" in p for p in problems)


def test_path_traversal_and_duplicate_entries_are_rejected(tmp_path: Path) -> None:
    digest = "a" * 64
    (tmp_path / "SHA256SUMS.txt").write_text(
        f"{digest}  ../escape\n{digest}  a.zip\n{digest}  a.zip\n",
        encoding="utf-8",
    )
    _, problems = verify_release_signatures.verify_checksums(tmp_path)
    assert any("unsafe asset path" in p for p in problems)
    assert any("duplicate entry: a.zip" in p for p in problems)


def test_non_production_sidecar_without_pilot_label_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "a.msi").write_bytes(b"msi")
    (tmp_path / "a.msi.signing.json").write_text(json.dumps({
        "package": "a.msi", "mode": "test", "sha256": _sha(b"msi"),
    }), encoding="utf-8")
    _, problems = verify_release_signatures.verify_signing_sidecars(
        tmp_path, allow_pilot=True
    )
    assert any("without PILOT_SIGNING.txt" in p for p in problems)


def test_pilot_label_requires_explicit_flag(tmp_path: Path) -> None:
    (tmp_path / "a.msi").write_bytes(b"msi")
    (tmp_path / "a.msi.signing.json").write_text(json.dumps({
        "package": "a.msi", "mode": "self-signed", "sha256": _sha(b"msi"),
    }), encoding="utf-8")
    (tmp_path / "PILOT_SIGNING.txt").write_text(
        "PILOT-SIGNED PACKAGES - NOT PRODUCTION SIGNED\n", encoding="utf-8"
    )
    mode, problems = verify_release_signatures.verify_signing_sidecars(
        tmp_path, allow_pilot=False
    )
    assert mode == "pilot"
    assert any("--allow-pilot" in p for p in problems)

    mode, problems = verify_release_signatures.verify_signing_sidecars(
        tmp_path, allow_pilot=True
    )
    assert mode == "pilot"
    assert problems == []


def test_production_msi_requires_valid_timestamp(tmp_path: Path) -> None:
    (tmp_path / "a.msi").write_bytes(b"msi")
    sidecar = tmp_path / "a.msi.signing.json"
    sidecar.write_text(json.dumps({
        "package": "a.msi", "mode": "production",
        "status": "Valid", "timestamp": "2026-12-18T00:00:00Z",
        "sha256": _sha(b"msi"),
    }), encoding="utf-8")
    mode, problems = verify_release_signatures.verify_signing_sidecars(
        tmp_path, allow_pilot=False
    )
    assert mode == "production"
    assert problems == []

    sidecar.write_text(json.dumps({
        "package": "a.msi", "mode": "production",
        "status": "Valid", "timestamp": None,
        "sha256": _sha(b"msi"),
    }), encoding="utf-8")
    _, problems = verify_release_signatures.verify_signing_sidecars(
        tmp_path, allow_pilot=False
    )
    assert any("timestamp" in p for p in problems)


def test_package_with_corrupted_digest_in_sha256_sidecar_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "a.deb").write_bytes(b"deb")
    (tmp_path / "a.deb.sha256").write_text(
        f"{_sha(b'other')}  a.deb\n", encoding="utf-8"
    )
    problems = verify_release_signatures.verify_sidecar_checksums(tmp_path)
    assert any("checksum mismatch for a.deb" in p for p in problems)
