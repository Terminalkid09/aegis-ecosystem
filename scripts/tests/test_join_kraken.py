"""Tests for scripts/join_kraken.py (dev Compose join without touching Aegis)."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "join_kraken.py"


def _run(path: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--env-file", str(path)],
        capture_output=True, text=True, check=False,
    )


def test_join_preserves_aegis_settings_and_is_idempotent(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text(
        "# operator comment\n"
        "AEGIS_API_KEY=global-key\n"
        "JWT_SECRET=jwt-secret-123456789012345678901234567890\n"
        "KRAKEN_SSO_ENABLED=false\n"
        "KRAKEN_INGEST_ENABLED=false\n"
        "OPERATOR_RULES=keep-me\n",
        encoding="utf-8",
    )
    first = _run(env)
    assert first.returncode == 0, first.stderr
    text = env.read_text(encoding="utf-8")
    assert "# operator comment" in text
    assert "OPERATOR_RULES=keep-me" in text
    assert "KRAKEN_SSO_ENABLED=true" in text
    assert "KRAKEN_INGEST_ENABLED=true" in text
    assert "KRAKEN_INGEST_KEY=global-key" in text
    assert "KRAKEN_PUBLIC_BASE_PATH=/kraken" in text
    values = dict(line.split("=", 1) for line in text.splitlines()
                  if line and not line.startswith("#") and "=" in line)
    assert len(values["KRAKEN_SSO_SECRET"]) >= 32
    assert values["KRAKEN_SSO_SECRET"] != values["JWT_SECRET"]
    assert len(values["KRAKEN_INGEST_SECRET"]) >= 32
    assert text.count("KRAKEN_SSO_ENABLED=") == 1

    before = text
    second = _run(env)
    assert second.returncode == 0
    assert env.read_text(encoding="utf-8") == before


def test_join_regenerates_short_or_jwt_reused_sso_secret(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text(
        "AEGIS_API_KEY=global-key\n"
        "JWT_SECRET=short\n"
        "KRAKEN_SSO_SECRET=short\n"
        "KRAKEN_INGEST_SECRET=short\n",
        encoding="utf-8",
    )
    result = _run(env)
    assert result.returncode == 0, result.stderr
    values = dict(line.split("=", 1) for line in env.read_text(encoding="utf-8").splitlines())
    assert len(values["KRAKEN_SSO_SECRET"]) >= 32
    assert len(values["KRAKEN_INGEST_SECRET"]) >= 32


def test_join_refuses_non_aegis_env(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("KRAKEN_PORT_EXTERNAL=8001\n", encoding="utf-8")
    result = _run(env)
    assert result.returncode == 1
    assert "AEGIS_API_KEY" in result.stderr
    assert env.read_text(encoding="utf-8") == "KRAKEN_PORT_EXTERNAL=8001\n"
