"""Contracts for the optional, separate CAPEv2 bundle."""
from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_kraken_composes_pass_cape_settings_to_the_container() -> None:
    for rel in ("docker-compose.yml", "packaging/server/kraken/docker-compose.yml"):
        text = _text(rel)
        assert "DETONATION_PROVIDER: ${KRAKEN_DETONATION_PROVIDER:-native}" in text
        assert "CAPE_URL: ${KRAKEN_CAPE_URL:-}" in text
        assert "CAPE_API_TOKEN: ${KRAKEN_CAPE_API_TOKEN:-}" in text
        assert "CAPE_MACHINE: ${KRAKEN_CAPE_MACHINE:-}" in text
        assert "CAPE_POLL_INTERVAL_S: ${KRAKEN_CAPE_POLL_INTERVAL_S:-5}" in text
    env_generator = _text("packaging/server/kraken/kraken-env.sh")
    assert "KRAKEN_DETONATION_PROVIDER=native" in env_generator
    assert "KRAKEN_CAPE_URL=" in env_generator


def test_cape_bundle_is_separate_and_has_no_iso_or_kvm_payload() -> None:
    build = _text("scripts/build-cape-bundle.sh")
    assert "aegis-cape-${VERSION}.tar.gz" in build
    assert "packaging/cape/install.sh" in build
    assert ".iso" not in build.lower()
    assert "windows.iso" not in build.lower()
    server_deb = _text("scripts/build-server-deb.sh")
    assert "aegis-cape" not in server_deb
    assert "packaging/cape" not in server_deb


def test_attach_helper_updates_env_idempotently_and_can_disable(tmp_path) -> None:
    env_file = tmp_path / "kraken.env"
    env_file.write_text(
        "KRAKEN_SECRET_KEY=keep-me\n"
        "KRAKEN_DETONATION_ENABLED=false\n"
        "KRAKEN_DETONATION_PROVIDER=http\n"
        "OTHER=value\n",
        encoding="utf-8",
    )
    script = ROOT / "packaging/cape/attach-kraken.sh"
    result = subprocess.run(
        ["sh", str(script), "--env-file", str(env_file),
         "--url", "http://cape.internal:8000/", "--token", "secret-token",
         "--machine", "win11", "--poll-seconds", "10", "--no-restart"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    text = env_file.read_text(encoding="utf-8")
    assert "KRAKEN_SECRET_KEY=keep-me" in text
    assert "OTHER=value" in text
    assert "KRAKEN_DETONATION_ENABLED=true" in text
    assert "KRAKEN_DETONATION_PROVIDER=cape" in text
    assert "KRAKEN_CAPE_URL=http://cape.internal:8000" in text
    assert "KRAKEN_CAPE_API_TOKEN=secret-token" in text
    assert "KRAKEN_CAPE_MACHINE=win11" in text
    assert "KRAKEN_CAPE_POLL_INTERVAL_S=10" in text
    assert "secret-token" not in result.stdout

    again = subprocess.run(
        ["sh", str(script), "--env-file", str(env_file),
         "--url", "http://cape.internal:8000", "--no-restart"],
        capture_output=True, text=True, check=False,
    )
    assert again.returncode == 0, again.stderr
    text_again = env_file.read_text(encoding="utf-8")
    assert text_again == text
    assert text_again.count("KRAKEN_CAPE_URL=") == 1

    disabled = subprocess.run(
        ["sh", str(script), "--env-file", str(env_file), "--disable", "--no-restart"],
        capture_output=True, text=True, check=False,
    )
    assert disabled.returncode == 0, disabled.stderr
    off = env_file.read_text(encoding="utf-8")
    assert "KRAKEN_DETONATION_ENABLED=false" in off
    assert "KRAKEN_DETONATION_PROVIDER=native" in off
    assert "KRAKEN_CAPE_URL=http://cape.internal:8000" in off  # preserved
