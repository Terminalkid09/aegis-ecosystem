#!/usr/bin/env python3
"""Join an existing dev Compose install of Kraken to an existing Aegis .env.

Unlike `scripts/setup.py`, this never rewrites Aegis secrets, database URLs or
operator settings. It only fills the Kraken SSO/ingest keys and enables the
integration, so an existing Aegis deployment keeps all its rules and data.

Usage:
    python scripts/join_kraken.py [--env-file .env] [--dry-run]
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_ENV = os.path.join(REPO, ".env")

SECRET_MIN = 32


def read_lines(path: str) -> list[str]:
    with open(path, encoding="utf-8") as handle:
        return [line.rstrip("\r\n") for line in handle]


def get_value(lines: list[str], key: str) -> str:
    prefix = f"{key}="
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(prefix):
            return stripped[len(prefix):].strip().strip('"').strip("'")
    return ""


def as_dict(lines: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _ = stripped.split("=", 1)
        out[key.strip()] = get_value([line], key.strip())
    return out


def set_value(lines: list[str], key: str, value: str) -> list[str]:
    prefix = f"{key}="
    replaced = False
    out: list[str] = []
    for line in lines:
        if line.strip().startswith(prefix):
            if not replaced:
                out.append(f"{key}={value}")
                replaced = True
            continue
        out.append(line)
    if not replaced:
        out.append(f"{key}={value}")
    return out


def plan(env: dict[str, str]) -> dict[str, str]:
    if not env.get("AEGIS_API_KEY"):
        raise ValueError("AEGIS_API_KEY is missing: is this an Aegis .env file?")
    updates: dict[str, str] = {}
    jwt = (env.get("JWT_SECRET") or "").strip()
    sso = (env.get("KRAKEN_SSO_SECRET") or "").strip()
    if len(sso) < SECRET_MIN or (jwt and sso == jwt):
        sso = secrets.token_hex(32)
    updates["KRAKEN_SSO_SECRET"] = sso
    updates["KRAKEN_SSO_ENABLED"] = "true"

    ingest_secret = (env.get("KRAKEN_INGEST_SECRET") or "").strip()
    if len(ingest_secret) < SECRET_MIN:
        ingest_secret = secrets.token_hex(32)
    updates["KRAKEN_INGEST_SECRET"] = ingest_secret
    updates["KRAKEN_INGEST_ENABLED"] = "true"

    ingest_key = (env.get("KRAKEN_INGEST_KEY") or "").strip()
    if not ingest_key:
        ingest_key = env["AEGIS_API_KEY"]
    updates["KRAKEN_INGEST_KEY"] = ingest_key
    if not env.get("KRAKEN_PUBLIC_BASE_PATH"):
        updates["KRAKEN_PUBLIC_BASE_PATH"] = "/kraken"
    return updates


def apply(path: str, updates: dict[str, str]) -> dict[str, str]:
    lines = read_lines(path)
    before = as_dict(lines)
    for key, value in updates.items():
        lines = set_value(lines, key, value)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return {key: value for key, value in updates.items() if before.get(key) != value}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Join an existing Aegis and Kraken .env")
    parser.add_argument("--env-file", default=DEFAULT_ENV)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if not os.path.isfile(args.env_file):
        print(f"env file not found: {args.env_file}", file=sys.stderr)
        return 2
    try:
        updates = plan(as_dict(read_lines(args.env_file)))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if args.dry_run:
        print("would set:", ", ".join(sorted(updates)))
        return 0
    changed = apply(args.env_file, updates)
    if changed:
        print("joined Aegis and Kraken; updated:", ", ".join(sorted(changed)))
    else:
        print("Aegis and Kraken are already joined")
    print("Apply with: docker compose --profile kraken up -d --build")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
