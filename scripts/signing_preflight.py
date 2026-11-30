#!/usr/bin/env python3
"""Preflight dei segreti di firma per una build di produzione (W0/T5).

Il difetto che chiude: una build di produzione con un segreto di firma assente
falliva dentro lo step di packaging, dopo aver compilato tutto, con un errore
che parlava di PowerShell o di gpg e non di cosa mancava davvero. Qui la lista
completa dei problemi si ottiene in un secondo, prima di compilare qualsiasi
cosa.

Uso:
    python scripts/signing_preflight.py --profile windows
    python scripts/signing_preflight.py --profile linux --json
    python scripts/signing_preflight.py --profile all

Exit code: 0 tutti i requisiti soddisfatti; 1 almeno uno mancante o invalido.
Con --json l'output e' macchina-leggibile e il messaggio umano va su stderr.

I nomi letti sono quelli che i job di .github/workflows/packaging.yml passano
davvero: `AEGIS_WINDOWS_PFX_BASE64` / `AEGIS_MSI_PFX_PASSWORD` nel job Windows,
`GPG_PRIVATE_KEY` / `GPG_KEY_ID` nel job Linux (che mappa i secret `AEGIS_GPG_*`
su quei nomi). Entrambi i nomi sono accettati: un preflight che chiede una
variabile che nessuno esporta insegna solo a ignorare il preflight.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import sys

# Un PFX/PKCS#12 inizia con SEQUENCE (0x30) di lunghezza lunga (0x81/0x82).
_PKCS12_MAGIC = (b"\x30\x82", b"\x30\x81")
_GPG_KEY_ID_RE = re.compile(r"^(?:[0-9A-Fa-f]{8}|[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})$")
_GPG_ARMOR = "-----BEGIN PGP PRIVATE KEY BLOCK-----"


class Requirement:
    def __init__(self, label: str, profile: str, check, detail: str,
                 names: tuple[str, ...]):
        self.label = label
        self.profile = profile
        self.check = check
        self.detail = detail
        self.names = names

    def first_present(self) -> tuple[str, str]:
        for name in self.names:
            value = os.environ.get(name)
            if value and value.strip():
                return name, value.strip()
        return self.names[0], ""

    def validate(self) -> tuple[str, str | None]:
        """(nome usato, motivo del rifiuto o None)."""
        name, value = self.first_present()
        if not value:
            return name, "missing"
        return name, self.check(value)


def _is_pfx_base64(value: str) -> str | None:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return "not valid base64"
    if not any(raw.startswith(magic) for magic in _PKCS12_MAGIC):
        return f"decoded {len(raw)} bytes but it is not a PKCS#12 (no SEQUENCE header)"
    if len(raw) < 256:
        return f"decoded {len(raw)} bytes, too small for a PKCS#12 with a key"
    return None


def _min_length(minimum: int):
    def _check(value: str) -> str | None:
        if len(value) < minimum:
            return f"shorter than {minimum} characters ({len(value)})"
        return None

    return _check


def _is_gpg_armored_key(value: str) -> str | None:
    if _GPG_ARMOR not in value:
        return f"does not contain '{_GPG_ARMOR}'"
    if "-----END PGP PRIVATE KEY BLOCK-----" not in value:
        return "armored block is truncated (no END line)"
    return None


def _is_gpg_key_id(value: str) -> str | None:
    if not _GPG_KEY_ID_RE.match(value):
        return "expected 8, 16 or 40 hex characters"
    return None


REQUIREMENTS = [
    Requirement(
        "Windows PFX", "windows", _is_pfx_base64,
        "base64 del certificato+chiave PFX usato per firmare MSI ed exe",
        ("AEGIS_WINDOWS_PFX_BASE64",),
    ),
    Requirement(
        "Windows PFX password", "windows", _min_length(8),
        "password del PFX; senza, signtool chiede input e il job si blocca",
        ("AEGIS_MSI_PFX_PASSWORD",),
    ),
    Requirement(
        "GPG private key", "linux", _is_gpg_armored_key,
        "chiave privata GPG armored per firmare .deb/.rpm",
        ("AEGIS_GPG_PRIVATE_KEY", "GPG_PRIVATE_KEY"),
    ),
    Requirement(
        "GPG key id", "linux", _is_gpg_key_id,
        "key id della chiave di firma (8/16/40 hex)",
        ("AEGIS_GPG_KEY_ID", "GPG_KEY_ID"),
    ),
]


def run(profile: str) -> list[dict]:
    problems: list[dict] = []
    for req in REQUIREMENTS:
        if profile not in ("all", req.profile):
            continue
        used, reason = req.validate()
        problems.append({
            "requirement": req.label,
            "variable": used,
            "accepted_names": list(req.names),
            "profile": req.profile,
            "ok": reason is None,
            "reason": reason,
            "expects": req.detail,
        })
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verifica i segreti di firma prima della build.")
    ap.add_argument("--profile", choices=("windows", "linux", "all"), default="all")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    results = run(args.profile)
    failing = [r for r in results if not r["ok"]]

    if args.json:
        print(json.dumps({"profile": args.profile, "ok": not failing,
                          "results": results}, indent=2))
    else:
        for r in results:
            mark = "ok  " if r["ok"] else "FAIL"
            suffix = "" if r["ok"] else f" -> {r['reason']}"
            print(f"[{mark}] {r['variable']} ({r['profile']}): {r['expects']}{suffix}")

    if failing:
        names = ", ".join(r["variable"] for r in failing)
        print(f"firma di produzione impossibile: {len(failing)} requisiti non "
              f"soddisfatti ({names})", file=sys.stderr)
        return 1

    if not args.json:
        print(f"\npreflight ok: {len(results)} requisiti soddisfatti per profilo "
              f"'{args.profile}'.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
