#!/usr/bin/env python3
"""Genera il materiale di firma che serve ai job di packaging (W0/T5).

Cosa produce, in `--out` (default `secrets/signing`, gia' ignorato da git):

  aegis-codesign.pfx      certificato + chiave per firmare MSI ed exe
  aegis-codesign.cer      la parte pubblica, da installare sui client
  aegis-signing-key.asc   chiave privata GPG armored (pacchetti .deb/.rpm)
  env.sh                  le tre variabili che packaging.yml legge davvero
  README.txt              come metterle nei secret di GitHub, senza PR

Scelte, e perche' sono quelle reali:

* **Authenticode** usa RSA-4096 e SHA-256. SHA-1 e' rifiutato dalle versioni
  moderne di Windows; SHA-256 e' lo standard de facto e non ha bisogno di
  "un algoritmo piu' grosso": la sicurezza sta nella chiave (4096 bit), non
  nel digest.
* Il certificato generato e' **self-signed**: firma davvero il pacchetto, ma
  Windows non si fida dell'editore finche' il certificato non e' nella catena
  di trust. Per la distribuzione interna basta installare il `.cer` in
  "Trusted Publishers"; per quella pubblica serve un certificato OV/EV emesso
  da una CA (o Azure Trusted Signing). Nessuno script puo' sostituire la CA.
* **GPG** usa RSA-4096, uso `sign`, scadenza 3 anni e digest SHA-512. La chiave
  e' senza passphrase perche' e' cosi' che funziona in CI (il job importa il
  segreto e firma in batch); il segreto e' la chiave stessa, non una password
  che finirebbe accanto alla chiave.

Uso:
    python scripts/generate_signing_keys.py
    python scripts/generate_signing_keys.py --out /tmp/keys --verify
    python scripts/generate_signing_keys.py --subject "CN=Acme Srl" --gpg-uid "Acme Packages <pkg@acme.example>"

Exit: 0 materiale creato (e preflight verde con --verify); 2 strumento mancante.
"""
from __future__ import annotations

import argparse
import base64
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(cmd: list[str], *, env: dict | None = None, check: bool = True,
         capture: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd, env=env, check=False, capture_output=capture, text=True,
        encoding="utf-8", errors="replace",
    )
    if check and proc.returncode != 0:
        # Senza stderr il fallimento di gpg/signtool e' solo "exit 2": inutile
        # per chi deve correggerlo.
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"{' '.join(cmd[:2])} exit {proc.returncode}: {detail}")
    return proc


def _require(tool: str, hint: str) -> str:
    path = shutil.which(tool)
    if not path:
        print(f"strumento mancante: {tool} ({hint})", file=sys.stderr)
        raise SystemExit(2)
    return path


def generate_pfx(out: Path, subject: str, password: str) -> str:
    """Crea il certificato di code signing e lo esporta in PFX + CER.

    La password passa dall'ambiente, mai da argv: i processi sono visibili
    nella lista dei processi dell'host.
    """
    pfx = out / "aegis-codesign.pfx"
    cer = out / "aegis-codesign.cer"
    script = r"""
$ErrorActionPreference = "Stop"
$cert = New-SelfSignedCertificate `
  -Type CodeSigningCert `
  -Subject $env:AEGIS_CERT_SUBJECT `
  -KeyAlgorithm RSA -KeyLength 4096 -HashAlgorithm SHA256 `
  -KeyUsage DigitalSignature -KeyExportPolicy Exportable `
  -NotAfter (Get-Date).AddYears(3) `
  -CertStoreLocation "Cert:\CurrentUser\My"
$pwd = ConvertTo-SecureString -String $env:AEGIS_PFX_PASSWORD -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath $env:AEGIS_PFX_PATH -Password $pwd | Out-Null
Export-Certificate -Cert $cert -FilePath $env:AEGIS_CER_PATH | Out-Null
Write-Output $cert.Thumbprint
# Il certificato resta in CurrentUser\My per la firma locale; la chiave e'
# esportabile solo perche' serve al runner CI. Non si cancella: senza, una
# build locale non potrebbe firmare.
"""
    env = dict(os.environ)
    env.update({
        "AEGIS_CERT_SUBJECT": subject,
        "AEGIS_PFX_PASSWORD": password,
        "AEGIS_PFX_PATH": str(pfx),
        "AEGIS_CER_PATH": str(cer),
    })
    proc = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], env=env)
    thumbprint = (proc.stdout or "").strip().splitlines()[-1] if proc.stdout else ""
    if not pfx.exists() or pfx.stat().st_size < 256:
        raise SystemExit("PowerShell non ha prodotto un PFX valido")
    return thumbprint


def _gnupg_home(path: Path) -> str:
    """GNUPGHOME nella forma che gpg si aspetta su Windows (build MSYS).

    Con `C:\\Users\\...` gpg concatena il path alla cwd e fallisce con
    "keyblock resource ... No such file or directory": serve `/c/Users/...`.
    """
    raw = str(path)
    if os.name == "nt" and len(raw) > 1 and raw[1] == ":":
        return f"/{raw[0].lower()}{raw[2:].replace(chr(92), '/')}"
    return raw


def generate_gpg(out: Path, uid: str) -> tuple[str, Path]:
    """Crea la chiave GPG in un keyring temporaneo e la esporta armored."""
    _require("gpg", "installare GnuPG e riprovare")
    home = Path(tempfile.mkdtemp(prefix="aegis-gnupg-"))
    key_path = out / "aegis-signing-key.asc"
    env = dict(os.environ)
    env["GNUPGHOME"] = _gnupg_home(home)
    try:
        os.chmod(home, 0o700)
        _run([
            "gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
            "--quick-generate-key", uid, "rsa4096", "sign", "3y",
        ], env=env)
        listing = _run([
            "gpg", "--batch", "--with-colons", "--list-secret-keys",
        ], env=env).stdout
        fingerprint = ""
        for line in listing.splitlines():
            if line.startswith("fpr:"):
                fingerprint = line.split(":")[9]
                break
        if not fingerprint:
            raise SystemExit("gpg non ha restituito un fingerprint")
        armored = _run([
            "gpg", "--batch", "--armor", "--export-secret-keys", fingerprint,
        ], env=env)
        if "BEGIN PGP PRIVATE KEY BLOCK" not in (armored.stdout or ""):
            raise SystemExit("gpg non ha esportato la chiave privata")
        key_path.write_text(armored.stdout, encoding="utf-8")
        return fingerprint, key_path
    finally:
        shutil.rmtree(home, ignore_errors=True)


def write_env(out: Path, pfx: Path, password: str, key_path: Path,
              fingerprint: str) -> Path:
    encoded = base64.b64encode(pfx.read_bytes()).decode("ascii")
    env_path = out / "env.sh"
    env_path.write_text(
        "#!/bin/sh\n"
        "# Generato da scripts/generate_signing_keys.py. NON versionare.\n"
        f'export AEGIS_WINDOWS_PFX_BASE64="{encoded}"\n'
        f"export AEGIS_MSI_PFX_PASSWORD='{password}'\n"
        f'export AEGIS_GPG_KEY_ID="{fingerprint}"\n'
        f'export AEGIS_GPG_PRIVATE_KEY="$(cat "{key_path}")"\n',
        encoding="utf-8",
    )
    try:
        env_path.chmod(0o600)
    except OSError:
        pass
    return env_path


def write_readme(out: Path, fingerprint: str, subject: str) -> Path:
    readme = out / "README.txt"
    readme.write_text(
        "Materiale di firma Aegis\n"
        "========================\n\n"
        f"Certificato Authenticode: {subject}\n"
        f"GPG key id: {fingerprint}\n\n"
        "GitHub Actions secrets (Settings > Secrets and variables > Actions):\n"
        "  AEGIS_WINDOWS_PFX_BASE64  = contenuto di env.sh, variabile omonima\n"
        "  AEGIS_MSI_PFX_PASSWORD    = password del PFX\n"
        "  AEGIS_GPG_PRIVATE_KEY     = contenuto di aegis-signing-key.asc\n"
        "  AEGIS_GPG_KEY_ID          = fingerprint sopra\n\n"
        "Il job Windows usa il PFX; il job Linux importa la chiave GPG e firma\n"
        "i pacchetti con digest SHA-512. Verifica con:\n"
        "  . ./env.sh && python scripts/signing_preflight.py --profile all\n\n"
        "Il certificato e' self-signed: per la distribuzione interna installare\n"
        "aegis-codesign.cer in 'Trusted Publishers' sui client. Per quella\n"
        "pubblica serve un certificato OV/EV di una CA: e' l'unica differenza\n"
        "che un client Windows vede (SmartScreen), non la firma in se'.\n",
        encoding="utf-8",
    )
    return readme


def verify(env_path: Path) -> int:
    """Esegue il preflight reale con le variabili appena generate."""
    script = (
        f". '{env_path.as_posix()}' && "
        f"'{sys.executable}' '{ROOT / 'scripts' / 'signing_preflight.py'}' --profile all"
    )
    proc = subprocess.run(["sh", "-c", script], text=True,
                          encoding="utf-8", errors="replace")
    return proc.returncode


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(ROOT / "secrets" / "signing"))
    ap.add_argument("--subject", default="CN=Aegis Code Signing")
    ap.add_argument("--gpg-uid", default="Aegis Packages <packages@aegis.local>")
    ap.add_argument("--password", default="", help="password PFX (default: casuale)")
    ap.add_argument("--verify", action="store_true",
                    help="esegue signing_preflight.py con il materiale generato")
    args = ap.parse_args(argv)

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    password = args.password or secrets.token_urlsafe(24)

    print(f"genero il certificato Authenticode (RSA-4096, SHA-256) in {out}")
    thumbprint = generate_pfx(out, args.subject, password)
    print(f"  thumbprint {thumbprint}")
    print("genero la chiave GPG (RSA-4096, sign, SHA-512, 3 anni)")
    fingerprint, key_path = generate_gpg(out, args.gpg_uid)
    print(f"  key id {fingerprint}")
    env_path = write_env(out, out / "aegis-codesign.pfx", password, key_path, fingerprint)
    write_readme(out, fingerprint, args.subject)
    print(f"scritto {env_path} (0600) e {out / 'README.txt'}")
    print("i valori NON vengono stampati: sono segreti.")

    if args.verify:
        code = verify(env_path)
        print(f"preflight: exit {code}")
        return code
    return 0


if __name__ == "__main__":
    sys.exit(main())
