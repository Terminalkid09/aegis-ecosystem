#!/usr/bin/env python3
"""Last gate before announcing a release: checksums, signatures, pilot label.

Usage:
    python scripts/verify_release_signatures.py --tag v5.0.0
    python scripts/verify_release_signatures.py --tag v5.0.0 --allow-pilot
    python scripts/verify_release_signatures.py --dir release

The script downloads the published assets of a tag with ``gh release download``
(or verifies a directory already downloaded), then checks:

* ``SHA256SUMS.txt`` is LF-only, well formed and every digest matches the asset;
* the cosign keyless bundle ``SHA256SUMS.sigstore.json`` verifies the checksum
  file with the identity of ``.github/workflows/ci.yml`` at the tag;
* package sidecars (``*.signing.json``) match the package bytes, a production
  MSI has a Valid timestamped Authenticode sidecar, a production deb/rpm has a
  detached GPG signature that ``gpg --batch --verify`` accepts;
* a release labelled ``PILOT_SIGNING.txt`` is never accepted as production: it
  fails unless ``--allow-pilot`` is passed, and prints a clear PILOT banner.
  A non-production package without that label always fails.

Exit codes: 0 verified, 1 verification failed, 2 usage/download error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_checksum_text(text: str, *, source: str) -> tuple[dict[str, str], list[str]]:
    entries: dict[str, str] = {}
    problems: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line:
            continue
        if "  " not in line:
            problems.append(f"{source}: malformed line {lineno}: {line!r}")
            continue
        digest, name = line.split("  ", 1)
        if not _DIGEST_RE.match(digest):
            problems.append(f"{source}: invalid sha256 at line {lineno}")
            continue
        if (not name or name.startswith("/") or "\\" in name
                or ".." in Path(name).parts):
            problems.append(f"{source}: unsafe asset path at line {lineno}: {name!r}")
            continue
        if name in entries:
            problems.append(f"{source}: duplicate entry: {name}")
            continue
        entries[name] = digest
    if not entries and not problems:
        problems.append(f"{source}: no entries")
    return entries, problems


def verify_checksums(root: Path) -> tuple[dict[str, str], list[str]]:
    """Verify SHA256SUMS.txt against the files in *root*."""
    sums_path = root / "SHA256SUMS.txt"
    if not sums_path.is_file():
        return {}, ["SHA256SUMS.txt is missing"]
    raw = sums_path.read_bytes()
    problems: list[str] = []
    if b"\r" in raw:
        problems.append("SHA256SUMS.txt contains CR; release checksums must be LF-only")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {}, problems + ["SHA256SUMS.txt is not valid UTF-8"]
    entries, parse_problems = _parse_checksum_text(text, source="SHA256SUMS.txt")
    problems.extend(parse_problems)
    for name, expected in sorted(entries.items()):
        path = root / name
        if not path.is_file():
            problems.append(f"missing asset: {name}")
            continue
        actual = sha256(path)
        if actual != expected:
            problems.append(f"checksum mismatch: {name}")
    return entries, problems


def verify_sidecar_checksums(root: Path) -> list[str]:
    """Verify every ``*.sha256`` file and the pilot package sum file."""
    problems: list[str] = []
    sum_files = sorted(root.glob("*.sha256"))
    pilot_sums = root / "PILOT_PACKAGES_SHA256SUMS.txt"
    if pilot_sums.is_file():
        sum_files.append(pilot_sums)
    for sum_file in sum_files:
        raw = sum_file.read_bytes()
        if b"\r" in raw:
            problems.append(f"{sum_file.name}: contains CR; checksums must be LF-only")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            problems.append(f"{sum_file.name}: not valid UTF-8")
            continue
        entries, parse_problems = _parse_checksum_text(text, source=sum_file.name)
        problems.extend(parse_problems)
        for name, expected in sorted(entries.items()):
            path = root / name
            if not path.is_file():
                problems.append(f"{sum_file.name}: missing asset {name}")
                continue
            if sha256(path) != expected:
                problems.append(f"{sum_file.name}: checksum mismatch for {name}")
    return problems


def verify_gpg_detached(root: Path, package: str) -> list[str]:
    signature = root / f"{package}.asc"
    if not signature.is_file():
        return [f"{package}: missing detached GPG signature {signature.name}"]
    gpg = shutil.which("gpg")
    if not gpg:
        return [f"{package}: gpg is not installed; cannot verify {signature.name}"]
    result = subprocess.run(
        [gpg, "--batch", "--verify", str(signature), str(root / package)],
        capture_output=True, text=True, timeout=60,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        tail = detail[-1] if detail else f"exit {result.returncode}"
        return [f"{package}: gpg --verify failed: {tail}"]
    return []


def verify_signing_sidecars(root: Path, *, allow_pilot: bool) -> tuple[str, list[str]]:
    """Check package sidecars and return (mode, problems); mode is production or pilot."""
    problems: list[str] = []
    pilot_label = root / "PILOT_SIGNING.txt"
    labelled_pilot = pilot_label.is_file()
    non_production: list[str] = []
    packages: set[str] = set()
    for sidecar in sorted(root.glob("*.signing.json")):
        try:
            data = json.loads(sidecar.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"{sidecar.name}: cannot read sidecar: {exc}")
            continue
        package = str(data.get("package") or sidecar.name.removesuffix(".signing.json"))
        mode = str(data.get("mode") or "")
        package_path = root / package
        if not package_path.is_file():
            problems.append(f"{sidecar.name}: package {package} is missing")
            continue
        packages.add(package)
        sidecar_hash = str(data.get("sha256") or "")
        if sidecar_hash and sha256(package_path) != sidecar_hash:
            problems.append(f"{sidecar.name}: package checksum does not match sidecar")
        if mode != "production":
            non_production.append(f"{package} ({mode or 'unknown'})")
            continue
        if package.lower().endswith(".msi"):
            if str(data.get("status") or "") != "Valid":
                problems.append(f"{package}: Authenticode status is not Valid")
            if not data.get("timestamp"):
                problems.append(f"{package}: RFC 3161 timestamp is missing")
        elif package.lower().endswith((".deb", ".rpm")):
            problems.extend(verify_gpg_detached(root, package))

    # A package without a sidecar cannot be trusted in a production release.
    for pattern in ("*.msi", "*.deb", "*.rpm", "*.ipk"):
        for package_path in sorted(root.glob(pattern)):
            if package_path.name not in packages:
                problems.append(f"{package_path.name}: package has no .signing.json sidecar")

    if non_production and not labelled_pilot:
        problems.append(
            "non-production package(s) in a release without PILOT_SIGNING.txt: "
            + ", ".join(non_production)
        )
    if labelled_pilot and not allow_pilot:
        problems.append(
            "release is PILOT-labelled (PILOT_SIGNING.txt); pass --allow-pilot "
            "to verify a pilot release explicitly"
        )
    return ("pilot" if labelled_pilot else "production"), problems


def verify_cosign(root: Path, *, repo: str, tag: str) -> list[str]:
    sums = root / "SHA256SUMS.txt"
    bundle = root / "SHA256SUMS.sigstore.json"
    if not sums.is_file() or not bundle.is_file():
        return ["cosign bundle SHA256SUMS.sigstore.json or SHA256SUMS.txt is missing"]
    cosign = shutil.which("cosign")
    if not cosign:
        return ["cosign is not installed; cannot verify SHA256SUMS.sigstore.json"]
    identity = f"https://github.com/{repo}/.github/workflows/ci.yml@refs/tags/{tag}"
    result = subprocess.run(
        [
            cosign, "verify-blob",
            "--bundle", str(bundle),
            "--certificate-identity", identity,
            "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
            str(sums),
        ],
        capture_output=True, text=True, timeout=120,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        tail = detail[-1] if detail else f"exit {result.returncode}"
        return [f"cosign verify-blob failed: {tail}"]
    return []


def verify_release(root: Path, *, repo: str, tag: str, allow_pilot: bool) -> tuple[str, list[str]]:
    _, problems = verify_checksums(root)
    problems.extend(verify_sidecar_checksums(root))
    mode, sidecar_problems = verify_signing_sidecars(root, allow_pilot=allow_pilot)
    problems.extend(sidecar_problems)
    problems.extend(verify_cosign(root, repo=repo, tag=tag))
    return mode, problems


def _infer_repo(explicit: str | None) -> str:
    if explicit:
        return explicit
    env_repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if env_repo:
        return env_repo
    try:
        remote = subprocess.run(
            ["git", "remote", "get-url", "origin"],
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        remote = ""
    match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", remote)
    if match:
        return match.group(1)
    return ""


def _normalize_tag(tag: str) -> str:
    return tag if tag.startswith("v") else f"v{tag}"


def _download_release(tag: str, repo: str, target: Path) -> None:
    gh = shutil.which("gh")
    if not gh:
        raise RuntimeError("gh CLI is not installed; cannot download the release")
    cmd = [gh, "release", "download", tag, "--dir", str(target), "--clobber"]
    if repo:
        cmd.extend(["--repo", repo])
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        message = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"gh release download {tag} failed: {message}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify release checksums, signatures and pilot label.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--tag", help="published release tag, for example v5.0.0")
    source.add_argument("--dir", help="already downloaded release directory")
    parser.add_argument("--repo", help="GitHub repository (default: GITHUB_REPOSITORY or origin)")
    parser.add_argument("--allow-pilot", action="store_true",
                        help="accept an explicitly PILOT-labelled release")
    args = parser.parse_args(argv)

    tag = _normalize_tag(args.tag) if args.tag else "v5.0.0"
    repo = _infer_repo(args.repo)
    if not repo and args.tag:
        print("[X] cannot infer GitHub repository; pass --repo owner/name", file=sys.stderr)
        return 2

    tmp: tempfile.TemporaryDirectory[str] | None = None
    try:
        if args.tag:
            tmp = tempfile.TemporaryDirectory(prefix="aegis-release-verify-")
            target = Path(tmp.name)
            _download_release(tag, repo, target)
        else:
            target = Path(args.dir).resolve()
            if not target.is_dir():
                print(f"[X] release directory does not exist: {target}", file=sys.stderr)
                return 2
        mode, problems = verify_release(target, repo=repo, tag=tag, allow_pilot=args.allow_pilot)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"[X] {exc}", file=sys.stderr)
        return 2
    finally:
        if tmp is not None:
            tmp.cleanup()

    if mode == "pilot":
        print("PILOT RELEASE — NOT PRODUCTION SIGNED")
    if problems:
        for problem in problems:
            print(f"[X] {problem}")
        print(f"release {tag}: {len(problems)} verification problem(s)")
        return 1
    print(f"release {tag}: checksums, cosign bundle and package signatures verified ({mode})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
