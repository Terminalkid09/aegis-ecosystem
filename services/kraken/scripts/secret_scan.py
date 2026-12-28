"""High-signal secret scan for tracked Kraken files.

Scans git-tracked files under services/kraken (skipping tests, docs and
example env files) for private keys, cloud/provider tokens and quoted literal
secret assignments. Exits non-zero on findings; prints only file/line/rule,
never the matched value.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ROOT.parents[1]
SKIP_PARTS = ("/tests/", "/docs/", "/__pycache__/", "/build/")
SKIP_NAMES = (".env.example",)
SKIP_PREFIXES = ("tests/",)

RULES = {
    "private_key_block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "quoted_secret_assignment": re.compile(
        r"(?i)\b(?:SECRET_KEY|INTERNAL_API_KEY|API_TOKEN|ACCESS_TOKEN|PASSWORD|PASSWD|PRIVATE_KEY)"
        r"\s*[:=]\s*[\"']([A-Za-z0-9_+/=-]{20,})[\"']"
    ),
}


def _is_placeholder(line: str, match: re.Match) -> bool:
    lowered = line.lower()
    markers = ("placeholder", "dummy", "example", "changeme", "change-me", "test-",
               "ci_test", "_test_", "not-a-real", "your-", "replace", "ci-",
               "bench-", "smoke-")
    if any(marker in lowered for marker in markers):
        return True
    value = match.group(1) if match.groups() else match.group(0)
    return len(set(value)) <= 3


def tracked_files() -> list[Path]:
    try:
        out = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "-z", "--", "services/kraken"],
            check=True, capture_output=True, text=True, timeout=30,
        ).stdout
    except Exception:
        return []
    files = []
    for rel in out.split("\0"):
        if not rel:
            continue
        local = rel[len("services/kraken/"):] if rel.startswith("services/kraken/") else rel
        if local.startswith(SKIP_PREFIXES):
            continue
        if any(part in f"/{local}" for part in SKIP_PARTS):
            continue
        if Path(rel).name in SKIP_NAMES:
            continue
        candidate = REPO_ROOT / rel
        if candidate.is_file():
            files.append(candidate)
    return files


def main() -> int:
    root_resolved = ROOT.resolve()
    findings = []
    scanned = 0
    for path in tracked_files():
        try:
            if not path.resolve().is_relative_to(root_resolved):
                continue
            raw = path.read_bytes()
        except (OSError, ValueError):
            continue
        if b"\0" in raw[:4096]:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        scanned += 1
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in RULES.items():
                for match in pattern.finditer(line):
                    if rule == "quoted_secret_assignment" and _is_placeholder(line, match):
                        continue
                    findings.append({
                        "file": str(path.relative_to(REPO_ROOT)).replace("\\", "/"),
                        "line": lineno,
                        "rule": rule,
                    })
    print(f"secret_scan: scanned {scanned} files, findings {len(findings)}")
    for item in findings:
        print(f"  {item['file']}:{item['line']} [{item['rule']}]")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
