#!/usr/bin/env python3
"""Fail when a built frontend JS/CSS chunk exceeds the gzip budget.

The release checklist requires the largest gzipped route chunk to stay at or
below 250 kB. This gate reads an existing Vite build output; it never builds or
changes UI code. Sizes use deterministic gzip level 9 with mtime=0.
"""
from __future__ import annotations

import argparse
import gzip
import sys
from pathlib import Path

DEFAULT_ASSETS_DIR = Path("frontend/dist/assets")
DEFAULT_LIMIT_KIB = 250
ASSET_SUFFIXES = {".js", ".css"}


def gzip_size(data: bytes) -> int:
    return len(gzip.compress(data, compresslevel=9, mtime=0))


def check_budget(assets_dir: Path, limit_kib: int) -> int:
    if not assets_dir.is_dir():
        print(f"FAIL: assets directory not found: {assets_dir}", file=sys.stderr)
        return 2

    chunks = sorted(
        path for path in assets_dir.rglob("*")
        if path.is_file() and path.suffix in ASSET_SUFFIXES
    )
    if not chunks:
        print(f"FAIL: no JS/CSS chunks found in {assets_dir}", file=sys.stderr)
        return 2

    limit_bytes = limit_kib * 1024
    rows: list[tuple[str, int, int]] = []
    for path in chunks:
        data = path.read_bytes()
        rows.append((path.relative_to(assets_dir).as_posix(), len(data), gzip_size(data)))
    rows.sort(key=lambda row: (-row[2], row[0]))

    print(f"Frontend chunk gzip budget: {limit_kib} KiB ({limit_bytes} B)")
    for name, raw_size, gz_size in rows:
        print(f"  {name}: raw {raw_size} B, gzip {gz_size} B ({gz_size / 1024:.2f} KiB)")

    failures = [(name, size) for name, _, size in rows if size > limit_bytes]
    largest_name, _, largest_gzip = rows[0]
    if failures:
        print(
            f"FAIL: {len(failures)} chunk(s) above {limit_kib} KiB gzip "
            f"(limit {limit_bytes} B):",
            file=sys.stderr,
        )
        for name, size in failures:
            print(f"  {name}: {size} B ({size / 1024:.2f} KiB)", file=sys.stderr)
        return 1

    print(
        f"PASS: {len(rows)} chunks checked; largest {largest_name} "
        f"{largest_gzip / 1024:.2f} KiB gzip <= {limit_kib} KiB"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dir",
        type=Path,
        default=DEFAULT_ASSETS_DIR,
        help=f"built assets directory (default: {DEFAULT_ASSETS_DIR})",
    )
    parser.add_argument(
        "--limit-kib",
        type=int,
        default=DEFAULT_LIMIT_KIB,
        help=f"maximum gzip size per chunk in KiB (default: {DEFAULT_LIMIT_KIB})",
    )
    args = parser.parse_args(argv)
    if args.limit_kib <= 0:
        parser.error("--limit-kib must be a positive integer")
    return check_budget(args.dir, args.limit_kib)


if __name__ == "__main__":
    raise SystemExit(main())
