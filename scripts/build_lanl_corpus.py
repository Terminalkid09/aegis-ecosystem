#!/usr/bin/env python3
"""Build the full LANL cyber1 UEBA corpus: auth + proc + flows + dns + redteam.

All four LANL sources are represented. Auth keeps the official row-level
redteam match (exact tuple), already selected by the auth scan. For the other
sources the redteam file has no direct row labels, so labels are derived from
the redteam source host (and destination pair for flows) inside a short time
window and declared in the manifest:

  proc:  host == redteam source_host and |dt| <= proc_window (default 60 s)
  flows: (src_host, dst_host) == (redteam src, dst) and |dt| <= flows_window (60 s)
  dns:   src_host == redteam source_host and |dt| <= dns_window (default 300 s)

Each source also keeps a deterministic benign sample: every Nth raw line
(default 50,000) that is not a redteam match. Selection is written as tagged
TSV (`M\\t...` / `B\\t...`), mapped with `map_lanl_to_ueba.py --tagged`, and all
sources are merged by timestamp into one JSONL corpus. The mapper drops rows
it cannot map (e.g. proc End actions, non-Success auth); manifests keep both
selected raw rows and mapped rows so the difference is visible.

This is a public-dataset diagnostic corpus, not a certified negative set and
not a production detection benchmark: 1:50,000 sampling destroys minute-rate
baselines, and derived labels are not official LANL row-level ground truth.
"""
from __future__ import annotations

import argparse
import bisect
import gzip
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
import map_lanl_to_ueba  # noqa: E402

SOURCES = ("auth", "proc", "flows", "dns")
DEFAULT_WINDOWS = {"proc": 60, "flows": 60, "dns": 300}


def _open_text(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def load_redteam_windows(path: str) -> tuple[dict[str, list[int]], dict[tuple[str, str], list[int]]]:
    """Load redteam.txt(.gz) into sorted per-source and per-pair time lists."""
    by_src: dict[str, list[int]] = defaultdict(list)
    by_pair: dict[tuple[str, str], list[int]] = defaultdict(list)
    for line in _open_text(path):
        parts = line.rstrip("\r\n").split(",")
        if len(parts) < 4:
            continue
        try:
            t = int(parts[0])
        except ValueError:
            continue
        _t, _user, src, dst = parts[:4]
        by_src[src].append(t)
        by_pair[(src, dst)].append(t)
    for values in by_src.values():
        values.sort()
    for values in by_pair.values():
        values.sort()
    return dict(by_src), dict(by_pair)


def near(values: list[int] | None, t: int, window_s: int) -> bool:
    if not values:
        return False
    if window_s <= 0:
        i = bisect.bisect_left(values, t)
        return i < len(values) and values[i] == t
    i = bisect.bisect_left(values, t - window_s)
    return i < len(values) and values[i] <= t + window_s


def derived_malicious(
    source: str,
    parts: list[str],
    by_src: dict[str, list[int]],
    by_pair: dict[tuple[str, str], list[int]],
    windows: dict[str, int],
) -> bool:
    """Return True when a row matches the declared redteam-derived rule."""
    if source == "auth":
        return False  # auth labels come from exact redteam tuples via the mapper
    if len(parts) < 3:
        return False
    try:
        t = int(parts[0])
    except ValueError:
        return False
    if source == "proc":
        if len(parts) < 5:
            return False
        host = parts[2]
        return near(by_src.get(host), t, windows["proc"])
    if source == "flows":
        if len(parts) < 9:
            return False
        return near(by_pair.get((parts[2], parts[4])), t, windows["flows"])
    if source == "dns":
        return near(by_src.get(parts[1]), t, windows["dns"])
    return False


def select_tagged(
    source: str,
    input_path: str,
    out_path: Path,
    redteam: str,
    windows: dict[str, int],
    sample_rate: int = 50_000,
) -> dict[str, Any]:
    """Select all redteam-derived rows plus every Nth raw line as benign."""
    if sample_rate <= 0:
        raise ValueError("sample_rate must be > 0")
    by_src, by_pair = load_redteam_windows(redteam)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    total = written_m = written_b = malformed = 0
    digest = hashlib.sha256()
    with _open_text(input_path) as fh, out_path.open("w", encoding="utf-8", newline="\n") as out:
        for line_no, raw in enumerate(fh, start=1):
            line = raw.rstrip("\r\n")
            if not line:
                continue
            total += 1
            parts = line.split(",")
            try:
                int(parts[0])
            except (ValueError, IndexError):
                malformed += 1
                continue
            if derived_malicious(source, parts, by_src, by_pair, windows):
                tag = "M"
                written_m += 1
            elif line_no % sample_rate == 0:
                tag = "B"
                written_b += 1
            else:
                continue
            record = f"{tag}\t{line}\n"
            out.write(record)
            digest.update(record.encode("utf-8"))
    return {
        "source": source,
        "input_file": Path(input_path).name,
        "output_file": out_path.name,
        "sha256": digest.hexdigest(),
        "raw_lines": total,
        "malformed_lines": malformed,
        "selected_malicious": written_m,
        "selected_benign": written_b,
        "sample_rate": sample_rate,
        "window_s": windows.get(source, 0),
        "rule": _rule_text(source, windows),
    }


def _rule_text(source: str, windows: dict[str, int]) -> str:
    if source == "auth":
        return "official redteam exact (time, user, src_host, dst_host) tuple; existing auth scan"
    if source == "proc":
        return f"host == redteam source_host and |dt| <= {windows['proc']} s"
    if source == "flows":
        return (f"(src_host, dst_host) == redteam (src, dst) and |dt| <= "
                f"{windows['flows']} s")
    if source == "dns":
        return f"src_host == redteam source_host and |dt| <= {windows['dns']} s"
    return ""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def merge_jsonl(inputs: dict[str, Path], out_path: Path) -> dict[str, Any]:
    """Merge per-source JSONL files sorted by ts (stable source order)."""
    rows: list[tuple[str, int, int, dict[str, Any]]] = []
    for src_order, source in enumerate(SOURCES):
        path = inputs[source]
        for row_order, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
            if line.strip():
                rows.append((json.loads(line)["ts"], src_order, row_order, json.loads(line)))
    rows.sort(key=lambda item: (item[0], item[1], item[2]))
    labels: Counter = Counter()
    hosts: set[str] = set()
    users: set[str] = set()
    kinds: Counter = Counter()
    digest = hashlib.sha256()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as out:
        for _ts, _src_order, _row_order, row in rows:
            line = json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
            out.write(line)
            digest.update(line.encode("utf-8"))
            labels[str(row.get("label") or "unlabeled")] += 1
            kinds[str(row.get("kind") or "")] += 1
            hosts.add(str(row.get("host") or "unknown"))
            if row.get("user"):
                users.add(str(row["user"]))
    return {
        "rows": len(rows),
        "labels": dict(labels),
        "kinds": dict(kinds),
        "hosts": len(hosts),
        "users": len(users),
        "sha256": digest.hexdigest(),
    }


def run(args: argparse.Namespace) -> dict[str, Any]:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    base = Path(args.base)
    redteam = args.redteam or str(base / "redteam.txt.gz")
    windows = {
        "proc": args.proc_window,
        "flows": args.flows_window,
        "dns": args.dns_window,
    }
    per_source: dict[str, Any] = {}
    jsonl_inputs: dict[str, Path] = {}

    if args.auth_jsonl:
        auth_jsonl = Path(args.auth_jsonl)
        if not auth_jsonl.is_file():
            raise SystemExit(f"auth JSONL not found: {auth_jsonl}")
        jsonl_inputs["auth"] = auth_jsonl
        auth_manifest_path = auth_jsonl.with_suffix(".manifest.json")
        auth_manifest = (
            json.loads(auth_manifest_path.read_text(encoding="utf-8"))
            if auth_manifest_path.is_file() else {}
        )
        per_source["auth"] = {
            "input_file": auth_jsonl.name,
            "output_file": auth_jsonl.name,
            "sha256": _sha256_file(auth_jsonl),
            "rule": _rule_text("auth", windows),
            "source_manifest": auth_manifest_path.name if auth_manifest else None,
            "rows": auth_manifest.get("rows"),
            "labels": auth_manifest.get("labels"),
            "provenance": auth_manifest.get("provenance"),
        }
    else:
        auth_selected = Path(args.auth_selected or (base / "auth-selected.tsv"))
        if not auth_selected.is_file():
            raise SystemExit(f"auth selection not found: {auth_selected}")
        auth_jsonl_out = out_dir / "lanl-auth-ueba.jsonl"
        auth_manifest_out = out_dir / "lanl-auth-ueba.manifest.json"
        ns = argparse.Namespace(
            source="auth", input=str(auth_selected), out=str(auth_jsonl_out),
            manifest=str(auth_manifest_out), redteam=redteam, tagged=True,
            anchor=args.anchor, limit=0,
        )
        manifest = map_lanl_to_ueba.run(ns)
        jsonl_inputs["auth"] = auth_jsonl_out
        per_source["auth"] = {
            "selected_tsv": auth_selected.name,
            "input_file": auth_jsonl_out.name,
            "output_file": auth_jsonl_out.name,
            "sha256": manifest["sha256"],
            "rule": _rule_text("auth", windows),
            "rows": manifest["rows"],
            "labels": manifest["labels"],
            "selected_malicious": None,
            "selected_benign": None,
        }

    for source in ("proc", "flows", "dns"):
        selected_path = out_dir / f"lanl-{source}-selected.tsv"
        selection = select_tagged(
            source, str(base / f"{source}.txt.gz"), selected_path,
            redteam, windows, args.sample_rate or 50_000,
        )
        jsonl_path = out_dir / f"lanl-{source}-ueba.jsonl"
        manifest_path = out_dir / f"lanl-{source}-ueba.manifest.json"
        ns = argparse.Namespace(
            source=source, input=str(selected_path), out=str(jsonl_path),
            manifest=str(manifest_path), redteam=redteam, tagged=True,
            anchor=args.anchor, limit=0,
        )
        manifest = map_lanl_to_ueba.run(ns)
        jsonl_inputs[source] = jsonl_path
        per_source[source] = {
            **selection,
            "input_sha256": manifest["provenance"]["input_sha256"],
            "mapped_rows": manifest["rows"],
            "mapped_labels": manifest["labels"],
            "source_manifest": manifest_path.name,
        }

    combined_path = out_dir / "lanl-cyber1-ueba.jsonl"
    merged = merge_jsonl(jsonl_inputs, combined_path)
    sources = {
        src: {
            k: v for k, v in per_source[src].items()
            if k != "provenance"
        }
        for src in SOURCES
    }
    manifest = {
        "format": "aegis-ueba-jsonl-v1",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": "lanl-cyber1:auth+proc+flows+dns+redteam",
        "output": combined_path.name,
        "sha256": merged["sha256"],
        "rows": merged["rows"],
        "labels": merged["labels"],
        "kinds": merged["kinds"],
        "hosts": merged["hosts"],
        "users": merged["users"],
        "sources": sources,
        "rules": {src: _rule_text(src, windows) for src in SOURCES},
        "windows_s": windows,
        "sample_rate": args.sample_rate,
        "note": (
            "Auth labels are official LANL redteam exact tuples; proc/flows/dns labels "
            "are derived from redteam source host/pair and time windows, not official "
            "row-level ground truth. Benign rows are a deterministic 1:N sample of raw "
            "lines, not a certified negative set. 1:50,000 sampling invalidates "
            "minute-rate baselines; results are public-dataset diagnostic only."
        ),
        "provenance": {
            "dataset": "LANL Comprehensive Multi-Source Cyber-Security Events (cyber1)",
            "doi": "10.17021/1179829",
            "license": "CC0",
            "anchor_utc": args.anchor,
            "redteam_file": Path(redteam).name,
            "redteam_sha256": _sha256_file(Path(redteam)),
            "source_archives": {
                src: {
                    "file": f"{src}.txt.gz",
                    "sha256": _sha256_file(base / f"{src}.txt.gz"),
                }
                for src in ("proc", "flows", "dns")
            },
            "auth_corpus_sha256": per_source["auth"]["sha256"],
            "per_source_selected_tsv": {
                src: per_source[src].get("output_file")
                for src in SOURCES if src != "auth"
            },
        },
    }
    manifest_path = out_dir / "lanl-cyber1-ueba.manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", required=True, help="directory with LANL cyber1 .txt.gz files")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--redteam", help="redteam.txt or redteam.txt.gz (default <base>/redteam.txt.gz)")
    ap.add_argument("--auth-jsonl", help="existing auth UEBA JSONL to reuse")
    ap.add_argument("--auth-selected", help="auth tagged TSV if --auth-jsonl is not used")
    ap.add_argument("--sample-rate", type=int, default=50_000)
    ap.add_argument("--proc-window", type=int, default=DEFAULT_WINDOWS["proc"])
    ap.add_argument("--flows-window", type=int, default=DEFAULT_WINDOWS["flows"])
    ap.add_argument("--dns-window", type=int, default=DEFAULT_WINDOWS["dns"])
    ap.add_argument("--anchor", default="2015-01-01T00:00:00Z")
    args = ap.parse_args(argv)
    manifest = run(args)
    print(json.dumps({
        "output": manifest["output"], "rows": manifest["rows"],
        "labels": manifest["labels"], "sha256": manifest["sha256"],
        "sources": {s: manifest["sources"][s].get("mapped_rows", manifest["sources"][s].get("rows"))
                    for s in SOURCES},
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
