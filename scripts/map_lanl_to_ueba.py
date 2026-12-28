#!/usr/bin/env python3
"""Map LANL Comprehensive Multi-Source Cyber-Security Events (cyber1) to the
Aegis UEBA JSONL format (`aegis-ueba-jsonl-v1`).

The source files are CSV without headers (see LANL cyber1 documentation):
  auth.txt:  time, src_user, dst_user, src_host, dst_host, auth_type,
             logon_type, orientation, success
  proc.txt:  time, user, host, process, action (Start/End)
  flows.txt: time, duration, src_host, src_port, dst_host, dst_port, proto,
             packets, bytes
  dns.txt:   time, src_host, resolved_host

Times are seconds since the start of collection; the mapper anchors them to
`--anchor` (default 2015-01-01T00:00:00Z) and records the choice in the
manifest. Red-team ground truth comes from `redteam.txt`
(time, user, source_host, destination_host). For auth rows the label is
`malicious` only on an exact (time, user, source, destination) match; for
tagged input (`--tagged`: lines prefixed with `M\\t` or `B\\t`) the tag is used.
Untagged non-redteam rows are `unlabeled` unless the caller sampled them with a
tag, so a dataset sample can never invent ground truth.

The mapper is streaming and keeps no dataset in the git tree.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

DATASET_DOI = "10.17021/1179829"
DATASET_LICENSE = "CC0"


def _parse_anchor(value: str) -> datetime:
    text = value.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso_ts(seconds: int, anchor: datetime) -> str:
    dt = anchor + timedelta(seconds=int(seconds))
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _open_text(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def load_redteam(path: str | None) -> tuple[set[tuple[str, str, str, str]], set[str]]:
    keys: set[tuple[str, str, str, str]] = set()
    source_hosts: set[str] = set()
    if not path:
        return keys, source_hosts
    for line in _open_text(path):
        parts = line.rstrip("\r\n").split(",")
        if len(parts) >= 4:
            keys.add(tuple(parts[:4]))
            source_hosts.add(parts[2])
    return keys, source_hosts


def _is_redteam_auth(parts: list[str], keys: set[tuple[str, str, str, str]]) -> bool:
    if len(parts) < 5:
        return False
    t, src_user, dst_user, src_host, dst_host = parts[:5]
    return ((t, src_user, src_host, dst_host) in keys
            or (t, dst_user, src_host, dst_host) in keys)


def _base_row(kind: str, host: str, user: str | None, ts: str, event_id: str,
              label: str, **extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "ts": ts,
        "host": host or "unknown",
        "user": user,
        "session_id": None,
        "kind": kind,
        "process_name": None,
        "process_path": None,
        "command_line": None,
        "label": label,
        "event_id": event_id,
    }
    row.update(extra)
    return row


def map_auth(parts: list[str], idx: int, anchor: datetime, label: str) -> dict[str, Any] | None:
    if len(parts) < 9:
        return None
    time_s, src_user, dst_user, src_host, dst_host, auth_type, logon_type, orientation, success = parts[:9]
    if success.strip() != "Success" or orientation.strip().lower() != "logon":
        return None
    user = src_user.strip() or dst_user.strip()
    if not user or user.upper().startswith("ANONYMOUS"):
        return None
    host = dst_host.strip() or src_host.strip()
    return _base_row(
        "AUTH_LOGON", host, user, _iso_ts(int(time_s), anchor),
        f"lanl:auth:{idx}", label,
        session_id=f"{src_host.strip()}->{dst_host.strip()}",
        src_ip=src_host.strip() or None,
        dst_ip=dst_host.strip() or None,
        auth_type=auth_type.strip() or None,
        direction=orientation.strip() or None,
    )


def map_proc(parts: list[str], idx: int, anchor: datetime, label: str) -> dict[str, Any] | None:
    if len(parts) < 5:
        return None
    time_s, user, host, process, action = parts[:5]
    if action.strip().lower() != "start":
        return None
    return _base_row(
        "PROCESS_CREATED", host, user or None, _iso_ts(int(time_s), anchor),
        f"lanl:proc:{idx}", label,
        process_name=process.strip() or None,
        session_id=f"{host.strip()}:{user.strip()}" if host and user else None,
    )


def map_flow(parts: list[str], idx: int, anchor: datetime, label: str) -> dict[str, Any] | None:
    if len(parts) < 9:
        return None
    time_s, _duration, src_host, src_port, dst_host, dst_port, proto, packets, nbytes = parts[:9]
    return _base_row(
        "NETWORK_FLOW", src_host, None, _iso_ts(int(time_s), anchor),
        f"lanl:flow:{idx}", label,
        src_ip=src_host.strip() or None,
        dst_ip=dst_host.strip() or None,
        dst_port=int(dst_port) if dst_port.isdigit() else None,
        flow_proto=proto.strip() or None,
        flow_packets=int(packets) if packets.isdigit() else None,
        flow_bytes=int(nbytes) if nbytes.isdigit() else None,
    )


def map_dns(parts: list[str], idx: int, anchor: datetime, label: str) -> dict[str, Any] | None:
    if len(parts) < 3:
        return None
    time_s, src_host, resolved_host = parts[:3]
    # LANL dns.txt is (time, source computer, computer resolved). It has no
    # query name or DNS server field; resolved_host is kept in dst_ip and
    # flow_proto=dns lets the rate baseline bucket it as DNS traffic.
    return _base_row(
        "NETWORK_FLOW", src_host, None, _iso_ts(int(time_s), anchor),
        f"lanl:dns:{idx}", label,
        src_ip=src_host.strip() or None,
        dst_ip=resolved_host.strip() or None,
        flow_proto="dns",
    )


MAPPERS = {"auth": map_auth, "proc": map_proc, "flows": map_flow, "dns": map_dns}


def map_rows(source: str, rows: Iterable[str], anchor: datetime,
             redteam_auth: set[tuple[str, str, str, str]], tagged: bool) -> Iterable[dict[str, Any]]:
    mapper = MAPPERS[source]
    for idx, raw in enumerate(rows, start=1):
        line = raw.rstrip("\r\n")
        if not line:
            continue
        tag = None
        if tagged and "\t" in line and line.split("\t", 1)[0] in ("M", "B"):
            tag, line = line.split("\t", 1)
        parts = line.split(",")
        try:
            if source == "auth" and tag is None:
                label = "malicious" if _is_redteam_auth(parts, redteam_auth) else "unlabeled"
            elif tag == "M":
                label = "malicious"
            elif tag == "B":
                label = "benign"
            else:
                label = "unlabeled"
            row = mapper(parts, idx, anchor, label)
        except (ValueError, IndexError):
            continue
        if row is not None:
            yield row


def run(args: argparse.Namespace) -> dict:
    anchor = _parse_anchor(args.anchor)
    redteam_auth, _source_hosts = load_redteam(args.redteam)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    labels, hosts, users = Counter(), Counter(), Counter()
    degraded = 0
    count = 0
    stream = _open_text(args.input) if args.input != "-" else __import__("sys").stdin
    try:
        with out_path.open("w", encoding="utf-8", newline="\n") as handle:
            for row in map_rows(args.source, stream, anchor, redteam_auth, args.tagged):
                if args.limit and count >= args.limit:
                    break
                line = json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
                handle.write(line)
                digest.update(line.encode("utf-8"))
                count += 1
                labels[row["label"]] += 1
                hosts[row["host"]] += 1
                if row.get("user"):
                    users[str(row["user"])] += 1
                if not row.get("user") or not row.get("session_id"):
                    degraded += 1
    finally:
        if args.input != "-":
            stream.close()

    input_sha = None
    if args.input != "-":
        h = hashlib.sha256()
        with open(args.input, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        input_sha = h.hexdigest()

    manifest = {
        "format": "aegis-ueba-jsonl-v1",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": f"lanl-cyber1:{args.source}" + (":tagged-selection" if args.tagged else ""),
        "output": out_path.name,
        "sha256": digest.hexdigest(),
        "rows": count,
        "labels": dict(labels),
        "hosts": len(hosts),
        "users": len(users),
        "degraded_identity_rows": degraded,
        "label_windows": 0,
        "note": ("Labels are LANL redteam ground truth only on exact auth tuples; "
                 "tagged benign rows are a deterministic sample, not a certified negative set."
                 if args.source == "auth" else
                 "Labels come from the supplied M/B tags (or stay unlabeled); "
                 "for proc/flows/dns they are derived around redteam source host/time, not official row-level ground truth."),
        "provenance": {
            "dataset": "LANL Comprehensive Multi-Source Cyber-Security Events (cyber1)",
            "doi": DATASET_DOI,
            "license": DATASET_LICENSE,
            "anchor_utc": args.anchor,
            "input_file": Path(args.input).name if args.input != "-" else "stdin",
            "input_sha256": input_sha,
            "tagged_selection": bool(args.tagged),
            "redteam_auth_keys": len(redteam_auth),
            "redteam_file": Path(args.redteam).name if args.redteam else None,
        },
    }
    manifest_path = Path(args.manifest)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Map LANL cyber1 rows to Aegis UEBA JSONL.")
    ap.add_argument("--source", required=True, choices=sorted(MAPPERS))
    ap.add_argument("--input", required=True, help="LANL CSV file (.gz ok) or '-' for stdin")
    ap.add_argument("--out", required=True)
    ap.add_argument("--manifest")
    ap.add_argument("--redteam", help="redteam.txt or redteam.txt.gz")
    ap.add_argument("--tagged", action="store_true",
                    help="input lines may be prefixed with M\\t (malicious) or B\\t (benign sample)")
    ap.add_argument("--anchor", default="2015-01-01T00:00:00Z")
    ap.add_argument("--limit", type=int, default=0, help="max mapped rows (0 = all)")
    args = ap.parse_args(argv)
    args.manifest = args.manifest or (args.out + ".manifest.json")
    manifest = run(args)
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
