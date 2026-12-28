#!/usr/bin/env python3
"""U0: export real Aegis events to the UEBA JSONL format with a manifest.

Inputs:
  --db-url URL        Aegis PostgreSQL/SQLite URL (siem_events table)
  --input-jsonl PATH  already-exported raw event JSONL (normalized here)

Optional labels:
  --labels PATH       JSONL of {"host": "...", "start": ISO, "end": ISO, "label": "malicious|benign"}
                      Rows outside a labelled window stay "unlabeled".

The manifest records SHA-256, row count, label distribution, hosts/users and
data-quality counts. It never invents labels and never writes passwords.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return str(value)


def _parse_ts(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not value:
        return None
    try:
        text = str(value).strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _load_labels(path: str | None) -> list[dict]:
    if not path:
        return []
    windows = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            start, end = _parse_ts(row.get("start")), _parse_ts(row.get("end"))
            if row.get("host") and row.get("label") and start and end:
                windows.append({"host": str(row["host"]), "start": start, "end": end,
                                "label": str(row["label"])})
    return windows


def _label_for(ts: datetime | None, host: str, windows: list[dict], default: str = "unlabeled") -> str:
    if ts is None:
        return default
    for window in windows:
        if window["host"] in (host, "*") and window["start"] <= ts <= window["end"]:
            return window["label"]
    return default


def _normalize(raw: dict, windows: list[dict]) -> dict:
    ts = _parse_ts(raw.get("ts") or raw.get("time") or raw.get("timestamp"))
    host = str(raw.get("host") or raw.get("hostname") or "unknown")
    user = raw.get("user")
    if isinstance(user, dict):
        user = user.get("name")
    session_id = raw.get("session_id")
    kind = str(raw.get("kind") or raw.get("event_type") or "").upper()
    process_name = raw.get("process_name") or (raw.get("process") or {}).get("name")
    process_path = raw.get("process_path") or (raw.get("process") or {}).get("path")
    command_line = raw.get("command_line") or (raw.get("process") or {}).get("command_line")
    if not kind:
        kind = "PROCESS_CREATED" if process_name else "EVENT"
    label = raw.get("label") if raw.get("label") not in (None, "", "unlabeled") else _label_for(ts, host, windows)
    row = {
        "ts": _iso(ts),
        "host": host,
        "user": user,
        "session_id": session_id,
        "kind": kind,
        "process_name": process_name,
        "process_path": process_path,
        "command_line": command_line,
        "label": label,
    }
    # Keep optional flow fields when present so DNS/TCP baselines can be replayed.
    for key in ("dst_ip", "dns_qname", "src_ip", "dst_port", "event_id"):
        if raw.get(key) is not None:
            row[key] = raw.get(key)
    return row


def _rows_from_db(db_url: str, since: datetime | None, until: datetime | None, limit: int) -> Iterable[dict]:
    from sqlalchemy import create_engine, text
    url = db_url
    if url.startswith("postgresql+asyncpg://"):
        url = url.replace("postgresql+asyncpg://", "postgresql+psycopg2://", 1)
    elif url.startswith("sqlite+aiosqlite://"):
        url = url.replace("sqlite+aiosqlite://", "sqlite://", 1)
    engine = create_engine(url)
    sql = "SELECT time, hostname, user, process_name, process_path, command_line, source_type, category, extra, event_id FROM siem_events"
    clauses, params = [], {"limit": int(limit)}
    if since:
        clauses.append("time >= :since")
        params["since"] = since
    if until:
        clauses.append("time <= :until")
        params["until"] = until
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY time ASC LIMIT :limit"
    with engine.connect() as conn:
        for row in conn.execute(text(sql), params).mappings():
            extra = row.get("extra")
            if isinstance(extra, str):
                try:
                    extra = json.loads(extra)
                except ValueError:
                    extra = {}
            extra = extra if isinstance(extra, dict) else {}
            kind = "PROCESS_CREATED" if row.get("process_name") else str(row.get("category") or "EVENT").upper()
            yield {
                "ts": row.get("time"), "host": row.get("hostname") or "unknown",
                "user": row.get("user"), "session_id": extra.get("session_id") or extra.get("sessionId"),
                "kind": kind, "process_name": row.get("process_name"),
                "process_path": row.get("process_path"), "command_line": row.get("command_line"),
                "event_id": row.get("event_id"), "dst_ip": extra.get("dst_ip"),
                "dns_qname": extra.get("dns_qname"),
            }


def export(input_jsonl: str | None, db_url: str | None, output: str, manifest_path: str,
           labels_path: str | None = None, since: datetime | None = None,
           until: datetime | None = None, limit: int = 1_000_000) -> dict:
    windows = _load_labels(labels_path)
    if input_jsonl:
        source_rows = []
        with open(input_jsonl, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                source_rows.append(json.loads(line))
        source = f"jsonl:{Path(input_jsonl).name}"
    elif db_url:
        source_rows = list(_rows_from_db(db_url, since, until, limit))
        source = "database:siem_events"
    else:
        raise SystemExit("provide --input-jsonl or --db-url")

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    labels, hosts, users, degraded = Counter(), Counter(), Counter(), 0
    count = 0
    with out_path.open("w", encoding="utf-8", newline="\n") as handle:
        for raw in source_rows:
            row = _normalize(raw, windows)
            line = json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
            handle.write(line)
            digest.update(line.encode("utf-8"))
            count += 1
            labels[row["label"]] += 1
            hosts[row["host"]] += 1
            if row["user"]:
                users[str(row["user"])] += 1
            if not row["user"] or not row["session_id"]:
                degraded += 1
    manifest = {
        "format": "aegis-ueba-jsonl-v1",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": source,
        "output": out_path.name,
        "sha256": digest.hexdigest(),
        "rows": count,
        "labels": dict(labels),
        "hosts": len(hosts),
        "users": len(users),
        "degraded_identity_rows": degraded,
        "label_windows": len(windows),
        "note": "Operator labels are never invented; rows without a label window stay unlabeled.",
    }
    Path(manifest_path).parent.mkdir(parents=True, exist_ok=True)
    Path(manifest_path).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Export Aegis events to the UEBA JSONL corpus format.")
    parser.add_argument("--input-jsonl")
    parser.add_argument("--db-url", default=os.environ.get("DATABASE_URL"))
    parser.add_argument("--output", required=True)
    parser.add_argument("--manifest")
    parser.add_argument("--labels")
    parser.add_argument("--since")
    parser.add_argument("--until")
    parser.add_argument("--limit", type=int, default=1_000_000)
    args = parser.parse_args(argv)
    manifest_path = args.manifest or (args.output + ".manifest.json")
    manifest = export(
        args.input_jsonl, args.db_url, args.output, manifest_path, args.labels,
        _parse_ts(args.since), _parse_ts(args.until), args.limit,
    )
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
