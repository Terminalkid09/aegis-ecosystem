#!/usr/bin/env python3
"""Build a redacted operational process-creation corpus from local capture raw data.

The raw capture lives in ``.tmp/operational-corpus/raw`` and is never committed.
This builder:

* reads the elevated Windows Event Log capture (Security 4688) and the private
  ETW v2 process capture;
* redacts host/user/SID/email/profile-path/IP values before writing anything;
* labels only processes that belong to the declared safe simulation actions
  (direct script row or a descendant of its PID chain); all other rows are
  background benign;
* writes the split corpus expected by ``scripts/detection_quality_corpus.py``
  (``benign.jsonl`` + ``suspicious.jsonl``) plus ``manifest.json`` with SHA-256
  hashes, provenance and redaction counters.

No malware is executed, no network egress is created, and raw records are not
copied into the output.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RAW_DIR = ROOT / ".tmp" / "operational-corpus" / "raw"

SID_RE = re.compile(r"\bS-1-\d+(?:-\d+)+\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
WIN_USER_PATH_RE = re.compile(r"(?i)([A-Za-z]:[\\/]Users[\\/])([^\\/\s\"']+)")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DEVICE_PATH_RE = re.compile(r"(?i)^\\Device\\HarddiskVolume\d+\\")
ISO_FRACTION_RE = re.compile(r"(\.\d{6})\d+")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_ts(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value or "").strip()
        if not text:
            return None
        text = ISO_FRACTION_RE.sub(r"\1", text.replace("Z", "+00:00"))
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _basename(path: Any) -> str | None:
    if not path:
        return None
    text = str(path).replace("\\", "/").rstrip("/")
    name = text.rsplit("/", 1)[-1].strip()
    return name or None


def _hex_int(value: Any) -> int | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text, 10)
    except ValueError:
        return None


class Redactor:
    """Deterministic redaction for known capture identity and common PII forms."""

    def __init__(self, host: str, user: str):
        self.host = (host or "").strip()
        self.user = (user or "").strip().split("\\")[-1]
        self.counts: Counter[str] = Counter()
        self.domains = {host.split(".")[0].upper()} if host else set()

    def text(self, value: Any) -> str | None:
        if value is None:
            return None
        text = str(value)
        if not text:
            return text

        def _sub(rule: str, pattern: re.Pattern[str] | str, repl: Any, flags: int = 0) -> str:
            nonlocal text
            if isinstance(pattern, str):
                text, n = re.subn(pattern, repl, text, flags=flags)
            else:
                text, n = pattern.subn(repl, text)
            if n:
                self.counts[rule] += n
            return text

        # Domain\user pair first, so both parts are covered consistently.
        if self.user:
            _sub(
                "domain_user",
                re.compile(rf"(?i)\b{re.escape(self.host) or 'LOCAL'}\\{re.escape(self.user)}\b"),
                lambda _m: "opcap-host\\opcap-user",
            )
        _sub("email", EMAIL_RE, "<redacted-email>")
        _sub("sid", SID_RE, "S-1-5-21-REDACTED")
        _sub("windows_user_path", WIN_USER_PATH_RE, lambda m: f"{m.group(1)}opcap-user")
        if self.user and len(self.user) >= 2:
            _sub(
                "username",
                re.compile(rf"(?i)(?<![A-Za-z0-9]){re.escape(self.user)}(?![A-Za-z0-9])"),
                "opcap-user",
            )
        if self.host and len(self.host) >= 2:
            _sub(
                "hostname",
                re.compile(rf"\b{re.escape(self.host)}\b"),
                "opcap-host",
            )
        _sub("ipv4", IPV4_RE, "<redacted-ip>")
        return text

    def any(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.any(item) for item in value]
        if isinstance(value, dict):
            return {key: self.any(item) for key, item in value.items()}
        return value


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_jsonl(path: Path, malformed: Counter[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            malformed["invalid_json"] += 1
            continue
        if not isinstance(row, dict):
            malformed["non_object"] += 1
            continue
        rows.append(row)
    return rows


def _simulation_programs(labels: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    programs: list[dict[str, Any]] = []
    records = labels.get("records") or []
    for record in records:
        action = record.get("action") or {}
        start = _parse_ts(action.get("started_utc"))
        end = _parse_ts(action.get("ended_utc")) or start
        if start is None:
            continue
        script_name = _basename(action.get("script_path")) or ""
        marker = str(record.get("marker") or "")
        programs.append({
            "scenario": str(record.get("scenario") or "unknown"),
            "label": str(record.get("label") or "benign"),
            "expected_rule": record.get("expected_rule"),
            "script_name": script_name,
            "marker": marker,
            "start": start,
            "end": end,
        })
    programs.sort(key=lambda item: item["start"])
    return programs, labels


def _program_for_text(text: str, programs: list[dict[str, Any]]) -> dict[str, Any] | None:
    lowered = (text or "").lower()
    for program in programs:
        script = program["script_name"].lower()
        marker = program["marker"].lower()
        if (script and script in lowered) or (marker and marker in lowered):
            return program
    return None


def _window_bounds(programs: list[dict[str, Any]], margin_seconds: int = 5) -> tuple[datetime | None, datetime | None]:
    if not programs:
        return None, None
    margin = timedelta(seconds=margin_seconds)
    return min(p["start"] for p in programs) - margin, max(p["end"] for p in programs) + margin


def _map_eventlog(
    record: dict[str, Any],
    redactor: Redactor,
    host: str,
    programs: list[dict[str, Any]],
    window: tuple[datetime | None, datetime | None],
    stats: Counter[str],
) -> dict[str, Any] | None:
    if record.get("Id") != 4688 or record.get("Channel") != "Security":
        stats["skipped_non_4688"] += 1
        return None
    data = record.get("EventData") or {}
    stamp = _parse_ts(record.get("TimeCreated"))
    if stamp is None:
        stats["skipped_missing_timestamp"] += 1
        return None
    image = data.get("NewProcessName")
    command_line = data.get("CommandLine")
    if not image and not command_line:
        stats["skipped_missing_process"] += 1
        return None
    user_name = str(data.get("SubjectUserName") or "").strip()
    domain_name = str(data.get("SubjectDomainName") or "").strip()
    user = f"{domain_name}\\{user_name}".strip("\\") if user_name else ""
    pid = _hex_int(data.get("NewProcessId"))
    ppid = _hex_int(data.get("ProcessId"))
    event = {
        "agent_id": "opcap-windows-eventlog",
        "timestamp": _iso_utc(stamp),
        "event_type": "PROCESS_CREATED",
        "hostname": redactor.text(record.get("Computer") or host) or "opcap-host",
        "os": "Windows",
        "pid": pid,
        "parent_pid": ppid,
        "process_name": redactor.text(_basename(image)),
        "process_path": redactor.text(image),
        "parent_process_name": redactor.text(_basename(data.get("ParentProcessName"))),
        "command_line": redactor.text(command_line),
        "user": redactor.text(user) if user else None,
        "provenance": "windows-eventlog",
        "quality": "ok",
    }
    clean = {key: value for key, value in event.items() if value is not None}
    if clean.get("process_path") and len(clean["process_path"]) > 1024:
        clean["process_path"] = clean["process_path"][:1024]
        clean["quality"] = "truncated:process_path"
    if clean.get("command_line") and len(clean["command_line"]) > 4096:
        clean["command_line"] = clean["command_line"][:4096]
        clean["quality"] = "truncated:command_line"
    return {"event": clean, "stamp": stamp, "pid": pid, "ppid": ppid, "raw": record}


def _assign_label(
    row: dict[str, Any],
    pid_rows: dict[int, dict[str, Any]],
    direct_programs: dict[int, dict[str, Any]],
    programs: list[dict[str, Any]],
    window: tuple[datetime | None, datetime | None],
) -> dict[str, Any] | None:
    program = _program_for_text(str(row["event"].get("command_line") or ""), programs)
    if program is None:
        # Fall back to the exact script path in the command line; markers are
        # listed in the label file as an additional attribution signal.
        program = _program_for_text(str(row["event"].get("process_path") or ""), programs)
    if program is not None:
        # The PowerShell row that launches the simulation script is the test
        # harness, not the ATT&CK technique itself. Remember its PID so its
        # descendants are attributed, but leave the harness row as benign
        # background activity.
        if row["pid"] is not None:
            direct_programs[row["pid"]] = program
        return None
    start, end = window
    if start is None or end is None or not (start <= row["stamp"] <= end):
        return None
    seen: set[int] = set()
    parent = row["ppid"]
    for _ in range(20):
        if parent is None or parent in seen:
            break
        seen.add(parent)
        if parent in direct_programs:
            return direct_programs[parent] or None
        parent_row = pid_rows.get(parent)
        parent = parent_row["ppid"] if parent_row else None
    return None


def _map_etw(
    record: dict[str, Any],
    redactor: Redactor,
    host: str,
    window: tuple[datetime | None, datetime | None],
    stats: Counter[str],
) -> dict[str, Any] | None:
    if record.get("event_type") != "PROCESS_CREATED":
        stats["skipped_non_process_created"] += 1
        return None
    ts_ns = record.get("ts_wall_ns")
    try:
        stamp = datetime.fromtimestamp(int(ts_ns) / 1_000_000_000, tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        stats["skipped_missing_timestamp"] += 1
        return None
    start, end = window
    if start is not None and end is not None and start <= stamp <= end:
        # ETW has no command line, so simulation-window rows cannot be
        # attributed to a simulation script without guessing.
        stats["excluded_simulation_window"] += 1
        return None
    filename = str(record.get("filename") or "")
    filename = DEVICE_PATH_RE.sub(lambda _m: "C:\\", filename).replace("\\SystemRoot\\", "C:\\Windows\\")
    process_name = _basename(record.get("comm") or filename)
    if not process_name and not filename:
        stats["skipped_missing_process"] += 1
        return None
    event = {
        "agent_id": "opcap-etw",
        "timestamp": _iso_utc(stamp),
        "event_type": "PROCESS_CREATED",
        "hostname": redactor.text(host) or "opcap-host",
        "os": "Windows",
        "pid": int(record["pid"]) if record.get("pid") is not None else None,
        "parent_pid": int(record["ppid"]) if record.get("ppid") is not None else None,
        "process_name": redactor.text(process_name),
        "process_path": redactor.text(filename) if filename else None,
        "provenance": "etw-v2",
        "quality": "etw-no-command-line",
    }
    clean = {key: value for key, value in event.items() if value is not None}
    if clean.get("process_path") and len(clean["process_path"]) > 1024:
        clean["process_path"] = clean["process_path"][:1024]
        clean["quality"] = "truncated:process_path"
    return {"event": clean, "stamp": stamp}


def _validate_event(event: dict[str, Any]) -> dict[str, Any]:
    from app.api.schemas.common import EventSchema

    parsed = EventSchema(**event)
    dumped = parsed.model_dump(mode="json", by_alias=False, exclude_none=True)
    # Keep the stable provenance/quality labels even after pydantic dump.
    for key in ("provenance", "quality"):
        if key in event and key not in dumped:
            dumped[key] = event[key]
    return dumped


def _forbidden_findings(rows: list[dict[str, Any]], forbidden: list[re.Pattern[str]]) -> list[str]:
    findings: list[str] = []
    for index, row in enumerate(rows):
        text = json.dumps(row, ensure_ascii=False)
        for pattern in forbidden:
            if pattern.search(text):
                findings.append(f"row {index}: {pattern.pattern}")
                break
    return findings


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> tuple[str, int]:
    text = "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in rows)
    raw = text.encode("utf-8")
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest(), len(rows)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    parser.add_argument("--out", type=Path, required=True,
                        help="Output split corpus directory (benign.jsonl, suspicious.jsonl, manifest.json)")
    parser.add_argument("--allow-incomplete", action="store_true",
                        help="Allow a build before the planned 24h capture end; the manifest records it")
    parser.add_argument("--min-rows", type=int, default=1)
    args = parser.parse_args()

    raw_dir = args.raw_dir
    events_path = raw_dir / "windows-events.jsonl"
    etw_path = raw_dir / "etw-events.jsonl"
    labels_path = raw_dir / "simulation-labels.json"
    meta_path = raw_dir / "capture-meta.json"
    etw_meta_path = raw_dir / "etw-meta.json"
    status_path = raw_dir / "capture-status.json"
    etw_status_path = raw_dir / "etw-status.json"
    for required in (events_path, etw_path, labels_path, meta_path, etw_meta_path):
        if not required.exists():
            raise SystemExit(f"missing raw input: {required}")

    meta = _load_json(meta_path)
    etw_meta = _load_json(etw_meta_path)
    labels = _load_json(labels_path)
    status = _load_json(status_path) if status_path.exists() else {}
    etw_status = _load_json(etw_status_path) if etw_status_path.exists() else {}

    host = str(meta.get("host") or etw_meta.get("host") or "opcap-host")
    raw_user = str(meta.get("user") or etw_meta.get("user") or "")
    redactor = Redactor(host, raw_user)
    programs, _ = _simulation_programs(labels)
    programs = [p for p in programs if p["label"] in {"malicious", "benign"}]
    window = _window_bounds(programs)
    now = datetime.now(timezone.utc)
    planned_ends = [
        _parse_ts(meta.get("planned_end_utc")),
        _parse_ts(etw_meta.get("planned_end_utc")),
    ]
    planned_ends = [item for item in planned_ends if item is not None]
    capture_complete = bool(
        planned_ends
        and max(planned_ends) <= now
        and not status.get("running", False)
        and not etw_status.get("running", False)
    )
    if not capture_complete and not args.allow_incomplete:
        raise SystemExit(
            "capture is not complete (planned_end_utc is still in the future or workers are running); "
            "pass --allow-incomplete for a partial test build"
        )

    malformed: Counter[str] = Counter()
    eventlog_raw = _load_jsonl(events_path, malformed)
    etw_raw = _load_jsonl(etw_path, malformed)

    stats: Counter[str] = Counter()
    rows: list[dict[str, Any]] = []
    eventlog_rows: list[dict[str, Any]] = []
    for raw_record in eventlog_raw:
        mapped = _map_eventlog(raw_record, redactor, host, programs, window, stats)
        if mapped is not None:
            eventlog_rows.append(mapped)
    eventlog_rows.sort(key=lambda row: row["stamp"])
    pid_rows: dict[int, dict[str, Any]] = {}
    for row in eventlog_rows:
        if row["pid"] is not None:
            pid_rows[row["pid"]] = row
    direct_programs: dict[int, dict[str, Any]] = {}
    scenario_counts: dict[str, Counter[str]] = defaultdict(Counter)
    for row in eventlog_rows:
        program = _assign_label(row, pid_rows, direct_programs, programs, window)
        label = program["label"] if program else "benign"
        scenario = program["scenario"] if program else None
        if program:
            scenario_counts[scenario]["rows"] += 1
            scenario_counts[scenario][label] += 1
        event = _validate_event(row["event"])
        corpus_row: dict[str, Any] = {"label": label, "event": event}
        if scenario:
            corpus_row["scenario"] = scenario
        rows.append(corpus_row)
        stats["eventlog_4688"] += 1

    for raw_record in etw_raw:
        mapped = _map_etw(raw_record, redactor, host, window, stats)
        if mapped is None:
            continue
        event = _validate_event(mapped["event"])
        rows.append({"label": "benign", "event": event})
        stats["etw_process_created"] += 1

    rows.sort(key=lambda row: (str(row["event"].get("timestamp") or ""), str(row["event"].get("agent_id") or ""),
                               int(row["event"].get("pid") or 0)))
    benign_rows = [row for row in rows if row["label"] == "benign"]
    suspicious_rows = [row for row in rows if row["label"] == "malicious"]
    if len(rows) < args.min_rows:
        raise SystemExit(f"corpus has {len(rows)} rows, below --min-rows {args.min_rows}")
    if not suspicious_rows:
        raise SystemExit("no simulation-labelled malicious rows were found; refusing to emit a misleading corpus")

    forbidden = [
        re.compile(r"(?i)ilysm"),
        re.compile(r"S-1-5-21-\d+-\d+-\d+-\d+"),
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        re.compile(r"(?i)C:[\\/]Users[\\/](?!opcap-user\b)[^\\/\s\"']+"),
    ]
    findings = _forbidden_findings(rows, forbidden)
    if findings:
        raise SystemExit("redaction self-check failed: " + "; ".join(findings[:5]))

    args.out.mkdir(parents=True, exist_ok=True)
    benign_meta = _write_jsonl(args.out / "benign.jsonl", benign_rows)
    suspicious_meta = _write_jsonl(args.out / "suspicious.jsonl", suspicious_rows)
    combined = hashlib.sha256()
    for name, (digest, _count) in (("benign.jsonl", benign_meta), ("suspicious.jsonl", suspicious_meta)):
        combined.update(name.encode() + b"\0" + bytes.fromhex(digest))

    scenario_summary = []
    for program in programs:
        counts = scenario_counts.get(program["scenario"], Counter())
        scenario_summary.append({
            "scenario": program["scenario"],
            "label": program["label"],
            "expected_rule": program["expected_rule"],
            "matched_rows": int(counts["rows"]),
            "malicious_rows": int(counts["malicious"]),
            "benign_rows": int(counts["benign"]),
            "started_utc": _iso_utc(program["start"]),
            "ended_utc": _iso_utc(program["end"]),
        })

    manifest = {
        "schema": "aegis.operational.corpus.manifest.v1",
        "generated_utc": _iso_utc(now),
        "capture_complete": capture_complete,
        "partial_build_allowed": bool(args.allow_incomplete),
        "corpus": {
            "directory": str(args.out),
            "sha256": combined.hexdigest(),
            "samples": len(rows),
            "benign": len(benign_rows),
            "malicious": len(suspicious_rows),
            "files": {
                "benign.jsonl": {"lines": benign_meta[1], "sha256": benign_meta[0], "bytes": (args.out / "benign.jsonl").stat().st_size},
                "suspicious.jsonl": {"lines": suspicious_meta[1], "sha256": suspicious_meta[0], "bytes": (args.out / "suspicious.jsonl").stat().st_size},
            },
        },
        "provenance": {
            "builder": "scripts/build_operational_corpus.py",
            "builder_sha256": _sha256_file(Path(__file__)),
            "host_redacted": "opcap-host",
            "capture_eventlog": {
                "capture_id": meta.get("capture_id"),
                "schema": meta.get("schema"),
                "started_utc": meta.get("started_utc"),
                "planned_end_utc": meta.get("planned_end_utc"),
                "status_running": bool(status.get("running", False)),
                "raw_file_sha256": _sha256_file(events_path),
                "raw_file_bytes": events_path.stat().st_size,
            },
            "capture_etw": {
                "capture_id": etw_meta.get("capture_id"),
                "schema": etw_meta.get("schema"),
                "started_utc": etw_meta.get("started_utc"),
                "planned_end_utc": etw_meta.get("planned_end_utc"),
                "helper_sha256": etw_meta.get("helper_sha256"),
                "status_running": bool(etw_status.get("running", False)),
                "raw_file_sha256": _sha256_file(etw_path),
                "raw_file_bytes": etw_path.stat().st_size,
            },
            "simulation_labels": {
                "schema": labels.get("schema"),
                "sha256": _sha256_file(labels_path),
                "note": labels.get("note"),
            },
        },
        "labels": {
            "rule": "The PowerShell launcher row of each safe simulation script is the benign test harness. Only its descendant processes (attributed through the 4688 PID chain) are labelled from simulation-labels.json; all other captured processes are background benign. ETW rows inside the simulation window are excluded because ETW has no command line to attribute them safely.",
            "scenarios": scenario_summary,
        },
        "redaction": {
            "rules": ["domain_user", "email", "sid", "windows_user_path", "username", "hostname", "ipv4"],
            "counts": dict(sorted(redactor.counts.items())),
            "raw_values_committed": False,
            "self_check": "passed (no capture username/email/SID/profile path found in output)",
        },
        "processing": {
            "eventlog_raw_lines": len(eventlog_raw),
            "etw_raw_lines": len(etw_raw),
            "malformed_raw_lines": dict(malformed),
            "stats": dict(sorted(stats.items())),
            "only_process_created_rows_emitted": True,
        },
        "limits": [
            "Redacted local Windows laptop capture; raw records remain local under .tmp and are not committed.",
            "The corpus contains PROCESS_CREATED rows only; Windows Event Log 4688 was enabled briefly for the safe simulations, while ETW supplies background process creation without command lines.",
            "ETW simulation-window rows are excluded because command-line attribution is impossible from ETW.",
            "Safe simulations only (no malware execution, no network egress, no persistent changes); scenario labels are not production prevalence estimates.",
            "Capture completeness is recorded in capture_complete; a partial build is not a 24h operational corpus.",
        ],
    }
    if not capture_complete:
        manifest["limits"].append("PARTIAL BUILD: planned 24h capture end was not reached when this manifest was generated.")
    manifest_path = args.out / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(json.dumps({
        "out": str(args.out),
        "samples": len(rows),
        "benign": len(benign_rows),
        "malicious": len(suspicious_rows),
        "corpus_sha256": combined.hexdigest(),
        "capture_complete": capture_complete,
        "scenarios": scenario_summary,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
