#!/usr/bin/env python3
"""Build an external, scenario-labelled process-creation corpus for Aegis.

Sources (public, license-compatible, no malware execution):
- Benign: NextronSystems/evtx-baseline v0.8.5 win7-x86 Sysmon EventID 1
  (Apache-2.0), captured from a real Windows 7 goodware workstation.
- Malicious/attack: OTRF Security-Datasets Windows host Atomic Red Team
  scenario zips (MIT), Sysmon EventID 1 only. Each zip is a recorded attack
  scenario; all process-creation rows in that scenario are labelled
  ``malicious``. This is a conservative scenario label: background Windows
  activity during an attack is included, so missed rows are reported as FN
  rather than filtered out by hand.

The result is JSONL with ``{"label": "benign"|"malicious", "event": {...},
"scenario": "..."}`` accepted by ``scripts/detection_quality_corpus.py``.
It contains only recorded EventID 1 process-creation metadata; no binaries
are downloaded or executed.

Run from the repository root with the Brain on PYTHONPATH:
    PYTHONPATH=aegis-brain python scripts/build_real_detection_corpus.py
Optional: install ``python-evtx`` to parse the benign EVTX directly; otherwise
pass ``--benign-events-jsonl`` with pre-extracted Sysmon EventData rows.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import tarfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
NEXTRON_URL = (
    "https://github.com/NextronSystems/evtx-baseline/releases/download/"
    "v0.8.5/win7-x86.tgz"
)
NEXTRON_SHA256 = "e755f3cd48f8a3dc8877c46622339cd44fa0929981fcfd79ada63c2bafb62b9f"
OTRF_RAW = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
OTRF_MANIFEST = ROOT / "docs" / "benchmarks" / "5.0" / "raw" / "detection-quality-real-sources.json"
EVENT_ID_1 = re.compile(r"<EventID[^>]*>\s*1\s*</EventID>")


def _download(url: str, target: Path, expected_sha256: str | None = None) -> bytes:
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        raw = target.read_bytes()
    else:
        raw = urllib.request.urlopen(url, timeout=120).read()
        target.write_bytes(raw)
    if expected_sha256:
        actual = hashlib.sha256(raw).hexdigest()
        if actual != expected_sha256:
            raise SystemExit(f"sha256 mismatch for {url}: {actual} != {expected_sha256}")
    return raw


def _basename(path: Any) -> str | None:
    if not path:
        return None
    value = str(path).replace("\\", "/").rsplit("/", 1)[-1].strip()
    return value or None


def _parse_ts(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value or "").strip()
        if not text or text.lower() in {"none", "null"}:
            return None
        text = text.replace("Z", "+00:00")
        parsed = None
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
                try:
                    parsed = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
        if parsed is None:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _int_or_none(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _event_from_sysmon(record: dict[str, Any], *, fallback_host: str) -> tuple[dict[str, Any] | None, str]:
    image = record.get("Image") or record.get("NewProcessName")
    command_line = record.get("CommandLine") or record.get("ProcessCommandLine")
    if not image and not command_line:
        return None, "missing image and command_line"
    stamp = (
        _parse_ts(record.get("UtcTime"))
        or _parse_ts(record.get("_time"))
        or _parse_ts(record.get("EventTime"))
        or _parse_ts(record.get("@timestamp"))
    )
    if stamp is None:
        return None, "missing timestamp"
    hostname = (
        record.get("Computer")
        or record.get("_computer")
        or record.get("Hostname")
        or fallback_host
    )
    event = {
        "agent_id": "ext-real-windows",
        "timestamp": stamp.isoformat(),
        "event_type": "PROCESS_CREATED",
        "hostname": str(hostname)[:255],
        "os": "Windows",
        "process_name": _basename(image),
        "process_path": image,
        "parent_process_name": _basename(record.get("ParentImage")),
        "parent_pid": _int_or_none(record.get("ParentProcessId")),
        "pid": _int_or_none(record.get("ProcessId")),
        "command_line": command_line,
        "user": record.get("User"),
    }
    return {k: v for k, v in event.items() if v is not None}, ""


def _parse_benign_evtx(tgz: Path, cache: Path, events_out: Path) -> int:
    if events_out.exists():
        return sum(1 for line in events_out.read_text(encoding="utf-8").splitlines() if line.strip())
    try:
        from Evtx.Evtx import Evtx  # type: ignore
    except ImportError as exc:  # pragma: no cover - optional dependency path
        raise SystemExit(
            "python-evtx is required to parse the benign EVTX; install it or "
            "pass --benign-events-jsonl"
        ) from exc
    import xml.etree.ElementTree as ET

    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    evtx_path = cache / "win7-x86" / "Microsoft-Windows-Sysmon%4Operational.evtx"
    evtx_path.parent.mkdir(parents=True, exist_ok=True)
    if not evtx_path.exists():
        with tarfile.open(tgz, "r:gz") as archive:
            member = next(
                (m for m in archive.getmembers() if m.name.endswith("Sysmon%4Operational.evtx")),
                None,
            )
            if member is None:
                raise SystemExit("Sysmon EVTX not found in Nextron archive")
            with archive.extractfile(member) as src, evtx_path.open("wb") as dst:  # type: ignore[union-attr]
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
    count = 0
    with Evtx(str(evtx_path)) as log, events_out.open("w", encoding="utf-8") as out:
        for rec in log.records():
            try:
                xml = rec.xml()
            except Exception:
                continue
            if not EVENT_ID_1.search(xml):
                continue
            try:
                root = ET.fromstring(xml)
            except Exception:
                continue
            fields = {
                c.attrib.get("Name", ""): (c.text or "")
                for c in root.findall(".//e:EventData/e:Data", ns)
            }
            tc = root.find(".//e:System/e:TimeCreated", ns)
            fields["_time"] = tc.attrib.get("SystemTime", "") if tc is not None else ""
            fields["_computer"] = root.findtext(".//e:System/e:Computer", namespaces=ns) or ""
            out.write(json.dumps(fields, ensure_ascii=False) + "\n")
            count += 1
    return count


def _load_benign_rows(events_jsonl: Path) -> list[dict[str, Any]]:
    rows = []
    for line in events_jsonl.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        event, _reason = _event_from_sysmon(json.loads(line), fallback_host="win7-x86-goodware")
        if event is not None:
            rows.append({"label": "benign", "event": event})
    return rows


def _load_otrf_rows(args: argparse.Namespace) -> list[dict[str, Any]]:
    if args.otrf_events_jsonl:
        extracted = args.otrf_events_jsonl
    else:
        manifest = json.loads(args.otrf_manifest.read_text(encoding="utf-8"))
        extracted = args.cache_dir / "otrf-events.jsonl"
        if not extracted.exists():
            with extracted.open("w", encoding="utf-8") as out:
                for item in manifest["files"]:
                    raw = _download(
                        OTRF_RAW + item["path"],
                        args.cache_dir / "otrf" / item["file"],
                        item.get("sha256"),
                    )
                    with zipfile.ZipFile(args.cache_dir / "otrf" / item["file"]) as zf:
                        for name in zf.namelist():
                            if not name.endswith(".json"):
                                continue
                            for line in zf.open(name):
                                line = line.strip()
                                if not line:
                                    continue
                                try:
                                    record = json.loads(line)
                                except json.JSONDecodeError:
                                    continue
                                if str(record.get("EventID")) == "1":
                                    out.write(json.dumps({
                                        "scenario": item["file"].removesuffix(".zip"),
                                        "source_path": item["path"],
                                        "event": record,
                                    }, ensure_ascii=False) + "\n")
    rows: list[dict[str, Any]] = []
    skipped: dict[str, int] = {}
    for line in extracted.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        event, reason = _event_from_sysmon(item["event"], fallback_host=item.get("scenario", "unknown"))
        if event is None:
            skipped[reason] = skipped.get(reason, 0) + 1
            continue
        rows.append({
            "label": "malicious",
            "scenario": item.get("scenario", "unknown"),
            "event": event,
        })
    if skipped:
        print("skipped OTRF rows:", skipped)
    return rows


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache-dir", type=Path, default=ROOT / ".tmp" / "real-detection-cache")
    parser.add_argument("--out", type=Path, default=ROOT / "docs" / "benchmarks" / "5.0" / "corpus" / "real-v1.jsonl")
    parser.add_argument("--benign-events-jsonl", type=Path,
                        help="pre-extracted Nextron Sysmon EventID 1 EventData JSONL")
    parser.add_argument("--otrf-events-jsonl", type=Path,
                        help="pre-extracted OTRF EventID 1 rows with scenario field")
    parser.add_argument("--otrf-manifest", type=Path, default=OTRF_MANIFEST)
    parser.add_argument("--max-benign", type=int, default=0,
                        help="optional cap on benign rows (0 = all)")
    parser.add_argument("--max-malicious", type=int, default=0,
                        help="optional cap on malicious rows (0 = all)")
    args = parser.parse_args()
    args.cache_dir.mkdir(parents=True, exist_ok=True)

    if args.benign_events_jsonl:
        benign_events = args.benign_events_jsonl
    else:
        tgz = args.cache_dir / "win7-x86.tgz"
        _download(NEXTRON_URL, tgz, NEXTRON_SHA256)
        benign_events = args.cache_dir / "benign-sysmon-eventid1.jsonl"
        _parse_benign_evtx(tgz, args.cache_dir, benign_events)

    benign_rows = _load_benign_rows(benign_events)
    if args.max_benign:
        benign_rows = benign_rows[: args.max_benign]
    malicious_rows = _load_otrf_rows(args)
    if args.max_malicious:
        malicious_rows = malicious_rows[: args.max_malicious]
    if not benign_rows or not malicious_rows:
        raise SystemExit("both benign and malicious rows are required")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    rows = benign_rows + malicious_rows
    with args.out.open("w", encoding="utf-8") as out:
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
    raw = args.out.read_bytes()
    print(json.dumps({
        "corpus": str(args.out),
        "samples": len(rows),
        "benign": len(benign_rows),
        "malicious": len(malicious_rows),
        "malicious_scenarios": len({r.get("scenario") for r in malicious_rows}),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
