#!/usr/bin/env python3
"""Generate the labelled, lab-generated corpus for DQ6.

The corpus is deterministic and derived from the fixture event templates in
``aegis-brain/tests/corpus`` with new hosts, agent ids, timestamps, pids and
network enrichment. It is explicitly a lab-generated corpus: it exercises the
scored format, split disjointness, provenance and checksums, but it is NOT
production or pilot traffic and does not support a production claim.

Usage:
    python scripts/generate_lab_corpus.py
"""
from __future__ import annotations

import hashlib
import json
import random
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT_ROOT = ROOT / "docs" / "benchmarks" / "5.0" / "corpus" / "lab-v1"
DATASET_VERSION = "lab-corpus-v1"
GENERATED_AT = "2026-12-17T00:00:00+00:00"
ROWS_PER_LABEL = 120
MALFORMED_ROWS = 24
FAMILY_TARGETS = {"windows": 60, "linux": 30, "network": 30}

SPLITS = {
    "training": {
        "code": "trn",
        "seed": 5101,
        "days": ["2026-11-02", "2026-11-03", "2026-11-04", "2026-11-05", "2026-11-06"],
        "hosts": {"windows": 6, "linux": 4, "network": 4},
    },
    "validation": {
        "code": "val",
        "seed": 5202,
        "days": ["2026-11-16", "2026-11-17", "2026-11-18", "2026-11-19", "2026-11-20"],
        "hosts": {"windows": 6, "linux": 4, "network": 4},
    },
    "regression": {
        "code": "reg",
        "seed": 5303,
        "days": ["2026-11-30", "2026-12-01", "2026-12-02", "2026-12-03", "2026-12-04"],
        "hosts": {"windows": 6, "linux": 4, "network": 4},
    },
}


def _read_templates(label: str) -> list[dict[str, Any]]:
    stem = "benign" if label == "benign" else "suspicious"
    files = [
        ROOT / "aegis-brain" / "tests" / "corpus" / f"{stem}.jsonl",
        ROOT / "aegis-brain" / "tests" / "corpus" / "validation" / f"{stem}.jsonl",
        ROOT / "aegis-brain" / "tests" / "corpus" / "regression" / f"{stem}.jsonl",
    ]
    rows: list[dict[str, Any]] = []
    for path in files:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _network_benign_templates() -> list[dict[str, Any]]:
    browsers = [
        ("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "example.org", 443),
        ("msedge.exe", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "docs.example.net", 443),
        ("firefox.exe", r"C:\Program Files\Mozilla Firefox\firefox.exe", "cdn.example.org", 443),
        ("git", "/usr/bin/git", "git.example.org", 443),
        ("curl", "/usr/bin/curl", "updates.example.net", 443),
    ]
    rows = []
    for index, (name, path, qname, port) in enumerate(browsers):
        rows.append(
            {
                "label": "benign",
                "expect": [],
                "event": {
                    "agent_id": f"template-net-{index}",
                    "timestamp": "2026-09-01T09:00:00+00:00",
                    "event_type": "NETWORK_CONNECTION",
                    "hostname": "template-net",
                    "os": "Network",
                    "process_name": name,
                    "process_path": path,
                    "user": "user",
                    "src_ip": "10.0.0.10",
                    "src_port": 49152 + index,
                    "dst_ip": "198.51.100.20",
                    "dst_port": port,
                    "flow_proto": "tcp",
                    "direction": "outbound",
                    "flow_state": "established",
                    "flow_sensor": "zeek",
                    "dns_qname": qname,
                    "network_connections": [{"remote": f"198.51.100.20:{port}", "state": "ESTABLISHED"}],
                },
            }
        )
    return rows


def _network_malicious_templates(malicious: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # Prefer templates that already carry an outbound connection or an attack
    # tool; fill with the rest so the network slice keeps the same rule coverage.
    preferred = [r for r in malicious if r["event"].get("network_connections")]
    rest = [r for r in malicious if r not in preferred]
    selected = preferred + rest
    out = []
    for index, template in enumerate(selected):
        row = json.loads(json.dumps(template))
        event = row["event"]
        event["event_type"] = "NETWORK_CONNECTION"
        event["os"] = "Network"
        event["flow_sensor"] = "suricata"
        event["flow_proto"] = "tcp"
        event["direction"] = "outbound"
        event["flow_state"] = "established"
        event["src_ip"] = "10.0.0.10"
        event["src_port"] = 49152 + index
        event["dst_ip"] = "203.0.113.7"
        event["dst_port"] = 443
        event["dns_qname"] = "beacon.example.invalid"
        event["network_connections"] = [{"remote": "203.0.113.7:443", "state": "ESTABLISHED"}]
        row["label"] = "malicious"
        out.append(row)
    return out


def _malformed_lines(split_code: str) -> list[str]:
    lines: list[str] = []
    # 6 truncated JSON lines
    for i in range(6):
        lines.append(f'{{"label": "malicious", "event": {{"agent_id": "trunc-{split_code}-{i}", "timestamp": "2026-11-')
    # 6 invalid JSON value types
    bad_types = [
        '["not", "an", "object"]',
        '"not-an-event"',
        "null",
        "42",
        '{"agent_id": 123, "timestamp": [], "event_type": {}}',
        '{"hostname": ["x"], "event_type": true}',
    ]
    for i, value in enumerate(bad_types):
        lines.append(json.dumps({"label": "benign" if i % 2 else "malicious", "event": value}, separators=(",", ":")))
    # 6 missing required EventSchema fields
    for i in range(6):
        event: dict[str, Any] = {"hostname": f"broken-{split_code}-{i}", "event_type": "PROCESS_CREATED"}
        if i % 3 == 0:
            event.pop("event_type")
        elif i % 3 == 1:
            event["timestamp"] = "2026-11-02T10:00:00+00:00"
            event["event_type"] = "PROCESS_CREATED"
        else:
            event["agent_id"] = f"broken-{split_code}-{i}"
            event["event_type"] = "PROCESS_CREATED"
        lines.append(json.dumps({"label": "benign", "event": event}, separators=(",", ":")))
    # 6 unknown or non-string event types
    for i in range(6):
        event = {
            "agent_id": f"unknown-{split_code}-{i}",
            "timestamp": "2026-11-02T10:00:00+00:00",
            "hostname": f"unknown-{split_code}-{i}",
            "event_type": (["UNKNOWN_EVENT_TYPE"] if i < 3 else "UNKNOWN_EVENT_TYPE"),
        }
        lines.append(json.dumps({"label": "malicious" if i % 2 else "benign", "event": event}, separators=(",", ":")))
    return lines


def _make_event(
    template: dict[str, Any],
    label: str,
    split_name: str,
    split: dict[str, Any],
    family: str,
    index: int,
    rng: random.Random,
) -> dict[str, Any]:
    event = json.loads(json.dumps(template["event"]))
    host_count = split["hosts"][family]
    host_index = index % host_count
    hostname = f"lab-{split['code']}-{family}-{host_index:02d}"
    day = split["days"][index % len(split["days"])]
    hour = (index * 7 + host_index * 3) % 24
    minute = (index * 11 + rng.randint(0, 59)) % 60
    second = rng.randint(0, 59)
    stamp = datetime.fromisoformat(f"{day}T{hour:02d}:{minute:02d}:{second:02d}+00:00")
    event["agent_id"] = f"agent-lab-{split['code']}-{family}-{host_index:02d}"
    event["hostname"] = hostname
    event["timestamp"] = stamp.isoformat()
    if family != "network":
        event["os"] = "Windows" if family == "windows" else "Linux"
    if "pid" in event:
        event["pid"] = 4000 + index
    if family == "network":
        octet = 10 + (index % 40)
        src_host = 10 + (index % 200)
        event["src_ip"] = f"10.{host_index}.{index % 250}.{src_host}"
        event["src_port"] = 40000 + (index * 17) % 20000
        event["dst_ip"] = f"198.51.100.{octet}" if label == "benign" else f"203.0.113.{octet}"
        event["dst_port"] = 443 if label == "benign" else (443 if index % 3 else 8443)
        event["flow_sensor"] = "zeek" if label == "benign" else "suricata"
        event["flow_proto"] = "tcp"
        event["direction"] = "outbound"
        event["flow_state"] = "established"
        event["dns_qname"] = (
            f"svc-{index % 7}.example.org" if label == "benign" else f"beacon-{index % 5}.example.invalid"
        )
        event["network_connections"] = [
            {"remote": f"{event['dst_ip']}:{event['dst_port']}", "state": "ESTABLISHED"}
        ]
    return event


def _split_rows(
    templates_by_family: dict[str, dict[str, list[dict[str, Any]]]],
    split_name: str,
    split: dict[str, Any],
) -> tuple[list[str], list[str], list[str]]:
    rng = random.Random(split["seed"])
    benign_lines: list[str] = []
    malicious_lines: list[str] = []
    for label, lines in (("benign", benign_lines), ("malicious", malicious_lines)):
        for family, count in FAMILY_TARGETS.items():
            templates = templates_by_family[label][family]
            for i in range(count):
                template = templates[i % len(templates)]
                event = _make_event(template, label, split_name, split, family, i, rng)
                row = {"label": label, "expect": template.get("expect", []), "event": event}
                lines.append(json.dumps(row, separators=(",", ":"), ensure_ascii=False))
    # Interleave labels so file order is not a label shortcut.
    combined_b = list(benign_lines)
    combined_m = list(malicious_lines)
    rng.shuffle(combined_b)
    rng.shuffle(combined_m)
    return combined_b, combined_m, _malformed_lines(split["code"])


def _file_meta(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "lines": sum(1 for line in raw.decode("utf-8").splitlines() if line.strip()),
    }


def main() -> int:
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    benign_templates = _read_templates("benign")
    malicious_templates = _read_templates("malicious")
    templates_by_family: dict[str, dict[str, list[dict[str, Any]]]] = {
        "benign": {
            "windows": [r for r in benign_templates if r["event"].get("os") == "Windows"],
            "linux": [r for r in benign_templates if r["event"].get("os") == "Linux"],
            "network": _network_benign_templates(),
        },
        "malicious": {
            "windows": [r for r in malicious_templates if r["event"].get("os") == "Windows"],
            "linux": [r for r in malicious_templates if r["event"].get("os") == "Linux"],
            "network": _network_malicious_templates(malicious_templates),
        },
    }
    dataset_splits: dict[str, Any] = {}
    for split_name, split in SPLITS.items():
        split_dir = OUT_ROOT / split_name
        split_dir.mkdir(parents=True, exist_ok=True)
        benign, malicious, malformed = _split_rows(templates_by_family, split_name, split)
        (split_dir / "benign.jsonl").write_text("\n".join(benign) + "\n", encoding="utf-8")
        (split_dir / "suspicious.jsonl").write_text("\n".join(malicious) + "\n", encoding="utf-8")
        (split_dir / "malformed.jsonl").write_text("\n".join(malformed) + "\n", encoding="utf-8")
        files = {
            name: _file_meta(split_dir / name)
            for name in ("benign.jsonl", "suspicious.jsonl", "malformed.jsonl")
        }
        manifest = {
            "split": split_name,
            "dataset_version": DATASET_VERSION,
            "seed": split["seed"],
            "generated_at": GENERATED_AT,
            "provenance": {
                "kind": "lab-generated",
                "production_claim": False,
                "source": (
                    "Deterministic events derived from aegis-brain/tests/corpus fixture templates; "
                    "no live pilot, sensor capture or production traffic."
                ),
                "generator": "scripts/generate_lab_corpus.py",
                "template_corpus": "corpus-v2 fixture templates (aegis-brain/tests/corpus)",
                "capture_dates": split["days"],
                "windows": f"training {SPLITS['training']['days'][0]}..{SPLITS['training']['days'][-1]}, "
                           f"validation {SPLITS['validation']['days'][0]}..{SPLITS['validation']['days'][-1]}, "
                           f"regression {SPLITS['regression']['days'][0]}..{SPLITS['regression']['days'][-1]}",
            },
            "labels": ["malicious", "benign"],
            "sensor_family_mix": {
                "windows": FAMILY_TARGETS["windows"] * 2,
                "linux": FAMILY_TARGETS["linux"] * 2,
                "network": FAMILY_TARGETS["network"] * 2,
            },
            "operational_false_positive": (
                "Benign-labelled row for which the scored detector creates at least one alert; "
                "malicious row with no alert is a false negative."
            ),
            "malformed_categories": [
                "truncated_json",
                "invalid_json_types",
                "missing_required_fields",
                "unknown_or_non_string_event_type",
            ],
            "files": files,
        }
        (split_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        dataset_splits[split_name] = {
            "path": f"docs/benchmarks/5.0/corpus/lab-v1/{split_name}",
            "manifest_sha256": hashlib.sha256((split_dir / "manifest.json").read_bytes()).hexdigest(),
            "scored_rows": {"benign": len(benign), "malicious": len(malicious), "malformed": len(malformed)},
            "hosts": [f"lab-{split['code']}-{family}-{i:02d}" for family, count in split["hosts"].items() for i in range(count)],
            "days": split["days"],
            "files": files,
        }
    aggregate = hashlib.sha256(
        "".join(
            f"{name}\0{info['manifest_sha256']}\n" for name, info in sorted(dataset_splits.items())
        ).encode()
    ).hexdigest()
    dataset_manifest = {
        "dataset_version": DATASET_VERSION,
        "generated_at": GENERATED_AT,
        "provenance": {
            "kind": "lab-generated",
            "production_claim": False,
            "description": (
                "Lab-generated labelled corpus for DQ6 format, split-disjointness and tooling "
                "verification. It is not operator/pilot/production telemetry and must not be "
                "cited as a production detection claim."
            ),
            "generator": "scripts/generate_lab_corpus.py",
        },
        "label_vocabulary": ["malicious", "benign"],
        "counts_per_split": {
            "benign": ROWS_PER_LABEL,
            "malicious": ROWS_PER_LABEL,
            "malformed": MALFORMED_ROWS,
            "scored_total": ROWS_PER_LABEL * 2,
        },
        "sensor_family_mix_per_split": {
            "windows": FAMILY_TARGETS["windows"] * 2,
            "linux": FAMILY_TARGETS["linux"] * 2,
            "network": FAMILY_TARGETS["network"] * 2,
        },
        "disjointness": {
            "hosts": "unique lab-<split-code>-* prefixes per split",
            "days": {name: split["days"] for name, split in SPLITS.items()},
        },
        "dataset_sha256": aggregate,
        "splits": dataset_splits,
    }
    (OUT_ROOT / "manifest.json").write_text(json.dumps(dataset_manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"dataset_sha256": aggregate, "splits": list(dataset_splits)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
