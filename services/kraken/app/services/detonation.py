"""Legacy optional external detonation clients.

Kraken never executes an uploaded sample inside the web process.  The target
native path is ``native_detonation.py`` (managed-VM runtime contract); these
clients remain only for existing deployments during the migration:

- ``http``: POST the sample to an external worker/bridge at ``DETONATION_URL``.
- ``cape``: client for a self-hosted CAPEv2 API; the fuller lifecycle adapter is
  isolated in ``cape_adapter.py``.  CAPEv2 is optional and transitional, not a
  dependency of the native path.

Without configured dynamic evidence the analysis remains static and the report
explicitly says so.
"""
from __future__ import annotations

import asyncio
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict

import httpx

from app.core.config import settings
from app.services.dynamic_assessment import (
    _clean_categories,
    _finite_float,
    _int_value,
    assess_dynamic_evidence,
    classify_signature_item,
)

_MAX_ITEMS = 200
_MAX_ITEM_BYTES = 4096
_MAX_API_CALLS_PER_PROCESS = 2000
_CAPE_DONE = frozenset({"reported"})
_CAPE_FAILED = frozenset({
    "failed_analysis", "failed_processing", "failed_reporting", "banned", "failed",
})
_HIGH_SIGNAL_APIS = frozenset({
    "createremotethread", "ntcreatethread", "ntcreatethreadex", "virtualallocex",
    "virtualprotectex", "writeprocessmemory", "ntwritevirtualmemory",
    "resumethread", "ntresumethread", "setthreadcontext", "queueuserapc",
    "shellexecutew", "shellexecuteexw", "shellexecutew", "winexec", "createprocessw",
    "createservicew", "openscmanagerw", "regsetvalueexw", "regcreatekeyexw",
    "urldownloadtofilew", "urldownloadtofilea", "internetopenurlw", "internetopenurla",
    "httpopenrequestw", "httpsendrequestw", "dnsquery_a", "dnsquery_w", "getaddrinfo",
    "cryptencrypt", "cryptgenkey", "isdebuggerpresent", "checkremotedebuggerpresent",
})


class DetonationError(RuntimeError):
    pass


def _bounded_items(value: Any, max_items: int = _MAX_ITEMS) -> list[Any]:
    if not isinstance(value, list):
        return []
    out: list[Any] = []
    for item in value[:max_items]:
        try:
            if len(json.dumps(item, default=str).encode("utf-8")) <= _MAX_ITEM_BYTES:
                out.append(item)
        except Exception:
            continue
    return out


def _clean_list(values: Any) -> list[str]:
    if not isinstance(values, (list, tuple)):
        return []
    return sorted({str(v).strip()[:512] for v in values if str(v).strip()})[:200]


def _bounded_text_list(value: Any, max_items: int = 200, max_len: int = 512) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    out: list[str] = []
    for item in value[:max_items * 2]:
        if isinstance(item, dict):
            text = item.get("name") or item.get("path") or item.get("domain") or item.get("key") or ""
        else:
            text = item
        if not isinstance(text, str):
            continue
        cleaned = text.strip()
        if not cleaned:
            continue
        out.append(cleaned[:max_len])
        if len(out) >= max_items:
            break
    return out


def _valid_technique(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    normalized = value.strip().upper()
    if not normalized.startswith("T") or len(normalized) > 16:
        return ""
    if not normalized[1:].split(".")[0].isdigit():
        return ""
    return normalized


def _collect_techniques(container: Any, out: Dict[str, str], fallback_name: str = "") -> None:
    """Collect ATT&CK ids from the several shapes CAPEv2 has used."""
    if isinstance(container, str):
        tid = _valid_technique(container)
        if tid:
            out.setdefault(tid, (fallback_name or tid)[:256])
        return
    if isinstance(container, list):
        for item in container[:200]:
            _collect_techniques(item, out, fallback_name)
        return
    if not isinstance(container, dict):
        return
    name = str(
        container.get("name") or container.get("ttp_name")
        or container.get("technique_name") or container.get("title")
        or fallback_name or ""
    ).strip()[:256]
    saw_ttp = False
    for key in ("ttp", "ttps", "attack_id", "attack", "technique", "techniques"):
        if key not in container:
            continue
        saw_ttp = True
        raw = container.get(key)
        if isinstance(raw, str):
            tid = _valid_technique(raw)
            if tid:
                out.setdefault(tid, name or tid)
        elif isinstance(raw, list):
            for item in raw[:200]:
                if isinstance(item, str):
                    tid = _valid_technique(item)
                    if tid:
                        out.setdefault(tid, name or tid)
                elif isinstance(item, dict):
                    _collect_techniques(item, out, name)
        elif isinstance(raw, dict):
            _collect_techniques(raw, out, name)
    if not saw_ttp and isinstance(container.get("id"), str):
        tid = _valid_technique(container["id"])
        if tid:
            out.setdefault(tid, name or tid)


def _flatten_process_tree(
    nodes: Any,
    out: Dict[str, Dict[str, Any]],
    parent_pid: Any = None,
) -> None:
    if not isinstance(nodes, list):
        return
    for node in nodes[:200]:
        if not isinstance(node, dict):
            continue
        pid = node.get("pid") if node.get("pid") is not None else node.get("process_id")
        ppid = node.get("parent_id") if node.get("parent_id") is not None else node.get("ppid")
        if ppid is None and parent_pid is not None:
            ppid = parent_pid
        item: Dict[str, Any] = {
            "pid": pid,
            "ppid": ppid,
            "name": str(node.get("name") or node.get("process_name") or "")[:256],
        }
        module_path = node.get("module_path") or node.get("path")
        if module_path:
            item["path"] = str(module_path)[:512]
        command_line = node.get("command_line") or node.get("cmdline") or node.get("command")
        if isinstance(command_line, str) and command_line.strip():
            item["command_line"] = command_line.strip()[:512]
        first_seen = node.get("first_seen")
        if first_seen:
            item["first_seen"] = str(first_seen)[:64]
        if pid is not None:
            key = str(pid)
            existing = out.get(key)
            if existing is None:
                out[key] = item
            else:
                for field, value in item.items():
                    if value not in (None, "") and existing.get(field) in (None, ""):
                        existing[field] = value
        children = node.get("children")
        if isinstance(children, list):
            _flatten_process_tree(children, out, pid if pid is not None else parent_pid)


def _first_value(*values: Any) -> Any:
    for value in values:
        if value is not None and value != "":
            return value
    return None


def _scan_process_calls(
    proc: Dict[str, Any],
) -> tuple[int, Counter[str], set[str]]:
    raw_calls = proc.get("calls")
    if not isinstance(raw_calls, list):
        return 0, Counter(), set()
    total = len(raw_calls)
    categories: Counter[str] = Counter()
    high_signal: set[str] = set()
    for call in raw_calls[:_MAX_API_CALLS_PER_PROCESS]:
        if not isinstance(call, dict):
            continue
        category = str(call.get("category") or "").strip().lower()[:64]
        if category:
            categories[category] += 1
        api_name = str(call.get("api") or "").strip()
        if api_name and api_name.lower() in _HIGH_SIGNAL_APIS:
            high_signal.add(api_name[:128])
    return total, categories, high_signal


def _extract_behavior_summary(behavior: Dict[str, Any]) -> tuple[Dict[str, Any], list[str]]:
    src = behavior.get("summary") if isinstance(behavior.get("summary"), dict) else {}

    def _raw(key: str) -> list[Any]:
        value = src.get(key)
        return value if isinstance(value, list) else []

    files = _raw("files")
    write_files = _raw("write_files")
    delete_files = _raw("delete_files")
    keys = _raw("keys")
    write_keys = _raw("write_keys")
    delete_keys = _raw("delete_keys")
    mutexes = _raw("mutexes")
    resolved_apis = _raw("resolved_apis")
    started_services = _raw("started_services")
    created_services = _raw("created_services")
    commands = _bounded_text_list(src.get("executed_commands"), max_items=64, max_len=512)
    summary = {
        "files_accessed": len(files),
        "files_written": len(write_files),
        "files_deleted": len(delete_files),
        "registry_keys_accessed": len(keys),
        "registry_keys_written": len(write_keys),
        "registry_keys_deleted": len(delete_keys),
        "mutexes": len(mutexes),
        "resolved_apis": len(resolved_apis),
        "services_started": len(started_services),
        "services_created": len(created_services),
        "executed_commands": len(commands),
        "sample_files_accessed": _bounded_text_list(files, max_items=10, max_len=512),
        "sample_files_written": _bounded_text_list(write_files, max_items=10, max_len=512),
        "sample_registry_keys_accessed": _bounded_text_list(keys, max_items=10, max_len=512),
        "sample_registry_keys_written": _bounded_text_list(write_keys, max_items=10, max_len=512),
        "sample_mutexes": _bounded_text_list(mutexes, max_items=10, max_len=512),
        "sample_services_started": _bounded_text_list(started_services, max_items=10, max_len=512),
        "sample_resolved_apis": _bounded_text_list(resolved_apis, max_items=10, max_len=512),
    }
    return summary, commands


def _append_dns(
    dns_history: list[Dict[str, str]],
    domain_names: list[str],
    seen: set[tuple[str, str]],
    query: Any,
    answer: Any = None,
) -> None:
    if not isinstance(query, str) or not query.strip():
        return
    query_text = query.strip()[:512]
    if query_text not in domain_names:
        domain_names.append(query_text)
    answer_text = ""
    if isinstance(answer, list) and answer:
        answer = answer[0]
    if isinstance(answer, dict):
        answer = answer.get("ip") or answer.get("address") or answer.get("data") or ""
    if answer is not None and str(answer).strip():
        answer_text = str(answer).strip()[:512]
    key = (query_text, answer_text)
    if key in seen or len(dns_history) >= 200:
        return
    seen.add(key)
    record = {"query": query_text}
    if answer_text:
        record["answer"] = answer_text
    dns_history.append(record)


def normalize_report(payload: Dict[str, Any], expected_sha: str) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise DetonationError("detonation response is not a JSON object")
    reported_sha = str(payload.get("sha256") or "").lower()
    if reported_sha and reported_sha != expected_sha.lower():
        raise DetonationError("detonation response SHA-256 does not match the sample")
    iocs = payload.get("iocs") if isinstance(payload.get("iocs"), dict) else {}
    clean_iocs: Dict[str, list[str]] = {}
    for key in ("ips", "domains", "urls", "sha256", "emails"):
        values = iocs.get(key) if isinstance(iocs.get(key), list) else []
        clean_iocs[key] = sorted({str(v)[:512] for v in values if str(v).strip()})[:200]
    return {
        "status": "completed",
        "sha256": expected_sha,
        "process_tree": _bounded_items(payload.get("process_tree")),
        "dns_history": _bounded_items(payload.get("dns_history")),
        "iocs": clean_iocs,
        "mitre": _bounded_items(payload.get("mitre"), max_items=50),
        "behavior": _bounded_items(payload.get("behavior"), max_items=100),
        "verdict": str(payload.get("verdict") or "unknown")[:64],
        "score": _int_value(payload.get("score"), 0),
        "provenance": "detonation:http",
    }


def normalize_cape_report(
    payload: Dict[str, Any], expected_sha: str, task_id: str = ""
) -> Dict[str, Any]:
    """Map a CAPEv2 JSON report into Kraken's bounded detonation shape.

    CAPEv2 publishes ``malscore`` (0-10) and no verdict string; the raw mapping
    is >= 7.0 malicious, >= 3.0 suspicious, > 0 unknown, 0 benign. Kraken keeps
    that raw verdict and adds an explicit dynamic assessment with confidence,
    signature classification and behavior evidence; the top-level verdict is
    the assessed verdict and every adjustment is stated in ``verdict_reason``
    and ``assessment.adjustment``.
    """
    if not isinstance(payload, dict):
        raise DetonationError("CAPE report is not a JSON object")
    target = payload.get("target") if isinstance(payload.get("target"), dict) else {}
    target_file = target.get("file") if isinstance(target.get("file"), dict) else {}
    reported_sha = str(
        target_file.get("sha256") or payload.get("sha256") or ""
    ).lower()
    if reported_sha and reported_sha != expected_sha.lower():
        raise DetonationError("CAPE report SHA-256 does not match the sample")

    behavior = payload.get("behavior") if isinstance(payload.get("behavior"), dict) else {}
    network = payload.get("network") if isinstance(payload.get("network"), dict) else {}

    raw_tree = behavior.get("processtree") if isinstance(behavior.get("processtree"), list) else []
    tree_by_pid: Dict[str, Dict[str, Any]] = {}
    _flatten_process_tree(raw_tree, tree_by_pid)
    cmdline_by_pid: Dict[str, str] = {
        key: str(value["command_line"])
        for key, value in tree_by_pid.items()
        if isinstance(value.get("command_line"), str) and value["command_line"].strip()
    }

    process_tree: list[Dict[str, Any]] = []
    processed_pids: set[str] = set()
    api_call_count = 0
    api_category_counter: Counter[str] = Counter()
    high_signal_apis: set[str] = set()
    raw_processes = behavior.get("processes") if isinstance(behavior.get("processes"), list) else []
    for proc in raw_processes[:200]:
        if not isinstance(proc, dict):
            continue
        pid = _first_value(proc.get("process_id"), proc.get("pid"))
        key = str(pid) if pid is not None else ""
        tree_item = tree_by_pid.get(key, {}) if key else {}
        proc_name = _first_value(proc.get("process_name"), proc.get("name"), tree_item.get("name")) or ""
        ppid = _first_value(
            proc.get("parent_id"), proc.get("ppid"), tree_item.get("ppid")
        )
        item: Dict[str, Any] = {
            "pid": pid,
            "ppid": ppid,
            "name": str(proc_name)[:256],
        }
        module_path = _first_value(proc.get("module_path"), proc.get("path"), tree_item.get("path"))
        if module_path:
            item["path"] = str(module_path)[:512]
        command_line = _first_value(
            proc.get("command_line"), proc.get("cmdline"),
            cmdline_by_pid.get(key), tree_item.get("command_line"),
        )
        if isinstance(command_line, str) and command_line.strip():
            item["command_line"] = command_line.strip()[:512]
        first_seen = _first_value(proc.get("first_seen"), tree_item.get("first_seen"))
        if first_seen:
            item["first_seen"] = str(first_seen)[:64]
        calls_total, calls_categories, calls_high = _scan_process_calls(proc)
        if calls_total:
            item["api_calls_count"] = calls_total
            api_call_count += calls_total
            api_category_counter.update(calls_categories)
            high_signal_apis.update(calls_high)
        process_tree.append(item)
        if key:
            processed_pids.add(key)
    for key, tree_item in tree_by_pid.items():
        if key in processed_pids:
            continue
        item = dict(tree_item)
        process_tree.append(item)
        processed_pids.add(key)

    dns_history: list[Dict[str, str]] = []
    domain_names: list[str] = []
    seen_dns: set[tuple[str, str]] = set()
    raw_domains = network.get("domains") if isinstance(network.get("domains"), list) else []
    for entry in raw_domains[:200]:
        if isinstance(entry, dict):
            name = entry.get("domain") or entry.get("name") or entry.get("host")
            answer = entry.get("ip") or entry.get("answer")
            if not answer and isinstance(entry.get("ips"), list) and entry["ips"]:
                answer = entry["ips"][0]
            _append_dns(dns_history, domain_names, seen_dns, name, answer)
        elif isinstance(entry, str):
            _append_dns(dns_history, domain_names, seen_dns, entry)
    raw_dns = network.get("dns") if isinstance(network.get("dns"), list) else []
    for entry in raw_dns[:200]:
        if isinstance(entry, dict):
            query = _first_value(
                entry.get("request"), entry.get("domain"), entry.get("query"),
                entry.get("name"), entry.get("hostname"),
            )
            answers = entry.get("answers")
            if isinstance(answers, list) and answers:
                for answer in answers[:10]:
                    _append_dns(dns_history, domain_names, seen_dns, query, answer)
            else:
                _append_dns(
                    dns_history, domain_names, seen_dns, query,
                    _first_value(entry.get("answer"), entry.get("ip"), entry.get("data")),
                )
        elif isinstance(entry, str):
            _append_dns(dns_history, domain_names, seen_dns, entry)

    host_ips: list[str] = []
    raw_hosts = network.get("hosts") if isinstance(network.get("hosts"), list) else []
    for entry in raw_hosts[:200]:
        candidate = (entry.get("ip") or entry.get("address")) if isinstance(entry, dict) else entry
        if isinstance(candidate, str) and candidate.strip():
            host_ips.append(candidate.strip()[:512])
    host_ips = _clean_list(host_ips)

    urls: list[str] = []
    raw_http = network.get("http") if isinstance(network.get("http"), list) else []
    for entry in raw_http[:200]:
        if isinstance(entry, dict):
            uri = entry.get("uri") or entry.get("url")
            if isinstance(uri, str) and uri.strip():
                urls.append(uri.strip()[:512])
    urls = _clean_list(urls)
    tcp_count = len(network.get("tcp")) if isinstance(network.get("tcp"), list) else 0
    udp_count = len(network.get("udp")) if isinstance(network.get("udp"), list) else 0
    network_evidence_count = len(dns_history) + len(urls) + len(host_ips) + tcp_count + udp_count

    techniques: Dict[str, str] = {}
    sig_ttps: Dict[str, list[str]] = {}
    raw_ttps = payload.get("ttps") if isinstance(payload.get("ttps"), list) else []
    for entry in raw_ttps[:200]:
        if not isinstance(entry, dict):
            _collect_techniques(entry, techniques)
            continue
        sig_name = str(entry.get("signature") or entry.get("name") or "").strip()
        local: Dict[str, str] = {}
        _collect_techniques(entry, local, sig_name)
        ids: list[str] = []
        for tid, name in local.items():
            techniques.setdefault(tid, name or tid)
            if tid not in ids:
                ids.append(tid)
        if sig_name and ids:
            sig_ttps.setdefault(sig_name, ids)

    behavior_summary, executed_commands = _extract_behavior_summary(behavior)
    dropped_names: list[str] = []
    raw_dropped = payload.get("dropped") if isinstance(payload.get("dropped"), list) else []
    for entry in raw_dropped[:50]:
        if not isinstance(entry, dict):
            continue
        names = entry.get("name")
        if isinstance(names, list):
            for name in names[:20]:
                text = str(name or "").strip()
                if text and text[:512] not in dropped_names and len(dropped_names) < 50:
                    dropped_names.append(text[:512])
        elif isinstance(names, str) and names.strip():
            text = names.strip()[:512]
            if text not in dropped_names and len(dropped_names) < 50:
                dropped_names.append(text)

    raw_signatures = payload.get("signatures") if isinstance(payload.get("signatures"), list) else []
    behavior_items: list[Dict[str, Any]] = []
    signature_names: list[str] = []
    signature_category_counter: Counter[str] = Counter()
    for sig in raw_signatures[:100]:
        if not isinstance(sig, dict):
            continue
        _collect_techniques(sig, techniques, str(sig.get("name") or ""))
        name = str(sig.get("name") or sig.get("description") or "").strip()
        if not name:
            continue
        if name not in signature_names and len(signature_names) < 100:
            signature_names.append(name[:128])
        item: Dict[str, Any] = {"action": name[:512]}
        if sig.get("description"):
            item["description"] = str(sig.get("description"))[:1024]
        if sig.get("severity") is not None:
            raw_severity = sig.get("severity")
            if isinstance(raw_severity, (int, float)) and not isinstance(raw_severity, bool):
                severity_value = _finite_float(raw_severity)
                if severity_value is not None:
                    item["severity"] = int(severity_value)
            else:
                item["severity"] = str(raw_severity)[:32]
        if sig.get("confidence") is not None:
            raw_confidence = sig.get("confidence")
            if isinstance(raw_confidence, (int, float)) and not isinstance(raw_confidence, bool):
                if _finite_float(raw_confidence) is not None:
                    item["confidence"] = raw_confidence
            else:
                item["confidence"] = str(raw_confidence)[:64]
        if sig.get("weight") is not None:
            raw_weight = sig.get("weight")
            if (
                isinstance(raw_weight, (int, float))
                and not isinstance(raw_weight, bool)
                and _finite_float(raw_weight) is not None
            ):
                item["weight"] = raw_weight
        if sig.get("alert") is not None:
            item["alert"] = bool(sig.get("alert"))
        raw_categories = sig.get("categories")
        categories = _clean_categories(raw_categories)
        if categories:
            item["categories"] = categories
            for category in categories:
                signature_category_counter[category] += 1
        families = sig.get("families")
        if isinstance(families, list) and families:
            item["families"] = [str(value)[:128] for value in families[:8] if str(value).strip()]
        references = sig.get("references")
        if isinstance(references, list) and references:
            item["references"] = [str(value)[:256] for value in references[:5] if str(value).strip()]
        info = classify_signature_item(item)
        item["artifact_only"] = info["artifact_only"]
        techniques_for_sig = sig_ttps.get(name)
        if techniques_for_sig:
            item["techniques"] = techniques_for_sig[:20]
        behavior_items.append(item)

    iocs = {
        "ips": _clean_list(host_ips),
        "domains": _clean_list(domain_names),
        "urls": _clean_list(urls),
        "sha256": [expected_sha.lower()] if expected_sha else [],
        "emails": [],
    }

    info_block = payload.get("info") if isinstance(payload.get("info"), dict) else {}
    machine = info_block.get("machine") if isinstance(info_block.get("machine"), dict) else {}
    machine_status = str(machine.get("status") or "").strip()[:32] or None
    machine_name = str(machine.get("name") or "").strip()[:128] or None
    duration_s: float | None = None
    raw_duration = _finite_float(info_block.get("duration"))
    if raw_duration is not None:
        duration_s = round(raw_duration, 3)
    cape_timeout_s: float | None = None
    raw_timeout = _finite_float(info_block.get("timeout"))
    if raw_timeout is not None:
        cape_timeout_s = round(raw_timeout, 3)

    score = 0
    raw_verdict = "unknown"
    malscore_value: float | None = None
    score_available = False
    malscore = _finite_float(payload.get("malscore"))
    if malscore is not None:
        clamped = max(0.0, min(10.0, malscore))
        malscore_value = round(clamped, 3)
        score_available = True
        score = int(round(clamped * 10))
        if clamped >= 7.0:
            raw_verdict = "malicious"
        elif clamped >= 3.0:
            raw_verdict = "suspicious"
        elif clamped > 0.0:
            raw_verdict = "unknown"
        else:
            raw_verdict = "benign"

    machine_failed = bool(
        machine_status and machine_status.lower() not in ("completed", "success", "ok", "stopping")
    )
    signature_categories = dict(sorted(signature_category_counter.items()))
    api_categories = dict(sorted(api_category_counter.items()))
    behavior_counts = {
        key: _int_value(behavior_summary.get(key), 0)
        for key in (
            "files_accessed", "files_written", "files_deleted",
            "registry_keys_accessed", "registry_keys_written", "registry_keys_deleted",
            "mutexes", "resolved_apis", "services_started", "services_created",
            "executed_commands",
        )
    }
    assessment = assess_dynamic_evidence(
        source="capev2",
        raw_verdict=raw_verdict,
        raw_malscore=malscore_value,
        score=score,
        score_available=score_available,
        machine_status=machine_status,
        machine_failed=machine_failed,
        process_count=len(process_tree),
        signature_items=behavior_items,
        signature_categories=signature_categories,
        behavior_counts=behavior_counts,
        commands_count=len(executed_commands),
        dns_count=len(dns_history),
        network_count=network_evidence_count,
        mitre_count=len(techniques),
        api_call_count=api_call_count,
    )
    verdict = str(assessment["verdict"])
    adjustment = assessment.get("adjusted")
    evidence_counts = {
        "processes": len(process_tree),
        "dns_records": len(dns_history),
        "signatures": len(signature_names),
        "mitre": len(techniques),
        "urls": len(urls),
        "hosts": len(host_ips),
        "commands": len(executed_commands),
        "files_accessed": behavior_counts["files_accessed"],
        "files_written": behavior_counts["files_written"],
        "registry_keys_accessed": behavior_counts["registry_keys_accessed"],
        "registry_keys_written": behavior_counts["registry_keys_written"],
        "mutexes": behavior_counts["mutexes"],
        "services_started": behavior_counts["services_started"],
        "api_calls": api_call_count,
        "behavioral_signatures": int(assessment["signatures"]["behavioral"]),
        "artifact_signatures": int(assessment["signatures"]["artifact_only"]),
        "dropped_files": len(dropped_names),
        "tcp_connections": tcp_count,
        "udp_connections": udp_count,
    }
    thresholds = "malicious>=7.0, suspicious>=3.0, unknown>0, benign=0"
    if malscore_value is not None:
        verdict_reason = (
            f"CAPEv2 malscore {malscore_value:.1f}/10 maps to score {score}/100 "
            f"({raw_verdict}; thresholds: {thresholds}); {evidence_counts['signatures']} signature(s), "
            f"{evidence_counts['processes']} process(es), {evidence_counts['dns_records']} DNS record(s), "
            f"{evidence_counts['mitre']} MITRE technique(s)"
        )
    else:
        verdict_reason = (
            "CAPEv2 report has no numeric malscore; score=0 and verdict=unknown are placeholders, "
            f"not a safety verdict; {evidence_counts['signatures']} signature(s), "
            f"{evidence_counts['processes']} process(es)"
        )
    if machine_failed:
        verdict_reason += (
            f"; CAPE guest machine status={machine_status} (CAPE-side timeout/failure, recorded as a limit)"
        )
    if adjustment == "benign->unknown":
        verdict_reason += (
            "; no process activity was observed while the guest reported a failed state, so the verdict "
            "was downgraded from benign to unknown (absence of activity is not a safe verdict)"
        )
    elif adjustment == "unknown->benign":
        verdict_reason += (
            "; Kraken dynamic assessment adjusted the verdict from unknown to benign: process execution was "
            "observed and no medium/high-severity behavioral signature was recorded (raw score came from "
            "static-artifact or low-severity signatures)"
        )
    elif isinstance(adjustment, str) and adjustment.endswith("->suspicious"):
        verdict_reason += (
            f"; Kraken dynamic assessment raised the verdict from {raw_verdict} to suspicious because "
            f"{int(assessment['signatures']['behavioral_medium']) + int(assessment['signatures']['behavioral_high'])} "
            "medium/high-severity behavioral signature(s) were recorded"
        )
    elif isinstance(adjustment, str) and adjustment.endswith("->unknown") and raw_verdict != "benign":
        verdict_reason += (
            f"; Kraken dynamic assessment set the verdict to unknown because the guest failed with no observed process"
        )

    explanation: list[str] = [
        f"Dynamic evidence comes from the CAPEv2 guest report for task {task_id or 'unknown'}; Kraken did not execute the sample.",
        "CAPEv2 score is its own malscore 0-10 mapped to 0-100; this is a lab detonation signal, not a Kraken antivirus verdict.",
    ]
    if machine_failed:
        explanation.append(
            f"CAPE reports guest machine status '{machine_status}'; observed behaviour may be incomplete (bounded CAPE timeout)."
        )
    for item in assessment.get("explanation") or []:
        text = str(item)
        if text and text not in explanation:
            explanation.append(text)
    limits: list[str] = [
        f"CAPEv2 verdict is derived by Kraken thresholds ({thresholds}), not a Kraken antivirus verdict",
        "a single guest run can be affected by sandbox awareness, a missing runtime or a CAPE machine timeout; absence of activity is not a safe verdict",
    ]
    for item in assessment.get("limits") or []:
        text = str(item)
        if text and text not in limits:
            limits.append(text)
    provenance = "detonation:cape" + (f":{task_id}" if task_id else "")
    return {
        "status": "completed",
        "detonation_type": "capev2",
        "sha256": expected_sha,
        "process_tree": _bounded_items(process_tree),
        "dns_history": _bounded_items(dns_history),
        "iocs": iocs,
        "mitre": [
            {"technique": tid, "name": name}
            for tid, name in list(techniques.items())[:50]
        ],
        "behavior": _bounded_items(behavior_items, max_items=100),
        "signature_names": signature_names,
        "signature_count": len(signature_names),
        "signature_categories": signature_categories,
        "verdict": verdict,
        "raw_verdict": raw_verdict,
        "score": score,
        "score_available": score_available,
        "malscore": malscore_value,
        "confidence": assessment["confidence"],
        "confidence_score": assessment["confidence_score"],
        "score_scale": "0-100 mapped from CAPEv2 malscore 0-10 (multiplied by 10)",
        "score_methodology": {
            "source": "capev2_malscore",
            "malscore_scale": "0-10",
            "conversion": "round(clamp(malscore, 0, 10) * 10)",
            "thresholds": {"malicious": 7.0, "suspicious": 3.0, "unknown_above": 0.0, "benign": 0.0},
            "derived_by_kraken": True,
            "not_antivirus_verdict": True,
        },
        "assessment": assessment,
        "verdict_reason": verdict_reason[:600],
        "explanation": explanation,
        "limits": limits,
        "evidence_counts": evidence_counts,
        "machine_status": machine_status,
        "machine_name": machine_name,
        "duration_s": duration_s,
        "cape_timeout_s": cape_timeout_s,
        "commands": executed_commands,
        "behavior_summary": behavior_summary,
        "api_call_count": api_call_count,
        "api_categories": api_categories,
        "high_signal_apis": sorted(high_signal_apis)[:50],
        "dropped_files": dropped_names,
        "not_safety_verdict": True,
        "provenance": provenance,
    }


async def _load_sample(path: str) -> bytes:
    raw = await asyncio.to_thread(Path(path).read_bytes)
    if len(raw) > settings.FILE_ANALYSIS_MAX_BYTES:
        raise DetonationError("sample exceeds the detonation size limit")
    return raw


def _cape_error(body: Dict[str, Any]) -> str:
    error = body.get("error")
    if error is True:
        return str(body.get("error_value") or body.get("message") or "CAPE reported an error")[:500]
    if isinstance(error, str) and error.strip():
        return error.strip()[:500]
    if isinstance(error, dict) and error:
        return str(error)[:500]
    return ""


async def _cape_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    headers: Dict[str, str],
    what: str,
    **kwargs: Any,
) -> httpx.Response:
    try:
        response = await client.request(method, url, headers=headers, **kwargs)
    except (httpx.HTTPError, OSError) as exc:
        raise DetonationError(f"CAPE {what} request failed: {exc}") from exc
    if response.status_code < 200 or response.status_code >= 300:
        raise DetonationError(f"CAPE {what} returned HTTP {response.status_code}")
    return response


def _json_object(response: httpx.Response, what: str) -> Dict[str, Any]:
    try:
        body = response.json()
    except Exception as exc:
        raise DetonationError(f"CAPE {what} response is not JSON") from exc
    if not isinstance(body, dict):
        raise DetonationError(f"CAPE {what} response is not a JSON object")
    return body


def _cape_task_state(body: Dict[str, Any]) -> str:
    data = body.get("data")
    if isinstance(data, str):
        return data.strip().lower()
    if isinstance(data, dict):
        task = data.get("task") if isinstance(data.get("task"), dict) else data
        value = task.get("status")
        if isinstance(value, str):
            return value.strip().lower()
    value = body.get("status")
    return value.strip().lower() if isinstance(value, str) else ""


async def _detonate_cape(path: str, filename: str, sha256: str) -> Dict[str, Any]:
    base = (settings.CAPE_URL or "").rstrip("/")
    if not base:
        return {
            "status": "not_configured",
            "reason": "CAPE_URL is empty",
        }
    raw = await _load_sample(path)
    headers = {}
    if settings.CAPE_API_TOKEN:
        headers["Authorization"] = f"Token {settings.CAPE_API_TOKEN}"
    total_timeout = max(
        1.0, float(getattr(settings, "DETONATION_TIMEOUT_S", 120.0) or 120.0)
    )
    poll_interval = max(
        0.05, float(getattr(settings, "CAPE_POLL_INTERVAL_S", 5.0) or 5.0)
    )
    deadline = asyncio.get_running_loop().time() + total_timeout
    form: Dict[str, str] = {}
    machine = (getattr(settings, "CAPE_MACHINE", "") or "").strip()
    if machine:
        form["machine"] = machine
    sample_name = filename[:255] or "sample.bin"

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(max(1.0, min(30.0, total_timeout))),
        follow_redirects=False,
    ) as client:
        response = await _cape_request(
            client,
            "POST",
            f"{base}/apiv2/tasks/create/file/",
            headers,
            "submission",
            data=form,
            files={"file": (sample_name, raw, "application/octet-stream")},
        )
        body = _json_object(response, "submission")
        error = _cape_error(body)
        if error:
            raise DetonationError(f"CAPE submission failed: {error}")
        task_id = None
        data = body.get("data")
        if isinstance(data, dict):
            ids = data.get("task_ids")
            if isinstance(ids, list) and ids:
                task_id = ids[0]
            if task_id is None:
                task_id = data.get("task_id")
        if task_id is None:
            task_id = body.get("task_id")
        if task_id is None:
            raise DetonationError("CAPE submission returned no task id")
        task_id = str(task_id).strip()
        if not task_id.isdigit():
            raise DetonationError("CAPE submission returned an invalid task id")

        state = ""
        while True:
            response = await _cape_request(
                client,
                "GET",
                f"{base}/apiv2/tasks/status/{task_id}/",
                headers,
                "status",
            )
            body = _json_object(response, "status")
            error = _cape_error(body)
            if error:
                raise DetonationError(f"CAPE status failed: {error}")
            state = _cape_task_state(body)
            if state in _CAPE_DONE:
                break
            if state in _CAPE_FAILED:
                raise DetonationError(f"CAPE task {task_id} ended in state {state}")
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise DetonationError(
                    f"CAPE task {task_id} timed out after {total_timeout:.0f}s "
                    f"(last state: {state or 'unknown'})"
                )
            await asyncio.sleep(min(poll_interval, remaining))

        response = await _cape_request(
            client,
            "GET",
            f"{base}/apiv2/tasks/get/report/{task_id}/json/",
            headers,
            "report",
        )
        report = _json_object(response, "report")
        error = _cape_error(report)
        if error:
            raise DetonationError(f"CAPE report failed: {error}")
        return normalize_cape_report(report, sha256, task_id=task_id)


async def detonate_sample(path: str, filename: str, sha256: str) -> Dict[str, Any]:
    if not settings.DETONATION_ENABLED:
        return {
            "status": "disabled",
            "reason": "DETONATION_ENABLED is false",
        }
    provider = (getattr(settings, "DETONATION_PROVIDER", "native") or "native").strip().lower()
    if provider == "cape":
        return await _detonate_cape(path, filename, sha256)
    if provider != "http":
        raise DetonationError(f"unsupported DETONATION_PROVIDER: {provider}")
    if not settings.DETONATION_URL:
        return {
            "status": "not_configured",
            "reason": "DETONATION_URL is empty",
        }
    raw = await _load_sample(path)
    headers = {}
    if settings.DETONATION_TOKEN:
        headers["Authorization"] = f"Bearer {settings.DETONATION_TOKEN}"
    try:
        async with httpx.AsyncClient(
            timeout=settings.DETONATION_TIMEOUT_S, follow_redirects=False
        ) as client:
            response = await client.post(
                settings.DETONATION_URL,
                headers=headers,
                data={"sha256": sha256},
                files={"file": (filename[:255] or "sample.bin", raw,
                                "application/octet-stream")},
            )
    except (httpx.HTTPError, OSError) as exc:
        raise DetonationError(f"detonation request failed: {exc}") from exc
    if response.status_code < 200 or response.status_code >= 300:
        raise DetonationError(f"detonation returned HTTP {response.status_code}")
    try:
        payload = response.json()
    except Exception as exc:
        raise DetonationError("detonation response is not JSON") from exc
    return normalize_report(payload, sha256)
