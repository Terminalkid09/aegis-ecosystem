"""Alert-centric SOC investigation timeline.

Reuses the existing unified ``timeline.query_timeline`` service for
deception/incident context and ``siem_store`` row serialization for targeted
SIEM lookups. It adds the alert-centric view: normalized seed entities,
highlighted indicators, a multi-entity timeline, process tree, activity
buckets, gap notes and provenance. Read-only: no automatic response action.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.severity import SEV_INFO
from app.database.models import (
    Agent,
    Alert,
    FlowRecord,
    Incident,
    IncidentAlert,
    SiemEvent,
)
from app.services import soc_entities, siem_store, timeline

DEFAULT_LIMIT = 500
DEFAULT_SIEM_LIMIT = 400
DEFAULT_FLOW_LIMIT = 200
DEFAULT_HISTORY_LIMIT = 100
DEFAULT_CONTEXT_LIMIT = 200
MAX_WINDOW_DAYS = soc_entities.MAX_WINDOW_DAYS


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return soc_entities.as_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


def _phase(moment: Optional[datetime], alert_time: datetime) -> str:
    if moment is None:
        return "unknown"
    delta = (moment - alert_time).total_seconds()
    if abs(delta) <= 60:
        return "alert"
    return "before_alert" if delta < 0 else "after_alert"


def _indicator_refs(entities: Sequence[Dict[str, Any]], highlight_set: set[tuple[str, str]]) -> List[Dict[str, str]]:
    refs = []
    seen = set()
    for entity in entities:
        key = (str(entity.get("type") or ""), str(entity.get("value") or ""))
        if key in highlight_set and key not in seen:
            seen.add(key)
            refs.append({"type": key[0], "value": key[1]})
    return refs


def _siem_story_entities(row: SiemEvent) -> List[Dict[str, str]]:
    out = []
    for item in soc_entities._siem_row_entities(row):
        out.append({"type": item["type"], "value": item["value"]})
    return out


def _siem_entry(row: SiemEvent, alert_time: datetime, highlight_set: set[tuple[str, str]]) -> Dict[str, Any]:
    moment = soc_entities.as_utc(row.time) if row.time else None
    base = siem_store._row_out(row)
    entities = _siem_story_entities(row)
    refs = _indicator_refs(entities, highlight_set)
    return {
        "id": f"siem:{row.id}",
        "source": "siem",
        "time": base.get("time"),
        "severity": (base.get("severity") or SEV_INFO).upper(),
        "title": (base.get("message") or base.get("signature") or f"{base.get('source_type')} event")[:300],
        "detail": f"{base.get('source') or 'source'} · {base.get('event_id')}"[:1000],
        "host": base.get("hostname"),
        "ip": base.get("src_ip") or base.get("dst_ip"),
        "link": {"page": "search", "id": row.id},
        "event_type": base.get("source_type"),
        "event_source": base.get("source"),
        "source_type": base.get("source_type"),
        "event_id": base.get("event_id"),
        "process_name": base.get("process_name"),
        "pid": base.get("pid"),
        "parent_process_name": base.get("parent_process_name"),
        "parent_pid": row.parent_pid,
        "process_path": base.get("process_path"),
        "command_line": base.get("command_line"),
        "file_path": base.get("file_path"),
        "file_name": base.get("file_name"),
        "file_hash": base.get("file_hash"),
        "src_ip": base.get("src_ip"),
        "src_port": base.get("src_port"),
        "dst_ip": base.get("dst_ip"),
        "dst_port": base.get("dst_port"),
        "protocol": base.get("protocol"),
        "user": base.get("user"),
        "hostname": base.get("hostname"),
        "domain": base.get("domain"),
        "dns_query": base.get("dns_query"),
        "url": base.get("url"),
        "signature": base.get("signature"),
        "message_id": base.get("message_id"),
        "entity_refs": refs,
        "is_indicator": bool(refs),
        "phase": _phase(moment, alert_time),
        "provenance": {"store": "siem_events", "id": row.id},
    }


def _alert_entry(
    alert: Alert, hostname: Optional[str], alert_time: datetime,
    highlight_set: set[tuple[str, str]], *, is_target: bool = False,
) -> Dict[str, Any]:
    moment = soc_entities.as_utc(alert.timestamp) if alert.timestamp else None
    entities = soc_entities.extract_alert_entities(alert, hostname)
    refs = _indicator_refs(entities, highlight_set)
    entry = {
        "id": f"alert:{alert.id}",
        "source": "alert",
        "time": soc_entities.iso(alert.timestamp),
        "severity": (alert.severity or SEV_INFO).upper(),
        "title": (alert.description or "")[:300],
        "detail": f"{alert.event_type} · {alert.process_name}"[:1000],
        "host": hostname,
        "ip": None,
        "link": {"page": "alerts", "id": alert.id},
        "event_type": alert.event_type,
        "process_name": alert.process_name,
        "pid": alert.pid,
        "parent_process_name": alert.parent_process_name,
        "parent_pid": alert.parent_pid,
        "process_path": alert.process_path,
        "hostname": hostname,
        "entity_refs": refs,
        "is_indicator": bool(refs),
        "is_target_alert": is_target,
        "phase": _phase(moment, alert_time),
        "provenance": {"store": "alerts", "id": alert.id},
    }
    return entry


def _flow_entry(
    flow: FlowRecord, hostname: Optional[str], alert_time: datetime,
    highlight_set: set[tuple[str, str]], agent_host_map: Dict[str, str],
) -> Dict[str, Any]:
    moment = soc_entities.as_utc(flow.timestamp) if flow.timestamp else None
    entities = soc_entities._flow_entities(flow, agent_host_map)
    refs = _indicator_refs(entities, highlight_set)
    src = f"{flow.src_ip or '?'}:{flow.src_port}" if flow.src_port is not None else (flow.src_ip or "?")
    dst = f"{flow.dst_ip or '?'}:{flow.dst_port}" if flow.dst_port is not None else (flow.dst_ip or "?")
    return {
        "id": f"flow:{flow.id}",
        "source": "flow",
        "time": soc_entities.iso(flow.timestamp),
        "severity": SEV_INFO,
        "title": f"{flow.flow_proto or 'flow'} {src} -> {dst}"[:300],
        "detail": f"bytes={flow.flow_bytes} packets={flow.flow_packets} state={flow.flow_state or 'unknown'}"[:1000],
        "host": hostname,
        "ip": flow.src_ip or flow.dst_ip,
        "link": {"page": "flows", "id": flow.id},
        "event_type": "NETWORK_FLOW",
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "protocol": flow.flow_proto,
        "owner_process": flow.owner_process,
        "process_name": flow.owner_process,
        "dns_query": flow.dns_qname,
        "domain": flow.dns_qname,
        "hostname": hostname,
        "flow_bytes": flow.flow_bytes,
        "flow_packets": flow.flow_packets,
        "exporter": flow.exporter,
        "flow_sensor": flow.flow_sensor,
        "flow_truncated": bool(flow.flow_truncated),
        "entity_refs": refs,
        "is_indicator": bool(refs),
        "phase": _phase(moment, alert_time),
        "provenance": {"store": "flow_records", "id": flow.id},
    }


def _activity_summary(entries: Sequence[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    buckets: Dict[str, Counter] = {
        "processes": Counter(), "files": Counter(), "network": Counter(),
        "dns": Counter(), "users": Counter(), "hosts": Counter(),
    }
    for entry in entries:
        if entry.get("process_name"):
            buckets["processes"][str(entry["process_name"])[:255]] += 1
        if entry.get("file_path") or entry.get("file_name"):
            key = str(entry.get("file_path") or entry.get("file_name"))[:512]
            buckets["files"][key] += 1
        if entry.get("file_hash"):
            buckets["files"][str(entry["file_hash"])[:128]] += 1
        for ip_key, port_key in (("src_ip", "src_port"), ("dst_ip", "dst_port")):
            ip_value = entry.get(ip_key)
            if ip_value:
                port = entry.get(port_key)
                buckets["network"][f"{ip_value}:{port}" if port is not None else str(ip_value)] += 1
        for value in (entry.get("domain"), entry.get("dns_query")):
            if value:
                buckets["dns"][str(value)[:512]] += 1
        if entry.get("user"):
            buckets["users"][str(entry["user"])[:255]] += 1
        if entry.get("hostname") or entry.get("host"):
            buckets["hosts"][str(entry.get("hostname") or entry.get("host"))[:255]] += 1
    return {
        name: [{"value": value, "count": count} for value, count in counter.most_common(20)]
        for name, counter in buckets.items()
    }


def _build_process_tree(
    alert: Alert, hostname: Optional[str], related_alerts: Sequence[tuple[Alert, Optional[str]]],
    siem_rows: Sequence[SiemEvent],
) -> Dict[str, Any]:
    """Build a bounded pid->parent tree from alert fields and SIEM events."""
    nodes: Dict[tuple[Optional[int], str, str], Dict[str, Any]] = {}

    def add_node(
        *, pid: Optional[int], parent_pid: Optional[int], process_name: Optional[str],
        process_path: Optional[str], timestamp: Optional[datetime], source: str, ref: str,
        is_target: bool = False, command_line: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if not process_name and not pid:
            return None
        normalized_name = soc_entities.normalize_process(process_name or "") or ""
        key = (pid, normalized_name, str(parent_pid) if parent_pid is not None else "")
        moment = soc_entities.iso(timestamp)
        node = nodes.get(key)
        if node is None:
            node = {
                "id": f"{source}:{ref}",
                "pid": pid,
                "parent_pid": parent_pid,
                "process_name": process_name,
                "normalized_process": normalized_name,
                "process_path": process_path,
                "hostname": hostname,
                "first_seen": moment,
                "last_seen": moment,
                "sources": [],
                "refs": [],
                "is_target": bool(is_target),
                "command_line": command_line,
            }
            nodes[key] = node
        if moment:
            if not node["first_seen"] or moment < node["first_seen"]:
                node["first_seen"] = moment
            if not node["last_seen"] or moment > node["last_seen"]:
                node["last_seen"] = moment
        if source not in node["sources"]:
            node["sources"].append(source)
        if ref not in node["refs"]:
            node["refs"].append(ref)
        if is_target:
            node["is_target"] = True
        if command_line and not node["command_line"]:
            node["command_line"] = command_line
        return node

    target_node = add_node(
        pid=alert.pid, parent_pid=alert.parent_pid, process_name=alert.process_name,
        process_path=alert.process_path, timestamp=alert.timestamp, source="alert",
        ref=str(alert.id), is_target=True,
    )
    for sibling, sibling_host in related_alerts:
        if sibling.id == alert.id:
            continue
        add_node(
            pid=sibling.pid, parent_pid=sibling.parent_pid, process_name=sibling.process_name,
            process_path=sibling.process_path, timestamp=sibling.timestamp, source="alert",
            ref=str(sibling.id),
        )
    for row in siem_rows:
        add_node(
            pid=row.pid, parent_pid=row.parent_pid, process_name=row.process_name,
            process_path=row.process_path, timestamp=row.time, source="siem",
            ref=str(row.id), command_line=row.command_line,
        )

    node_list = list(nodes.values())
    by_pid: Dict[int, List[Dict[str, Any]]] = {}
    for node in node_list:
        if node["pid"] is not None:
            by_pid.setdefault(int(node["pid"]), []).append(node)
    all_pids = set(by_pid)

    ancestors: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()
    if target_node is not None:
        seen_ids.add(target_node["id"])
        current = target_node
        while current and current.get("parent_pid") is not None:
            parent_pid = int(current["parent_pid"])
            candidates = [n for n in by_pid.get(parent_pid, []) if n["id"] not in seen_ids]
            if not candidates:
                break
            parent = sorted(candidates, key=lambda n: n.get("first_seen") or "")[0]
            ancestors.append(parent)
            seen_ids.add(parent["id"])
            current = parent
    ancestors.reverse()

    descendants: List[Dict[str, Any]] = []
    if target_node is not None:
        queue = [pid for pid in (target_node.get("pid"),) if pid is not None]
        visited = {int(p) for p in queue}
        while queue:
            parent_pid = queue.pop(0)
            for node in node_list:
                if node["id"] in {target_node["id"], *(a["id"] for a in ancestors)}:
                    continue
                if node.get("parent_pid") is not None and int(node["parent_pid"]) == parent_pid:
                    if node["id"] in seen_ids:
                        continue
                    seen_ids.add(node["id"])
                    descendants.append(node)
                    if node.get("pid") is not None and int(node["pid"]) not in visited:
                        visited.add(int(node["pid"]))
                        queue.append(int(node["pid"]))

    chain_ids = {n["id"] for n in ancestors}
    if target_node:
        chain_ids.add(target_node["id"])
    unresolved = sorted({
        int(node["parent_pid"]) for node in [*ancestors, target_node]
        if node and node.get("parent_pid") not in (None, 0) and int(node["parent_pid"]) not in all_pids
    })
    return {
        "root": target_node,
        "ancestors": ancestors,
        "descendants": descendants,
        "nodes": [target_node, *ancestors, *descendants] if target_node else [*ancestors, *descendants],
        "unresolved_parent_pids": unresolved,
        "note": (
            "Tree built from the alert fields and SIEM process events in the "
            "selected window; parents not observed in the window stay unresolved."
        ),
    }


def _compute_gaps(
    entries: Sequence[Dict[str, Any]], *, start: datetime, end: datetime,
    gap_minutes: int, alert_time: datetime, alert: Alert,
    hostname: Optional[str], process_tree: Dict[str, Any],
    evidence_observables: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    intervals: List[Dict[str, Any]] = []
    parsed: List[tuple[datetime, Dict[str, Any]]] = []
    for entry in entries:
        moment = _parse_iso(entry.get("time"))
        if moment is not None:
            parsed.append((moment, entry))
    parsed.sort(key=lambda pair: pair[0])
    threshold = max(0, int(gap_minutes))
    if threshold > 0:
        if parsed and (parsed[0][0] - start).total_seconds() / 60 > threshold:
            intervals.append({
                "kind": "before_first_event",
                "after": soc_entities.iso(start), "before": soc_entities.iso(parsed[0][0]),
                "minutes": round((parsed[0][0] - start).total_seconds() / 60, 1),
            })
        for (prev_time, prev_entry), (curr_time, curr_entry) in zip(parsed, parsed[1:]):
            minutes = (curr_time - prev_time).total_seconds() / 60
            if minutes > threshold:
                intervals.append({
                    "kind": "between_events",
                    "after": soc_entities.iso(prev_time), "before": soc_entities.iso(curr_time),
                    "minutes": round(minutes, 1),
                    "after_ref": prev_entry.get("id"), "before_ref": curr_entry.get("id"),
                })
        if parsed and (end - parsed[-1][0]).total_seconds() / 60 > threshold:
            intervals.append({
                "kind": "after_last_event",
                "after": soc_entities.iso(parsed[-1][0]), "before": soc_entities.iso(end),
                "minutes": round((end - parsed[-1][0]).total_seconds() / 60, 1),
            })
    counts = Counter(entry.get("source") or "unknown" for entry in entries)
    notes: List[str] = []
    if not entries:
        notes.append("No linked events found in the selected window.")
    if not hostname:
        notes.append("Agent hostname is unavailable; timeline is not host-scoped.")
    if not evidence_observables:
        notes.append("Alert evidence has no typed observables; indicator highlighting is empty.")
    if alert.timestamp and not (start <= soc_entities.as_utc(alert.timestamp) <= end):
        notes.append("Alert timestamp is outside the selected window.")
    unresolved = process_tree.get("unresolved_parent_pids") or []
    if unresolved:
        notes.append("Parent PID(s) not observed in the window: " + ", ".join(str(p) for p in unresolved))
    if process_tree.get("root") and alert.parent_process_name and not process_tree.get("ancestors"):
        notes.append("Parent process identity is known from the alert but no parent event was observed.")
    return {
        "gap_threshold_minutes": threshold,
        "intervals": intervals[:25],
        "interval_count": len(intervals),
        "coverage": {
            "by_source": {name: counts.get(name, 0) for name in ("siem", "alert", "flow", "deception", "incident")},
            "empty_sources": [name for name in ("siem", "flow") if counts.get(name, 0) == 0],
        },
        "notes": notes,
    }


async def investigate_alert(
    db: AsyncSession, *, alert_id: int, hours: Optional[int] = 24,
    since: Optional[datetime] = None, until: Optional[datetime] = None,
    limit: int = DEFAULT_LIMIT, siem_limit: int = DEFAULT_SIEM_LIMIT,
    flow_limit: int = DEFAULT_FLOW_LIMIT, history_limit: int = DEFAULT_HISTORY_LIMIT,
    gap_minutes: int = 15, now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    alert = await db.get(Alert, alert_id)
    if alert is None:
        return None
    alert_time = soc_entities.as_utc(alert.timestamp)
    reference = soc_entities.as_utc(now) if now is not None else datetime.now(timezone.utc)
    bounded_hours = max(1, min(int(hours or 24), 720))
    explicit_window = since is not None or until is not None or now is not None
    anchor = "now"
    if explicit_window:
        end = soc_entities.as_utc(until) if until is not None else reference
        start = soc_entities.as_utc(since) if since is not None else end - timedelta(hours=bounded_hours)
        if end < start:
            raise ValueError("since must be before or equal to until")
        if end - start > timedelta(days=MAX_WINDOW_DAYS):
            raise ValueError(f"window too large (max {MAX_WINDOW_DAYS} days)")
        anchor = "explicit" if (since is not None or until is not None) else "now"
    else:
        end = reference
        start = end - timedelta(hours=bounded_hours)
        if alert_time < start or alert_time > end:
            start = alert_time - timedelta(hours=bounded_hours)
            end = min(reference, alert_time + timedelta(hours=bounded_hours))
            if end < alert_time:
                end = alert_time
            anchor = "alert"
    alert_in_window = start <= alert_time <= end

    bounded_limit = max(1, min(int(limit), 1000))
    siem_limit = max(1, min(int(siem_limit), 1000))
    flow_limit = max(1, min(int(flow_limit), 500))
    history_limit = max(1, min(int(history_limit), 500))
    context_limit = DEFAULT_CONTEXT_LIMIT

    agent = await db.get(Agent, alert.agent_id)
    hostname = agent.hostname if agent else None
    alert_entities = soc_entities.extract_alert_entities(alert, hostname)
    evidence_observables = soc_entities.extract_evidence_observables(alert.evidence)
    highlight_set = {
        (str(item["type"]), str(item["value"]))
        for item in evidence_observables if item.get("highlight")
    }
    indicators: List[Dict[str, Any]] = []
    seen_indicators: set[tuple[str, str]] = set()
    for item in evidence_observables:
        key = (str(item["type"]), str(item["value"]))
        if key in seen_indicators:
            continue
        seen_indicators.add(key)
        indicators.append({
            "type": item["type"], "value": item["value"],
            "raw_value": item.get("raw_value"), "key_path": item.get("key_path"),
            "source": "alert.evidence", "highlight": bool(item.get("highlight")),
            "pivotable": item["type"] in soc_entities.ENTITY_TYPES,
        })
    entities = [
        {
            "type": item["type"], "value": item["value"],
            "source": item["source"], "highlight": bool(item.get("highlight")),
            "pivotable": item["type"] in soc_entities.ENTITY_TYPES,
        }
        for item in alert_entities
    ]

    # Focus query: all alert observables except host (host alone is too broad);
    # fall back to host only if no stronger observable exists.
    focus_entities = [item for item in alert_entities if item["type"] != "host"]
    if not focus_entities:
        focus_entities = list(alert_entities)
    siem_clauses = soc_entities.siem_clauses_for_entities(focus_entities)
    normalized_host = soc_entities.normalize_host(hostname)
    if alert.pid is not None and normalized_host:
        siem_clauses.append(
            (SiemEvent.pid == alert.pid) & (func.lower(SiemEvent.hostname) == normalized_host)
        )
    # Keep process lineage of the alert process even when only parent name is known.
    siem_total = 0
    siem_rows: List[SiemEvent] = []
    if siem_clauses:
        base = select(SiemEvent).where(
            SiemEvent.time >= start, SiemEvent.time <= end, or_(*siem_clauses))
        siem_total = int(await db.scalar(
            select(func.count(SiemEvent.id)).where(
                SiemEvent.time >= start, SiemEvent.time <= end, or_(*siem_clauses))
        ) or 0)
        siem_rows = list((await db.execute(
            base.order_by(SiemEvent.time.desc()).limit(siem_limit)
        )).scalars().all())

    # Related alerts: same agent history in the window (alert story).
    related_alert_rows = list((await db.execute(
        select(Alert, Agent.hostname)
        .outerjoin(Agent, Agent.agent_id == Alert.agent_id)
        .where(
            Alert.agent_id == alert.agent_id,
            Alert.timestamp >= start,
            Alert.timestamp <= end,
        )
        .order_by(Alert.timestamp.asc())
        .limit(history_limit)
    )).all())
    target_present = any(item.id == alert.id for item, _ in related_alert_rows)
    if not target_present:
        related_alert_rows.append((alert, hostname))

    # Related flows across IP/domain/process/host observables.
    host_agent_ids = (
        await soc_entities.agent_ids_for_host(db, normalized_host)
        if normalized_host else []
    )
    flow_clauses: List[Any] = []
    entities_for_flow = list(alert_entities)
    for item in entities_for_flow:
        flow_clauses.extend(
            soc_entities._flow_sql_clauses(item["type"], item["value"], host_agent_ids)
        )
    flow_rows: List[FlowRecord] = []
    if flow_clauses:
        flow_rows = list((await db.execute(
            select(FlowRecord)
            .where(FlowRecord.timestamp >= start, FlowRecord.timestamp <= end,
                   or_(*flow_clauses))
            .order_by(FlowRecord.timestamp.desc()).limit(flow_limit)
        )).scalars().all())
    flow_host_map = await soc_entities._flow_hostnames(db, flow_rows)

    # Reuse the existing unified timeline for non-SIEM context sources.
    context_timeline = await timeline.query_timeline(
        db, since=start, until=end, sources="deception,incident", limit=context_limit)
    linked_incidents_rows = list((await db.execute(
        select(Incident)
        .join(IncidentAlert, IncidentAlert.incident_id == Incident.id)
        .where(IncidentAlert.alert_id == alert.id)
        .order_by(Incident.updated_at.desc())
        .limit(50)
    )).scalars().all())

    entries_by_id: Dict[str, Dict[str, Any]] = {}
    for row in siem_rows:
        entry = _siem_entry(row, alert_time, highlight_set)
        entries_by_id[entry["id"]] = entry
    for sibling, sibling_host in related_alert_rows:
        entry = _alert_entry(
            sibling, sibling_host, alert_time, highlight_set,
            is_target=(sibling.id == alert.id),
        )
        entries_by_id[entry["id"]] = entry
    for flow in flow_rows:
        flow_host = flow_host_map.get(str(flow.agent_id))
        entry = _flow_entry(flow, flow_host, alert_time, highlight_set, flow_host_map)
        entries_by_id[entry["id"]] = entry
    for item in context_timeline.get("items") or []:
        item_id = item.get("id")
        if not item_id or item_id in entries_by_id:
            continue
        moment = _parse_iso(item.get("time"))
        enriched = dict(item)
        enriched.update({
            "entity_refs": [],
            "is_indicator": False,
            "phase": _phase(moment, alert_time),
            "provenance": {"store": f"timeline:{item.get('source')}"},
        })
        entries_by_id[item_id] = enriched
    for incident in linked_incidents_rows:
        item_id = f"incident:{incident.id}"
        if item_id in entries_by_id:
            entries_by_id[item_id]["provenance"] = {"store": "incidents", "id": incident.id}
            entries_by_id[item_id]["linked_to_alert"] = True
            continue
        moment = soc_entities.as_utc(incident.updated_at) if incident.updated_at else None
        # Linked incidents are part of the alert context. In the default view a
        # small DB/host clock skew can put their server timestamp just after
        # `end`; keep them. An explicit window stays strict (no Time Machine leak).
        if moment is None or (explicit_window and not (start <= moment <= end)):
            continue
        entries_by_id[item_id] = {
            "id": item_id,
            "source": "incident",
            "time": soc_entities.iso(incident.updated_at),
            "severity": (incident.severity or SEV_INFO).upper(),
            "title": incident.title[:300],
            "detail": f"status={incident.status} · agent={incident.agent_id or '—'}"[:1000],
            "host": None,
            "ip": None,
            "link": {"page": "incidents", "id": incident.id},
            "entity_refs": [],
            "is_indicator": False,
            "linked_to_alert": True,
            "phase": _phase(moment, alert_time),
            "provenance": {"store": "incidents", "id": incident.id},
        }

    all_entries = sorted(
        entries_by_id.values(),
        key=lambda item: _parse_iso(item.get("time")) or datetime.min.replace(tzinfo=timezone.utc),
    )
    total_entries = len(all_entries)
    timeline_truncated = total_entries > bounded_limit
    target_ids = {item["id"] for item in all_entries if item.get("is_target_alert")}
    if timeline_truncated:
        keep_targets = [item for item in all_entries if item["id"] in target_ids]
        remaining = [item for item in all_entries if item["id"] not in target_ids]
        slots = max(0, bounded_limit - len(keep_targets))
        selected = keep_targets + remaining[-slots:] if slots else keep_targets[:bounded_limit]
        selected_ids = {item["id"] for item in selected}
        timeline_items = [item for item in all_entries if item["id"] in selected_ids][:bounded_limit]
    else:
        timeline_items = all_entries

    process_tree = _build_process_tree(alert, hostname, related_alert_rows, siem_rows)
    gaps = _compute_gaps(
        timeline_items, start=start, end=end, gap_minutes=gap_minutes,
        alert_time=alert_time, alert=alert, hostname=hostname,
        process_tree=process_tree, evidence_observables=evidence_observables,
    )
    if timeline_truncated:
        gaps["notes"].append(
            f"Timeline truncated to {len(timeline_items)} of {total_entries} linked items."
        )
    if siem_total > len(siem_rows):
        gaps["notes"].append(
            f"SIEM related query truncated to {len(siem_rows)} of {siem_total} events."
        )
    if len(related_alert_rows) >= history_limit and not target_present:
        gaps["notes"].append("Alert history hit the configured limit; older alerts may be omitted.")
    if len(flow_rows) >= flow_limit:
        gaps["notes"].append("Flow query hit the configured limit; additional flows may exist.")

    by_source = Counter(item.get("source") or "unknown" for item in timeline_items)
    by_phase = Counter(item.get("phase") or "unknown" for item in timeline_items)
    story_activity = _activity_summary(timeline_items)
    first_time = soc_entities.iso(_parse_iso(timeline_items[0].get("time"))) if timeline_items else None
    last_time = soc_entities.iso(_parse_iso(timeline_items[-1].get("time"))) if timeline_items else None
    alert_summary = {
        "id": alert.id,
        "timestamp": soc_entities.iso(alert.timestamp),
        "severity": alert.severity,
        "event_type": alert.event_type,
        "description": alert.description,
        "process_name": alert.process_name,
        "pid": alert.pid,
        "parent_process_name": alert.parent_process_name,
        "parent_pid": alert.parent_pid,
        "process_path": alert.process_path,
        "mitre_tactic_id": alert.mitre_tactic_id,
        "mitre_tactic_name": alert.mitre_tactic_name,
        "mitre_technique_id": alert.mitre_technique_id,
        "mitre_technique_name": alert.mitre_technique_name,
        "is_resolved": bool(alert.is_resolved),
        "agent_id": str(alert.agent_id) if alert.agent_id else None,
        "hostname": hostname,
        "evidence": alert.evidence,
    }
    linked_incidents = [
        {
            "id": inc.id, "title": inc.title, "status": inc.status,
            "severity": inc.severity,
            "updated_at": soc_entities.iso(inc.updated_at),
        }
        for inc in linked_incidents_rows
    ]
    return {
        "schema": "aegis-soc-alert-investigation-v1",
        "alert": alert_summary,
        "window": {
            "start": soc_entities.iso(start),
            "end": soc_entities.iso(end),
            "hours": round((end - start).total_seconds() / 3600, 3),
            "anchor": anchor,
            "alert_in_window": alert_in_window,
        },
        "entities": entities,
        "indicators": indicators,
        "timeline": {
            "order": "asc",
            "items": timeline_items,
            "total_items": total_entries,
            "returned_items": len(timeline_items),
            "truncated": timeline_truncated,
            "counts_by_source": dict(by_source),
            "counts_by_phase": dict(by_phase),
        },
        "story": {
            "first_activity": first_time,
            "last_activity": last_time,
            "alert_time": soc_entities.iso(alert_time),
            "activity": story_activity,
            "note": "Factual counts from linked events; no automatic verdict or containment.",
        },
        "process_tree": process_tree,
        "linked_incidents": linked_incidents,
        "gaps": gaps,
        "provenance": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "reused_services": [
                "timeline.query_timeline(sources=deception,incident)",
                "siem_store row serialization",
            ],
            "stores": {
                "siem_events": {"returned": len(siem_rows), "total_matched": siem_total,
                                "limit": siem_limit},
                "alerts": {"returned": len(related_alert_rows), "limit": history_limit},
                "flow_records": {"returned": len(flow_rows), "limit": flow_limit},
                "timeline_context": {"returned": len(context_timeline.get("items") or []),
                                     "limit": context_limit},
            },
            "bounded": True,
        },
    }
