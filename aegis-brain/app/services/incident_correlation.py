"""Correlazione automatica cross-alert verso incidenti.

Un alert singolo non viene raggruppato. Un cluster di almeno due alert
collegati entro 30 minuti sullo stesso host e con lo stesso utente
(non-system) o lo stesso albero di processo crea un incidente, oppure viene
agganciato a un incidente aperto che contiene già un alert correlato.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import select

from app.core.severity import SEVERITY_RANK
from app.database.models import Alert, Incident, IncidentAlert

AUTO_INCIDENT_WINDOW_MINUTES = 30
_SYSTEM_USERS = frozenset({
    "system", "system32", "local service", "localservice", "network service",
    "networkservice", "nt authority\\system", "root", "daemon", "nobody",
    "unknown", "",
})
_CLOSED_STATUSES = frozenset({"resolved", "closed"})
_EXT_STRIP = (".exe", ".com", ".dll", ".bat", ".cmd", ".ps1", ".scr", ".sys")


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _base_name(value: Any) -> str:
    text = str(value or "").strip().lower().replace("\\", "/").rsplit("/", 1)[-1]
    for ext in _EXT_STRIP:
        if text.endswith(ext):
            return text[: -len(ext)]
    return text


def _ts(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _evidence(alert: Any) -> Dict[str, Any]:
    ev = _get(alert, "evidence", None)
    return ev if isinstance(ev, dict) else {}


def alert_user(alert: Any) -> str:
    ev = _evidence(alert)
    proc = ev.get("process") if isinstance(ev.get("process"), dict) else {}
    identity = ev.get("identity") if isinstance(ev.get("identity"), dict) else {}
    raw = (ev.get("user") or proc.get("user") or ev.get("username")
           or identity.get("user") or _get(alert, "user", None))
    return str(raw or "").strip().lower()


def _non_system_user(alert: Any) -> str:
    user = alert_user(alert)
    domain = user.replace("/", "\\").rsplit("\\", 1)[-1]
    if not user or user in _SYSTEM_USERS or domain in _SYSTEM_USERS:
        return ""
    return user


def _parent_name(alert: Any) -> str:
    ev = _evidence(alert)
    proc = ev.get("process") if isinstance(ev.get("process"), dict) else {}
    raw = (_get(alert, "parent_process_name", None)
           or proc.get("parent_process_name") or proc.get("parent"))
    return _base_name(raw)


def _pid(alert: Any) -> Optional[int]:
    try:
        value = _get(alert, "pid", None)
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _ppid(alert: Any) -> Optional[int]:
    try:
        value = _get(alert, "parent_pid", None)
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def relation_reasons(a: Any, b: Any, window_min: int = AUTO_INCIDENT_WINDOW_MINUTES) -> List[str]:
    """Motivi di correlazione tra due alert (vuoto = non correlati)."""
    if str(_get(a, "agent_id", "")) != str(_get(b, "agent_id", "")):
        return []
    ta, tb = _ts(_get(a, "timestamp", None)), _ts(_get(b, "timestamp", None))
    if ta and tb and abs((ta - tb).total_seconds()) > max(1, int(window_min)) * 60:
        return []
    reasons: List[str] = []
    user_a, user_b = _non_system_user(a), _non_system_user(b)
    if user_a and user_a == user_b:
        reasons.append("same-host-user")
    name_a, name_b = _base_name(_get(a, "process_name", None)), _base_name(_get(b, "process_name", None))
    parent_a, parent_b = _parent_name(a), _parent_name(b)
    if name_a and name_a == name_b:
        reasons.append("same-process")
    if parent_a and parent_a == parent_b:
        reasons.append("same-parent")
    if (name_a and parent_a and name_b and parent_b
            and (name_a == parent_b or name_b == parent_a)):
        reasons.append("process-parent-link")
    pid_a, pid_b, ppid_a, ppid_b = _pid(a), _pid(b), _ppid(a), _ppid(b)
    if pid_a is not None and ppid_b is not None and pid_a == ppid_b:
        reasons.append("pid-child")
    if pid_b is not None and ppid_a is not None and pid_b == ppid_a:
        reasons.append("pid-child")
    return reasons


def alerts_are_related(a: Any, b: Any, window_min: int = AUTO_INCIDENT_WINDOW_MINUTES) -> bool:
    return bool(relation_reasons(a, b, window_min))


def _severity_of(alerts: Sequence[Any]) -> str:
    best, rank = "MEDIUM", -1
    for alert in alerts:
        sev = str(_get(alert, "severity", "MEDIUM") or "MEDIUM").upper()
        score = SEVERITY_RANK.get(sev, 0)
        if score > rank:
            best, rank = sev, score
    return best


def _host_label(alert: Any) -> str:
    ev = _evidence(alert)
    return str(ev.get("hostname") or _get(alert, "hostname", None)
               or str(_get(alert, "agent_id", ""))[:8])


def _incident_title(cluster: Sequence[Any]) -> str:
    names = []
    for alert in cluster:
        name = _base_name(_get(alert, "process_name", None))
        if name and name not in names:
            names.append(name)
    label = ", ".join(names[:3]) or "multiple processes"
    return f"Correlated activity — {label} @ {_host_label(cluster[0])}"[:255]


async def correlate_alert_incidents(
    db: Any,
    alerts: Sequence[Any],
    *,
    window_minutes: int = AUTO_INCIDENT_WINDOW_MINUTES,
) -> List[int]:
    """Crea/aggancia incidenti per cluster >=2 alert correlati.

    Va chiamata dopo il commit dell'alert. Restituisce gli id degli incidenti
    creati o aggiornati. Best-effort: il chiamante gestisce le eccezioni.
    """
    incoming = [a for a in alerts if a is not None and getattr(a, "id", None) is not None]
    if not incoming:
        return []
    touched_incidents: List[int] = []
    now = datetime.now(timezone.utc)
    for alert in incoming:
        already = (await db.execute(
            select(IncidentAlert).where(IncidentAlert.alert_id == alert.id).limit(1)
        )).scalars().first()
        if already is not None:
            continue
        alert_ts = _ts(getattr(alert, "timestamp", None)) or now
        window = timedelta(minutes=max(1, int(window_minutes)))
        candidates = (await db.execute(
            select(Alert).where(
                Alert.agent_id == alert.agent_id,
                Alert.id != alert.id,
                Alert.timestamp >= alert_ts - window,
                Alert.timestamp <= alert_ts + window,
            ).order_by(Alert.timestamp.desc()).limit(200)
        )).scalars().all()
        related = [other for other in candidates if alerts_are_related(alert, other, window_minutes)]
        if not related:
            # Alert singolo: nessun incidente automatico.
            continue
        related_ids = [other.id for other in related] + [alert.id]
        links = (await db.execute(
            select(IncidentAlert).where(IncidentAlert.alert_id.in_(related_ids))
        )).scalars().all()
        open_incident_id: Optional[int] = None
        if links:
            incident_ids = {link.incident_id for link in links}
            inc_rows = (await db.execute(
                select(Incident).where(Incident.id.in_(incident_ids))
                .order_by(Incident.created_at.asc())
            )).scalars().all()
            for inc in inc_rows:
                if str(inc.status or "open").lower() not in _CLOSED_STATUSES:
                    open_incident_id = inc.id
                    break
        if open_incident_id is not None:
            inc = await db.get(Incident, open_incident_id)
            db.add(IncidentAlert(incident_id=open_incident_id, alert_id=alert.id))
            if inc is not None:
                existing_alerts = (await db.execute(
                    select(Alert).join(
                        IncidentAlert, IncidentAlert.alert_id == Alert.id
                    ).where(IncidentAlert.incident_id == open_incident_id)
                )).scalars().all()
                inc.severity = _severity_of(list(existing_alerts) + [alert])
                inc.updated_at = now
            touched_incidents.append(open_incident_id)
        else:
            cluster = list(related) + [alert]
            inc = Incident(
                title=_incident_title(cluster),
                severity=_severity_of(cluster),
                status="open",
                agent_id=str(alert.agent_id) if alert.agent_id is not None else None,
                created_by=None,
            )
            db.add(inc)
            await db.flush()
            seen_ids = {alert.id}
            db.add(IncidentAlert(incident_id=inc.id, alert_id=alert.id))
            for other in related:
                if other.id in seen_ids:
                    continue
                seen_ids.add(other.id)
                db.add(IncidentAlert(incident_id=inc.id, alert_id=other.id))
            touched_incidents.append(inc.id)
        await db.flush()
    if touched_incidents:
        await db.commit()
    return touched_incidents
