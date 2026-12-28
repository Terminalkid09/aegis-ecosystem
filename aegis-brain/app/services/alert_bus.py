"""Bus in-process per gli alert nuovi: push istantaneo ai WebSocket aperti.

Perche' esiste
--------------
Il WS /overview inviava solo lo snapshot dei contatori ogni 30s: un alert
CRITICAL compariva in dashboard al massimo mezzo minuto dopo, e nessuna
notifica browser finche' la React Query non rifreshava la lista. Con il bus
l'alert e' pushed appena creato (stesso processo, nessuna coda esterna).

Vincoli dichiarati:
- single-process: un uvicorn con piu' worker non condividerebbe le queue
  (l'installazione reference gira con 1 worker, scritto nel compose);
- fire-and-forget: publish non blocca mai l'ingest; una queue piena salta
  l'evento per quel client (la dashboard comunque rifresha i dati via REST).
"""
import asyncio
import json
from datetime import datetime
from typing import Any, Dict, Set

_subscribers: Set[asyncio.Queue] = set()


def subscribe() -> asyncio.Queue:
    q: asyncio.Queue = asyncio.Queue(maxsize=50)
    _subscribers.add(q)
    return q


def unsubscribe(q: asyncio.Queue) -> None:
    _subscribers.discard(q)


def publish(payload: Dict[str, Any]) -> None:
    """Pubblica un evento 'alert' a tutti i client. Mai solleva."""
    if not _subscribers:
        return
    event = {"type": "alert", **payload}
    for q in list(_subscribers):
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            pass


def publish_alert(alert: Any) -> None:
    """Publish one persisted Alert with the additive evidence/MITRE fields.

    Consumers that only read the legacy keys keep working; consumers that
    render explanations or MITRE metadata can use the same payload as the
    REST alert list without an extra fetch. Never raises.
    """
    try:
        evidence = getattr(alert, "evidence", None)
        if not isinstance(evidence, dict):
            evidence = None
        else:
            try:
                json.dumps(evidence)
            except (TypeError, ValueError):
                evidence = None
        timestamp = getattr(alert, "timestamp", None)
        payload = {
            "id": getattr(alert, "id", None),
            "severity": getattr(alert, "severity", None),
            "event_type": getattr(alert, "event_type", None),
            "process_name": getattr(alert, "process_name", None),
            "process_path": getattr(alert, "process_path", None),
            "description": getattr(alert, "description", None),
            "agent_id": str(alert.agent_id) if getattr(alert, "agent_id", None) is not None else None,
            "timestamp": timestamp.isoformat() if isinstance(timestamp, datetime) else timestamp,
            "is_resolved": bool(getattr(alert, "is_resolved", False)),
            "mitre_tactic_id": getattr(alert, "mitre_tactic_id", None),
            "mitre_tactic_name": getattr(alert, "mitre_tactic_name", None),
            "mitre_technique_id": getattr(alert, "mitre_technique_id", None),
            "mitre_technique_name": getattr(alert, "mitre_technique_name", None),
            "evidence": evidence,
        }
        publish(payload)
    except Exception:
        pass
