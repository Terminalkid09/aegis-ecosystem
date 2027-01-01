"""In-process sensor telemetry for K3.

Sensors run inside the honeypot container. The runner periodically sends a
snapshot of this state to the Kraken API (POST /api/v1/sensors/telemetry) so
listener state, ingest success/drops, queue drops and ingest latency are
visible to the API and the console instead of only living in container logs.

Kept dependency-free (stdlib only) because sensors import it from many
modules and in FTP/SMB worker threads.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Optional

KNOWN_SENSORS = (
    "ssh", "http", "ftp", "telnet", "smb", "rdp", "smtp", "mysql", "redis",
)
_INTERNAL_SENSORS = KNOWN_SENSORS + ("unknown",)
_MAX_ERROR = 200

_lock = threading.Lock()
_state: dict[str, dict[str, Any]] = {}


def _norm(sensor: str) -> str:
    name = str(sensor or "").strip().lower()
    return name if name in _INTERNAL_SENSORS else "unknown"


def _entry(sensor: str) -> dict[str, Any]:
    name = _norm(sensor)
    entry = _state.get(name)
    if entry is None:
        entry = {
            "sensor": name,
            "listener_up": False,
            "listener_reason": None,
            "connections": 0,
            "events_ingested": 0,
            "events_dropped": 0,
            "last_event_at": None,
            "last_ingest_at": None,
            "last_ingest_ok": None,
            "last_error": None,
            "ingest_latency_seconds": 0.0,
            "max_ingest_latency_seconds": 0.0,
        }
        _state[name] = entry
    return entry


def reset() -> None:
    """Clear all counters (tests and process restarts)."""
    with _lock:
        _state.clear()


def register_sensor(sensor: str) -> None:
    with _lock:
        _entry(sensor)


def listener_started(sensor: str) -> None:
    with _lock:
        entry = _entry(sensor)
        entry["listener_up"] = True
        entry["listener_reason"] = None


def listener_failed(sensor: str, reason: str) -> None:
    with _lock:
        entry = _entry(sensor)
        entry["listener_up"] = False
        entry["listener_reason"] = str(reason or "listener stopped")[:_MAX_ERROR]


def listener_stopped(sensor: str, reason: str = "stopped") -> None:
    """Clean stop: the listener is no longer up and says why."""
    with _lock:
        entry = _entry(sensor)
        entry["listener_up"] = False
        entry["listener_reason"] = str(reason or "stopped")[:_MAX_ERROR]


def record_connection(sensor: str) -> None:
    with _lock:
        entry = _entry(sensor)
        entry["connections"] += 1
        entry["last_event_at"] = time.time()


def record_drop(sensor: str, error: str = "drop") -> None:
    """Record an event lost before ingest (queue full, loop closed, ...).

    Queue drops never reached the ingest API, so ``last_ingest_at`` is left
    unchanged; ``events_dropped`` and ``last_error`` make the loss visible.
    """
    with _lock:
        entry = _entry(sensor)
        entry["events_dropped"] += 1
        entry["last_ingest_ok"] = False
        entry["last_error"] = str(error or "drop")[:_MAX_ERROR]


def record_ingest(
    sensor: str,
    ok: bool,
    latency_seconds: float,
    error: Optional[str] = None,
) -> None:
    """Record one ingest attempt (sensor event POST /events/ingest)."""
    with _lock:
        entry = _entry(sensor)
        now = time.time()
        latency = max(0.0, float(latency_seconds or 0.0))
        entry["last_ingest_at"] = now
        entry["last_ingest_ok"] = bool(ok)
        entry["ingest_latency_seconds"] = latency
        entry["max_ingest_latency_seconds"] = max(
            latency, float(entry["max_ingest_latency_seconds"] or 0.0)
        )
        if ok:
            entry["events_ingested"] += 1
            entry["last_error"] = None
        else:
            entry["events_dropped"] += 1
            entry["last_error"] = str(error or "ingest failed")[:_MAX_ERROR]


def snapshot() -> list[dict[str, Any]]:
    """JSON-safe copy of all recorded sensors (known sensors only if touched)."""
    with _lock:
        items = []
        for entry in _state.values():
            items.append({key: entry[key] for key in entry})
        return items
