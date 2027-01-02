"""Dedup idempotente + gap (Fase 4: persistito, bounded, sopravvive a reboot).

- In memoria LRU 20k per latenza microsecondi + Redis SETNX con TTL per
  persistenza cross-reboot e cross-worker. Redis assente → fallback memoria
  (nessuna perdita, solo possibili duplicati su retry a cavallo reboot).
- SeqTracker resta in memoria (gap misurati, mai usati per scartare eventi).
"""
from collections import OrderedDict
import asyncio
import hashlib
import threading
import os
import weakref


class EventDedup:
    """Finestra LRU di event_id visti per agente. True = duplicato da scartare."""

    def __init__(self, capacity: int = 20000):
        self._capacity = capacity
        self._seen: OrderedDict = OrderedDict()
        self._lock = threading.Lock()
        self.accepted = 0
        self.duplicates = 0

    def check(self, agent_id, event_id) -> bool:
        if not event_id:
            return False  # agenti v1 senza event_id: nessun giudizio
        key = (str(agent_id), str(event_id))
        with self._lock:
            if key in self._seen:
                self.duplicates += 1
                self._seen.move_to_end(key)
                return True
            self._seen[key] = True
            self.accepted += 1
            while len(self._seen) > self._capacity:
                self._seen.popitem(last=False)
            return False

    def discard(self, agent_id, event_id) -> None:
        """Forget an accepted key after a failed processing attempt."""
        if not event_id:
            return
        key = (str(agent_id), str(event_id))
        with self._lock:
            if self._seen.pop(key, None) is not None:
                self.accepted = max(0, self.accepted - 1)

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "accepted": self.accepted,
                "duplicates": self.duplicates,
                "window": len(self._seen),
            }


class SeqTracker:
    """Ultima seq per (agent, boot): conta gap (perdite), reset (reboot con
    boot_id nuovo) e seq duplicate/arretrate (ritrasmissioni)."""

    def __init__(self):
        self._last: dict = {}
        self._boots: dict = {}
        self._lock = threading.Lock()
        self.gaps = 0
        self.gap_events = 0
        self.resets = 0
        self.late = 0
        self.tracked = 0

    def observe(self, agent_id, boot_id, seq) -> dict:
        if seq is None:
            return {"tracked": False}
        try:
            seq = int(seq)
        except (TypeError, ValueError):
            return {"tracked": False}
        if seq < 0:
            return {"tracked": False}
        agent = str(agent_id)
        boot = str(boot_id) if boot_id else ""
        key = (agent, boot)
        with self._lock:
            self.tracked += 1
            prev = self._last.get(key)
            if prev is None:
                known = self._boots.setdefault(agent, set())
                reset = bool(boot and known and boot not in known)
                if boot:
                    known.add(boot)
                if reset:
                    self.resets += 1
                self._last[key] = seq
                return {"tracked": True, "gap": 0, "reset": reset}
            if boot_id and key[1] != str(prev[1] if isinstance(prev, tuple) else ""):
                pass  # boot_id è nella chiave: cambio boot = chiave nuova
            if seq == prev + 1:
                self._last[key] = seq
                return {"tracked": True, "gap": 0, "reset": False}
            if seq > prev + 1:
                gap = seq - prev - 1
                self.gaps += 1
                self.gap_events += gap
                self._last[key] = seq
                return {"tracked": True, "gap": gap, "reset": False}
            self.late += 1
            return {"tracked": True, "gap": 0, "reset": False, "late": True}

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "tracked": self.tracked,
                "gaps": self.gaps,
                "gap_events": self.gap_events,
                "resets": self.resets,
                "late": self.late,
                "streams": len(self._last),
            }


# Campi che identificano un evento quando l'agente non manda un event_id.
# Gli eventi Guard (heartbeat e METRICS_REPORT) non lo portano, e l'outbox li
# rigioca identici dopo un errore di rete: senza una chiave stabile ogni replay
# era un evento nuovo, salvato con l'ora dell'inserimento. Il timestamp del
# campione fa parte della chiave, quindi due campioni diversi restano distinti.
_FINGERPRINT_FIELDS = (
    "agent_id", "timestamp", "event_type", "boot_id", "seq",
    "pid", "proc_start_ns", "process_name", "process_path", "file_hash",
    "cpu_usage", "ram_usage", "disk_free", "disk_total",
    "network_sent", "network_received", "command_line",
    # Flow identity: distinct NETWORK_FLOW observations can share a
    # timestamp and carry no event_id; without these fields the fallback
    # fingerprint considered them replays and dropped real flows.
    "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "flow_proto",
    "direction", "flow_state", "flow_bytes", "flow_packets",
    "owner_process", "dns_qname", "flow_sensor", "flow_exporter",
    "flow_truncated",
)


def fingerprint(payload: dict) -> str:
    """Chiave di idempotenza stabile per un evento senza `event_id`.

    `event_id` resta la chiave preferita; questa è il fallback per gli agenti
    che non lo inviano. Due replay dello stesso payload producono la stessa
    chiave, due campioni diversi no.
    """
    parts = []
    for field in _FINGERPRINT_FIELDS:
        value = payload.get(field)
        if value is None:
            continue
        if hasattr(value, "isoformat"):
            value = value.isoformat()
        parts.append(f"{field}={value}")
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return "fp:" + digest[:40]


DEDUP = EventDedup()
SEQ = SeqTracker()

# A Redis client per event loop (one per uvicorn worker). Creating and closing
# a client for every event_id burned a TCP/TLS handshake per report and was a
# measurable part of the ingestion latency. The clients are kept until their
# loop dies; a broken client is dropped and rebuilt on the next event.
_REDIS_CLIENTS: "weakref.WeakKeyDictionary[object, object]" = weakref.WeakKeyDictionary()
_REDIS_CLIENTS_LOCK = threading.Lock()


def _redis_for_loop():
    import redis.asyncio as _redis
    from app.core.config import settings

    loop = asyncio.get_running_loop()
    with _REDIS_CLIENTS_LOCK:
        client = _REDIS_CLIENTS.get(loop)
        if client is None:
            url = os.getenv("REDIS_URL") or getattr(
                settings, "REDIS_URL", "redis://localhost:6379"
            )
            client = _redis.from_url(
                url,
                decode_responses=True,
                socket_connect_timeout=2,
                socket_timeout=2,
                max_connections=50,
            )
            _REDIS_CLIENTS[loop] = client
        return client


async def _drop_redis_client(loop, client) -> None:
    with _REDIS_CLIENTS_LOCK:
        if _REDIS_CLIENTS.get(loop) is client:
            _REDIS_CLIENTS.pop(loop, None)
    try:
        await client.aclose()
    except Exception:
        pass


def snapshot() -> dict:
    return {"dedup": DEDUP.snapshot(), "seq": SEQ.snapshot()}


# Persistenza bounded in Redis (Fase 4): SETNX con TTL, fail-open verso memoria.
# Usata dagli endpoint async; i test puri usano DEDUP.check direttamente.
async def is_duplicate(agent_id, event_id, ttl: int | None = None) -> bool:
    if not event_id:
        return False
    # 1. Prova Redis (cross-reboot/worker)
    from app.core.config import settings

    loop = asyncio.get_running_loop()
    client = None
    try:
        # TTL configurabile, default da settings
        _ttl = int(ttl) if ttl is not None else int(getattr(settings, "DEDUP_TTL_SECONDS", 86400))
        client = _redis_for_loop()
        key = f"dedup:{agent_id}:{event_id}"
        # SET ... NX con TTL: redis-py restituisce True se la chiave e' stata
        # scritta e **None** (non False) se esisteva gia'. Il vecchio
        # `if ok is False` non scattava mai con le versioni che usano None,
        # quindi il duplicato cadeva nel fallback in memoria e veniva
        # accettato: il drill T3 lo ha riprodotto (secondo worker -> False).
        # Qualsiasi valore diverso da True significa "chiave gia' presente".
        ok = await client.set(key, "1", ex=_ttl, nx=True)
        if not ok:
            DEDUP.duplicates += 1
            return True
        # Aggiorna anche la LRU in memoria per letture veloci sincrone
        DEDUP.check(agent_id, event_id)
        return False
    except Exception:
        if client is not None:
            await _drop_redis_client(loop, client)
    # 2. Fallback memoria (test o Redis down)
    return DEDUP.check(agent_id, event_id)


async def release(agent_id, event_id) -> None:
    """Release a dedup claim after processing failed (DB rollback/error).

    A retry of the same event must not be dropped as a duplicate when the
    first attempt did not commit its alert or telemetry.
    """
    if not event_id:
        return
    DEDUP.discard(agent_id, event_id)
    loop = asyncio.get_running_loop()
    client = None
    try:
        client = _redis_for_loop()
        await client.delete(f"dedup:{agent_id}:{event_id}")
    except Exception:
        if client is not None:
            await _drop_redis_client(loop, client)


async def is_duplicate_many(agent_id, event_ids, ttl: int | None = None) -> list[bool]:
    """Dedup di un batch con UNA pipeline Redis (un round-trip, non N).

    Stessa semantica di `is_duplicate`: SET NX con TTL; True = duplicato.
    `event_ids` falsi (agenti v1 senza event_id) non sono mai duplicati.
    """
    ids = list(event_ids or [])
    if not ids:
        return []
    result = [False] * len(ids)
    indexed = [(i, eid) for i, eid in enumerate(ids) if eid]
    if not indexed:
        return result

    from app.core.config import settings

    loop = asyncio.get_running_loop()
    client = None
    try:
        _ttl = int(ttl) if ttl is not None else int(getattr(settings, "DEDUP_TTL_SECONDS", 86400))
        client = _redis_for_loop()
        pipe = client.pipeline(transaction=False)
        for _, eid in indexed:
            pipe.set(f"dedup:{agent_id}:{eid}", "1", ex=_ttl, nx=True)
        oks = await pipe.execute()
        for (idx, eid), ok in zip(indexed, oks):
            if ok is True:
                # Aggiorna la LRU in memoria come is_duplicate.
                DEDUP.check(agent_id, eid)
            else:
                DEDUP.duplicates += 1
                result[idx] = True
        return result
    except Exception:
        if client is not None:
            await _drop_redis_client(loop, client)

    # Fallback memoria (test o Redis down), stessa semantica del singolo.
    for idx, eid in indexed:
        if DEDUP.check(agent_id, eid):
            result[idx] = True
    return result
