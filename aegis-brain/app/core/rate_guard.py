"""Protezione anti log flood (Fase 1, audit: Redis-first).

Sliding window condivisa su Redis (atomica via Lua: funziona con N worker e
sopravvive al restart); se Redis non risponde, fallback in memoria per-worker
(disponibilita' prima di tutto: l'ingestion non deve mai bloccarsi per il
rate limiter) con eviction delle finestre scadute.

Ceiling via APP_EVENTS_PER_MIN (default 10000 eventi/min). Oltre il budget:
429 con drop_reason=rate_limited — misurato, mai silenzioso.
"""
import time
import threading
from collections import defaultdict
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)

_RATE_LUA = """
local current = redis.call("INCR", KEYS[1])
if tonumber(current) == 1 then
    redis.call("EXPIRE", KEYS[1], ARGV[1])
end
return current
"""

# Finestra atomica per l'ingestione async: decide e incrementa in un solo
# round-trip. Un rifiuto non consuma budget (contare i rifiuti auto-blinda
# l'agente in retry) e l'EXPIRE viene impostato sull'incremento che crea la
# chiave, quindi la finestra non puo' restare senza scadenza.
_RATE_ALLOW_LUA = """
local current = tonumber(redis.call("GET", KEYS[1]) or "0")
local ttl = redis.call("TTL", KEYS[1])
if ttl == -1 then
    redis.call("DEL", KEYS[1])
    current = 0
end
local count = tonumber(ARGV[2])
local ceiling = tonumber(ARGV[3])
if current + count > ceiling then
    return 0
end
local newv = redis.call("INCRBY", KEYS[1], count)
if newv == count then
    redis.call("EXPIRE", KEYS[1], ARGV[1])
end
return newv
"""


def _redis_client():
    try:
        import redis.asyncio as _redis
    except Exception:
        return None
    try:
        from app.core.redis_utils import get_redis_url
        # Audit: timeout brevi (il default None appende il thread per sempre
        # se l'host droppa i pacchetti invece di rifiutare).
        return _redis.from_url(get_redis_url(), decode_responses=True,
                               socket_connect_timeout=2, socket_timeout=2)
    except Exception:
        return None


# Cooldown globale: se Redis e' giu', non riprovarlo a ogni evento.
_REDIS_DOWN_UNTIL = 0.0
_REDIS_DOWN_COOLDOWN_S = 60.0


def _usable_sync_loop():
    """Loop utilizzabile per una chiamata Redis sincrona, altrimenti None.

    Un loop chiuso o gia' in esecuzione farebbe fallire run_until_complete
    dopo la creazione della coroutine, lasciandola senza await (RuntimeWarning).
    In quel caso il chiamante ricade sul rate limit locale.
    """
    import asyncio as _asyncio
    try:
        _asyncio.get_running_loop()
        return None
    except RuntimeError:
        pass
    try:
        loop = _asyncio.get_event_loop()
    except Exception:
        return None
    if loop is None or loop.is_closed() or loop.is_running():
        return None
    return loop


def _run_sync_coro(loop, coro):
    try:
        return loop.run_until_complete(coro)
    except Exception:
        coro.close()
        raise


class RateGuard:
    def __init__(self, events_per_min: int | None = None, use_redis: bool = True):
        self.events_per_min = events_per_min or getattr(settings, "APP_EVENTS_PER_MIN", 10000)
        self.use_redis = use_redis
        self._windows: dict[str, tuple[int, float]] = defaultdict(lambda: (0, 0.0))
        self._lock = threading.Lock()
        self.allowlist: set[str] = set()
        self._client = None
        self._redis_warned = False

    def _redis_allow(self, key: str, count: int) -> bool | None:
        """True/False da Redis, None se Redis non disponibile (fallback locale)."""
        global _REDIS_DOWN_UNTIL
        try:
            import time as _time
            if _time.monotonic() < _REDIS_DOWN_UNTIL:
                return None
            if self._client is None:
                self._client = _redis_client()
            if self._client is None:
                return None
            loop = _usable_sync_loop()
            if loop is None:
                # Contesto async o loop chiuso: fallback locale senza creare
                # coroutine che resterebbero senza await.
                return None
            current = _run_sync_coro(loop, self._client.eval(_RATE_LUA, 1, key, 60))
            # count>1: incrementi extra oltre il primo della Lua
            for _ in range(max(0, count - 1)):
                current = _run_sync_coro(loop, self._client.incr(key))
            return int(current) <= self.events_per_min
        except Exception as e:
            _REDIS_DOWN_UNTIL = _time.monotonic() + _REDIS_DOWN_COOLDOWN_S
            if not self._redis_warned:
                logger.warning("RateGuard redis unavailable, local fallback: %s", e)
                self._redis_warned = True
            try:
                if self._client is not None:
                    loop = _usable_sync_loop()
                    if loop is not None:
                        _run_sync_coro(loop, self._client.close())
            except Exception:
                pass
            self._client = None
            return None

    async def allow_async(self, agent_id: str, count: int = 1) -> bool:
        """Variante async: Redis-first, decisione atomica.

        Un solo EVAL invece di GET/INCRBY/TTL separati, cosi' due worker non
        possono superare il tetto insieme. Una chiave senza scadenza trovata in
        Redis non e' una finestra ma un blocco: un contatore fermo sopra il
        tetto risponde 429 per sempre (misurato il 2026-12-02: valore 516731,
        TTL -1, 46023 eventi ricevuti e altrettanti scartati). Qui viene
        azzerata invece di bloccare l'ingestione.
        """
        global _REDIS_DOWN_UNTIL
        if agent_id in self.allowlist:
            return True
        if not self.use_redis:
            return self._local_allow(agent_id, count)
        import time as _time2
        if self._client is None and _time2.monotonic() >= _REDIS_DOWN_UNTIL:
            self._client = _redis_client()
        if self._client is not None:
            try:
                key = f"rg:ingest:{agent_id}"
                # EXISTS+TTL+EVAL erano 3 round-trip Redis per OGNI report. Il
                # controllo TTL e' dentro la stessa Lua atomica: un solo EVAL.
                allowed = await self._client.eval(
                    _RATE_ALLOW_LUA, 1, key, 60, count, self.events_per_min)
                return int(allowed) > 0
            except Exception as e:
                _REDIS_DOWN_UNTIL = _time2.monotonic() + _REDIS_DOWN_COOLDOWN_S
                if not self._redis_warned:
                    logger.warning("RateGuard redis unavailable, local fallback: %s", e)
                    self._redis_warned = True
                self._client = None
        return self._local_allow(agent_id, count)

    def batch_exceeds_budget(self, count: int) -> bool:
        """Un batch oltre il tetto non entrera' mai: e' un 413, non un 429.

        Ripetere lo stesso batch non puo' riuscire, e un client che riceve 429
        lo riprova per sempre: la dimensione va detta, non ritentata.
        """
        return count > self.events_per_min

    def allow(self, agent_id: str, count: int = 1) -> bool:
        if agent_id in self.allowlist:
            return True
        if self.use_redis:
            decided = self._redis_allow(f"rg:ingest:{agent_id}", count)
            if decided is not None:
                return decided
        return self._local_allow(agent_id, count)

    def _local_allow(self, agent_id: str, count: int = 1) -> bool:
        now = time.monotonic()
        with self._lock:
            # Eviction finestre scadute (niente crescita illimitata).
            for key, (_c, start) in list(self._windows.items()):
                if now - start >= 120.0:
                    del self._windows[key]
            cur, win_start = self._windows[agent_id]
            if now - win_start >= 60.0:
                cur, win_start = 0, now
            if cur + count > self.events_per_min:
                # Stessa regola del path Redis: il rifiuto non consuma budget.
                self._windows[agent_id] = (cur, win_start)
                return False
            cur += count
            self._windows[agent_id] = (cur, win_start)
            return True

    def remaining(self, agent_id: str) -> int:
        # Audit: con Redis legge il contatore condiviso (prima leggeva solo
        # il dict locale: con Redis su riportava sempre il budget pieno).
        if self.use_redis:
            try:
                loop = _usable_sync_loop()
                if loop is not None:
                    if self._client is None:
                        self._client = _redis_client()
                    if self._client is not None:
                        val = _run_sync_coro(
                            loop, self._client.get(f"rg:ingest:{agent_id}"))
                        return max(0, self.events_per_min - int(val or 0))
            except Exception:
                pass
        with self._lock:
            cur, win_start = self._windows[agent_id]
            if time.monotonic() - win_start >= 60.0:
                return self.events_per_min
            return max(0, self.events_per_min - cur)

ingest_rate_guard = RateGuard()