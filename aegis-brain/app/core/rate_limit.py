"""Rate limiting per client (audit S1).

`get_remote_address` dietro reverse proxy restituisce l'IP del **proxy**, non del
client: con Caddy davanti, tutti i limiti per-IP collassano in un unico bucket
condiviso (10 login/minuto per l'intera piattaforma = DoS del login e limiti
decorativi). Qui la chiave è l'IP reale del client quando l'ingress è il nostro
proxy fidato, altrimenti il peer diretto.

Storage:
  - default `memory://` — contatori per processo (lab/single worker);
  - `RATE_LIMIT_STORAGE_URI=redis://...` — contatori condivisi (pilot/HA,
    più worker uvicorn).

Tutti i wrapper di `limits`/`slowapi` sono tolleranti: se lo storage non è
raggiungibile la richiesta non deve diventare un 500, ma il fatto va loggato.
"""

import ipaddress
import math
import time

from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)

# `/auth/me` e' una sonda di sessione autenticata e in sola lettura,
# richiamata a ogni caricamento pagina e dopo il login. 30/minuto per IP
# bastavano a un ufficio dietro NAT o a una suite E2E (tutti sulla stessa
# interfaccia) e producevano 429 che il client interpretava come logout.
# Resta un tetto anti-DoS per IP: 300/minuto (5 req/s sostenuti).
AUTH_ME_RATE_LIMIT = "300/minute"


def _first_valid_ip(header_value: str | None) -> str | None:
    """Primo IP valido in una lista CSV (`X-Forwarded-For`), None se nessuno."""
    if not header_value:
        return None
    for raw in header_value.split(","):
        candidate = raw.strip()
        if not candidate:
            continue
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        return candidate
    return None


def client_key(request) -> str:
    """Chiave di rate limiting: IP reale del client, con fallback sul peer.

    `X-Forwarded-For` è attendibile SOLO se l'unico ingress è il nostro proxy
    (`RATE_LIMIT_TRUST_FORWARDED_FOR=true`): con un ingress esposto a internet
    senza proxy fidato l'header è spoofabile e va ignorato.
    """
    if settings.RATE_LIMIT_TRUST_FORWARDED_FOR:
        forwarded = _first_valid_ip(request.headers.get("x-forwarded-for"))
        if forwarded:
            return forwarded
        real_ip = _first_valid_ip(request.headers.get("x-real-ip"))
        if real_ip:
            return real_ip
    return get_remote_address(request) or "unknown"


_storage_uri = (settings.RATE_LIMIT_STORAGE_URI or "").strip()
if not _storage_uri:
    logger.info(
        "Rate limiting su storage in-memory (per processo). "
        "Imposta RATE_LIMIT_STORAGE_URI=redis://… per pilot/HA multi-worker."
    )

limiter = Limiter(key_func=client_key, storage_uri=_storage_uri or "memory://")


def add_rate_limit_headers(request, response):
    """Aggiunge gli header di rate limit alla risposta corrente.

    Contratto (usato dalla UI e dai client):
      - `X-RateLimit-Limit`: richieste consentite nella finestra;
      - `X-RateLimit-Remaining`: richieste ancora disponibili;
      - `X-RateLimit-Reset`: Unix epoch in secondi del reset finestra;
      - `Retry-After` (solo su 429): secondi interi da attendere (>= 1).

    Su qualunque errore di storage gli header vengono omessi: la risposta
    HTTP valida non deve diventare un 500 per una diagnostica mancante.
    """
    current = getattr(getattr(request, "state", None), "view_rate_limit", None)
    if not current:
        return response
    try:
        limit, keys = current
        strategy = request.app.state.limiter.limiter
        reset_epoch, remaining = strategy.get_window_stats(limit, *keys)
        reset_epoch = float(reset_epoch)
        response.headers["X-RateLimit-Limit"] = str(int(limit.amount))
        response.headers["X-RateLimit-Remaining"] = str(max(0, int(remaining)))
        response.headers["X-RateLimit-Reset"] = str(int(math.ceil(reset_epoch)))
        if response.status_code == 429:
            retry_after = max(1, int(math.ceil(reset_epoch - time.time())))
            response.headers["Retry-After"] = str(retry_after)
    except Exception as exc:
        logger.warning("Rate limit headers non disponibili: %s", type(exc).__name__)
    return response


def rate_limit_exceeded_handler(request, exc: RateLimitExceeded):
    """429 con corpo compatibile C1: `error` storico + `detail`.

    Slowapi rispondeva solo {"error": "Rate limit exceeded: ..."}; C1 prevede
    `detail` per tutti gli errori. Si mantiene `error` per i consumer esistenti
    e si aggiunge `detail` con lo stesso testo (modifica additiva).
    """
    message = f"Rate limit exceeded: {exc.detail}"
    response = JSONResponse({"error": message, "detail": message}, status_code=429)
    try:
        response = request.app.state.limiter._inject_headers(
            response, request.state.view_rate_limit
        )
    except Exception:
        pass
    return response
