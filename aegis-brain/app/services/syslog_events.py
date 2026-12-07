"""Scrittore della tabella grezza `syslog_events`.

Perché esiste: il listener syslog normalizza i datagrammi in `SiemEvent`, la
pipeline che alimenta detection e correlazione. La pagina **Syslog** e
`GET /api/v1/syslog/events` leggono invece `syslog_events`, che fino a oggi
aveva solo lettori: la pagina mostrava "No syslog events received yet" mentre
suggeriva di accendere il gateway Java rimosso. Con questo modulo il listener ha un secondo
consumatore, e il flusso è verificabile da entrambe le estremità.

Regola: la persistenza grezza non può fermare la pipeline normalizzata. Un
errore qui si conta e si logga, il messaggio continua verso la detection.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.database.models import SyslogEvent
from app.ingest.parsers.syslog import syslog_row

logger = get_logger(__name__)


def build_rows(lines: Iterable[str]) -> List[Dict[str, Any]]:
    """Righe pronte per l'insert. Pura: la usano i test senza database."""
    rows: List[Dict[str, Any]] = []
    for line in lines:
        row = syslog_row(line)
        if row is not None:
            rows.append(row)
    return rows


async def persist_syslog_rows(db: AsyncSession, lines: Iterable[str]) -> int:
    """Scrive le righe e ritorna quante ne ha scritte. Non solleva."""
    rows = build_rows(lines)
    if not rows:
        return 0
    try:
        db.add_all([SyslogEvent(**row) for row in rows])
        await db.commit()
    except Exception as exc:  # pragma: no cover - il test copre il percorso felice
        await db.rollback()
        logger.warning(f"Persistenza syslog_events fallita ({len(rows)} righe): {exc}")
        return 0
    return len(rows)
