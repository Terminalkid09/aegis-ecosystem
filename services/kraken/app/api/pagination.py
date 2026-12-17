"""Declared list pagination headers (KRAKEN-OPS-004, C1 additive only)."""
from __future__ import annotations

from fastapi import Response


def set_pagination_headers(
    response: Response, *, total: int, offset: int, limit: int
) -> None:
    """Declare the cap and position in response headers, never in the body.

    The JSON bodies stay lists, so existing consumers keep working (C1: no
    field removed, renamed or retyped).  Clients read:
      - ``X-Total-Count``: total matching rows before pagination
      - ``X-Page-Size``: declared maximum rows in this response
      - ``X-Page``: 1-based page number for ``offset``/``limit``
    """
    safe_limit = max(1, int(limit))
    page = (max(0, int(offset)) // safe_limit) + 1
    response.headers["X-Total-Count"] = str(max(0, int(total)))
    response.headers["X-Page-Size"] = str(safe_limit)
    response.headers["X-Page"] = str(page)
