"""Release tour: read-only presentation generated from a release tag.

The tour is produced by `scripts/demo.py` only when HEAD is a tag, and the
release bundle ships it inside the brain image at /app/demo/release-tour.json.
A development build has no file: the endpoint then answers `available: false`
instead of inventing a walkthrough. It is a normal state, not a failed request
(the E2E gate treats any 404 on a page load as a broken page).
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException

from app.core.deps import get_current_user

router = APIRouter()

TOUR_SCHEMA = "aegis.release-tour/1"
TOUR_PATH = os.getenv("DEMO_TOUR_PATH", "/app/demo/release-tour.json")

NO_TOUR = {
    "schema": TOUR_SCHEMA,
    "available": False,
    "detail": ("No release tour in this build: it is generated from a tag "
               "(scripts/demo.py) and shipped with the release image."),
}


@router.get("/tour")
async def release_tour(user=Depends(get_current_user)):
    """Serve the tour of the running release, or say plainly that there is none."""
    path = Path(TOUR_PATH)
    if not path.is_file():
        return NO_TOUR
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=f"Release tour unreadable: {exc}")
    if not isinstance(payload, dict) or payload.get("schema") != TOUR_SCHEMA:
        raise HTTPException(status_code=503,
                            detail="Release tour has an unexpected schema")
    payload["available"] = True
    return payload
