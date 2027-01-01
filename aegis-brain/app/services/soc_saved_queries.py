"""Saved SOC queries: personal/shared bounded query definitions (no raw data)."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import SocSavedQuery

SAVED_QUERY_KINDS = frozenset({"search", "entity_pivot", "entity_aggregate", "investigation"})
MAX_PARAMS_BYTES = 16384


def validate_saved_query(kind: str, params: Any) -> Dict[str, Any]:
    normalized_kind = (kind or "").strip().lower()
    if normalized_kind not in SAVED_QUERY_KINDS:
        raise ValueError(f"kind must be one of {', '.join(sorted(SAVED_QUERY_KINDS))}")
    if not isinstance(params, dict):
        raise ValueError("params must be an object")
    try:
        encoded = json.dumps(params, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"params must be JSON-serializable: {exc}") from exc
    if len(encoded) > MAX_PARAMS_BYTES:
        raise ValueError(f"params too large (max {MAX_PARAMS_BYTES} bytes)")
    return params


def validate_name(name: str) -> str:
    text = (name or "").strip()
    if not text or len(text) > 128:
        raise ValueError("name must be 1..128 characters")
    return text


def serialize_saved_query(query: SocSavedQuery) -> Dict[str, Any]:
    return {
        "id": query.id,
        "user_id": query.user_id,
        "name": query.name,
        "description": query.description,
        "kind": query.kind,
        "params": query.params or {},
        "is_shared": bool(query.is_shared),
        "created_at": query.created_at.isoformat() if query.created_at else None,
        "updated_at": query.updated_at.isoformat() if query.updated_at else None,
    }


def can_manage_saved_query(query: SocSavedQuery, user: Any) -> bool:
    user_id = getattr(user, "id", None)
    role = (getattr(user, "role", None) or "").lower()
    return query.user_id == user_id or role == "admin"


async def list_saved_queries(
    db: AsyncSession, *, user_id: int, include_shared: bool = True,
    kind: Optional[str] = None,
) -> List[SocSavedQuery]:
    stmt = select(SocSavedQuery)
    if include_shared:
        stmt = stmt.where(or_(SocSavedQuery.user_id == user_id, SocSavedQuery.is_shared.is_(True)))
    else:
        stmt = stmt.where(SocSavedQuery.user_id == user_id)
    if kind:
        normalized_kind = (kind or "").strip().lower()
        if normalized_kind not in SAVED_QUERY_KINDS:
            raise ValueError(f"kind must be one of {', '.join(sorted(SAVED_QUERY_KINDS))}")
        stmt = stmt.where(SocSavedQuery.kind == normalized_kind)
    stmt = stmt.order_by(SocSavedQuery.updated_at.desc(), SocSavedQuery.id.desc()).limit(200)
    return list((await db.execute(stmt)).scalars().all())


async def get_saved_query(db: AsyncSession, query_id: int) -> Optional[SocSavedQuery]:
    return await db.get(SocSavedQuery, query_id)


async def _ensure_unique_name(
    db: AsyncSession, *, user_id: int, name: str, exclude_id: Optional[int] = None,
) -> None:
    stmt = select(SocSavedQuery.id).where(
        SocSavedQuery.user_id == user_id, SocSavedQuery.name == name)
    if exclude_id is not None:
        stmt = stmt.where(SocSavedQuery.id != exclude_id)
    existing = (await db.execute(stmt.limit(1))).scalar_one_or_none()
    if existing is not None:
        raise ValueError("a saved query with this name already exists")


async def create_saved_query(
    db: AsyncSession, *, user_id: int, name: str, kind: str,
    params: Any, description: Optional[str] = None, is_shared: bool = False,
) -> SocSavedQuery:
    clean_name = validate_name(name)
    clean_kind = (kind or "").strip().lower()
    validate_saved_query(clean_kind, params)
    await _ensure_unique_name(db, user_id=user_id, name=clean_name)
    query = SocSavedQuery(
        user_id=user_id,
        name=clean_name,
        description=(description or "")[:4000] or None,
        kind=clean_kind,
        params=params,
        is_shared=bool(is_shared),
    )
    db.add(query)
    await db.flush()
    await db.refresh(query)
    return query


async def update_saved_query(
    db: AsyncSession, query: SocSavedQuery, *, changes: Dict[str, Any],
) -> SocSavedQuery:
    if "name" in changes and changes["name"] is not None:
        clean_name = validate_name(changes["name"])
        await _ensure_unique_name(db, user_id=query.user_id, name=clean_name, exclude_id=query.id)
        query.name = clean_name
    if "description" in changes:
        raw = changes["description"]
        query.description = (str(raw) if raw is not None else "")[:4000] or None
    if "kind" in changes and changes["kind"] is not None:
        query.kind = (changes["kind"] or "").strip().lower()
    if "params" in changes and changes["params"] is not None:
        validate_saved_query(query.kind, changes["params"])
        query.params = changes["params"]
    else:
        validate_saved_query(query.kind, query.params or {})
    if "is_shared" in changes and changes["is_shared"] is not None:
        query.is_shared = bool(changes["is_shared"])
    query.updated_at = datetime.now(timezone.utc)
    await db.flush()
    await db.refresh(query)
    return query
