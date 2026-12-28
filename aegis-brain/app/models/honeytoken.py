"""WS-H honeytoken registry and incident/proposal tables."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class HoneytokenFile(Base):
    """One decoy file owned by exactly one host.

    ``canary_id`` is the primary key: it can never appear on two hosts and a
    retired row is kept, so the same id is never issued again.
    """

    __tablename__ = "honeytoken_files"
    __table_args__ = (
        UniqueConstraint("agent_id", "path", name="uq_honeytoken_agent_path"),
    )

    canary_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    mode: Mapped[str] = mapped_column(
        String(16), nullable=False, default="defense", server_default="defense"
    )
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    decoy_username: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    mechanism: Mapped[str] = mapped_column(String(32), nullable=False, default="none")


class HoneytokenIncident(Base):
    """One decoy access observation, its alert link and containment proposal."""

    __tablename__ = "honeytoken_incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    canary_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    alert_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    scanner: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    decoy_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    access_mechanism: Mapped[str] = mapped_column(String(32), nullable=False)
    access_process: Mapped[str] = mapped_column(String(255), nullable=False)
    proposal: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    containment_status: Mapped[str] = mapped_column(String(32), nullable=False, default="proposed")
    containment_attempted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    policy_rule_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)
