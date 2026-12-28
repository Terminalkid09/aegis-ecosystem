"""Bounded, redacted provenance lines for Kraken deception sensors (K3).

Events keep using the existing ``SensorEventIn.commands`` field so the frozen
event schema and the timeline API stay unchanged.  Each line starts with a
closed provenance tag so an analyst can separate attacker input, simulated
responses, decoy-engine output, broker-sandbox output and missing evidence:

``context[observed]``, ``input[observed]``, ``input[missing]``,
``response[simulated]``, ``response[decoy-engine]``, ``response[missing]``,
``output[simulated]``, ``output[broker-sandbox]``, ``output[decoy-engine]``,
``output[missing]``, ``auth[simulated]``, ``auth[observed]``,
``artifact[observed]``, ``event[observed]``, ``missing[evidence]``.

Values are redacted with the existing best-effort redactor and clipped so a
line never exceeds the 512-character command limit.  No line claims VM
isolation or high-interaction: containers and FakeShell/broker execution are
labelled as emulated or broker-sandbox.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from app.core.redaction import redact_command

MAX_LINE = 512
MAX_LINES = 200
VALUE_LIMIT = 180
_SAFE_PROFILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clean(value: Any, limit: int = VALUE_LIMIT, redact: bool = True) -> str:
    text = "" if value is None else str(value)
    if redact:
        text = redact_command(text)
    text = (
        text.replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    text = _CONTROL.sub("?", text)
    if limit > 0 and len(text) > limit:
        suffix = "...[clipped]"
        text = text[: max(0, limit - len(suffix))] + suffix
    return text


def _q(value: Any, limit: int = VALUE_LIMIT, redact: bool = True) -> str:
    text = _clean(value, limit=limit, redact=redact).replace('"', '\\"')
    return f'"{text}"'


def _kv(fields: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in fields.items():
        if value is None:
            continue
        if isinstance(value, bool):
            parts.append(f"{key}={'true' if value else 'false'}")
        elif isinstance(value, int):
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}={_q(value)}")
    return " ".join(parts)


def resolve_profile(profile_name: Optional[str] = None) -> str:
    """Return a safe profile token for evidence context, or ``unset``."""
    candidate = profile_name if profile_name not in (None, "") else os.getenv(
        "SENSOR_PROFILE", ""
    )
    text = str(candidate or "").strip()
    if text and _SAFE_PROFILE.fullmatch(text):
        return text
    return "unset"


def context_line(
    *,
    protocol: str,
    profile: Optional[str] = None,
    mode: str = "emulated",
    interaction: str = "emulated",
    peer_ip: Any = "unknown",
    peer_port: Any = 0,
    sensor_port: Any = 0,
    session_id: str = "",
    engine: Optional[str] = None,
    captured_at: Optional[str] = None,
    **extra: Any,
) -> str:
    """One session/protocol/peer/provenance header for every event."""
    fields: dict[str, Any] = {
        "protocol": protocol,
        "profile": resolve_profile(profile),
        "mode": mode,
        "interaction": interaction,
        "peer": f"{_clean(peer_ip, limit=64, redact=False)}:{int(peer_port or 0)}",
        "sensor_port": int(sensor_port or 0),
        "session_id": _clean(session_id, limit=64, redact=False),
        "captured_at": captured_at or utc_now(),
    }
    if engine:
        fields["engine"] = engine
    fields.update(extra)
    return ("context[observed] " + _kv(fields))[:MAX_LINE]


def input_observed(**fields: Any) -> str:
    return ("input[observed] " + _kv(fields))[:MAX_LINE]


def input_missing(reason: str, **fields: Any) -> str:
    return ("input[missing] " + _kv({"reason": reason, **fields}))[:MAX_LINE]


def response_simulated(**fields: Any) -> str:
    return ("response[simulated] " + _kv(fields))[:MAX_LINE]


def response_engine(**fields: Any) -> str:
    return ("response[decoy-engine] " + _kv(fields))[:MAX_LINE]


def response_missing(reason: str, **fields: Any) -> str:
    return ("response[missing] " + _kv({"reason": reason, **fields}))[:MAX_LINE]


def output_simulated(protocol: str, output: Any, **fields: Any) -> str:
    text = "" if output is None else str(output)
    payload = {
        "protocol": protocol,
        "executed": False,
        "bytes": len(text.encode("utf-8", "ignore")),
        "sample": text,
        **fields,
    }
    return ("output[simulated] " + _kv(payload))[:MAX_LINE]


def output_broker(protocol: str, output: Any, **fields: Any) -> str:
    text = "" if output is None else str(output)
    payload = {
        "protocol": protocol,
        "isolation": "broker-container-not-vm",
        "bytes": len(text.encode("utf-8", "ignore")),
        "sample": text,
        **fields,
    }
    return ("output[broker-sandbox] " + _kv(payload))[:MAX_LINE]


def output_decoy(protocol: str, **fields: Any) -> str:
    return ("output[decoy-engine] " + _kv({"protocol": protocol, **fields}))[
        :MAX_LINE
    ]


def output_missing(reason: str, **fields: Any) -> str:
    return ("output[missing] " + _kv({"reason": reason, **fields}))[:MAX_LINE]


def auth_simulated(method: str, username: Any, **fields: Any) -> str:
    payload = {
        "method": method,
        "username": "" if username is None else str(username),
        "result": "accepted",
        "accept_any": True,
        **fields,
    }
    return ("auth[simulated] " + _kv(payload))[:MAX_LINE]


def auth_observed(method: str, username: Any, **fields: Any) -> str:
    payload = {
        "method": method,
        "username": "" if username is None else str(username),
        **fields,
    }
    return ("auth[observed] " + _kv(payload))[:MAX_LINE]


def artifact_observed(**fields: Any) -> str:
    return ("artifact[observed] " + _kv(fields))[:MAX_LINE]


def event_observed(**fields: Any) -> str:
    return ("event[observed] " + _kv(fields))[:MAX_LINE]


def missing_evidence(reason: str, **fields: Any) -> str:
    return ("missing[evidence] " + _kv({"reason": reason, **fields}))[:MAX_LINE]


def bound_lines(
    lines: Iterable[Any],
    *,
    context: Optional[str] = None,
    limit: int = MAX_LINES,
) -> list[str]:
    """Keep a bounded command list and declare truncation explicitly."""
    max_lines = max(2, int(limit))
    items = ([context] if context else []) + [
        str(line) for line in lines if line
    ]
    if len(items) > max_lines:
        items = items[: max_lines - 1] + [
            missing_evidence("command_list_limit", limit=max_lines)
        ]
    return [item[:MAX_LINE] for item in items]


class EvidenceLog:
    """Incremental bounded evidence lines (max 200 including context)."""

    def __init__(self, limit: int = MAX_LINES):
        self.limit = max(2, int(limit))
        self.lines: list[str] = []
        self.truncated = False

    def add(self, line: Optional[str]) -> None:
        if not line:
            return
        if len(self.lines) >= self.limit - 1:
            self.truncated = True
            return
        self.lines.append(str(line)[:MAX_LINE])

    def build(
        self,
        context: Optional[str] = None,
        *,
        limit: Optional[int] = None,
    ) -> list[str]:
        max_lines = max(2, int(limit or self.limit))
        items = ([context] if context else []) + list(self.lines)
        if self.truncated or len(items) > max_lines:
            items = items[: max_lines - 1] + [
                missing_evidence("command_list_limit", limit=max_lines)
            ]
        return [item[:MAX_LINE] for item in items]
