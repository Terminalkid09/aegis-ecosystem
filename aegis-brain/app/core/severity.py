"""Single source of truth for detection severity (contract C2).

The five values are ``info | low | medium | high | critical``. Internally the
older code stores them uppercase, so this module owns both the canonical
lowercase scale and the uppercase labels, the ordering, the weights used by
the scoring engine, and the label maps of the log parsers. New producers,
engines and engine adapters import from here instead of declaring another
mapping table.
"""
from __future__ import annotations

from typing import Any, Iterable, Optional

# C2 canonical values, ordered from least to most severe.
SEVERITIES = ("info", "low", "medium", "high", "critical")

SEV_INFO = "INFO"
SEV_LOW = "LOW"
SEV_MEDIUM = "MEDIUM"
SEV_HIGH = "HIGH"
SEV_CRITICAL = "CRITICAL"

# Ordering used by incidents, sorting and API responses (INFO is not ranked).
SEVERITY_RANK = {SEV_LOW: 0, SEV_MEDIUM: 1, SEV_HIGH: 2, SEV_CRITICAL: 3}

# Weights used by the cumulative-score engine.
SEVERITY_WEIGHT = {SEV_LOW: 1, SEV_MEDIUM: 2, SEV_HIGH: 3, SEV_CRITICAL: 4}

# Severity labels seen in real sources -> internal uppercase severity.
_SEVERITY_LABELS = {
    "info": SEV_INFO, "informational": SEV_INFO, "debug": SEV_INFO, "trace": SEV_INFO,
    "notice": SEV_LOW, "low": SEV_LOW, "warning": SEV_MEDIUM, "warn": SEV_MEDIUM,
    "medium": SEV_MEDIUM, "error": SEV_HIGH, "err": SEV_HIGH, "high": SEV_HIGH,
    "critical": SEV_CRITICAL, "crit": SEV_CRITICAL, "alert": SEV_CRITICAL,
    "emergency": SEV_CRITICAL, "emerg": SEV_CRITICAL, "fatal": SEV_CRITICAL,
    "severe": SEV_CRITICAL, "panic": SEV_CRITICAL,
    "notset": SEV_INFO, "unknown": SEV_INFO,
    "1": SEV_CRITICAL, "2": SEV_HIGH, "3": SEV_MEDIUM, "4": SEV_INFO, "5": SEV_INFO,
}

# Syslog numeric severity (RFC5424): 0 emerg ... 7 debug.
_SYSLOG_SEVERITY = {
    0: SEV_CRITICAL, 1: SEV_CRITICAL, 2: SEV_CRITICAL, 3: SEV_HIGH,
    4: SEV_MEDIUM, 5: SEV_LOW, 6: SEV_INFO, 7: SEV_INFO,
}

# Windows Event Log level: 1 Critical ... 5 Verbose.
_WINDOWS_SEVERITY = {1: SEV_CRITICAL, 2: SEV_HIGH, 3: SEV_MEDIUM, 4: SEV_INFO, 5: SEV_INFO}


def normalize(value: Any, *, kind: str = "label", default: str = SEV_INFO) -> str:
    """Map any label or numeric level onto the internal severity scale.

    Unknown values return ``default`` (never raise): a new source label must
    not stop ingestion.
    """
    if value is None or value == "":
        return default
    if kind == "syslog":
        try:
            return _SYSLOG_SEVERITY.get(int(value), default)
        except (TypeError, ValueError):
            return default
    if kind == "windows":
        try:
            return _WINDOWS_SEVERITY.get(int(value), default)
        except (TypeError, ValueError):
            return default
    return _SEVERITY_LABELS.get(str(value).strip().lower(), default)


def rank(value: Any) -> int:
    """Ordinal used to compare severities; unknown/INFO sorts as lowest."""
    return SEVERITY_RANK.get(str(value or "").upper(), 0)


def weight(value: Any) -> int:
    """Score weight; unknown severities contribute nothing."""
    return SEVERITY_WEIGHT.get(str(value or "").upper(), 0)


def worst(values: Iterable[str]) -> str:
    """Return the most severe value in ``values`` (default LOW when empty)."""
    items = list(values)
    if not items:
        return SEV_LOW
    return max(items, key=weight)


def is_critical(value: Any) -> bool:
    return normalize(value) == SEV_CRITICAL


def level_to_severity(level: Optional[str]) -> str:
    """Sigma level -> internal severity; unknown levels fall back to MEDIUM."""
    return normalize(level, default=SEV_MEDIUM)
