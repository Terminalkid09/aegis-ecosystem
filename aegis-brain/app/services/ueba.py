"""Explainable UEBA baseline engine (Wave 6).

Statistical only: no black-box model and no automatic enforcement. Three
signals are evaluated, all with declared cold-start and minimum samples:

* host/process first-seen memory (new process after warm-up);
* hourly login histogram per user (derived from PROCESS_CREATED sessions);
* DNS/TCP per-minute rate baseline per host (median/MAD robust score).

State lives in Redis so two Brain workers see the same baseline and a worker
restart does not reset it. If Redis is unavailable the engine fails open
(returns no alerts) instead of blocking ingestion.
"""
from __future__ import annotations

import hashlib
import logging
import math
from datetime import datetime, timezone
from typing import Any

import redis.asyncio as redis

from app.core.severity import SEV_HIGH, SEV_LOW, SEV_MEDIUM
from app.services.detection_quality import event_quality_issue, ueba_flow_skip_reason

logger = logging.getLogger(__name__)

DEFAULT_MIN_SAMPLES = 20
DEFAULT_THRESHOLD = 3.5
DEFAULT_COOLDOWN_S = 900
DEFAULT_COLD_START_EVENTS = 50
PROCESS_EVENT = "PROCESS_CREATED"
AUTH_EVENTS = {"AUTH_LOGON", "AUTH_SUCCESS", "LOGIN_SUCCESS"}
FLOW_EVENTS = {"NETWORK_FLOW", "NETWORK_CONNECTION"}
_RATE_WINDOW = 180  # completed one-minute buckets kept per host/protocol
_RATE_MIN_SCALE = 1.0  # count/minute resolution floor for a zero-MAD baseline
_RATE_MAX_GAP_MINUTES = 60  # longer idle gaps reset the rate baseline


def _key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:24]


def _utc(value: Any) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def median(values: list[float]) -> float:
    ordered = sorted(values)
    n = len(ordered)
    if n == 0:
        raise ValueError("median of empty sequence")
    mid = n // 2
    if n % 2:
        return float(ordered[mid])
    return (float(ordered[mid - 1]) + float(ordered[mid])) / 2.0


def robust_score(
    value: float,
    history: list[float],
    min_scale: float = 0.0,
) -> tuple[float, float, float]:
    """Median/MAD robust z-score. Returns (score, median, mad).

    When MAD is zero and no ``min_scale`` is supplied, a value equal to the
    median scores 0 and any other value scores 10 rather than dividing by zero.
    Discrete per-minute counts pass ``min_scale=1.0`` so a zero-MAD baseline
    (for example every observed minute had 1 event) keeps a one-event/minute
    resolution instead of treating a 1->2 step as a score-10 anomaly.
    """
    if not history:
        return 0.0, 0.0, 0.0
    med = median(history)
    mad = median([abs(item - med) for item in history])
    scale = 1.4826 * mad
    try:
        floor = max(0.0, float(min_scale))
        if not math.isfinite(floor):
            floor = 0.0
    except (TypeError, ValueError):
        floor = 0.0
    if floor > 0:
        scale = max(scale, floor)
    if scale <= 0:
        return (0.0 if value == med else 10.0), med, mad
    return (value - med) / scale, med, mad


def _parse_count_history(raw_history: list[Any]) -> list[float]:
    history: list[float] = []
    for raw in raw_history or []:
        try:
            value = float(raw)
        except (TypeError, ValueError):
            continue
        if math.isfinite(value) and value >= 0:
            history.append(value)
    return history


def _parse_count(raw: Any) -> int | None:
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return value if value >= 0 else None


def derive_login_session(event: Any) -> dict[str, Any]:
    """U1: derive a login session from PROCESS_CREATED telemetry.

    Identity is (host, user, session_id). Missing user or session_id marks the
    record as degraded instead of inventing a value.
    """
    host = str(getattr(event, "hostname", None) or getattr(event, "agent_id", None) or "unknown")
    user = str(getattr(event, "user", None) or "").strip()
    session_id = str(getattr(event, "session_id", None) or "").strip()
    ts = _utc(getattr(event, "timestamp", None))
    quality = "ok" if user and session_id else "degraded"
    return {
        "host": host,
        "user": user or None,
        "session_id": session_id or None,
        "first_seen": ts.isoformat() if ts else None,
        "quality": quality,
        "reason": None if quality == "ok" else "missing user or session_id",
    }


class UEBAEngine:
    def __init__(
        self,
        client: Any = None,
        min_samples: int = DEFAULT_MIN_SAMPLES,
        threshold: float = DEFAULT_THRESHOLD,
        cooldown_s: int = DEFAULT_COOLDOWN_S,
        cold_start_events: int = DEFAULT_COLD_START_EVENTS,
    ) -> None:
        self._client = client
        self.min_samples = min_samples
        self.threshold = threshold
        self.cooldown_s = cooldown_s
        self.cold_start_events = cold_start_events

    async def _redis(self):
        if self._client is None:
            from app.core.redis_utils import get_redis_url
            self._client = redis.from_url(get_redis_url(), decode_responses=True)
        return self._client

    async def _cooldown_ok(self, rc: Any, name: str) -> bool:
        try:
            return bool(await rc.set(name, "1", nx=True, ex=self.cooldown_s))
        except Exception:
            return True

    async def _new_process_alert(self, rc: Any, event: Any, host: str, ts: datetime) -> dict | None:
        proc = str(getattr(event, "process_name", None) or "").strip().lower()[:255]
        if not proc:
            return None
        sensor_issue = event_quality_issue(event)
        if sensor_issue:
            return None
        host_part = _key(host.lower())
        seen_key = f"ueba:proc:seen:{host_part}"
        count_key = f"ueba:proc:events:{host_part}"
        total = int(await rc.incr(count_key))
        is_new = not bool(await rc.sismember(seen_key, proc))
        if is_new:
            await rc.sadd(seen_key, proc)
        if not is_new or total <= self.cold_start_events:
            return None
        if not await self._cooldown_ok(rc, f"ueba:cool:proc:{host_part}"):
            return None
        known = max(0, int(await rc.scard(seen_key)) - 1)
        return {
            "kind": "new_process",
            "severity": SEV_MEDIUM,
            "description": f"UEBA: first-seen process '{proc}' on {host} after {total} events",
            "observed": proc,
            "score": None,
            "baseline": {"known_processes": known, "host_events": total},
            "window": "first-seen",
            "cold_start_events": self.cold_start_events,
            "source_events": [str(getattr(event, "event_id", None) or f"{host}:{ts.isoformat()}")],
            "host": host,
            "process_name": proc,
        }

    async def _login_hour_alert(self, rc: Any, event: Any, host: str, ts: datetime, user: str) -> dict | None:
        if event_quality_issue(event):
            return None
        identity_quality = derive_login_session(event).get("quality")
        user_part = _key(user.lower())
        hist_key = f"ueba:login:hour:{user_part}"
        hour = ts.hour
        counts = await rc.hgetall(hist_key)
        try:
            prior_total = sum(int(v or 0) for v in counts.values())
            prior_hour = int(counts.get(str(hour), 0) or 0)
        except (TypeError, ValueError):
            # Corrupt histogram: start a fresh one rather than inventing normality.
            await rc.delete(hist_key)
            counts, prior_total, prior_hour = {}, 0, 0
        is_unseen_hour = prior_total >= self.min_samples and prior_hour == 0
        # Learn only warm-up samples and already-seen hours. An anomalous new
        # hour is not written back as normal baseline; cooldown bounds repeats.
        if not is_unseen_hour:
            await rc.hincrby(hist_key, str(hour), 1)
        if not is_unseen_hour:
            return None
        if not await self._cooldown_ok(rc, f"ueba:cool:login:{user_part}:{hour}"):
            return None
        score = min(10.0, math.log2(prior_total + 1.0))
        degraded_note = "" if identity_quality == "ok" else " (degraded identity: missing session_id)"
        return {
            "kind": "unusual_login_hour",
            "severity": SEV_MEDIUM if identity_quality == "ok" else SEV_LOW,
            "description": (f"UEBA: login for '{user}' at {hour:02d}:00 UTC, an hour not seen "
                            f"in {prior_total} previous sessions{degraded_note}"),
            "observed": {"hour_utc": hour},
            "score": round(score, 2),
            "baseline": {"hour_counts": {str(k): int(v) for k, v in sorted(counts.items())},
                         "samples": prior_total},
            "window": "hourly-histogram",
            "source_events": [str(getattr(event, "event_id", None) or f"{host}:{ts.isoformat()}")],
            "host": host,
            "user": user,
            "quality": identity_quality,
        }

    async def _rate_alert(self, rc: Any, event: Any, host: str, ts: datetime, proto: str) -> dict | None:
        skip_reason = ueba_flow_skip_reason(event)
        if skip_reason:
            return None
        host_part = _key(host.lower())
        minute = int(ts.timestamp() // 60)
        state_key = f"ueba:rate:{proto}:{host_part}:cur"
        hist_key = f"ueba:rate:{proto}:{host_part}:hist"
        events_key = f"ueba:rate:{proto}:{host_part}:events"
        try:
            prev_raw = await rc.hget(state_key, "minute")
        except Exception as exc:
            # A wrong Redis type on our own rate key is corrupted state, not a
            # reason to lose this host forever: reset the bucket and continue.
            logger.warning(
                "UEBA rate state invalid for %s/%s (%s); resetting",
                proto, host, type(exc).__name__,
            )
            try:
                await rc.delete(state_key, hist_key, events_key)
            except Exception:
                pass
            prev_raw = None
        if prev_raw is not None:
            try:
                prev_minute = int(prev_raw)
            except (TypeError, ValueError):
                prev_minute = None
            if prev_minute is not None:
                if minute < prev_minute:
                    # Delayed/out-of-order event for a minute already closed:
                    # do not rewind state, mutate the baseline or raise a new
                    # alert from stale telemetry.
                    logger.debug(
                        "UEBA rate ignored out-of-order %s event on %s",
                        proto, host,
                    )
                    return None
                if minute > prev_minute:
                    old_count = _parse_count(await rc.hget(state_key, "count"))
                    prev_flagged = _parse_count(await rc.hget(state_key, "flagged")) == 1
                    prev_alerted_raw = await rc.hget(state_key, "alerted")
                    prev_alerted = _parse_count(prev_alerted_raw) == 1
                    if prev_alerted_raw is None and prev_flagged:
                        # Legacy state: before episode tracking, flagged=1 was
                        # only persisted when the alert had actually fired.
                        prev_alerted = True
                    next_alerted = False
                    if old_count is None:
                        logger.warning(
                            "UEBA rate count corrupt for %s/%s; resetting baseline",
                            proto, host,
                        )
                        await rc.delete(hist_key, events_key)
                    else:
                        gap = minute - prev_minute - 1
                        if gap > _RATE_MAX_GAP_MINUTES:
                            # Long silence is missing data, not a zero-traffic run:
                            # reset the baseline and require a fresh warm-up.
                            await rc.delete(hist_key, events_key)
                        elif prev_flagged:
                            # The closed bucket was an anomaly: do not learn it
                            # as normal baseline. Keep previous history intact.
                            # The alert episode stays open until a normal bucket
                            # closes, so a sustained rate burst yields one alert.
                            next_alerted = prev_alerted
                        else:
                            for _ in range(max(0, gap)):
                                await rc.lpush(hist_key, 0)
                            await rc.lpush(hist_key, old_count)
                            await rc.ltrim(hist_key, 0, _RATE_WINDOW - 1)
                            await rc.expire(hist_key, 3600)
                            # A normal bucket closed the previous episode.
                            next_alerted = False
                    await rc.hset(state_key, mapping={
                        "minute": str(minute), "count": "0", "flagged": "0",
                        "alerted": "1" if next_alerted else "0",
                    })
            else:
                await rc.delete(hist_key, events_key)
                await rc.hset(state_key, mapping={
                    "minute": str(minute), "count": "0", "flagged": "0", "alerted": "0",
                })
        else:
            # No active bucket: first event, or the state key expired after an
            # idle period. Old buckets are not a valid baseline anymore.
            await rc.delete(hist_key, events_key)
            await rc.hset(state_key, mapping={
                "minute": str(minute), "count": "0", "flagged": "0", "alerted": "0",
            })
        try:
            current = _parse_count(await rc.hincrby(state_key, "count", 1))
            if current is None:
                raise ValueError("non-numeric rate count")
        except Exception as exc:
            # Corrupt count field (or a concurrent wrong-type key): reset the
            # owned bucket and count this event from a fresh baseline.
            logger.warning(
                "UEBA rate count state invalid for %s/%s (%s); resetting",
                proto, host, type(exc).__name__,
            )
            await rc.delete(state_key, hist_key, events_key)
            await rc.hset(state_key, mapping={
                "minute": str(minute), "count": "1", "flagged": "0", "alerted": "0",
            })
            await rc.expire(state_key, 3600)
            current = 1
        source_ref = str(getattr(event, "event_id", None) or f"{host}:{ts.isoformat()}")
        try:
            await rc.lpush(events_key, source_ref)
            await rc.ltrim(events_key, 0, 19)
            await rc.expire(events_key, 3600)
        except Exception:
            pass
        raw_history = await rc.lrange(hist_key, 0, -1)
        history = _parse_count_history(raw_history)
        if len(history) < self.min_samples:
            return None
        score, med, mad = robust_score(float(current), history, min_scale=_RATE_MIN_SCALE)
        if score <= self.threshold:
            return None
        # Mark every anomalous bucket, even when its alert is suppressed by
        # cooldown or by an open episode, so it is never learned as baseline.
        try:
            await rc.hset(state_key, mapping={"flagged": "1"})
        except Exception:
            pass
        try:
            episode_alerted = _parse_count(await rc.hget(state_key, "alerted")) == 1
        except Exception:
            episode_alerted = False
        if episode_alerted:
            logger.debug(
                "UEBA rate episode already alerted for %s/%s; suppressing repeat",
                proto, host,
            )
            return None
        if not await self._cooldown_ok(rc, f"ueba:cool:rate:{proto}:{host_part}"):
            return None
        try:
            raw_events = await rc.lrange(events_key, 0, 19)
            source_events = [str(v) for v in raw_events if str(v)] or [source_ref]
        except Exception:
            source_events = [source_ref]
        try:
            await rc.hset(state_key, mapping={"flagged": "1", "alerted": "1"})
        except Exception:
            pass
        return {
            "kind": f"{proto}_rate",
            "severity": SEV_HIGH,
            "description": (f"UEBA: {proto.upper()} rate {current}/min on {host} is anomalous "
                            f"(baseline median {med:.1f}, MAD {mad:.1f}, score {score:.1f}, "
                            f"threshold {self.threshold:.1f})"),
            "observed": current,
            "score": round(score, 2),
            "threshold": self.threshold,
            "baseline": {
                "median": med,
                "mad": mad,
                "samples": len(history),
                "scale_floor": _RATE_MIN_SCALE,
            },
            "window": "1m",
            "source_events": source_events,
            "host": host,
            "protocol": proto,
            "quality": "ok",
        }

    async def analyze_event(self, event: Any, detection_profile: str = "standard") -> list[dict]:
        """Evaluate one event and return explainable UEBA alerts (never blocks)."""
        ts = _utc(getattr(event, "timestamp", None))
        if ts is None:
            return []
        event_type = str(getattr(event, "event_type", "") or "").upper()
        host = str(getattr(event, "hostname", None) or getattr(event, "agent_id", None) or "unknown")
        try:
            rc = await self._redis()
        except Exception:
            return []
        alerts: list[dict] = []
        try:
            if event_type == PROCESS_EVENT:
                proc_alert = await self._new_process_alert(rc, event, host, ts)
                if proc_alert:
                    alerts.append(proc_alert)
                user = str(getattr(event, "user", None) or "").strip()
                if user:
                    login_alert = await self._login_hour_alert(rc, event, host, ts, user)
                    if login_alert:
                        alerts.append(login_alert)
            elif event_type in AUTH_EVENTS:
                # Autenticazioni esplicite (es. AUTH_LOGON SIEM/LANL): stesso
                # segnale login-hour, senza first-seen processo (non c'e' un
                # processo da imparare).
                user = str(getattr(event, "user", None) or "").strip()
                if user:
                    login_alert = await self._login_hour_alert(rc, event, host, ts, user)
                    if login_alert:
                        alerts.append(login_alert)
            if event_type in FLOW_EVENTS or getattr(event, "dns_qname", None) or getattr(event, "dst_ip", None):
                is_dns = (
                    bool(getattr(event, "dns_qname", None))
                    or str(getattr(event, "flow_proto", "") or "").lower() == "dns"
                )
                proto = "dns" if is_dns else "tcp"
                rate_alert = await self._rate_alert(rc, event, host, ts, proto)
                if rate_alert:
                    alerts.append(rate_alert)
        except Exception as exc:
            logger.warning("UEBA evaluation skipped: %s", type(exc).__name__)
        try:
            from app.services.detection_profile import (
                CONTEXT_UEBA_KINDS,
                adjust_severity,
                is_dev,
            )
            for item in alerts:
                kind = item.get("kind")
                if is_dev(detection_profile):
                    severity, adjustment = adjust_severity(
                        item.get("severity"), detection_profile,
                        context_sensitive=kind in CONTEXT_UEBA_KINDS,
                    )
                    item["severity"] = severity
                    item.update(adjustment)
                    item["detection_profile"] = detection_profile
                    if adjustment.get("profile_applied"):
                        item["description"] = (
                            f"{item.get('description', '')} "
                            "[dev profile: context-sensitive signal downgraded]"
                        ).strip()
        except Exception:
            pass
        return alerts


ueba_engine = UEBAEngine()
