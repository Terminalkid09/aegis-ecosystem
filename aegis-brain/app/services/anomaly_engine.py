"""Robust, explainable resource anomaly baseline.

Changes over the legacy mean/std z-score engine:
* median/MAD robust score (std fallback only when MAD is zero but dispersion
  exists); constant baseline fails closed;
* separate baseline state per host + role/source/process context when present;
* minimum samples / warm-up state is explicit (insufficient, no_dispersion),
  never reported as normality;
* stale history, long gaps and out-of-order timestamps do not rewrite or
  fabricate a baseline;
* a detected outlier is not learned back as normal history;
* single spike is capped at MEDIUM: HIGH needs z-score, absolute threshold and
  persistence (consecutive anomaly samples);
* absolute thresholds and persistence are reported next to contributions,
  inferences and unknowns.
"""
from __future__ import annotations

import hashlib
import math
import time
import uuid
from typing import Any, Dict, List

import redis.asyncio as redis

from app.core.logging import get_logger
from app.core.redis_utils import get_redis_url
from app.core.severity import (
    SEV_HIGH,
    SEV_MEDIUM,
    normalize as normalize_severity,
    rank as severity_rank,
)

logger = get_logger(__name__)

_DEFAULT_ABSOLUTE_THRESHOLDS = {
    "cpu": 85.0,
    "ram": 90.0,
}
_HISTORY_PREFIX = "anomaly:"
_STREAK_PREFIX = "anomaly:streak:"
# Equal payload timestamps are stored with a 1e-6 monotonic bump so a zset
# keeps deterministic order; tolerate that tiny drift without accepting
# genuinely delayed/out-of-order samples (millisecond resolution).
_TS_EPS = 1e-3


def _finite_float(value) -> float | None:
    """Return a finite float, or None for missing/bool/non-numeric/NaN/inf."""
    if value is None or isinstance(value, bool):
        return None
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return None
    return numeric if math.isfinite(numeric) else None


def median(values: List[float]) -> float:
    ordered = sorted(values)
    n = len(ordered)
    if n == 0:
        raise ValueError("median of empty sequence")
    mid = n // 2
    if n % 2:
        return float(ordered[mid])
    return (float(ordered[mid - 1]) + float(ordered[mid])) / 2.0


def _member_value(member: Any) -> Any:
    if isinstance(member, (tuple, list)) and member:
        return member[0]
    return member


def _parse_value(member: Any) -> float | None:
    raw = _member_value(member)
    try:
        raw = str(raw).split(":", 1)[0]
    except Exception:
        return None
    return _finite_float(raw)


def _parse_members(members) -> List[float]:
    values: List[float] = []
    for member in members or []:
        numeric = _parse_value(member)
        if numeric is not None:
            values.append(numeric)
    return values


def _parse_entries(raw: Any) -> List[tuple[float | None, float]]:
    """Parse Redis zset members ``value:nonce`` without helper call overhead."""
    entries: List[tuple[float | None, float]] = []
    append = entries.append
    isfinite = math.isfinite
    float_ = float
    for item in raw or []:
        timestamp = None
        if type(item) is tuple and len(item) >= 2:
            member = item[0]
            raw_ts = item[1]
            if type(raw_ts) is float:
                if isfinite(raw_ts):
                    timestamp = raw_ts
            elif raw_ts is not None and not isinstance(raw_ts, bool):
                try:
                    ts = float_(raw_ts)
                    if isfinite(ts):
                        timestamp = ts
                except (TypeError, ValueError):
                    pass
            if type(member) is str:
                pos = member.find(":")
                if pos >= 0:
                    member = member[:pos]
                try:
                    value = float_(member)
                except ValueError:
                    continue
                if isfinite(value):
                    append((timestamp, value))
                continue
        else:
            member = item
        if isinstance(member, (tuple, list)) and member:
            member = member[0]
        if isinstance(member, str):
            pos = member.find(":")
            if pos >= 0:
                member = member[:pos]
        if member is None or isinstance(member, bool):
            continue
        try:
            value = float_(member)
        except (TypeError, ValueError):
            continue
        if isfinite(value):
            append((timestamp, value))
    return entries


def _context_key(context: Dict[str, Any] | None) -> str:
    if not isinstance(context, dict):
        return ""
    parts = []
    for name in ("host", "role", "source", "process"):
        raw = context.get(name)
        if raw is None:
            continue
        text = str(raw).strip().lower()[:255]
        if text:
            parts.append(f"{name}={text}")
    if not parts:
        return ""
    return hashlib.sha256("|".join(parts).encode("utf-8", "replace")).hexdigest()[:16]


class AnomalyEngine:
    # Tuned for 10s heartbeat: 20 samples approx 3min warm-up.
    # A single anomaly is MEDIUM; HIGH requires persistence + absolute threshold.
    def __init__(
        self,
        window_size: int = 60,
        threshold: float = 3.0,
        min_samples: int = 20,
        max_age_s: float = 3600.0,
        max_gap_s: float = 900.0,
        absolute_thresholds: Dict[str, float] | None = None,
        persistence_min: int = 2,
    ):
        self.window_size = window_size
        self.threshold = threshold
        self.min_samples = min_samples
        self.max_age_s = float(max_age_s)
        self.max_gap_s = float(max_gap_s)
        self.absolute_thresholds = dict(_DEFAULT_ABSOLUTE_THRESHOLDS)
        if absolute_thresholds:
            for key, value in absolute_thresholds.items():
                numeric = _finite_float(value)
                if numeric is not None:
                    self.absolute_thresholds[str(key).lower()] = numeric
        self.persistence_min = max(1, int(persistence_min))
        self._redis_client = None

    async def _get_redis(self):
        if self._redis_client is None:
            self._redis_client = redis.from_url(get_redis_url(), decode_responses=True)
        return self._redis_client

    def _history_key(self, agent_id: str, metric_name: str, context: Dict[str, Any] | None = None) -> str:
        base = f"{_HISTORY_PREFIX}{agent_id}:{metric_name}"
        suffix = _context_key(context)
        return f"{base}:ctx:{suffix}" if suffix else base

    def _streak_key(self, agent_id: str, metric_name: str, context: Dict[str, Any] | None = None) -> str:
        base = f"{_STREAK_PREFIX}{agent_id}:{metric_name}"
        suffix = _context_key(context)
        return f"{base}:ctx:{suffix}" if suffix else base

    def _last_seen_key(self, agent_id: str, metric_name: str, context: Dict[str, Any] | None = None) -> str:
        base = f"anomaly:last:{agent_id}:{metric_name}"
        suffix = _context_key(context)
        return f"{base}:ctx:{suffix}" if suffix else base

    def _episode_key(self, agent_id: str, metric_name: str, context: Dict[str, Any] | None = None) -> str:
        """Redis key of the currently alerted anomaly episode (bounded TTL)."""
        base = f"anomaly:{agent_id}:{metric_name}:episode"
        suffix = _context_key(context)
        return f"{base}:ctx:{suffix}" if suffix else base

    async def _load_episode(self, agent_id: str, metric_name: str,
                            context: Dict[str, Any] | None = None) -> str | None:
        try:
            rc = await self._get_redis()
            raw = await rc.get(self._episode_key(agent_id, metric_name, context))
        except Exception:
            return None
        if not raw:
            return None
        value = str(raw).split(":", 1)[0].strip().upper()
        return value or None

    async def _save_episode(self, agent_id: str, metric_name: str, severity: str,
                            context: Dict[str, Any] | None = None) -> None:
        try:
            rc = await self._get_redis()
            ttl = int(max(self.max_gap_s, 60.0)) if self.max_gap_s > 0 else 3600
            await rc.set(
                self._episode_key(agent_id, metric_name, context),
                str(normalize_severity(severity)).upper(), ex=ttl,
            )
        except Exception:
            pass

    async def _clear_episode(self, agent_id: str, metric_name: str,
                             context: Dict[str, Any] | None = None) -> None:
        try:
            rc = await self._get_redis()
            await rc.delete(self._episode_key(agent_id, metric_name, context))
        except Exception:
            pass

    async def _load_last_seen(
        self, agent_id: str, metric_name: str, context: Dict[str, Any] | None = None,
        context_suffix: str | None = None,
    ) -> float | None:
        try:
            rc = await self._get_redis()
            if context_suffix is None:
                context_suffix = _context_key(context)
            base = f"anomaly:last:{agent_id}:{metric_name}"
            key = f"{base}:ctx:{context_suffix}" if context_suffix else base
            raw = await rc.get(key)
            return _finite_float(raw)
        except Exception:
            return None

    async def _save_last_seen(
        self, agent_id: str, metric_name: str, now_ts: float,
        context: Dict[str, Any] | None = None,
        context_suffix: str | None = None,
    ) -> None:
        try:
            rc = await self._get_redis()
            if context_suffix is None:
                context_suffix = _context_key(context)
            base = f"anomaly:last:{agent_id}:{metric_name}"
            key = f"{base}:ctx:{context_suffix}" if context_suffix else base
            ttl = int(max(self.max_age_s, self.max_gap_s, 60.0))
            await rc.set(key, str(now_ts), ex=ttl)
        except Exception:
            pass

    async def _load_entries(
        self, agent_id: str, metric_name: str, context: Dict[str, Any] | None = None,
        context_suffix: str | None = None,
    ) -> List[tuple[float | None, float]]:
        rc = await self._get_redis()
        if context_suffix is None:
            context_suffix = _context_key(context)
        base = f"{_HISTORY_PREFIX}{agent_id}:{metric_name}"
        key = f"{base}:ctx:{context_suffix}" if context_suffix else base
        try:
            try:
                raw = await rc.zrange(key, 0, -1, withscores=True)
            except TypeError:
                # Minimal fake clients in unit tests do not accept withscores.
                raw = await rc.zrange(key, 0, -1)
            return _parse_entries(raw)
        except redis.ResponseError as e:
            logger.warning("Corrupt anomaly history key %s (%s); resetting", key, e)
            try:
                await rc.delete(key)
            except Exception:
                pass
            return []
        except Exception as e:
            logger.warning(f"Failed to load anomaly history: {e}")
            return []

    async def _load_history(self, agent_id: str, metric_name: str) -> List[float]:
        return [value for _ts, value in await self._load_entries(agent_id, metric_name)]

    async def _save_value(
        self,
        agent_id: str,
        metric_name: str,
        timestamp: float,
        value: float,
        context: Dict[str, Any] | None = None,
        context_suffix: str | None = None,
    ):
        numeric = _finite_float(value)
        if numeric is None:
            logger.debug("Skipping non-finite anomaly value for %s/%s", agent_id, metric_name)
            return
        rc = await self._get_redis()
        if context_suffix is None:
            context_suffix = _context_key(context)
        base = f"{_HISTORY_PREFIX}{agent_id}:{metric_name}"
        key = f"{base}:ctx:{context_suffix}" if context_suffix else base
        member = f"{numeric}:{uuid.uuid4().hex}"
        try:
            await rc.zadd(key, {member: timestamp})
            await rc.zremrangebyrank(key, 0, -self.window_size - 1)
        except redis.ResponseError as e:
            logger.warning("Corrupt anomaly history key %s (%s); resetting", key, e)
            try:
                await rc.delete(key)
                await rc.zadd(key, {member: timestamp})
                await rc.zremrangebyrank(key, 0, -self.window_size - 1)
            except Exception as retry_exc:
                logger.warning("Failed to reset anomaly history key %s: %s", key, retry_exc)
        except Exception as e:
            logger.warning(f"Failed to save anomaly value: {e}")

    def _absolute_threshold(self, metric_name: str) -> float | None:
        name = str(metric_name or "").lower()
        for key, value in self.absolute_thresholds.items():
            if key in name:
                return value
        return None

    def _prepare_entries(
        self, entries: List[tuple[float | None, float]], now_ts: float | None,
        *, assume_sorted: bool = False, assume_clean: bool = False,
    ) -> tuple[List[tuple[float | None, float]], str]:
        """Apply freshness, gap, future/out-of-order and window bounds."""
        if assume_sorted and assume_clean and now_ts is not None:
            clean = entries
            timed = entries
            if not timed:
                return [], "insufficient"
        else:
            clean = []
            append = clean.append
            isfinite = math.isfinite
            for entry in entries:
                ts, value = entry
                if type(value) is float:
                    if isfinite(value):
                        append(entry)
                elif value is not None and not isinstance(value, bool):
                    try:
                        numeric = float(value)
                    except (TypeError, ValueError):
                        continue
                    if isfinite(numeric):
                        append((ts, numeric))
            if not clean:
                return [], "insufficient"
            if now_ts is None:
                return clean[-self.window_size:], "ok"
            if assume_sorted:
                timed = clean
            else:
                timed = clean
                if any(ts is None for ts, _value in timed):
                    timed = [(ts, value) for ts, value in clean if ts is not None]
                if not timed:
                    # Legacy members without scores: ordering is insertion order only.
                    return clean[-self.window_size:], "ok"
                # zrange is score-ordered; only pay for a sort on unsorted input.
                if len(timed) > 1:
                    ordered = True
                    previous = timed[0][0]
                    for index in range(1, len(timed)):
                        current = timed[index][0]
                        if current < previous:
                            ordered = False
                            break
                        previous = current
                    if not ordered:
                        timed = sorted(timed, key=lambda item: item[0])
            if not timed:
                return clean[-self.window_size:], "ok"
        latest = timed[-1][0]
        if now_ts < latest - _TS_EPS:
            return [], "out_of_order"
        # A silence longer than max_gap_s is missing data: restart baseline.
        if self.max_gap_s > 0 and (now_ts - latest) > self.max_gap_s:
            return [], "stale_gap"
        # Drop old prefix and future suffix in-place by bounds, then keep only
        # the segment after the most recent internal gap.
        lo = 0
        hi = len(timed)
        if self.max_age_s > 0:
            cutoff = now_ts - self.max_age_s
            while lo < hi and timed[lo][0] < cutoff:
                lo += 1
        future_limit = now_ts + _TS_EPS
        while hi > lo and timed[hi - 1][0] > future_limit:
            hi -= 1
        if lo >= hi:
            return [], "insufficient"
        start = lo
        if self.max_gap_s > 0:
            for index in range(lo + 1, hi):
                if timed[index][0] - timed[index - 1][0] > self.max_gap_s:
                    start = index
        window_start = hi - self.window_size
        if start < window_start:
            start = window_start
        if start == 0 and hi == len(timed):
            return timed, "ok"
        return timed[start:hi], "ok"

    def _evaluate(
        self,
        history_list: List[float],
        metric_name: str,
        value: float,
        *,
        persistence: int = 1,
        absolute_threshold: float | None = None,
        trusted_history: bool = False,
    ) -> tuple[Dict[str, Any] | None, str]:
        numeric = _finite_float(value)
        if numeric is None:
            return None, "invalid_value"
        if trusted_history:
            clean_history = history_list or []
        else:
            clean_history = []
            append = clean_history.append
            isfinite = math.isfinite
            for raw in history_list or []:
                if type(raw) is float:
                    if isfinite(raw):
                        append(raw)
                elif raw is not None and not isinstance(raw, bool):
                    try:
                        item = float(raw)
                    except (TypeError, ValueError):
                        continue
                    if isfinite(item):
                        append(item)
        if len(clean_history) < self.min_samples or len(clean_history) < 2:
            return None, "insufficient"
        n = len(clean_history)
        med = median(clean_history)
        mad = median([abs(item - med) for item in clean_history])
        scale = 1.4826 * mad
        scale_source = "mad"
        if scale <= 0:
            mean = sum(clean_history) / n
            variance = sum((item - mean) ** 2 for item in clean_history) / (n - 1)
            std = math.sqrt(variance)
            if std <= 0:
                # Constant baseline has no measurable dispersion: fail closed.
                return None, "no_dispersion"
            scale = std
            scale_source = "std_fallback_mad_zero"
        z_score = (numeric - med) / scale
        if z_score <= self.threshold:
            return None, "below_threshold"
        if scale_source == "mad":
            # mean/std are reported in the anomaly baseline, not needed before
            # the threshold decision on ordinary samples.
            mean = sum(clean_history) / n
            variance = sum((item - mean) ** 2 for item in clean_history) / (n - 1)
            std = math.sqrt(variance)
        threshold = self._absolute_threshold(metric_name) if absolute_threshold is None else absolute_threshold
        meets_absolute = bool(threshold is None or numeric >= threshold)
        contributors = ["robust_z_score", f"threshold>{self.threshold}"]
        if threshold is not None:
            contributors.append("absolute_threshold" if meets_absolute else "below_absolute_threshold")
        if persistence >= self.persistence_min:
            contributors.append("persistence")
        if scale_source == "std_fallback_mad_zero":
            contributors.append("std_fallback_mad_zero")
        # Never CRITICAL and never HIGH from one spike: HIGH needs persistence
        # plus absolute threshold when one is defined for the metric.
        is_high = (
            z_score > self.threshold * 1.5
            and persistence >= self.persistence_min
            and meets_absolute
        )
        severity = SEV_HIGH if is_high else SEV_MEDIUM
        unknowns = []
        if not clean_history:
            unknowns.append("baseline")
        unknowns.append("independent_confirmation")  # no packet/process telemetry here
        if scale_source == "mad":
            inference_text = (
                f"metric {metric_name}={numeric} is {round(z_score, 2)} robust deviations "
                f"(MAD-scaled) above median {round(med, 4)}"
            )
            summary_label = "Robust z-score"
        else:
            inference_text = (
                f"metric {metric_name}={numeric} is {round(z_score, 2)} standard-deviation-scaled "
                f"deviations above median {round(med, 4)} (MAD was zero; std fallback)"
            )
            summary_label = "Std-fallback z-score"
        return {
            "metric": metric_name,
            "value": numeric,
            "z_score": round(z_score, 2),
            "threshold": self.threshold,
            "severity": severity,
            "baseline": {
                "mean": round(mean, 4),
                "std": round(std, 4),
                "median": round(med, 4),
                "mad": round(mad, 4),
                "scale": round(scale, 4),
                "scale_source": scale_source,
                "samples": n,
                "window_size": self.window_size,
                "min_samples": self.min_samples,
            },
            "absolute_threshold": threshold,
            "meets_absolute_threshold": meets_absolute,
            # Sotto soglia assoluta la metrica e' solo capacita'/carico:
            # l'alert e' ammesso solo se corroborato da altri indicatori.
            "capacity_only": not meets_absolute,
            "persistence": persistence,
            "persistence_min": self.persistence_min,
            "sampling_status": "ready",
            "contributors": contributors,
            "inferences": [
                inference_text,
                f"single observation classified as {severity}; HIGH requires {self.persistence_min} consecutive anomalies and absolute threshold",
            ],
            "unknowns": unknowns,
            "summary": (
                f"High {metric_name} detected: {numeric:.1f} "
                f"({summary_label}: {z_score:.1f})"
            ),
        }, "anomaly"

    def _detect(
        self,
        history_list: List[float],
        metric_name: str,
        value: float,
        *,
        persistence: int = 1,
        absolute_threshold: float | None = None,
    ) -> Dict[str, any] | None:
        anomaly, _status = self._evaluate(
            history_list, metric_name, value,
            persistence=persistence, absolute_threshold=absolute_threshold,
        )
        return anomaly

    def diagnose(self, history_list: List[float], metric_name: str, value: float) -> str:
        """Return a baseline state string without inventing normality."""
        _anomaly, status = self._evaluate(history_list, metric_name, value)
        return status

    async def _update_streak(
        self, agent_id: str, metric_name: str, now_ts: float,
        observed: bool, context: Dict[str, Any] | None = None,
        context_suffix: str | None = None,
    ) -> int:
        if context_suffix is None:
            context_suffix = _context_key(context)
        base = f"{_STREAK_PREFIX}{agent_id}:{metric_name}"
        key = f"{base}:ctx:{context_suffix}" if context_suffix else base
        try:
            rc = await self._get_redis()
        except Exception:
            return 1 if observed else 0
        if not observed:
            try:
                await rc.delete(key)
            except Exception:
                pass
            return 0
        count = 1
        try:
            raw = await rc.get(key)
            if raw:
                parts = str(raw).split(":", 1)
                prev_ts = _finite_float(parts[0])
                prev_count = int(parts[1]) if len(parts) > 1 else 0
                if prev_ts is not None and (
                    self.max_gap_s <= 0 or (now_ts - prev_ts) <= self.max_gap_s
                ):
                    count = max(1, prev_count) + 1
            ttl = int(max(self.max_gap_s, 60.0)) if self.max_gap_s > 0 else 3600
            await rc.set(key, f"{now_ts}:{count}", ex=ttl)
        except Exception:
            # Minimal fake Redis in tests has no get/set; treat as first sample.
            return 1
        return count

    async def analyze(
        self,
        agent_id: str,
        metrics: Dict[str, float],
        *,
        timestamp: float | None = None,
        context: Dict[str, Any] | None = None,
    ) -> List[Dict[str, any]]:
        """Analyze metrics for a host/context and return detected anomalies."""
        anomalies: List[Dict[str, any]] = []
        if not isinstance(metrics, dict) or not metrics:
            return anomalies
        now_ts = _finite_float(timestamp)
        if now_ts is None:
            now_ts = time.time()
        context_suffix = _context_key(context)
        for metric_name, value in metrics.items():
            numeric = _finite_float(value)
            if numeric is None:
                if value is not None:
                    logger.warning("Skipping invalid anomaly metric %s for agent %s", metric_name, agent_id)
                continue
            last_seen = await self._load_last_seen(
                agent_id, metric_name, context, context_suffix,
            )
            if last_seen is not None and now_ts < last_seen - _TS_EPS:
                logger.debug("Ignoring out-of-order anomaly sample %s for agent %s", metric_name, agent_id)
                continue
            await self._save_last_seen(
                agent_id, metric_name, now_ts, context, context_suffix,
            )
            entries = await self._load_entries(
                agent_id, metric_name, context, context_suffix,
            )
            trusted_order = bool(entries) and entries[0][0] is not None and (
                len(entries) == 1 or entries[0][0] <= entries[-1][0]
            )
            prepared, prep_status = self._prepare_entries(
                entries, now_ts, assume_sorted=trusted_order,
                assume_clean=trusted_order,
            )
            if prep_status == "out_of_order":
                logger.debug("Ignoring out-of-order anomaly sample %s for agent %s", metric_name, agent_id)
                continue
            history = [item for _ts, item in prepared]
            anomaly, status = self._evaluate(
                history, metric_name, numeric, trusted_history=trusted_order,
            )
            if anomaly is not None:
                persistence = await self._update_streak(
                    agent_id, metric_name, now_ts, True, context, context_suffix,
                )
                anomaly = self._evaluate(
                    history, metric_name, numeric, persistence=persistence,
                    trusted_history=trusted_order,
                )[0]
                previous = await self._load_episode(
                    agent_id, metric_name, context,
                )
                current_severity = anomaly["severity"]
                if previous and (
                    severity_rank(current_severity) <= severity_rank(previous)
                ):
                    # Same alerting episode: refresh the bounded episode TTL so
                    # a sustained CPU/RAM anomaly does not create one alert per
                    # sample (or per cooldown window) until it returns to normal.
                    await self._save_episode(
                        agent_id, metric_name, previous, context,
                    )
                    logger.debug(
                        "Repeated anomaly suppressed for agent %s: %s=%s (episode=%s)",
                        agent_id, metric_name, numeric, previous,
                    )
                    continue
                await self._save_episode(
                    agent_id, metric_name, current_severity, context,
                )
                anomaly["episode"] = "escalated" if previous else "new"
                if previous:
                    anomaly["previous_severity"] = previous
                logger.warning(
                    "Anomaly detected for agent %s: %s=%s (z-score=%.2f, persistence=%s)",
                    agent_id, metric_name, numeric, anomaly["z_score"], persistence,
                )
                anomalies.append(anomaly)
                # Do NOT append/save the outlier: it must not contaminate baseline.
                continue
            await self._update_streak(
                agent_id, metric_name, now_ts, False, context, context_suffix,
            )
            await self._clear_episode(agent_id, metric_name, context)
            # Save only valid, in-order, non-outlier observations. Equal
            # payload timestamps are accepted with a tiny monotonic bump so
            # the zset keeps insertion order.
            latest_ts = None
            for ts, _v in reversed(prepared):
                if ts is not None:
                    latest_ts = ts
                    break
            save_ts = now_ts
            if latest_ts is not None and save_ts <= latest_ts:
                save_ts = latest_ts + 1e-6
            await self._save_value(
                agent_id, metric_name, save_ts, numeric, context, context_suffix,
            )
            logger.debug("Anomaly baseline %s/%s status=%s", agent_id, metric_name, status)
        return anomalies

    async def analyze_batch(
        self,
        agent_id: str,
        metrics_list: List[Dict[str, float]],
        *,
        timestamps: List[float | None] | None = None,
        context: Dict[str, Any] | None = None,
    ) -> List[List[Dict[str, any]]]:
        anomalies: List[List[Dict[str, any]]] = [[] for _ in metrics_list]
        if not isinstance(metrics_list, list) or not metrics_list:
            return anomalies
        metric_names: List[str] = []
        seen: set[str] = set()
        for metrics in metrics_list:
            if not isinstance(metrics, dict):
                continue
            for name in metrics:
                if name not in seen:
                    seen.add(name)
                    metric_names.append(name)
        if not metric_names:
            return anomalies

        entries_by_metric: Dict[str, List[tuple[float | None, float]]] = {}
        try:
            rc = await self._get_redis()
            pipe = rc.pipeline(transaction=False)
            for name in metric_names:
                pipe.zrange(self._history_key(agent_id, name, context), 0, -1)
            raw_histories = await pipe.execute()
            for name, raw in zip(metric_names, raw_histories):
                try:
                    entries_by_metric[name] = _parse_entries(raw)
                except Exception:
                    entries_by_metric[name] = []
        except Exception as e:
            logger.warning(f"Failed to load anomaly history batch: {e}")
            entries_by_metric = {name: [] for name in metric_names}

        base_ts = time.time()
        to_save: Dict[str, List[tuple[float, str]]] = {}
        local_streak: Dict[str, int] = {}
        for idx, metrics in enumerate(metrics_list):
            if not isinstance(metrics, dict):
                continue
            event_ts = None
            if timestamps and idx < len(timestamps):
                event_ts = _finite_float(timestamps[idx])
            if event_ts is None:
                event_ts = base_ts + idx * 1e-6
            for metric_name, value in metrics.items():
                numeric = _finite_float(value)
                if numeric is None:
                    if value is not None:
                        logger.warning("Skipping invalid anomaly metric %s for agent %s", metric_name, agent_id)
                    continue
                entries = entries_by_metric.setdefault(metric_name, [])
                prepared, prep_status = self._prepare_entries(entries, event_ts)
                if prep_status == "out_of_order":
                    continue
                history = [item for _ts, item in prepared]
                anomaly, _status = self._evaluate(history, metric_name, numeric)
                if anomaly is not None:
                    local_streak[metric_name] = local_streak.get(metric_name, 0) + 1
                    persistence = local_streak[metric_name]
                    anomaly = self._evaluate(
                        history, metric_name, numeric, persistence=persistence,
                    )[0]
                    logger.warning(
                        "Anomaly detected for agent %s: %s=%s (z-score=%.2f, persistence=%s)",
                        agent_id, metric_name, numeric, anomaly["z_score"], persistence,
                    )
                    anomalies[idx].append(anomaly)
                    # Outlier not saved into baseline.
                    continue
                local_streak[metric_name] = 0
                entries.append((event_ts, numeric))
                if len(entries) > self.window_size:
                    del entries[: len(entries) - self.window_size]
                member = f"{numeric}:{uuid.uuid4().hex}"
                to_save.setdefault(metric_name, []).append((event_ts, member))

        if to_save:
            try:
                rc = await self._get_redis()
                pipe = rc.pipeline(transaction=False)
                for metric_name, items in to_save.items():
                    key = self._history_key(agent_id, metric_name, context)
                    pipe.zadd(key, {member: score for score, member in items})
                    pipe.zremrangebyrank(key, 0, -self.window_size - 1)
                await pipe.execute()
            except Exception as e:
                logger.warning(f"Failed to save anomaly batch: {e}")
        return anomalies


anomaly_engine = AnomalyEngine()
