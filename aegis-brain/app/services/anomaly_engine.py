from app.core.severity import SEV_MEDIUM, SEV_HIGH
import math
import uuid
import time
from typing import Dict, List
from app.core.logging import get_logger
from app.core.redis_utils import get_redis_url
import redis.asyncio as redis

logger = get_logger(__name__)


def _finite_float(value) -> float | None:
    """Return a finite float, or None for missing/bool/non-numeric/NaN/inf."""
    if value is None or isinstance(value, bool):
        return None
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return None
    return numeric if math.isfinite(numeric) else None


def _parse_members(members) -> List[float]:
    values: List[float] = []
    for member in members or []:
        try:
            raw = str(member).split(":", 1)[0]
        except Exception:
            continue
        numeric = _finite_float(raw)
        if numeric is not None:
            values.append(numeric)
    return values


class AnomalyEngine:
    # Tuned for 10s heartbeat: 20 samples ≈ 3min to baseline (was 60 ≈ 10min,
    # never reached in practice). Threshold 3.0 sigma + HIGH at 4.5.
    def __init__(self, window_size: int = 60, threshold: float = 3.0, min_samples: int = 20):
        self.window_size = window_size
        self.threshold = threshold
        self.min_samples = min_samples
        self._redis_client = None

    async def _get_redis(self):
        if self._redis_client is None:
            self._redis_client = redis.from_url(get_redis_url(), decode_responses=True)
        return self._redis_client

    async def _load_history(self, agent_id: str, metric_name: str) -> List[float]:
        """Load history from Redis sorted set."""
        rc = await self._get_redis()
        key = f"anomaly:{agent_id}:{metric_name}"
        try:
            # Get all entries (already trimmed by zremrangebyrank)
            members = await rc.zrange(key, 0, -1)
            # member format is "value:uuid"; ignore malformed/non-finite rows.
            return _parse_members(members)
        except redis.ResponseError as e:
            # A wrong Redis type on our own history key poisons it forever:
            # delete only that key and start a fresh baseline.
            logger.warning("Corrupt anomaly history key %s (%s); resetting", key, e)
            try:
                await rc.delete(key)
            except Exception:
                pass
            return []
        except Exception as e:
            logger.warning(f"Failed to load anomaly history: {e}")
            return []

    async def _save_value(self, agent_id: str, metric_name: str, timestamp: float, value: float):
        """Save value to Redis sorted set."""
        numeric = _finite_float(value)
        if numeric is None:
            logger.debug("Skipping non-finite anomaly value for %s/%s", agent_id, metric_name)
            return
        rc = await self._get_redis()
        key = f"anomaly:{agent_id}:{metric_name}"
        member = f"{numeric}:{uuid.uuid4().hex}"
        try:
            # Use timestamp as score for correct chronological ordering and trimming
            await rc.zadd(key, {member: timestamp})
            # Trim to window_size (remove lowest scores/oldest timestamps)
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

    def _detect(self, history_list: List[float], metric_name: str, value: float) -> Dict[str, any] | None:
        numeric = _finite_float(value)
        if numeric is None:
            return None
        # Ignore non-finite/malformed history so a single bad Redis member
        # cannot poison the mean/std forever.
        clean_history = [
            item for item in (_finite_float(raw) for raw in (history_list or []))
            if item is not None
        ]
        if len(clean_history) < self.min_samples or len(clean_history) < 2:
            return None
        # Pure-Python statistics: importing numpy only for two sums cost
        # tens of MiB in every Brain worker at startup (Wave 4 E2).
        n = len(clean_history)
        mean = sum(clean_history) / n
        variance = sum((item - mean) ** 2 for item in clean_history) / (n - 1)
        std = math.sqrt(variance)
        if std <= 0:
            # A constant baseline has no measurable dispersion: a single
            # observation cannot be called a statistical outlier without a
            # resolution floor, so fail closed until variance exists.
            return None
        # Solo picchi verso l'alto: un calo (es. CPU 90%% -> 5%%) non e' uno
        # "spike" e con abs() generava alert fuorvianti.
        z_score = (numeric - mean) / std
        if z_score <= self.threshold:
            return None
        return {
            "metric": metric_name,
            "value": numeric,
            "z_score": round(z_score, 2),
            "threshold": self.threshold,
            "severity": SEV_HIGH if z_score > self.threshold * 1.5 else SEV_MEDIUM,
            "baseline": {
                "mean": round(mean, 4),
                "std": round(std, 4),
                "samples": n,
                "window_size": self.window_size,
                "min_samples": self.min_samples,
            },
            "summary": f"High {metric_name} detected: {numeric:.1f} (Z-Score: {z_score:.1f})"
        }

    async def analyze(self, agent_id: str, metrics: Dict[str, float]) -> List[Dict[str, any]]:
        """
        Analyze metrics for a specific agent and return a list of detected anomalies.
        """
        anomalies = []
        timestamp = time.time()

        for metric_name, value in metrics.items():
            numeric = _finite_float(value)
            if numeric is None:
                logger.warning("Skipping invalid anomaly metric %s for agent %s", metric_name, agent_id)
                continue
            # Load fresh from Redis (removes the buggy in-memory cache)
            history_list = await self._load_history(agent_id, metric_name)
            anomaly = self._detect(history_list, metric_name, numeric)
            if anomaly is not None:
                logger.warning(f"Anomaly detected for agent {agent_id}: {metric_name}={numeric} (z-score={anomaly['z_score']:.2f})")
                anomalies.append(anomaly)
            # Persist only finite values to Redis
            await self._save_value(agent_id, metric_name, timestamp, numeric)

        return anomalies

    async def analyze_batch(
        self, agent_id: str, metrics_list: List[Dict[str, float]]
    ) -> List[List[Dict[str, any]]]:
        """Analizza N campioni con lo stesso risultato di N chiamate a `analyze`,
        ma con 2 pipeline Redis per batch invece di ~3 round-trip per metrica.

        La storia viene aggiornata in memoria fra un evento e il successivo
        dello stesso batch, quindi la finestra e le soglie restano identiche
        alla versione sequenziale.
        """
        anomalies: List[List[Dict[str, any]]] = [[] for _ in metrics_list]
        if not metrics_list:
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

        histories: Dict[str, List[float]] = {name: [] for name in metric_names}
        try:
            rc = await self._get_redis()
            pipe = rc.pipeline(transaction=False)
            for name in metric_names:
                pipe.zrange(f"anomaly:{agent_id}:{name}", 0, -1)
            raw_histories = await pipe.execute()
            for name, raw in zip(metric_names, raw_histories):
                try:
                    histories[name] = _parse_members(raw)
                except Exception:
                    histories[name] = []
        except Exception as e:
            logger.warning(f"Failed to load anomaly history batch: {e}")
            histories = {name: [] for name in metric_names}

        base_ts = time.time()
        to_save: Dict[str, List[tuple[float, str]]] = {}
        for idx, metrics in enumerate(metrics_list):
            if not isinstance(metrics, dict):
                continue
            for metric_name, value in metrics.items():
                numeric = _finite_float(value)
                if numeric is None:
                    if value is not None:
                        logger.warning(
                            "Skipping invalid anomaly metric %s for agent %s",
                            metric_name, agent_id,
                        )
                    continue
                history = histories.setdefault(metric_name, [])
                anomaly = self._detect(history, metric_name, numeric)
                if anomaly is not None:
                    logger.warning(
                        f"Anomaly detected for agent {agent_id}: {metric_name}={numeric} "
                        f"(z-score={anomaly['z_score']:.2f})"
                    )
                    anomalies[idx].append(anomaly)
                history.append(numeric)
                if len(history) > self.window_size:
                    del history[: len(history) - self.window_size]
                to_save.setdefault(metric_name, []).append(
                    (base_ts + idx * 1e-6, f"{numeric}:{uuid.uuid4().hex}")
                )

        if to_save:
            try:
                rc = await self._get_redis()
                pipe = rc.pipeline(transaction=False)
                for metric_name, items in to_save.items():
                    key = f"anomaly:{agent_id}:{metric_name}"
                    pipe.zadd(key, {member: score for score, member in items})
                    pipe.zremrangebyrank(key, 0, -self.window_size - 1)
                await pipe.execute()
            except Exception as e:
                logger.warning(f"Failed to save anomaly batch: {e}")
        return anomalies

anomaly_engine = AnomalyEngine()
