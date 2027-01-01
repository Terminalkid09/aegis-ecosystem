from __future__ import annotations

from typing import Optional

from prometheus_client import Counter, Histogram, Gauge, CollectorRegistry, generate_latest, CONTENT_TYPE_LATEST
from fastapi import Response
import time

registry = CollectorRegistry()

http_requests_total = Counter(
    "kraken_http_requests_total",
    "Total HTTP requests",
    ["method", "endpoint", "status"],
    registry=registry
)

http_request_duration_seconds = Histogram(
    "kraken_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "endpoint"],
    buckets=[0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
    registry=registry
)

active_sandboxes = Gauge(
    "kraken_active_sandboxes",
    "Number of active sandbox containers",
    registry=registry
)

sandbox_created_total = Counter(
    "kraken_sandbox_created_total",
    "Total sandboxes created",
    ["status"],
    registry=registry
)

sandbox_destroyed_total = Counter(
    "kraken_sandbox_destroyed_total",
    "Total sandboxes destroyed",
    ["reason"],
    registry=registry
)

attacks_total = Counter(
    "kraken_attacks_total",
    "Total attacks detected",
    ["sensor_type", "country", "threat_level"],
    registry=registry
)

malware_captured_total = Counter(
    "kraken_malware_captured_total",
    "Total malware samples captured",
    registry=registry
)

db_connections_active = Gauge(
    "kraken_db_connections_active",
    "Active database connections",
    registry=registry
)

redis_connected = Gauge(
    "kraken_redis_connected",
    "Redis connection status (1=connected, 0=disconnected)",
    registry=registry
)

auth_failures_total = Counter(
    "kraken_auth_failures_total",
    "Total authentication failures",
    ["reason"],
    registry=registry
)

export_requests_total = Counter(
    "kraken_export_requests_total",
    "Total export requests",
    ["format", "status"],
    registry=registry
)

outbox_pending = Gauge(
    "kraken_outbox_pending",
    "Events waiting for delivery to Aegis",
    registry=registry
)

outbox_lag_seconds = Gauge(
    "kraken_outbox_lag_seconds",
    "Age in seconds of the oldest event waiting for delivery to Aegis",
    registry=registry
)

outbox_sent_total = Counter(
    "kraken_outbox_sent_total",
    "Events delivered to Aegis",
    registry=registry
)

outbox_failed_total = Counter(
    "kraken_outbox_failed_total",
    "Events permanently failed or exhausted retries",
    ["reason"],
    registry=registry
)

outbox_attempts_total = Counter(
    "kraken_outbox_attempts_total",
    "Delivery attempts by outcome",
    ["outcome"],
    registry=registry
)

sensor_connections_total = Counter(
    "kraken_sensor_connections_total",
    "Inbound connections accepted by each deception sensor",
    ["sensor"],
    registry=registry
)

# K2: storage usage, quota, deletion audit counters and last retention cycle.
# Label values are closed sets (area: malware|file_analysis|reports|partial_uploads).
samples_storage_bytes = Gauge(
    "kraken_samples_storage_bytes",
    "Bytes currently used by stored samples per area",
    ["area"],
    registry=registry,
)

samples_quota_bytes = Gauge(
    "kraken_samples_quota_bytes",
    "Configured sample quota in bytes per area",
    ["area"],
    registry=registry,
)

retention_deleted_total = Counter(
    "kraken_retention_deleted_total",
    "Objects or rows deleted by retention",
    ["area", "reason"],
    registry=registry,
)

retention_errors_total = Counter(
    "kraken_retention_errors_total",
    "Retention failures by area and reason",
    ["area", "reason"],
    registry=registry,
)

retention_last_run_timestamp_seconds = Gauge(
    "kraken_retention_last_run_timestamp_seconds",
    "Unix timestamp of the last completed retention cycle",
    registry=registry,
)

RETENTION_AREAS = frozenset({"malware", "file_analysis", "reports", "partial_uploads", "events", "cycle"})


def set_samples_storage(area: str, used_bytes: int | None, quota_bytes: int | None = None):
    label = area if area in RETENTION_AREAS else "cycle"
    if used_bytes is not None:
        samples_storage_bytes.labels(area=label).set(max(0, int(used_bytes)))
    if quota_bytes is not None:
        samples_quota_bytes.labels(area=label).set(max(0, int(quota_bytes)))


def record_retention_deleted(area: str, reason: str, count: int = 1):
    label = area if area in RETENTION_AREAS else "cycle"
    safe_reason = reason if reason in {"age", "retention", "quota", "orphan"} else "other"
    if count > 0:
        retention_deleted_total.labels(area=label, reason=safe_reason).inc(int(count))


def record_retention_error(area: str, reason: str):
    label = area if area in RETENTION_AREAS else "cycle"
    safe_reason = reason if reason in {
        "storage_error", "storage_delete_unverified", "usage_unavailable",
        "index_unreadable", "exception", "other",
    } else "other"
    retention_errors_total.labels(area=label, reason=safe_reason).inc()


def set_retention_last_run(timestamp: float):
    retention_last_run_timestamp_seconds.set(float(timestamp))

def record_http_request(method: str, endpoint: str, status: int, duration: float):
    http_requests_total.labels(method=method, endpoint=endpoint, status=status).inc()
    http_request_duration_seconds.labels(method=method, endpoint=endpoint).observe(duration)

def record_sandbox_created(success: bool):
    sandbox_created_total.labels(status="success" if success else "failure").inc()

def record_sandbox_destroyed(reason: str):
    sandbox_destroyed_total.labels(reason=reason).inc()

def set_active_sandboxes(count: int):
    active_sandboxes.set(count)

# KRAKEN-OPS-001/002: label values are bounded by construction.  Country is
# restricted to the closed ISO 3166-1 alpha-2 set with ``unknown`` as the only
# fallback; sensor_type is restricted to the same closed set as the ingest
# schema.  A random or attacker-controlled value can never create a new label
# series.
ALLOWED_COUNTRIES = frozenset(
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ "
    "BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ "
    "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ "
    "DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR "
    "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY "
    "HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT "
    "JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ "
    "LA LB LC LI LK LR LS LT LU LV LY "
    "MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ "
    "NA NC NE NF NG NI NL NO NP NR NU NZ OM "
    "PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW "
    "SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ "
    "TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ "
    "UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW".split()
)
ALLOWED_SENSOR_TYPES = frozenset(
    {"ssh", "http", "ftp", "telnet", "smtp", "rdp", "smb", "mysql", "redis"}
)
UNKNOWN_LABEL = "unknown"


def normalize_country(country: str | None) -> str:
    normalized = (country or "").strip().upper()
    return normalized if normalized in ALLOWED_COUNTRIES else UNKNOWN_LABEL


def normalize_sensor_type(sensor_type: str | None) -> str:
    normalized = (sensor_type or "").strip().lower()
    return normalized if normalized in ALLOWED_SENSOR_TYPES else UNKNOWN_LABEL


def record_attack(sensor_type: str, country: str, is_known_threat: bool):
    attacks_total.labels(
        sensor_type=normalize_sensor_type(sensor_type),
        country=normalize_country(country),
        threat_level="known" if is_known_threat else "unknown"
    ).inc()

def record_malware_captured(sha256: str = ""):
    # No per-sample label: KRAKEN-OPS-001 removed sha256_prefix instead of
    # truncating it.  Cardinality for this family is therefore 1 by
    # construction (no label can carry a hash).  The sha256 argument stays for
    # caller compatibility and is intentionally unused.
    del sha256
    malware_captured_total.inc()

def set_db_connections(count: int):
    db_connections_active.set(count)

def set_redis_connected(connected: bool):
    redis_connected.set(1 if connected else 0)

def record_auth_failure(reason: str):
    auth_failures_total.labels(reason=reason).inc()

def record_export(format_type: str, success: bool):
    export_requests_total.labels(format=format_type, status="success" if success else "failure").inc()

def set_outbox_pending(count: int):
    outbox_pending.set(count)

def set_outbox_lag(seconds: float):
    outbox_lag_seconds.set(max(0.0, float(seconds)))

def record_outbox_sent():
    outbox_sent_total.inc()

def record_outbox_failed(reason: str):
    outbox_failed_total.labels(reason=reason).inc()

def record_outbox_attempt(outcome: str):
    outbox_attempts_total.labels(outcome=outcome).inc()

def record_sensor_connection(sensor: str):
    sensor_connections_total.labels(sensor=sensor).inc()

async def metrics_endpoint():
    return Response(content=generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

class MetricsMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        start_time = time.time()
        method = scope.get("method", "UNKNOWN")
        path = scope.get("path", "/")

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status = message["status"]
                duration = time.time() - start_time
                record_http_request(method, path, status, duration)
            await send(message)

        await self.app(scope, receive, send_wrapper)

# K3: sensor runner telemetry (labels from the closed sensor set only).
SENSOR_TELEMETRY_LABELS = frozenset({
    "ssh", "http", "ftp", "telnet", "smb", "rdp", "smtp", "mysql", "redis", "unknown",
})

sensor_listener_up = Gauge(
    "kraken_sensor_listener_up",
    "1 if the sensor listener is reported up, else 0",
    ["sensor"],
    registry=registry,
)
sensor_events_ingested = Gauge(
    "kraken_sensor_events_ingested",
    "Events ingested as reported by the sensor runner",
    ["sensor"],
    registry=registry,
)
sensor_events_dropped = Gauge(
    "kraken_sensor_events_dropped",
    "Events dropped by ingest as reported by the sensor runner",
    ["sensor"],
    registry=registry,
)
sensor_ingest_latency_seconds = Gauge(
    "kraken_sensor_ingest_latency_seconds",
    "Peak ingest POST latency observed by the sensor runner",
    ["sensor"],
    registry=registry,
)
sensor_last_event_timestamp_seconds = Gauge(
    "kraken_sensor_last_event_timestamp_seconds",
    "Unix timestamp of the last connection reported per sensor",
    ["sensor"],
    registry=registry,
)
sensor_telemetry_last_report_timestamp_seconds = Gauge(
    "kraken_sensor_telemetry_last_report_timestamp_seconds",
    "Unix timestamp of the last accepted sensor telemetry report",
    registry=registry,
)


def set_sensor_telemetry(
    sensor: str,
    *,
    listener_up: bool,
    ingested: int,
    dropped: int,
    last_event_at: Optional[float] = None,
    max_ingest_latency_seconds: float = 0.0,
) -> None:
    if sensor not in SENSOR_TELEMETRY_LABELS:
        return
    sensor_listener_up.labels(sensor=sensor).set(1 if listener_up else 0)
    sensor_events_ingested.labels(sensor=sensor).set(max(0, int(ingested)))
    sensor_events_dropped.labels(sensor=sensor).set(max(0, int(dropped)))
    sensor_ingest_latency_seconds.labels(sensor=sensor).set(
        max(0.0, float(max_ingest_latency_seconds))
    )
    if last_event_at is not None:
        sensor_last_event_timestamp_seconds.labels(sensor=sensor).set(float(last_event_at))


def set_sensor_telemetry_report(timestamp: float) -> None:
    sensor_telemetry_last_report_timestamp_seconds.set(float(timestamp))
