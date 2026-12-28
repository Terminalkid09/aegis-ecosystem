"""Metriche applicative per osservabilita' (Fase 1, audit F3; W0/T1).

Il formato Prometheus text e' prodotto da `prometheus_client`; in container
(`PROMETHEUS_MULTIPROC_DIR` impostata) il registry e' quello multiprocesso,
quindi ogni worker uvicorn scrive nel direttorio condiviso e la scrape
aggrega i campioni di **tutti** i worker. Senza quella variabile il modulo
resta a processo singolo: e' la modalita' dei test, non quella di produzione.

Cosa il vecchio registry in memoria sbagliava: `--workers 2` significava due
contatori separati, e una scrape che finiva sul worker B riportava solo il suo
pezzo di traffico. Nessun test lo vedeva, perche' nessun test aveva due
processi.

Invarianti mantenute (l'API pubblica non cambia):
- `inc(name, value, labels)`, `observe_hist(name, value)`,
  `set_gauge(name, value, labels)`, `render_prometheus()`, `Timer`;
- `fmt_labels` con escaping Prometheus, `normalize_path_label` per la
  cardinalita'.

Invarianti cambiate (dichiarate in docs/benchmarks/5.0/metrics-multiprocess.md):
- `<hist>_avg` non esiste piu': si usa `rate(_sum)/rate(_count)`;
- i contatori e gli istogrammi si sommano fra worker (`livesum`), i gauge di
  stato (`aegis_sensor_state`, `aegis_retention_last_run_ts`) prendono il
  massimo, perche' sommare "due worker che sanno lo stesso fatto" produce 2.
"""
import os
import re
import threading
import time

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
    multiprocess,
)

# Letto una volta, all'import: prometheus_client decide il modo (mmap condivisa
# o memoria locale) quando la metrica viene creata, non alla scrape.
_MULTIPROC_DIR = os.getenv("PROMETHEUS_MULTIPROC_DIR", "").strip()

_HELP = {
    "aegis_events_received_total": "Events accepted by the ingestion pipeline.",
    "aegis_events_accepted_total": "Events persisted from a batch (post-validation).",
    "aegis_events_lost_total": "Events lost due to consumer/queue errors.",
    "aegis_events_duplicate_total": "Duplicate events discarded by dedup.",
    "aegis_events_dropped_total": "Events rejected before persistence (rate limit, size, schema).",
    "aegis_events_dlq_total": "Events moved to the dead-letter queue.",
    "aegis_ingestion_latency_seconds": "Ingestion latency observations.",
    "aegis_detection_latency_seconds": "Detection latency observations.",
    "aegis_http_request_seconds": "HTTP request latency observations.",
    "aegis_http_requests_total": "HTTP requests served.",
    "aegis_queue_depth": "Pending events in queue.",
    "aegis_agent_errors_total": "Per-agent processing errors.",
    "aegis_sensor_state": "Sensor state per agent (1 ok, 0 stale).",
    "aegis_mtls_handshakes_total": "mTLS handshakes attempted.",
    "aegis_mtls_failures_total": "mTLS handshake failures.",
    "aegis_db_errors_total": "Database errors.",
    "aegis_redis_errors_total": "Redis errors.",
    "aegis_retention_last_run_ts": "Last retention run (unix ts).",
    "aegis_retention_purged_total": "Rows purged by retention.",
    "aegis_retention_runs_total": "Scheduled retention outcomes (ran/skipped/fallback).",
    "aegis_retention_pending_total": "Rows pending retention, per table.",
    "aegis_commands_dropped_total": "Commands dropped before enqueue.",
    "aegis_rule_errors_total": "Rule evaluation errors.",
    "aegis_query_duration_seconds": "Duration of main DB queries.",
    "aegis_metrics_label_conflicts_total": (
        "Samples whose labels were not part of the declared label set."
    ),
}

# (tipo, labelnames) per ogni famiglia che il codice usa davvero. Le label sono
# lette dai call site reali: una famiglia Prometheus non puo' cambiare label
# dopo la creazione, quindi la forma va dichiarata qui e non dedotta al volo.
# Una label assente viene riempita con "" (vedi `_child`), non persa.
_SPEC: dict[str, tuple[str, tuple[str, ...]]] = {
    "aegis_events_received_total": ("counter", ("agent", "type")),
    "aegis_events_accepted_total": ("counter", ("agent",)),
    "aegis_events_lost_total": ("counter", ("reason",)),
    "aegis_events_duplicate_total": ("counter", ("agent",)),
    "aegis_events_dropped_total": ("counter", ("reason", "agent")),
    "aegis_events_dlq_total": ("counter", ()),
    "aegis_agent_errors_total": ("counter", ("agent", "error")),
    "aegis_commands_dropped_total": ("counter", ("reason",)),
    "aegis_rule_errors_total": ("counter", ("rule",)),
    "aegis_retention_purged_total": ("counter", ("table",)),
    "aegis_retention_runs_total": ("counter", ("outcome",)),
    "aegis_retention_pending_total": ("gauge", ("table",)),
    "aegis_retention_last_run_ts": ("gauge", ()),
    "aegis_http_requests_total": ("counter", ("method", "path", "status")),
    "aegis_queue_depth": ("gauge", ("agent", "stage")),
    "aegis_sensor_state": ("gauge", ("agent",)),
    "aegis_mtls_handshakes_total": ("counter", ()),
    "aegis_mtls_failures_total": ("counter", ()),
    "aegis_db_errors_total": ("counter", ()),
    "aegis_redis_errors_total": ("counter", ()),
    "aegis_metrics_label_conflicts_total": ("counter", ("family", "label")),
    "aegis_ingestion_latency_seconds": ("histogram", ()),
    "aegis_detection_latency_seconds": ("histogram", ()),
    "aegis_http_request_seconds": ("histogram", ()),
    "aegis_query_duration_seconds": ("histogram", ()),
}

# Gauge che rappresentano uno stato noto a tutti i worker: sommarli direbbe 2
# dove il fatto e' uno. Tutti gli altri gauge (profondita' di coda) si sommano.
_STATE_GAUGES = {"aegis_sensor_state", "aegis_retention_last_run_ts"}

_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_HEX_RUN_RE = re.compile(r"[0-9a-fA-F]{16,}")
_DIGIT_RUN_RE = re.compile(r"\d{4,}")
_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')
_MAX_LABEL_LEN = 120

_lock = threading.Lock()
_metrics: dict[str, object] = {}
# Le famiglie dichiarate partono gia' con la loro forma: se `_child` dovesse
# dedurla al primo uso, due call site con label diverse fisserebbero la forma
# sbagliata in modo silenzioso (e' successo: aegis_events_dropped_total veniva
# creato con la sola `reason`).
_labelnames: dict[str, tuple[str, ...]] = {k: v[1] for k, v in _SPEC.items()}
_types: dict[str, str] = {k: v[0] for k, v in _SPEC.items()}


def _new_registry() -> CollectorRegistry:
    registry = CollectorRegistry()
    if _MULTIPROC_DIR:
        # Il collector legge i file mmap dei worker VIVI e di quelli morti:
        # e' il motivo per cui un campione non sparisce quando un worker
        # riparte.
        multiprocess.MultiProcessCollector(registry)
    return registry


_registry = _new_registry()


def escape_label_value(value: object) -> str:
    """Escape di un valore label secondo Prometheus exposition format."""
    return (
        str(value)
        .replace("\\", r"\\")
        .replace('"', r"\"")
        .replace("\n", r"\n")
    )


def fmt_labels(**kv: object) -> str:
    """Costruisce la stringa label `k="v",...` con escaping dei valori."""
    return ",".join(f'{k}="{escape_label_value(v)}"' for k, v in kv.items())


def normalize_path_label(path: str) -> str:
    """Riduce la cardinalita' delle label path: UUID, lunghe sequenze
    esadecimali/numeriche diventano placeholder; troncamento a 120 char.

    Senza questo, un path per evento/upload genera serie illimitate
    (esaurimento memoria Prometheus + scrape lenti).
    """
    p = str(path or "/")
    p = _UUID_RE.sub("{uuid}", p)
    p = _HEX_RUN_RE.sub("{hex}", p)
    p = _DIGIT_RUN_RE.sub("{id}", p)
    if len(p) > _MAX_LABEL_LEN:
        p = p[:_MAX_LABEL_LEN] + "..."
    return p


def _parse_labels(labels: str) -> dict[str, str]:
    """Inverso di `fmt_labels`: stringa label -> dict, con unescaping."""
    if not labels:
        return {}
    out: dict[str, str] = {}
    for key, raw in _LABEL_RE.findall(labels):
        out[key] = (
            raw.replace("\\\\", "\x00")
            .replace('\\"', '"')
            .replace("\\n", "\n")
            .replace("\x00", "\\")
        )
    return out


def _help_for(name: str) -> str:
    return _HELP.get(name, "No help registered for this metric.")


def _build(name: str, kind: str, labelnames: tuple[str, ...]):
    doc = _help_for(name)
    # registry=None: la registrazione la facciamo noi nel nostro registry, cosi'
    # il collector multiprocesso non convive con il REGISTRY di default.
    if kind == "counter":
        metric = Counter(name, doc, labelnames=labelnames, registry=None)
    elif kind == "gauge":
        mode = "max" if name in _STATE_GAUGES else "livesum"
        metric = Gauge(
            name, doc, labelnames=labelnames, multiprocess_mode=mode, registry=None
        )
    else:
        metric = Histogram(name, doc, labelnames=labelnames, registry=None)
    # In multiprocesso il registry contiene SOLO il MultiProcessCollector: la
    # famiglia e' gia' esposta dai file mmap di tutti i worker. Registrarne
    # anche l'istanza locale la somma una seconda volta, e siccome ogni scrape
    # la serve un worker diverso i valori salgono e scendono fra due scrape
    # consecutive (misurato: 20 richieste -> +43, poi 200 -> -4). Nel modo a
    # processo singolo la registrazione resta l'unico modo per far comparire
    # la famiglia, quindi vale solo li'.
    if not _MULTIPROC_DIR:
        _registry.register(metric)
    return metric


def _ensure(name: str, kind: str, labelnames: tuple[str, ...]):
    metric = _metrics.get(name)
    if metric is not None:
        return metric
    with _lock:
        metric = _metrics.get(name)
        if metric is None:
            metric = _build(name, kind, labelnames)
            _metrics[name] = metric
            _types[name] = kind
            _labelnames[name] = labelnames
    return metric


def _note_conflict(family: str, label: str) -> None:
    metric = _ensure(
        "aegis_metrics_label_conflicts_total",
        "counter",
        _SPEC["aegis_metrics_label_conflicts_total"][1],
    )
    metric.labels(family, label).inc()


def _child(name: str, kind: str, parsed: dict[str, str]):
    """Restituisce il figlio (metric + label) per `name`.

    Famiglia dichiarata: le sue label sono la verita', quelle mancanti valgono
    "" e quelle in piu' non entrano nella serie (si contano in
    `aegis_metrics_label_conflicts_total`). Famiglia non dichiarata: la forma
    viene fissata al primo uso, poi vale la stessa regola.
    """
    names = _labelnames.get(name)
    if names is None:
        names = tuple(sorted(parsed))
        _labelnames[name] = names
        _types[name] = kind
    else:
        # prometheus_client ordina le label nella serie esposta: allineare qui
        # la forma dichiarata evita due ordinamenti diversi nello stesso file.
        names = tuple(sorted(names))
    extra = set(parsed) - set(names)
    if extra:
        for label in sorted(extra):
            _note_conflict(name, label)
    metric = _ensure(name, _types.get(name, kind), names)
    if not names:
        return metric
    return metric.labels(*[parsed.get(n, "") for n in names])


def inc(name: str, value: int = 1, labels: str = ""):
    _child(name, "counter", _parse_labels(labels)).inc(value)


def observe_hist(name: str, value: float):
    _child(name, "histogram", {}).observe(float(value))


def set_gauge(name: str, value: float, labels: str = ""):
    _child(name, "gauge", _parse_labels(labels)).set(float(value))


_zero_series_ready: set[str] = set()


def _ensure_zero_series() -> None:
    """Expose the Wave 5 queue/loss families even before the first event.

    The benchmark gate treats missing series as a failure. A fresh worker has
    never touched these families, so they would be absent from /metrics; these
    zero samples make "no loss yet" observable without hiding real increments.
    """
    if "aegis_queue_depth" not in _zero_series_ready:
        set_gauge("aegis_queue_depth", 0, 'stage="redis"')
        _zero_series_ready.add("aegis_queue_depth")
    if "aegis_events_lost_total" not in _zero_series_ready:
        inc("aegis_events_lost_total", 0, 'reason="consumer_error"')
        _zero_series_ready.add("aegis_events_lost_total")


def render_prometheus() -> str:
    _ensure_zero_series()
    text = generate_latest(_registry).decode("utf-8")
    # Sentinella riconoscibile: chi legge /metrics deve poter distinguere
    # "nessun campione" da "risposta vuota per errore".
    return text if text.strip() else "# no metrics yet\n"


class Timer:
    def __init__(self, hist_name: str):
        self.hist_name = hist_name
        self.start = time.perf_counter()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        observe_hist(self.hist_name, time.perf_counter() - self.start)
