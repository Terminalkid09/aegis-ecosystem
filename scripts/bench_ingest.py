#!/usr/bin/env python3
"""Benchmark HTTP riproducibile dell'ingestione agenti su uno stack vivo.

Misura il percorso reale: enrollment con la chiave statica, autenticazione
device, rate limit, dedup Redis, scrittura e commit PostgreSQL. Non usa il DB
direttamente e non simula il brain: se lo stack non regge, il numero lo dice.

Due modalita':
- fixed (default): N eventi totali, per benchmark brevi e riproducibili;
- sustained: --hosts H --events-per-second R --duration-minutes M, carico
  aperto multi-host con pacing per host, pensato per il gate 100x5000.

Esempi:
    AGENT_ENROLL_KEY=... python scripts/bench_ingest.py --events 1000
    AGENT_ENROLL_KEY=... python scripts/bench_ingest.py \\
        --events 1000 --concurrency 40 --batch-size 20
    AGENT_ENROLL_KEY=... python scripts/bench_ingest.py \\
        --events 400 --duplicate --path /api/v1/telemetry/report
    AGENT_ENROLL_KEY=... python scripts/bench_ingest.py \\
        --hosts 100 --events-per-second 5000 --duration-minutes 60 \\
        --batch-size 10 --path /api/v1/telemetry/report/batch
    python scripts/bench_ingest.py --hosts 100 --events-per-second 5000 \\
        --duration-minutes 60 --batch-size 10 --dry-run

Il report include throughput eventi/richieste, p50/p95/p99, distribuzione
degli status, contatori /metrics (coda, eventi persi) e, in modalita'
sustained, campioni periodici per verificare la stabilita' del carico. La
latenza include l'accodamento del client: e' quella che vede un agente, non
solo il tempo CPU dell'handler.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import queue
import re
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests


DEFAULT_REPORT_PATH = "/api/v1/telemetry/report"
BATCH_REPORT_PATH = "/api/v1/telemetry/report/batch"
TRACKED_METRICS = (
    "aegis_events_lost_total",
    "aegis_events_received_total",
    "aegis_events_accepted_total",
    "aegis_events_dropped_total",
    "aegis_events_duplicate_total",
    "aegis_queue_depth",
    "aegis_ingestion_latency_seconds_count",
    "aegis_ingestion_latency_seconds_sum",
)
_METRIC_LINE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{[^}]*\})?\s+"
    r"([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?|NaN|[+-]?Inf)"
    r"(?:\s+\S+)?$"
)


def _event(agent_id: str, event_id: str) -> dict:
    return {
        "agent_id": agent_id,
        "event_id": event_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "SYSTEM_METRICS",
        "cpu_usage": 12.5,
        "ram_usage": 33.0,
        "disk_free": 1_000_000,
        "disk_total": 2_000_000,
    }


def enroll(base: str, key: str, timeout: float, insecure: bool = False) -> tuple[str, str]:
    host = f"ingest-bench-{uuid.uuid4().hex[:12]}"
    r = requests.post(
        f"{base}/api/v1/enroll/enroll",
        json={
            "hostname": host,
            "os": "Linux",
            "enroll_key": key,
            "agent_type": "unified",
        },
        timeout=timeout,
        verify=not insecure,
    )
    r.raise_for_status()
    data = r.json()
    return data["agent_id"], data["agent_secret"]


def enroll_many(
    base: str,
    key: str,
    count: int,
    timeout: float,
    insecure: bool = False,
    max_wait_s: float = 1800.0,
    progress: bool = True,
) -> list[tuple[str, str]]:
    """Arruola `count` host rispettando il rate limit (10/minuto) del Brain.

    Il retry e' necessario per il carico 100 host: senza attesa il benchmark
    fallirebbe prima di iniziare. Gli host gia' arruolati possono essere
    passati con --agents-file per saltare questa fase.
    """
    deadline = time.monotonic() + max_wait_s
    agents: list[tuple[str, str]] = []
    while len(agents) < count:
        host = f"ingest-bench-{uuid.uuid4().hex[:12]}"
        try:
            r = requests.post(
                f"{base}/api/v1/enroll/enroll",
                json={
                    "hostname": host,
                    "os": "Linux",
                    "enroll_key": key,
                    "agent_type": "unified",
                },
                timeout=timeout,
                verify=not insecure,
            )
        except requests.RequestException as exc:
            if time.monotonic() >= deadline:
                raise SystemExit(f"enroll failed after retries: {exc}") from exc
            if progress:
                print(f"enroll network retry {len(agents)}/{count}: {exc}",
                      file=sys.stderr)
            time.sleep(min(5.0, max(0.0, deadline - time.monotonic())))
            continue
        if r.status_code == 200:
            data = r.json()
            agents.append((data["agent_id"], data["agent_secret"]))
            if progress and len(agents) % 10 == 0:
                print(f"enrolled {len(agents)}/{count}", file=sys.stderr)
            continue
        if r.status_code in (429, 500, 502, 503, 504) and time.monotonic() < deadline:
            retry_after = 0.0
            try:
                retry_after = float(r.headers.get("Retry-After", "0") or 0)
            except ValueError:
                retry_after = 0.0
            sleep_s = max(retry_after, 62.0 if r.status_code == 429 else 5.0)
            sleep_s = min(sleep_s, max(0.0, deadline - time.monotonic()))
            if progress:
                print(
                    f"enroll retry {len(agents)}/{count} HTTP {r.status_code}, "
                    f"sleep {sleep_s:.0f}s",
                    file=sys.stderr,
                )
            if sleep_s > 0:
                time.sleep(sleep_s)
            continue
        raise SystemExit(f"enroll failed: HTTP {r.status_code}: {r.text[:200]}")
    return agents


def load_agents_file(path: str) -> list[tuple[str, str]]:
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    items = raw.get("agents") if isinstance(raw, dict) else raw
    if not isinstance(items, list) or not items:
        raise SystemExit("--agents-file deve contenere una lista non vuota")
    agents: list[tuple[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            raise SystemExit("--agents-file: ogni voce deve essere un oggetto")
        agent_id = item.get("agent_id")
        secret = item.get("secret") or item.get("agent_secret")
        if not agent_id or not secret:
            raise SystemExit("--agents-file: ogni voce richiede agent_id e secret")
        agents.append((str(agent_id), str(secret)))
    return agents


def _pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((p / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


class LatencyHistogram:
    """Percentili a memoria limitata per carichi lunghi (18M eventi/minuti).

    Bucket da 1 ms fino a 120 s; i valori oltre il limite finiscono nell'ultimo
    bucket. Errore massimo di quantizzazione 1 ms, trascurabile rispetto al
    gate p95 <= 2000 ms e sufficiente a non accumulare milioni di campioni.
    """

    def __init__(self, max_ms: float = 120_000.0, bucket_ms: float = 1.0):
        if max_ms <= 0 or bucket_ms <= 0:
            raise ValueError("max_ms e bucket_ms devono essere > 0")
        self.bucket_ms = bucket_ms
        self._bins = [0] * (int(math.ceil(max_ms / bucket_ms)) + 1)
        self.count = 0
        self.total_ms = 0.0
        self.max_ms = 0.0

    def add(self, ms: float) -> None:
        value = max(0.0, float(ms))
        idx = min(len(self._bins) - 1, int(value / self.bucket_ms))
        self._bins[idx] += 1
        self.count += 1
        self.total_ms += value
        if value > self.max_ms:
            self.max_ms = value

    def quantile(self, p: float) -> float:
        if self.count == 0:
            return 0.0
        rank = max(1, int(math.ceil((p / 100.0) * self.count)))
        seen = 0
        for idx, n in enumerate(self._bins):
            if not n:
                continue
            seen += n
            if seen >= rank:
                return idx * self.bucket_ms
        return self.max_ms


def parse_metrics(text: str) -> dict[str, float]:
    """Somma i campioni Prometheus per nome metrica (ignora commenti/labels)."""
    out: dict[str, float] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _METRIC_LINE.match(line)
        if not match:
            continue
        name, raw_value = match.groups()
        try:
            value = float(raw_value)
        except ValueError:
            continue
        if math.isnan(value):
            continue
        out[name] = out.get(name, 0.0) + value
    return out


def _filter_metrics(metrics: dict) -> dict:
    if not isinstance(metrics, dict):
        return {"error": "invalid metrics"}
    if "error" in metrics:
        return {"error": metrics["error"]}
    return {k: metrics[k] for k in TRACKED_METRICS if k in metrics}


def scrape_metrics(
    base: str, timeout: float, insecure: bool = False, host_header: str = ""
) -> dict:
    session = requests.Session()
    session.trust_env = False
    session.verify = not insecure
    if host_header:
        session.headers["Host"] = host_header
    try:
        rr = session.get(f"{base}/metrics", timeout=timeout)
        if rr.status_code != 200:
            return {"error": f"HTTP {rr.status_code}"}
        return parse_metrics(rr.text)
    except Exception as exc:  # noqa: BLE001 - il monitoraggio non deve fermare il carico
        return {"error": str(exc)[:160]}
    finally:
        session.close()


def _delta(start: dict, end: dict, name: str) -> float | None:
    if "error" in start or "error" in end:
        return None
    if name not in start or name not in end:
        return None
    return round(end[name] - start[name], 6)


def resolve_path(path: str | None, batch_size: int) -> str:
    if path:
        return path
    return BATCH_REPORT_PATH if batch_size > 1 else DEFAULT_REPORT_PATH


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Benchmark ingestione Aegis")
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--host-header", default="",
                    help="Host header (es. aegis.local per Caddy su 127.0.0.1)")
    ap.add_argument("--insecure", action="store_true",
                    help="non verificare il certificato TLS locale")
    ap.add_argument("--path", default=None,
                    help="endpoint di ingest (default: /report o /report/batch "
                         "in base a --batch-size)")
    ap.add_argument("--events", type=int, default=1000,
                    help="eventi totali in modalita' fixed")
    ap.add_argument("--concurrency", type=int, default=40,
                    help="worker in modalita' fixed")
    ap.add_argument("--batch-size", type=int, default=1)
    ap.add_argument("--warmup", type=int, default=8)
    ap.add_argument("--settle", type=float, default=1.0)
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--duplicate", action="store_true")
    ap.add_argument("--enroll-key", default="")
    ap.add_argument("--agent-id", default="")
    ap.add_argument("--secret", default="")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--hosts", type=int, default=1,
                    help="host simulati in modalita' sustained")
    ap.add_argument("--events-per-second", type=float, default=0.0,
                    help="throughput totale target in modalita' sustained")
    ap.add_argument("--duration-minutes", type=float, default=0.0,
                    help="durata in minuti in modalita' sustained (es. 60)")
    ap.add_argument("--agents-file", default="",
                    help="JSON con [{\"agent_id\":...,\"secret\":...}] gia' arruolati")
    ap.add_argument("--report-interval", type=float, default=60.0,
                    help="secondi tra campioni /metrics in modalita' sustained")
    ap.add_argument("--max-p95-ms", type=float, default=2000.0,
                    help="soglia p95 in ms per il gate sustained")
    ap.add_argument("--min-achieved-ratio", type=float, default=0.98,
                    help="rapporto minimo eventi/s raggiunti sul target (default 0.98)")
    ap.add_argument("--max-lost-events", type=float, default=0.0,
                    help="perdite ammesse da aegis_events_lost_total")
    ap.add_argument("--enroll-wait", type=float, default=1800.0,
                    help="attesa massima per l'enrollment multi-host")
    ap.add_argument("--dry-run", action="store_true",
                    help="stampa il piano senza contattare lo stack")
    return ap


def build_plan(args: argparse.Namespace) -> dict:
    if args.events < 1 or args.concurrency < 1 or args.batch_size < 1:
        raise SystemExit("events, concurrency e batch-size devono essere > 0")
    if args.batch_size > 100:
        raise SystemExit("batch-size massimo 100 (limite server)")
    if args.hosts < 1:
        raise SystemExit("--hosts deve essere >= 1")
    if args.report_interval <= 0:
        raise SystemExit("--report-interval deve essere > 0")
    if not (0 < args.min_achieved_ratio <= 1):
        raise SystemExit("--min-achieved-ratio deve essere in (0, 1]")
    sustained = args.events_per_second > 0 or args.duration_minutes > 0
    if sustained:
        if args.events_per_second <= 0:
            raise SystemExit("--events-per-second deve essere > 0")
        if args.duration_minutes <= 0:
            raise SystemExit("--duration-minutes deve essere > 0")
        path = resolve_path(args.path, args.batch_size)
        if args.batch_size > 1 and not path.endswith("/report/batch"):
            raise SystemExit(
                "--batch-size > 1 richiede --path /api/v1/telemetry/report/batch")
        duration_s = args.duration_minutes * 60.0
        per_host_eps = args.events_per_second / args.hosts
        return {
            "mode": "sustained",
            "path": path,
            "hosts": args.hosts,
            "target_events_per_s": args.events_per_second,
            "duration_minutes": args.duration_minutes,
            "duration_s": round(duration_s, 3),
            "planned_events": int(round(args.events_per_second * duration_s)),
            "batch_size": args.batch_size,
            "events_per_host_per_s": round(per_host_eps, 3),
            "requests_per_s": round(args.events_per_second / args.batch_size, 3),
            "per_host_interval_s": round(args.batch_size / per_host_eps, 6),
            "concurrency": args.hosts,
            "max_p95_ms": args.max_p95_ms,
            "max_lost_events": args.max_lost_events,
            "min_achieved_ratio": args.min_achieved_ratio,
        }
    if args.hosts > 1:
        raise SystemExit(
            "--hosts > 1 richiede --events-per-second e --duration-minutes")
    path = resolve_path(args.path, args.batch_size)
    if args.batch_size > 1 and not path.endswith("/report/batch"):
        raise SystemExit(
            "--batch-size > 1 richiede --path /api/v1/telemetry/report/batch")
    request_count = (args.events + args.batch_size - 1) // args.batch_size
    return {
        "mode": "fixed",
        "path": path,
        "events_requested": args.events,
        "requested_requests": request_count,
        "concurrency": args.concurrency,
        "batch_size": args.batch_size,
        "duplicate": args.duplicate,
    }


def run(args: argparse.Namespace) -> dict:
    plan = build_plan(args)
    if plan["mode"] == "sustained":
        return run_sustained(args, plan)
    return run_fixed(args, plan)


def run_fixed(args: argparse.Namespace, plan: dict) -> dict:
    base = args.base.rstrip("/")
    path = plan["path"]
    if args.agent_id or args.secret:
        if not (args.agent_id and args.secret):
            raise SystemExit("--agent-id e --secret vanno passati insieme")
        agent_id, secret = args.agent_id, args.secret
    else:
        key = args.enroll_key or os.getenv("AGENT_ENROLL_KEY", "")
        if not key:
            raise SystemExit("AGENT_ENROLL_KEY mancante (env o --enroll-key)")
        agent_id, secret = enroll(base, key, args.timeout, args.insecure)
    headers = {"X-Agent-Id": agent_id, "Authorization": f"Bearer {secret}"}
    if args.insecure:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # Una richiesta calda per worker: l'Argon2 freddo è misurato a parte, non
    # deve sporcare il throughput del percorso già autenticato.
    warm = requests.Session()
    warm.trust_env = False
    warm.verify = not args.insecure
    if args.host_header:
        warm.headers["Host"] = args.host_header
    for _ in range(args.warmup):
        body = _event(agent_id, str(uuid.uuid4()))
        if args.batch_size > 1:
            body = [body]
        rr = warm.post(f"{base}{path}", json=body, headers=headers, timeout=args.timeout)
        if rr.status_code != 200:
            raise SystemExit(f"warmup failed: HTTP {rr.status_code}: {rr.text[:200]}")
    warm.close()
    time.sleep(args.settle)

    request_count = plan["requested_requests"]
    work: queue.Queue[int] = queue.Queue()
    for i in range(request_count):
        work.put(i)

    latencies: list[float] = []
    codes: dict[str, int] = {}
    accepted = 0
    errors: list[str] = []
    lock = threading.Lock()
    start = threading.Event()
    fixed_id = str(uuid.uuid4())

    def worker() -> None:
        session = requests.Session()
        session.trust_env = False
        session.verify = not args.insecure
        if args.host_header:
            session.headers["Host"] = args.host_header
        # Connessione stabilita prima del timer: la latenza non include il
        # primo handshake TCP, come in un agente che ha già una sessione.
        session.get(f"{base}/health/live", timeout=args.timeout)
        start.wait()
        nonlocal accepted
        while True:
            try:
                idx = work.get_nowait()
            except queue.Empty:
                return
            n_events = min(args.batch_size, args.events - idx * args.batch_size)
            batch = [
                _event(agent_id, fixed_id if args.duplicate else str(uuid.uuid4()))
                for _ in range(n_events)
            ]
            body = batch if args.batch_size > 1 else batch[0]
            t0 = time.perf_counter()
            try:
                rr = session.post(
                    f"{base}{path}", json=body, headers=headers, timeout=args.timeout
                )
                elapsed = (time.perf_counter() - t0) * 1000.0
                with lock:
                    latencies.append(elapsed)
                    codes[str(rr.status_code)] = codes.get(str(rr.status_code), 0) + 1
                    if rr.status_code == 200:
                        payload = rr.json() if rr.content else {}
                        accepted += int(payload.get("accepted", n_events))
                    else:
                        errors.append(f"HTTP {rr.status_code}: {rr.text[:160]}")
            except Exception as exc:  # noqa: BLE001 - il benchmark deve riportare
                with lock:
                    codes["exception"] = codes.get("exception", 0) + 1
                    errors.append(str(exc)[:160])
            finally:
                work.task_done()
        session.close()

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        futures = [pool.submit(worker) for _ in range(args.concurrency)]
        start.set()
        for future in futures:
            future.result()
    elapsed = time.perf_counter() - t0

    return {
        "mode": "fixed",
        "base": base,
        "path": path,
        "agent_id": agent_id,
        "events_requested": args.events,
        "events_accepted": accepted,
        "requests": len(latencies),
        "concurrency": args.concurrency,
        "batch_size": args.batch_size,
        "duplicate": args.duplicate,
        "elapsed_s": round(elapsed, 3),
        "events_per_s": round(accepted / elapsed, 2) if elapsed else 0.0,
        "requests_per_s": round(len(latencies) / elapsed, 2) if elapsed else 0.0,
        "codes": codes,
        "p50_ms": round(_pct(latencies, 50), 1),
        "p95_ms": round(_pct(latencies, 95), 1),
        "p99_ms": round(_pct(latencies, 99), 1),
        "max_ms": round(max(latencies), 1) if latencies else 0.0,
        "errors": errors[:5],
    }


def run_sustained(args: argparse.Namespace, plan: dict) -> dict:
    base = args.base.rstrip("/")
    path = plan["path"]
    if args.insecure:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    if args.agent_id or args.secret:
        if not (args.agent_id and args.secret):
            raise SystemExit("--agent-id e --secret vanno passati insieme")
        if plan["hosts"] != 1:
            raise SystemExit(
                "--agent-id/--secret supportano un solo host; usa --agents-file")
        agents = [(args.agent_id, args.secret)]
    elif args.agents_file:
        loaded = load_agents_file(args.agents_file)
        if len(loaded) < plan["hosts"]:
            raise SystemExit(
                f"--agents-file contiene {len(loaded)} host, ne servono {plan['hosts']}")
        agents = loaded[:plan["hosts"]]
    else:
        key = args.enroll_key or os.getenv("AGENT_ENROLL_KEY", "")
        if not key:
            raise SystemExit("AGENT_ENROLL_KEY mancante (env o --enroll-key)")
        agents = enroll_many(
            base, key, plan["hosts"], args.timeout,
            insecure=args.insecure, max_wait_s=args.enroll_wait,
        )

    lock = threading.Lock()
    hist = LatencyHistogram()
    codes: dict[str, int] = {}
    accepted = 0
    rejected = 0
    duplicates = 0
    error_count = 0
    errors: list[str] = []
    snapshots: list[dict] = []
    ready_cv = threading.Condition()
    ready_count = [0]
    aborted = [False]
    start_time = [0.0]
    end_time = [0.0]
    started = [False]
    stop_monitor = threading.Event()
    duration_s = plan["duration_s"]
    period = plan["per_host_interval_s"]

    def add_error(message: str) -> None:
        nonlocal error_count
        error_count += 1
        if len(errors) < 20:
            errors.append(message)

    def make_body(agent_id: str, n_events: int):
        batch = [_event(agent_id, str(uuid.uuid4())) for _ in range(n_events)]
        return batch if plan["batch_size"] > 1 else batch[0]

    def worker(agent_id: str, secret: str) -> None:
        nonlocal accepted, rejected, duplicates
        session = None
        headers = {"X-Agent-Id": agent_id, "Authorization": f"Bearer {secret}"}
        try:
            session = requests.Session()
            session.trust_env = False
            session.verify = not args.insecure
            if args.host_header:
                session.headers["Host"] = args.host_header
            health = session.get(f"{base}/health/live", timeout=args.timeout)
            if health.status_code >= 400:
                raise RuntimeError(f"health HTTP {health.status_code}")
            for _ in range(max(0, args.warmup)):
                warm = session.post(
                    f"{base}{path}", json=make_body(agent_id, 1),
                    headers=headers, timeout=args.timeout,
                )
                if warm.status_code != 200:
                    raise RuntimeError(
                        f"warmup HTTP {warm.status_code}: {warm.text[:120]}")
        except Exception as exc:  # noqa: BLE001
            with lock:
                add_error(f"warmup {agent_id[:8]}: {str(exc)[:160]}")
            with ready_cv:
                aborted[0] = True
                ready_cv.notify_all()
            if session is not None:
                session.close()
            return
        # Barrier esplicito: il timer parte solo quando TUTTI i worker hanno
        # finito warmup e connessione, cosi' l'elapsed non include il setup.
        with ready_cv:
            ready_count[0] += 1
            ready_cv.notify_all()
            ready_cv.wait_for(
                lambda: aborted[0] or start_time[0] > 0,
                timeout=max(args.timeout + 120.0, 120.0),
            )
            if aborted[0] or start_time[0] <= 0:
                session.close()
                return
        end_at = end_time[0]
        next_slot = start_time[0]
        while True:
            now = time.perf_counter()
            if now >= end_at:
                break
            body = make_body(agent_id, plan["batch_size"])
            t0 = time.perf_counter()
            try:
                rr = session.post(
                    f"{base}{path}", json=body, headers=headers, timeout=args.timeout
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                with lock:
                    hist.add(elapsed_ms)
                    code = str(rr.status_code)
                    codes[code] = codes.get(code, 0) + 1
                    if rr.status_code == 200:
                        payload = rr.json() if rr.content else {}
                        accepted += int(payload.get("accepted", plan["batch_size"]))
                        rejected += int(payload.get("rejected", 0) or 0)
                        duplicates += int(payload.get("duplicates", 0) or 0)
                    else:
                        add_error(f"HTTP {rr.status_code}: {rr.text[:160]}")
            except Exception as exc:  # noqa: BLE001
                with lock:
                    codes["exception"] = codes.get("exception", 0) + 1
                    add_error(str(exc)[:160])
            next_slot += period
            after = time.perf_counter()
            if next_slot > after:
                sleep_s = min(next_slot - after, max(0.0, end_at - after))
                if sleep_s > 0:
                    time.sleep(sleep_s)
            else:
                # Host in ritardo: salta gli slot persi invece di fare burst.
                next_slot = after
        session.close()

    def snapshot() -> dict:
        with lock:
            reqs = sum(codes.values())
            errs = error_count
            acc = accepted
            rej = rejected
            dup = duplicates
            snap = {
                "elapsed_s": round(time.perf_counter() - start_time[0], 1),
                "requests": reqs,
                "accepted": acc,
                "rejected": rej,
                "duplicates": dup,
                "errors": errs,
            }
        snap["metrics"] = _filter_metrics(
            scrape_metrics(
                base, args.timeout, args.insecure, host_header=args.host_header
            )
        )
        return snap

    def monitor() -> None:
        while not stop_monitor.wait(args.report_interval):
            if not started[0]:
                continue
            snapshots.append(snapshot())

    start_metrics = scrape_metrics(
        base, args.timeout, args.insecure, host_header=args.host_header
    )
    monitor_thread = threading.Thread(target=monitor, daemon=True)
    with ThreadPoolExecutor(max_workers=len(agents)) as pool:
        futures = [pool.submit(worker, agent_id, secret) for agent_id, secret in agents]
        with ready_cv:
            ready_cv.wait_for(
                lambda: ready_count[0] == len(agents) or aborted[0],
                timeout=max(args.timeout + 120.0, 120.0),
            )
            if ready_count[0] == len(agents) and not aborted[0]:
                start_time[0] = time.perf_counter()
                end_time[0] = start_time[0] + duration_s
                started[0] = True
            else:
                aborted[0] = True
            ready_cv.notify_all()
        monitor_thread.start()
        for future in futures:
            future.result()
        stop_monitor.set()
        monitor_thread.join(timeout=max(5.0, args.timeout))
    elapsed = time.perf_counter() - start_time[0] if started[0] else 0.0
    end_metrics = scrape_metrics(
        base, args.timeout, args.insecure, host_header=args.host_header
    )

    p50 = round(hist.quantile(50), 1)
    p95 = round(hist.quantile(95), 1)
    p99 = round(hist.quantile(99), 1)
    max_ms = round(hist.max_ms, 1)
    request_total = hist.count
    achieved_eps = (accepted / elapsed) if elapsed else 0.0
    achieved_ratio = (
        round(achieved_eps / plan["target_events_per_s"], 4)
        if elapsed and plan["target_events_per_s"] else 0.0
    )
    lost_delta = _delta(start_metrics, end_metrics, "aegis_events_lost_total")
    received_delta = _delta(start_metrics, end_metrics, "aegis_events_received_total")
    accepted_delta = _delta(start_metrics, end_metrics, "aegis_events_accepted_total")
    dropped_delta = _delta(start_metrics, end_metrics, "aegis_events_dropped_total")
    queue_values = []
    if isinstance(start_metrics, dict) and "aegis_queue_depth" in start_metrics:
        queue_values.append(start_metrics["aegis_queue_depth"])
    for snap in snapshots:
        metrics = snap.get("metrics") or {}
        if "aegis_queue_depth" in metrics:
            queue_values.append(metrics["aegis_queue_depth"])
    if isinstance(end_metrics, dict) and "aegis_queue_depth" in end_metrics:
        queue_values.append(end_metrics["aegis_queue_depth"])

    error_requests = sum(v for k, v in codes.items() if k != "200")
    failures: list[str] = []
    if not started[0]:
        failures.append("load not started (warmup/barrier failure)")
    elif request_total == 0:
        failures.append("no request completed")
    if error_requests:
        failures.append(f"{error_requests} non-200/exception requests")
    if p95 > plan["max_p95_ms"]:
        failures.append(f"p95 {p95} ms > {plan['max_p95_ms']} ms")
    if started[0] and elapsed and achieved_ratio < plan["min_achieved_ratio"]:
        failures.append(
            f"achieved {achieved_ratio:.2%} of target throughput "
            f"(< {plan['min_achieved_ratio']:.0%})"
        )
    if lost_delta is not None and lost_delta > plan["max_lost_events"]:
        failures.append(
            f"aegis_events_lost_total delta {lost_delta} > {plan['max_lost_events']}")

    return {
        "mode": "sustained",
        "base": base,
        "path": path,
        "hosts": len(agents),
        "target_events_per_s": plan["target_events_per_s"],
        "duration_minutes": plan["duration_minutes"],
        "planned_events": plan["planned_events"],
        "events_requested": plan["planned_events"],
        "events_accepted": accepted,
        "requests": request_total,
        "batch_size": plan["batch_size"],
        "duplicate": False,
        "elapsed_s": round(elapsed, 3),
        "events_per_s": round(accepted / elapsed, 2) if elapsed else 0.0,
        "requests_per_s": round(request_total / elapsed, 2) if elapsed else 0.0,
        "achieved_ratio": achieved_ratio,
        "min_achieved_ratio": plan["min_achieved_ratio"],
        "rejected": rejected,
        "duplicates": duplicates,
        "codes": codes,
        "error_count": error_count,
        "p50_ms": p50,
        "p95_ms": p95,
        "p99_ms": p99,
        "mean_ms": round(hist.total_ms / hist.count, 1) if hist.count else 0.0,
        "max_ms": max_ms,
        "latency_method": (
            f"histogram {hist.bucket_ms:g} ms buckets, {len(hist._bins) - 1} bins, "
            "overflow in last bin"
        ),
        "metrics_start": _filter_metrics(start_metrics),
        "metrics_end": _filter_metrics(end_metrics),
        "lost_delta": lost_delta,
        "received_delta": received_delta,
        "accepted_delta": accepted_delta,
        "dropped_delta": dropped_delta,
        "queue_depth_min": round(min(queue_values), 3) if queue_values else None,
        "queue_depth_max": round(max(queue_values), 3) if queue_values else None,
        "queue_depth_last": round(queue_values[-1], 3) if queue_values else None,
        "intervals": snapshots,
        "errors": errors,
        "failures": failures,
        "passed": not failures,
    }


def main() -> int:
    ap = build_parser()
    args = ap.parse_args()
    plan = build_plan(args)
    if args.dry_run:
        out = dict(plan)
        out["dry_run"] = True
        print(json.dumps(out, indent=2))
        return 0
    result = run(args)
    print(json.dumps(result, indent=2))
    if result.get("mode") == "sustained":
        return 0 if result.get("passed") else 1
    return 0 if result["codes"].get("200") == result["requests"] else 1


if __name__ == "__main__":
    sys.exit(main())
