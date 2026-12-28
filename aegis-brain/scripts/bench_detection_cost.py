"""Reproducible in-process cost harness for Brain detection components.

Measures CPU time, peak Python allocation, latency (p50/p95), event volume and
alert volume on the same Python/runtime for anomaly, UEBA and static rules.
Uses an in-memory Redis stub so numbers isolate detection CPU and are
comparable before/after a code change; it is not a production load test and
does not include network/PostgreSQL/Redis RTT.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import time
import tracemalloc
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace


class FakeRedis:
    def __init__(self):
        self.zsets = {}
        self.kv = {}
        self.hashes = {}
        self.lists = {}
        self.sets = {}
        self.ttl = {}

    async def zrange(self, key, start, end, withscores=False):
        bucket = list(self.zsets.get(key, []))
        if withscores:
            return bucket
        return [member for member, _score in bucket]

    async def zadd(self, key, mapping):
        bucket = self.zsets.setdefault(key, [])
        for member, score in mapping.items():
            bucket.append((member, score))
        bucket.sort(key=lambda item: (item[1], item[0]))
        return len(mapping)

    async def zremrangebyrank(self, key, start, end):
        bucket = self.zsets.get(key, [])
        n = len(bucket)
        s = start if start >= 0 else n + start
        e = end if end >= 0 else n + end
        s = max(0, s)
        if s > e or s >= n:
            return 0
        del bucket[s:min(e, n - 1) + 1]
        return 1

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.kv:
            return False
        self.kv[key] = value
        if ex:
            self.ttl[key] = ex
        return True

    async def delete(self, *keys):
        for key in keys:
            self.zsets.pop(key, None)
            self.kv.pop(key, None)
            self.hashes.pop(key, None)
            self.lists.pop(key, None)
            self.sets.pop(key, None)
        return len(keys)

    async def incr(self, key):
        self.kv[key] = int(self.kv.get(key, 0)) + 1
        return self.kv[key]

    async def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    async def hget(self, key, field):
        return self.hashes.get(key, {}).get(field)

    async def hset(self, key, mapping=None):
        self.hashes.setdefault(key, {}).update(mapping or {})

    async def hincrby(self, key, field, amount=1):
        h = self.hashes.setdefault(key, {})
        h[field] = int(h.get(field, 0)) + amount
        return h[field]

    async def lpush(self, key, value):
        self.lists.setdefault(key, []).insert(0, value)

    async def lrange(self, key, start, end):
        values = self.lists.get(key, [])
        return values if start == 0 and end == -1 else values[start:end + 1]

    async def ltrim(self, key, start, end):
        self.lists[key] = self.lists.get(key, [])[start:end + 1]

    async def sismember(self, key, member):
        return member in self.sets.get(key, set())

    async def sadd(self, key, member):
        self.sets.setdefault(key, set()).add(member)

    async def scard(self, key):
        return len(self.sets.get(key, set()))

    async def expire(self, key, seconds):
        self.ttl[key] = seconds

    def pipeline(self, transaction=False):
        return FakePipeline(self)


class FakePipeline:
    def __init__(self, owner):
        self.owner = owner
        self.ops = []

    def zrange(self, key, start, end, withscores=False):
        self.ops.append(("zrange", key, withscores))
        return self

    def zadd(self, key, mapping):
        self.ops.append(("zadd", key, mapping))
        return self

    def zremrangebyrank(self, key, start, end):
        self.ops.append(("zrem", key, start, end))
        return self

    async def execute(self):
        out = []
        for op in self.ops:
            if op[0] == "zrange":
                out.append(await self.owner.zrange(op[1], 0, -1, withscores=op[2]))
            elif op[0] == "zadd":
                out.append(await self.owner.zadd(op[1], op[2]))
            else:
                out.append(await self.owner.zremrangebyrank(op[1], op[2], op[3]))
        return out


def _latency_summary(samples_us):
    ordered = sorted(samples_us)
    if not ordered:
        return {"p50_us": 0.0, "p95_us": 0.0, "mean_us": 0.0}
    def pick(frac):
        return ordered[min(len(ordered) - 1, int(len(ordered) * frac))]
    return {
        "p50_us": round(statistics.median(ordered), 2),
        "p95_us": round(pick(0.95), 2),
        "mean_us": round(statistics.fmean(ordered), 2),
    }


def _measure(fn, iterations):
    samples = []
    cpu_before = time.process_time()
    wall_before = time.perf_counter()
    alerts = []
    for index in range(iterations):
        start = time.perf_counter_ns()
        result = fn(index)
        if result is not None:
            alerts.append(result)
        samples.append((time.perf_counter_ns() - start) / 1000.0)
    wall = time.perf_counter() - wall_before
    cpu = time.process_time() - cpu_before
    return {
        "iterations": iterations,
        "wall_s": round(wall, 4),
        "cpu_s": round(cpu, 4),
        "cpu_per_event_ms": round((cpu / iterations) * 1000.0, 4),
        "latency": _latency_summary(samples),
        "alerts": len(alerts),
    }, alerts


async def measure_async_factory(make, iterations):
    samples = []
    cpu_before = time.process_time()
    wall_before = time.perf_counter()
    alerts = []
    for index in range(iterations):
        start = time.perf_counter_ns()
        result = await make(index)
        alerts.append(result)
        samples.append((time.perf_counter_ns() - start) / 1000.0)
    wall = time.perf_counter() - wall_before
    cpu = time.process_time() - cpu_before
    alert_count = sum(len(item or []) for item in alerts)
    return {
        "iterations": iterations,
        "wall_s": round(wall, 4),
        "cpu_s": round(cpu, 4),
        "cpu_per_event_ms": round((cpu / iterations) * 1000.0, 4),
        "latency": _latency_summary(samples),
        "alerts": alert_count,
    }


async def run(args):
    from app.rules.rule_definitions import (
        rule_encoded_command,
        rule_lolbin_usage,
        rule_script_interpreter_abuse,
        rule_suspicious_execution_path,
    )
    from app.services.anomaly_engine import AnomalyEngine
    from app.services.ueba import UEBAEngine

    tracemalloc.start()
    base_ts = 1_700_000_000.0

    # --- Anomaly ---
    if args.warmup > 0:
        warm_rc = FakeRedis()
        warm_engine = AnomalyEngine(min_samples=20, threshold=3.0)
        warm_engine._redis_client = warm_rc
        for index in range(args.warmup):
            value = 50.0 + ((index % 5) - 2) * 0.5
            try:
                await warm_engine.analyze(
                    "warmup-host", {"cpu_usage": value, "ram_usage": 40.0},
                    timestamp=base_ts + index * 10.0,
                    context={"host": "warmup-host", "source": "warmup"},
                )
            except TypeError:
                await warm_engine.analyze(
                    "warmup-host", {"cpu_usage": value, "ram_usage": 40.0},
                )
    anomaly_rc = FakeRedis()
    anomaly_engine = AnomalyEngine(min_samples=20, threshold=3.0)
    anomaly_engine._redis_client = anomaly_rc
    async def anomaly_call(index):
        value = 50.0 + ((index % 5) - 2) * 0.5
        if index % 97 == 96:
            value = 99.0
        try:
            return await anomaly_engine.analyze(
                "bench-host", {"cpu_usage": value, "ram_usage": 40.0},
                timestamp=base_ts + index * 10.0,
                context={"host": "bench-host", "source": "bench"},
            )
        except TypeError:
            return await anomaly_engine.analyze(
                "bench-host", {"cpu_usage": value, "ram_usage": 40.0},
            )
    anomaly = await measure_async_factory(anomaly_call, args.anomaly_events)

    # --- UEBA ---
    ueba_base = datetime(2026, 12, 27, 9, 0, tzinfo=timezone.utc)

    def make_ueba_event(index, base):
        return SimpleNamespace(
            timestamp=base + timedelta(seconds=index * 2), event_type="NETWORK_FLOW", hostname="bench-host",
            agent_id="bench-agent", src_ip="10.0.0.5", dst_ip="203.0.113.10",
            src_port=50000 + index % 100, dst_port=443, dns_qname=None,
            flow_proto="tcp", flow_state="established", flow_bytes=1200,
            flow_packets=8, quality="ok", flow_truncated=False,
            sampling=None, drop_reason=None, process_name=None, event_id=f"e{index}",
        )

    if args.warmup > 0:
        warm_ueba_rc = FakeRedis()
        warm_ueba = UEBAEngine(client=warm_ueba_rc, min_samples=10, threshold=3.5, cooldown_s=600)
        for index in range(args.warmup):
            await warm_ueba.analyze_event(make_ueba_event(index, ueba_base))
    ueba_rc = FakeRedis()
    ueba = UEBAEngine(client=ueba_rc, min_samples=10, threshold=3.5, cooldown_s=600)
    async def ueba_call(index):
        ts = ueba_base + timedelta(seconds=index * 2)
        event = make_ueba_event(index, ueba_base)
        event.timestamp = ts
        return await ueba.analyze_event(event)
    ueba_stats = await measure_async_factory(ueba_call, args.ueba_events)

    # --- Static rules ---
    event = SimpleNamespace(
        event_type="PROCESS_CREATED", process_name="node.exe",
        process_path="C:\\Program Files\\nodejs\\node.exe",
        parent_process_name="Code.exe", user="dev",
        command_line="node.exe scripts\\build.js",
        signature="authenticode-trusted", publisher="OpenJS Foundation",
    )
    rules = (
        rule_encoded_command, rule_lolbin_usage,
        rule_script_interpreter_abuse, rule_suspicious_execution_path,
    )
    for _index in range(args.warmup):
        for rule in rules:
            rule(event)
    def static_call(index):
        hits = 0
        for rule in rules:
            if rule(event).triggered:
                hits += 1
        return hits
    static_rule, _ = _measure(static_call, args.rule_events)
    static_rule["alerts"] = static_rule["alerts"]

    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "label": args.label,
        "fixture_note": "in-memory deterministic synthetic workload; not production capacity/FP measurement",
        "warmup_events": args.warmup,
        "anomaly": anomaly,
        "ueba": ueba_stats,
        "static_rules": static_rule,
        "memory": {"tracemalloc_peak_mib": round(peak / (1024 * 1024), 3)},
        "events_total": args.anomaly_events * 2 + args.ueba_events + args.rule_events,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="current")
    parser.add_argument("--anomaly-events", type=int, default=400)
    parser.add_argument("--ueba-events", type=int, default=400)
    parser.add_argument("--rule-events", type=int, default=2000)
    parser.add_argument("--warmup", type=int, default=0)
    parser.add_argument("--out")
    args = parser.parse_args()
    result = asyncio.run(run(args))
    text = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
