"""Test del motore di correlazione multi-evento (threshold + sequence).

Usa un Redis finto in memoria: la correlazione è logica di stato, non di
storage, e testarla senza infrastruttura esterna la rende eseguibile ovunque
(compresa la CI senza servizi). I casi "negativi" sono importanti quanto quelli
positivi: un motore che scatta su tutto è inutile quanto uno che non scatta mai.
"""
import os

import pytest

from app.ingest import default_registry as registry
from app.services import correlation as corr
from app.services.correlation import CorrelationEngine, get_correlation_engine

LOGS = os.path.join(os.path.dirname(__file__), "corpus", "logs")


class FakeRedis:
    """Redis minimale: incr/expire/set(nx)/get, con TTL ignorato (finestra)."""

    def __init__(self):
        self.data = {}
        self.ttl = {}
        self.lists = {}

    async def incr(self, key):
        self.data[key] = int(self.data.get(key, 0)) + 1
        return self.data[key]

    async def sadd(self, key, value):
        bucket = self.data.setdefault(key, set())
        before = len(bucket)
        bucket.add(value)
        return 1 if len(bucket) > before else 0

    async def scard(self, key):
        return len(self.data.get(key, set()))

    async def expire(self, key, seconds):
        self.ttl[key] = seconds
        return True

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.data:
            return None
        self.data[key] = value
        if ex:
            self.ttl[key] = ex
        return True

    async def get(self, key):
        return self.data.get(key)

    async def rpush(self, key, value):
        self.lists.setdefault(key, []).append(value)
        return len(self.lists[key])

    async def ltrim(self, key, start, end):
        items = self.lists.get(key, [])
        if start < 0:
            start = max(0, len(items) + start)
        stop = len(items) if end == -1 else end + 1
        self.lists[key] = items[start:stop]
        return True

    async def lrange(self, key, start, end):
        items = self.lists.get(key, [])
        stop = len(items) if end == -1 else end + 1
        return list(items[start:stop])


class BrokenRedis:
    async def incr(self, *a, **k):
        raise ConnectionError("redis down")

    async def expire(self, *a, **k):
        raise ConnectionError("redis down")

    async def set(self, *a, **k):
        raise ConnectionError("redis down")

    async def get(self, *a, **k):
        raise ConnectionError("redis down")


@pytest.fixture
def fake_redis(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setattr(corr, "rc", fake)
    return fake


def _lines(filename: str):
    with open(os.path.join(LOGS, filename), encoding="utf-8") as fh:
        return fh.read().splitlines()


def _event(line: str, source: str):
    result = registry.parse(source, line, {"source": "corr-test"})
    assert result.events, result.errors
    return result.events[0]


def _auth_failures(count: int, ip: str = "203.0.113.9"):
    """Genera N fallimenti di autenticazione distinti dallo stesso IP."""
    events = []
    for i in range(count):
        line = (f"<134>1 2026-09-15T12:00:{i:02d}.000000+00:00 web-01 sshd 22{i} ID47 - "
                f"Failed password for invalid user admin from {ip} port {51000 + i} ssh2")
        events.append(_event(line, "syslog"))
    return events


def _auth_success(ip: str = "203.0.113.9"):
    line = (f"<38>1 2026-09-15T12:05:00.000000+00:00 web-01 sshd 2299 ID48 - "
            f"Accepted password for admin from {ip} port 51234 ssh2")
    return _event(line, "syslog")


# ── caricamento e copertura ──────────────────────────────────────────────────
def test_bundled_rules_are_all_executable():
    coverage = get_correlation_engine().coverage()
    assert coverage["rules_total"] >= 5
    assert coverage["rules_executable"] == coverage["rules_total"]
    assert coverage["excluded"] == []
    assert coverage["by_type"]["threshold"] >= 1
    assert coverage["by_type"]["sequence"] >= 1


def test_unsupported_rule_is_excluded_and_explained(tmp_path):
    """Una regola che non sappiamo eseguire deve essere esclusa, non eseguita a metà."""
    (tmp_path / "bad.yml").write_text(
        "title: Unsupported\nid: corr-bad\ntype: frequency\nmatch:\n  event_type: x\n",
        encoding="utf-8")
    (tmp_path / "partial.yml").write_text(
        "title: Partial\nid: corr-partial\ntype: threshold\nmatch:\n  field|unknownmod: value\n",
        encoding="utf-8")
    engine = CorrelationEngine(str(tmp_path))
    assert engine.executable_rules() == []
    reasons = {r["id"]: r["reason"] for r in engine.coverage()["excluded"]}
    assert reasons["corr-bad"]
    assert reasons["corr-partial"]


# ── threshold ────────────────────────────────────────────────────────────────
async def test_threshold_fires_at_n_and_only_once(fake_redis):
    engine = CorrelationEngine()
    events = _auth_failures(5)
    matches = await engine.evaluate(events)
    assert [m.rule_id for m in matches] == ["corr-ssh-bruteforce"]
    match = matches[0]
    assert match.severity == "HIGH"
    assert match.group_label == "203.0.113.9"
    assert match.observed == 5
    # Sesto evento oltre soglia: nessun nuovo alert (fire-once per finestra).
    assert await engine.evaluate([_auth_failures(6)[-1]]) == []


async def test_threshold_below_n_does_not_fire(fake_redis):
    engine = CorrelationEngine()
    assert await engine.evaluate(_auth_failures(4)) == []


async def test_multi_sensor_counts_distinct_sensors_not_events(fake_redis):
    engine = CorrelationEngine()
    first = _auth_failures(1, "198.51.100.8")[0]
    first.source_type = "kraken"
    first.signature = "ssh"
    second = _auth_failures(1, "198.51.100.8")[0]
    second.source_type = "kraken"
    second.signature = "http"
    third = _auth_failures(1, "198.51.100.8")[0]
    third.source_type = "kraken"
    third.signature = "http"

    matches = await engine.evaluate([first, second, third])
    ids = [m.rule_id for m in matches]
    assert "corr-kraken-multi-sensor-same-ip" in ids
    match = next(m for m in matches if m.rule_id == "corr-kraken-multi-sensor-same-ip")
    assert match.observed == 2


async def test_threshold_groups_are_independent(fake_redis):
    engine = CorrelationEngine()
    events = _auth_failures(4, "198.51.100.7") + _auth_failures(4, "203.0.113.9")
    assert await engine.evaluate(events) == []


async def test_threshold_ignores_other_source_types(fake_redis):
    """La regola è dichiarata per `syslog`: un evento Zeek non deve attivarla,
    anche se porta lo stesso `event_type` che la regola cerca."""
    engine = CorrelationEngine()
    with open(os.path.join(LOGS, "zeek_conn.log"), encoding="utf-8") as fh:
        result = registry.parse("zeek", fh.read(), {"source": "corr-test"})
    assert result.events
    zeek_events = []
    for event in result.events[:6]:
        event.extra["event_type"] = "auth_failure"
        event.src_ip = "203.0.113.9"
        zeek_events.append(event)
    assert await engine.evaluate(zeek_events) == []


async def test_rule_matches_only_its_own_source_type(fake_redis):
    """Controprova: gli stessi eventi dichiarati `syslog` fanno scattare la regola."""
    engine = CorrelationEngine()
    events = _auth_failures(5)
    assert [e.source_type for e in events] == ["syslog"] * 5
    assert [m.rule_id for m in await engine.evaluate(events)] == ["corr-ssh-bruteforce"]


async def test_rule_without_group_field_is_skipped(fake_redis):
    """Se il campo di raggruppamento manca, la regola non è applicabile."""
    engine = CorrelationEngine()
    event = _auth_failures(1)[0]
    assert event.src_ip  # sanity: il campo esiste su un evento normale
    event.src_ip = None
    assert await engine.evaluate([event]) == []


# ── sequence ─────────────────────────────────────────────────────────────────
async def test_sequence_fires_on_failures_then_success(fake_redis):
    engine = CorrelationEngine()
    matches = await engine.evaluate(_auth_failures(5) + [_auth_success()])
    ids = [m.rule_id for m in matches]
    assert "corr-bruteforce-success" in ids
    seq = next(m for m in matches if m.rule_id == "corr-bruteforce-success")
    assert seq.severity == "CRITICAL"
    assert seq.observed == 2


async def test_sequence_success_without_failures_does_not_fire(fake_redis):
    engine = CorrelationEngine()
    assert await engine.evaluate([_auth_success()]) == []


async def test_sequence_needs_full_arming_count(fake_redis):
    engine = CorrelationEngine()
    # 4 fallimenti (< count 5) + successo: lo step precedente non è armato.
    assert await engine.evaluate(_auth_failures(4) + [_auth_success()]) == []


async def test_sequence_is_fire_once_per_window(fake_redis):
    engine = CorrelationEngine()
    first = await engine.evaluate(_auth_failures(5) + [_auth_success()])
    assert first
    second = await engine.evaluate([_auth_success()])
    assert second == []


# ── degradazione ─────────────────────────────────────────────────────────────
async def test_redis_failure_does_not_raise_and_does_not_false_positive(monkeypatch):
    """Redis giù: la correlazione salta, l'ingestione no."""
    monkeypatch.setattr(corr, "rc", BrokenRedis())
    engine = CorrelationEngine()
    assert await engine.evaluate(_auth_failures(10)) == []


async def test_evaluate_never_raises_on_broken_rule(fake_redis):
    engine = CorrelationEngine()
    rule = engine.rules()[0]
    # Un matcher che esplode non deve far cadere la valutazione degli altri.
    engine._rules = [rule]
    rule._matchers = [lambda _e: (_ for _ in ()).throw(RuntimeError("boom"))]
    assert await engine.evaluate(_auth_failures(6)) == []


def test_match_dict_is_ui_ready(fake_redis):
    async def run():
        engine = CorrelationEngine()
        matches = await engine.evaluate(_auth_failures(5))
        return matches[0].to_dict()

    import asyncio
    payload = asyncio.run(run())
    assert payload["rule_id"] == "corr-ssh-bruteforce"
    assert payload["engine"] == "correlation"
    assert payload["group"] == "203.0.113.9"
    assert payload["mitre_techniques"]


# ── robustezza caricamento YAML ──────────────────────────────────────────────
def _write_rule(directory, name, text):
    (directory / name).write_text(text, encoding="utf-8")


def test_malformed_rule_does_not_break_sibling_rules(tmp_path):
    """Una soglia non numerica isola la regola corrotta, non il motore."""
    _write_rule(tmp_path, "01_bad.yml",
                "title: Bad threshold\nid: corr-bad-threshold\ntype: threshold\n"
                "threshold: many\nwindow_seconds: 60\ngroup_by: src_ip\n"
                "match:\n  src_ip: 203.0.113.9\n")
    _write_rule(tmp_path, "02_valid.yml",
                "title: Good threshold\nid: corr-good-threshold\ntype: threshold\n"
                "threshold: 2\nwindow_seconds: 60\ngroup_by: src_ip\n"
                "severity: high\nmatch:\n  src_ip: 203.0.113.9\n")
    engine = CorrelationEngine(str(tmp_path))
    ids = {r.id for r in engine.rules()}
    assert ids == {"corr-bad-threshold", "corr-good-threshold"}
    bad = engine.get_rule("corr-bad-threshold")
    good = engine.get_rule("corr-good-threshold")
    assert not bad.executable
    assert any("threshold" in reason for reason in bad.unsupported)
    assert good.executable
    coverage = engine.coverage()
    excluded = {item["id"]: item["reason"] for item in coverage["excluded"]}
    assert "corr-bad-threshold" in excluded
    assert "corr-good-threshold" not in excluded


def test_shapeless_yaml_values_are_normalized_or_rejected(tmp_path):
    """Stringhe scalari valgono come lista; dict e step non-mapping si escludono."""
    _write_rule(tmp_path, "scalar.yml",
                "title: Scalar lists\nid: corr-scalar\ntype: threshold\n"
                "threshold: 3\nwindow_seconds: 30\ngroup_by: src_ip\n"
                "mitre: T1110\ntags: attack.credential_access\n"
                "source_types: syslog\nmatch:\n  src_ip: 203.0.113.9\n")
    _write_rule(tmp_path, "badtypes.yml",
                "title: Bad lists\nid: corr-bad-lists\ntype: threshold\n"
                "group_by: {a: 1}\nmitre: [T1110, {x: 1}]\n"
                "match:\n  src_ip: 203.0.113.9\n")
    _write_rule(tmp_path, "badseq.yml",
                "title: Bad sequence\nid: corr-bad-seq\ntype: sequence\n"
                "window_seconds: 60\ngroup_by: src_ip\n"
                "steps:\n  - match:\n      src_ip: 203.0.113.9\n  - not-a-mapping\n")
    engine = CorrelationEngine(str(tmp_path))
    scalar = engine.get_rule("corr-scalar")
    assert scalar.executable
    assert scalar.group_by == ["src_ip"]
    assert scalar.mitre == ["T1110"]
    assert scalar.tags == ["attack.credential_access"]
    assert scalar.source_types == ["syslog"]
    assert not engine.get_rule("corr-bad-lists").executable
    assert not engine.get_rule("corr-bad-seq").executable


def test_threshold_non_numeric_in_bundled_style_file_never_raises(tmp_path):
    """Anche un documento non-lista o con tipo errato non interrompe il load."""
    _write_rule(tmp_path, "weird.yml",
                "- title: Null match\n  id: corr-null\n  type: threshold\n  match:\n"
                "- title: Good after bad\n  id: corr-after\n  type: threshold\n"
                "  threshold: 1\n  window_seconds: 10\n  group_by: src_ip\n"
                "  match:\n    src_ip: 203.0.113.9\n")
    engine = CorrelationEngine(str(tmp_path))
    assert engine.get_rule("corr-after").executable


# ── riferimenti agli eventi originali ────────────────────────────────────────
async def test_threshold_match_preserves_source_event_ids(fake_redis):
    engine = CorrelationEngine()
    events = _auth_failures(5)
    events = [e.__class__(**{**e.__dict__, "event_id": f"evt-corr-{i}"}) for i, e in enumerate(events)]
    matches = await engine.evaluate(events)
    assert [m.rule_id for m in matches] == ["corr-ssh-bruteforce"]
    assert matches[0].source_event_ids == [f"evt-corr-{i}" for i in range(5)]
    assert matches[0].to_dict()["source_event_ids"] == matches[0].source_event_ids


async def test_sequence_match_preserves_step_events_and_trigger(fake_redis):
    engine = CorrelationEngine()
    failures = _auth_failures(5)
    failures = [e.__class__(**{**e.__dict__, "event_id": f"fail-{i}"}) for i, e in enumerate(failures)]
    success = _auth_success()
    success = success.__class__(**{**success.__dict__, "event_id": "success-0"})
    matches = await engine.evaluate(failures + [success])
    seq = next(m for m in matches if m.rule_id == "corr-bruteforce-success")
    assert seq.source_event_ids[:5] == [f"fail-{i}" for i in range(5)]
    assert seq.source_event_ids[-1] == "success-0"
