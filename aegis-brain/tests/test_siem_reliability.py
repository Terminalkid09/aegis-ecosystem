"""SIEM reliability: timestamp, troncamento, dedup/replay, failure mode, evidenze."""
from datetime import datetime, timezone
from pathlib import Path
import uuid

from app.core.config import settings
from app.ingest import default_registry as registry
from app.ingest.base import MAX_RAW_CHARS, UnifiedEvent
from app.ingest.parsers.syslog import syslog_row
from app.ingest.registry import ParseResult
from app.rules.sigma import get_engine as get_sigma_engine
from app.services import siem_pipeline, siem_store
from app.services.correlation import CorrelationMatch
from app.services.syslog_server import SyslogListener


class DummyDb:
    async def commit(self):
        pass

    async def rollback(self):
        pass

    async def flush(self):
        pass


def _event(event_id: str = "evt-1", raw: str = "line") -> UnifiedEvent:
    return UnifiedEvent(
        time=datetime(2026, 9, 15, 12, 0, tzinfo=timezone.utc),
        source="test-src", source_type="syslog", event_id=event_id,
        severity="INFO", raw=raw, message="SSH login failed",
    )


# ── parser e timestamp ───────────────────────────────────────────────────────
def test_rfc5424_nil_timestamp_uses_received_at():
    received = "2026-09-15T12:00:00+00:00"
    result = registry.parse(
        "syslog", "<134>1 - web-01 sshd 42 ID47 - hello from host",
        {"source": "s", "received_at": received})
    assert len(result.events) == 1
    event = result.events[0]
    assert event.time == datetime(2026, 9, 15, 12, 0, tzinfo=timezone.utc)
    assert event.extra["timestamp_source"] == "received_at"
    assert event.extra["rfc"] == "5424"
    assert event.hostname == "web-01"
    assert event.process_name == "sshd"
    assert "hello from host" in (event.message or "")


def test_rfc5424_nil_timestamp_row_keeps_fields_and_bounds_raw():
    row = syslog_row("<134>1 - web-01 sshd 42 ID47 - " + "x" * 20000)
    assert row["hostname"] == "web-01"
    assert row["app_name"] == "sshd"
    assert row["message"].startswith("x")
    assert len(row["message"]) == 4000
    assert len(row["raw"]) == MAX_RAW_CHARS


async def test_ingest_payload_none_received_at_is_replaced(monkeypatch):
    captured = {}

    def fake_parse(parser, payload, meta):
        captured.update(meta)
        return ParseResult(parser="syslog", detected_by="explicit", unparsed=1,
                           errors=["bad"])

    async def noop(*args, **kwargs):
        return None

    monkeypatch.setattr(siem_pipeline.default_registry, "parse", fake_parse)
    monkeypatch.setattr(siem_store, "upsert_source", noop)
    monkeypatch.setattr(siem_store, "record_source_result", noop)
    result = await siem_pipeline.ingest_payload(
        DummyDb(), "syslog", "garbage", meta={"received_at": None}, parser="syslog")
    assert captured["received_at"] is not None
    parsed = datetime.fromisoformat(captured["received_at"])
    assert parsed.tzinfo is not None
    assert result["accepted"] == 0
    assert result["truncated"] == 0
    assert result["unparsed"] == 1


async def test_ingest_payload_reports_truncation(monkeypatch):
    events = [_event(f"evt-{i}") for i in range(3)]
    captured = {"events": None}

    def fake_parse(parser, payload, meta):
        return ParseResult(events=events, parser="syslog", detected_by="explicit")

    async def noop(*args, **kwargs):
        return None

    async def fake_process(db, source, source_type, batch):
        captured["events"] = batch
        return {"accepted": len(batch), "duplicates": 0, "stored": len(batch),
                "alerts": 0, "alert_ids": []}

    monkeypatch.setattr(settings, "SIEM_MAX_EVENTS_PER_REQUEST", 2)
    monkeypatch.setattr(siem_pipeline.default_registry, "parse", fake_parse)
    monkeypatch.setattr(siem_store, "upsert_source", noop)
    monkeypatch.setattr(siem_pipeline, "process_events", fake_process)
    result = await siem_pipeline.ingest_payload(DummyDb(), "syslog", "x", parser="syslog")
    assert len(captured["events"]) == 2
    assert result["truncated"] == 1
    assert result["accepted"] == 2


# ── dedup, replay, failure mode ──────────────────────────────────────────────
class FakeRedis:
    def __init__(self):
        self.keys = {}

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.keys:
            return None
        self.keys[key] = value
        return True

    async def delete(self, key):
        self.keys.pop(key, None)


async def test_store_failure_releases_dedup_claims_for_replay(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setattr(siem_store, "rc", fake)

    async def failing_store(db, events):
        raise RuntimeError("db down")

    monkeypatch.setattr(siem_store, "store_events", failing_store)
    result = await siem_pipeline.process_events(
        DummyDb(), "src", "syslog",
        [_event("evt-a"), _event("evt-a"), _event("evt-b")])
    assert result["error"] == "store failed"
    assert result["duplicates"] == 1
    assert fake.keys == {}, "i claim devono essere rilasciati dopo il fallimento"


async def test_successful_store_keeps_dedup_claims_against_replay(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setattr(siem_store, "rc", fake)

    async def ok_store(db, events):
        return len(events)

    async def fake_detect(db, source_name, source_type, events):
        return {"sigma": 0, "correlation": 0, "alerts": 0, "alert_ids": []}

    monkeypatch.setattr(siem_store, "store_events", ok_store)
    monkeypatch.setattr(siem_pipeline, "_detect_and_alert", fake_detect)
    first = await siem_pipeline.process_events(DummyDb(), "src", "syslog", [_event("evt-a")])
    assert first["stored"] == 1
    assert len(fake.keys) == 1
    second = await siem_pipeline.process_events(DummyDb(), "src", "syslog", [_event("evt-a")])
    assert second["stored"] == 0
    assert second["duplicates"] == 1


async def test_in_batch_dedup_works_when_redis_is_down(monkeypatch):
    async def claim_fail_open(event_id):
        return True

    async def ok_store(db, events):
        return len(events)

    async def fake_detect(db, source_name, source_type, events):
        return {"sigma": 0, "correlation": 0, "alerts": 0, "alert_ids": []}

    monkeypatch.setattr(siem_store, "claim_event", claim_fail_open)
    monkeypatch.setattr(siem_store, "store_events", ok_store)
    monkeypatch.setattr(siem_pipeline, "_detect_and_alert", fake_detect)
    result = await siem_pipeline.process_events(
        DummyDb(), "src", "syslog", [_event("same"), _event("same")])
    assert result["stored"] == 1
    assert result["duplicates"] == 1


# ── evidenze/provenienza alert ───────────────────────────────────────────────
def test_siem_alert_evidence_has_provenance():
    windows = (Path(__file__).resolve().parent / "corpus" / "logs" / "windows_security.jsonl").read_text(encoding="utf-8")
    events = registry.parse("windows_event", windows, {"source": "win-dev01"}).events
    event = next(e for e in events if str(e.message_id) == "1102")
    matches = get_sigma_engine().evaluate(event)
    assert matches
    alert = siem_pipeline._alert_from_sigma(event, matches[0], uuid.uuid4())
    ev = alert.evidence
    assert ev["detector"] == "sigma"
    assert ev["rule_id"] == matches[0].rule_id
    assert ev["event_id"] == event.event_id
    assert ev["source"] == event.source
    assert ev["source_type"] == event.source_type
    assert ev["event_time"] == event.time.isoformat()
    assert ev["confidence"] == "rule_match"


def test_correlation_alert_evidence_has_provenance():
    event = _event("evt-corr")
    match = CorrelationMatch(
        rule_id="corr-test", title="Brute Force", severity="HIGH",
        description="", mitre=[], group_key="k", group_label="203.0.113.9",
        observed=5, window_seconds=60, event=event)
    alert = siem_pipeline._alert_from_correlation(match, uuid.uuid4())
    ev = alert.evidence
    assert ev["detector"] == "correlation"
    assert ev["rule_id"] == "corr-test"
    assert ev["event_id"] == "evt-corr"
    assert ev["observed"] == 5
    assert ev["confidence"] == "correlation_match"


# ── listener: drain, drop count, bind error esplicito ────────────────────────
async def test_stop_counts_unconsumed_messages_as_dropped():
    listener = SyslogListener(host="127.0.0.1", port=0, with_tcp=False)
    listener.offer("first")
    listener.offer("second")
    await listener.stop()
    assert listener.stats["dropped"] == 2
    assert listener.queue.qsize() == 0


async def test_udp_bind_failure_is_reported_in_health():
    first = SyslogListener(host="127.0.0.1", port=0, with_tcp=False)
    await first.start()
    try:
        port = first._transports[0].get_extra_info("sockname")[1]
        second = SyslogListener(host="127.0.0.1", port=port, with_tcp=False)
        await second.start()
        health = second.health()
        assert health["running"] is False
        assert health["udp"] is False
        assert health["udp_error"]
        assert "errno" in health["udp_error"]
    finally:
        await first.stop()
