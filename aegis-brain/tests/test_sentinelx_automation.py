"""SentinelX automation: durable Redis jobs, assessment honesty and DNS conflicts."""
import os
from unittest.mock import AsyncMock

import pytest
import redis.asyncio as redis

from app.services import sentinelx
from app.services.policy import service as policy_service
from app.services.policy.constants import ERR_DNS_ACTION_CONFLICT


async def _redis_or_skip():
    url = os.getenv("AEGIS_TEST_REDIS_URL", "redis://127.0.0.1:6379/15")
    client = redis.from_url(url, decode_responses=True)
    try:
        await client.ping()
    except Exception as exc:
        await client.aclose()
        pytest.skip(f"Redis not available: {exc}")
    return client


@pytest.fixture
async def test_redis():
    client = await _redis_or_skip()

    async def clean():
        async for key in client.scan_iter(match="sentinelx:jobs:*", count=100):
            await client.delete(key)

    await clean()
    yield client
    await clean()
    await client.aclose()


@pytest.fixture
def configured_providers(monkeypatch):
    monkeypatch.setattr(
        sentinelx, "provider_status",
        AsyncMock(return_value={"virustotal": True, "abuseipdb": False, "shodan": False}),
    )


@pytest.fixture
def wired_queue(test_redis, monkeypatch):
    monkeypatch.setattr(sentinelx, "_redis_client", AsyncMock(return_value=test_redis))
    return test_redis


def test_assessment_distinguishes_unknown_from_no_indicator_and_known():
    malicious = sentinelx.evaluate_ip_report("198.51.100.10", {
        "sources": {"virustotal": {"malicious": 15, "suspicious": 0, "harmless": 3, "undetected": 2}}
    })
    assert malicious["assessment"] == "malicious_indicator"
    assert "authoritative" in malicious["rationale"]

    no_info = sentinelx.evaluate_ip_report("198.51.100.10", {
        "sources": {"virustotal": {"error": "rate_limited"}}
    })
    assert no_info["label"] == "unknown" and no_info["assessment"] == "no_information"
    assert "no queried authoritative provider" in no_info["rationale"]

    known = sentinelx.evaluate_ip_report("198.51.100.10", {
        "sources": {
            "virustotal": {"malicious": 0, "suspicious": 0, "harmless": 12, "undetected": 4},
            "abuseipdb": {"abuseConfidenceScore": 0},
        }
    })
    assert known["label"] == "known"
    assert known["assessment"] == "no_indicator_in_queried_sources"
    assert "not a benign guarantee" in known["rationale"]

    domain_unknown = sentinelx.evaluate_domain_report("evil.example", {
        "sources": {"virustotal": {"error": "api_key_not_configured"}}
    })
    assert domain_unknown["assessment"] == "no_information"
    domain_known = sentinelx.evaluate_domain_report("ok.example", {
        "sources": {"virustotal": {"malicious": 0, "suspicious": 0, "harmless": 10, "undetected": 6}}
    })
    assert domain_known["label"] == "known"
    assert domain_known["assessment"] == "no_indicator_in_queried_sources"


@pytest.mark.asyncio
async def test_dns_proposal_conflicts_with_opposite_active_action(db_session, test_agent):
    await policy_service.create_rule(db_session, {
        "action": "sinkhole", "selector": "domain", "value": "conflict.example",
        "ttl_s": 600, "scope": "both", "reason": "existing sinkhole policy",
        "provider": "dns_sinkhole",
    }, "admin", commit=False)
    existing, outcome, note = await sentinelx._propose_rule(
        db_session,
        {"id": "SX-DOMAIN-MALICIOUS", "dns_action": "block", "ttl_s": 600},
        {
            "indicator": "conflict.example", "indicator_type": "domain",
            "label": "malicious", "confidence": 80,
        },
        agent_id=test_agent.agent_id, source_alert_id=None, role=None,
    )
    assert outcome == "conflict"
    assert existing.action == "sinkhole"
    assert note == ERR_DNS_ACTION_CONFLICT % ("conflict.example", "sinkhole")


@pytest.mark.asyncio
async def test_job_enqueue_dedupe_worker_completes_and_lists(
    db_session, configured_providers, wired_queue, monkeypatch,
):
    assert wired_queue is not None
    verdict = {
        "label": "suspicious", "assessment": "suspicious_indicator",
        "coverage": {"complete": False}, "degraded": True, "source": "virustotal",
    }
    runner = AsyncMock(return_value=verdict)
    monkeypatch.setattr(sentinelx, "_run_enrichment_job", runner)
    first = await sentinelx.enqueue_indicator_job(db_session, "ip", "198.51.100.55")
    assert first["queued"] is True and first["state"] == "queued"
    duplicate = await sentinelx.enqueue_indicator_job(db_session, "ip", "198.51.100.55")
    assert duplicate["queued"] is False and duplicate["reason"] == "duplicate"

    summary = await sentinelx.process_pending_enrichment_jobs(limit=5)
    assert summary == {
        "processed": 1, "completed": 1, "retried": 0,
        "dead_letter": 0, "lost_state": 0, "queue_available": True,
    }
    jobs = await sentinelx.list_enrichment_jobs()
    assert jobs["queue_available"] is True and len(jobs["items"]) == 1
    job = jobs["items"][0]
    assert job["state"] == "completed"
    assert job["result_label"] == "suspicious"
    assert job["assessment"] == "suspicious_indicator"
    assert job["coverage_complete"] is False and job["degraded"] is True
    assert job["attempts"] == 1
    assert "api_key" not in str(job).lower()

    recent = await sentinelx.enqueue_indicator_job(db_session, "ip", "198.51.100.55")
    assert recent["queued"] is False and recent["reason"] == "recently_completed"
    assert runner.await_count == 1


@pytest.mark.asyncio
async def test_job_retry_backoff_then_dead_letter(
    db_session, configured_providers, wired_queue, monkeypatch,
):
    monkeypatch.setattr(sentinelx, "JOB_BACKOFF_BASE_S", 0.0)
    failing = AsyncMock(side_effect=sentinelx.SentinelXJobError("providers_unavailable"))
    monkeypatch.setattr(sentinelx, "_run_enrichment_job", failing)
    queued = await sentinelx.enqueue_indicator_job(db_session, "ip", "198.51.100.56")
    assert queued["queued"] is True

    first = await sentinelx.process_pending_enrichment_jobs()
    assert first["retried"] == 1 and first["dead_letter"] == 0
    second = await sentinelx.process_pending_enrichment_jobs()
    assert second["processed"] == 1 and second["retried"] == 1
    third = await sentinelx.process_pending_enrichment_jobs()
    assert third["processed"] == 1 and third["dead_letter"] == 1
    raw = await wired_queue.hgetall(sentinelx._job_key("ip", "198.51.100.56"))
    assert raw["state"] == "dead_letter" and raw["attempts"] == "3"
    assert raw["last_error"] == "providers_unavailable"

    terminal = await sentinelx.enqueue_indicator_job(db_session, "ip", "198.51.100.56")
    assert terminal["queued"] is False and terminal["reason"] == "dead_letter"
    assert failing.await_count == 3


@pytest.mark.asyncio
async def test_job_timeout_is_bounded_and_recorded(
    db_session, configured_providers, wired_queue, monkeypatch,
):
    import asyncio

    async def slow(_kind, _indicator):
        await asyncio.sleep(0.2)
        return {"label": "known"}

    monkeypatch.setattr(sentinelx, "JOB_TIMEOUT_S", 0.01)
    monkeypatch.setattr(sentinelx, "JOB_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(sentinelx, "_run_enrichment_job", slow)
    await sentinelx.enqueue_indicator_job(db_session, "domain", "slow.example")
    summary = await sentinelx.process_pending_enrichment_jobs()
    assert summary["processed"] == 1 and summary["dead_letter"] == 1
    raw = await wired_queue.hgetall(sentinelx._job_key("domain", "slow.example"))
    assert raw["state"] == "dead_letter"
    assert raw["last_error"] == "timeout"


@pytest.mark.asyncio
async def test_job_lost_state_is_counted_and_queue_failure_is_explicit(db_session, wired_queue, monkeypatch):
    monkeypatch.setattr(
        sentinelx, "provider_status",
        AsyncMock(return_value={"virustotal": True}),
    )
    await wired_queue.rpush(
        sentinelx.JOB_QUEUE_KEY, "sentinelx:jobs:job:ip:203.0.113.99",
    )
    summary = await sentinelx.process_pending_enrichment_jobs()
    assert summary["lost_state"] == 1 and summary["processed"] == 0
    assert summary["queue_available"] is True

    monkeypatch.setattr(sentinelx, "_redis_client", AsyncMock(side_effect=RuntimeError("down")))
    enqueue = await sentinelx.enqueue_indicator_job(db_session, "ip", "198.51.100.57")
    assert enqueue["queued"] is False and enqueue["state"] == "unavailable"
    unavailable = await sentinelx.process_pending_enrichment_jobs()
    assert unavailable["queue_available"] is False


@pytest.mark.asyncio
async def test_job_rejects_invalid_indicator_and_disabled_providers(db_session, monkeypatch):
    invalid = await sentinelx.enqueue_indicator_job(db_session, "ip", "not-an-ip")
    assert invalid["queued"] is False and invalid["reason"] == "invalid_indicator"
    monkeypatch.setattr(
        sentinelx, "provider_status",
        AsyncMock(return_value={"virustotal": False, "abuseipdb": False, "shodan": False}),
    )
    disabled = await sentinelx.enqueue_indicator_job(db_session, "ip", "198.51.100.58")
    assert disabled["queued"] is False and disabled["state"] == "disabled"


@pytest.mark.asyncio
async def test_jobs_api_requires_auth_and_returns_state(client, user_auth_headers, monkeypatch):
    async def fake_list(limit=50):
        return {"queue_available": True, "items": [{
            "job_id": "ip:198.51.100.55", "indicator_type": "ip",
            "indicator": "198.51.100.55", "state": "queued",
            "attempts": 0, "max_attempts": 3, "last_error": None,
        }]}

    monkeypatch.setattr(sentinelx, "list_enrichment_jobs", fake_list)
    assert (await client.get("/api/v1/sentinelx/jobs")).status_code == 401
    response = await client.get("/api/v1/sentinelx/jobs", headers=user_auth_headers)
    assert response.status_code == 200, response.text
    assert response.json()["items"][0]["state"] == "queued"


@pytest.mark.asyncio
async def test_auto_enrich_loop_runs_durable_jobs_without_main_registration(monkeypatch):
    from app.services import alert_enrichment

    class _Result:
        def scalars(self):
            return self

        def all(self):
            return []

    class _Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def execute(self, *args, **kwargs):
            return _Result()

    worker = AsyncMock(return_value={"processed": 0, "queue_available": True})
    monkeypatch.setattr(alert_enrichment, "AsyncSessionLocal", lambda: _Session())
    monkeypatch.setattr(sentinelx, "process_pending_enrichment_jobs", worker)
    await alert_enrichment.auto_enrich_new_alerts()
    worker.assert_awaited_once_with(limit=5)
