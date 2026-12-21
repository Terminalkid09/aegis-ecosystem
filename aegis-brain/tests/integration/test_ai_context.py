"""Integration coverage for the read-only AI Chat context query."""
from datetime import datetime, timezone

import pytest

from app.database.models import Agent, Alert, Incident, SiemEvent
from app.services import ai_context


@pytest.mark.asyncio
async def test_full_context_includes_aegis_and_ingested_kraken(
    db_session, admin_user, test_agent: Agent
):
    now = datetime.now(timezone.utc)
    alert_aegis = Alert(
        agent_id=test_agent.agent_id, timestamp=now, severity="high",
        process_name="evil.exe", event_type="MALWARE",
        description="Suspicious process launched from a writable directory",
    )
    alert_kraken = Alert(
        agent_id=test_agent.agent_id, timestamp=now, severity="medium",
        process_name="kraken:ssh", event_type="DECEPTION",
        description="Kraken SSH credential attempt from 203.0.113.9",
    )
    inc_aegis = Incident(title="Repeated malware on test-host", severity="high", status="open")
    inc_kraken = Incident(
        title="[KRAKEN] Deception campaign against SSH", severity="high", status="investigating"
    )
    db_session.add_all([alert_aegis, alert_kraken, inc_aegis, inc_kraken])
    await db_session.flush()

    db_session.add_all([
        SiemEvent(
            time=now, source="syslog", source_type="syslog", event_id="ctx-evt-1",
            severity="low", hostname="test-host", message="regular syslog event",
        ),
        SiemEvent(
            time=now, source="kraken", source_type="kraken", event_id="ctx-kraken-1",
            severity="high", hostname="kraken-sensor", src_ip="203.0.113.9",
            process_name="kraken:ssh", signature="ssh_login",
            message="Kraken sensor accepted a login attempt",
            extra={"kraken": {"sensor": "ssh"}},
        ),
    ])
    await db_session.commit()

    ctx = await ai_context.build_context(
        db_session, admin_user,
        f"Explain alert {alert_aegis.id}, incident {inc_kraken.id} and what Kraken saw",
    )

    assert ctx["scope"] == "full"
    assert ctx["truncated"] is False
    assert ctx["counts"]["kraken_events_24h"] >= 1
    assert ctx["counts"]["open_kraken_incidents"] >= 1
    assert ctx["counts"]["open_deception_alerts"] >= 1

    kinds = {c["kind"] for c in ctx["citations"]}
    assert {"alert", "incident", "endpoint", "kraken_event", "event"} <= kinds
    sources = {c["source"] for c in ctx["citations"]}
    assert {"aegis", "kraken_ingested"} <= sources

    text = ctx["text"]
    assert f"alert {alert_aegis.id}" in text
    assert "Kraken SSH credential attempt" in text
    assert "Kraken events already ingested in Brain" in text
    assert "sensor=ssh" in text
    assert "ctx-kraken-1" not in text  # event_id is not copied into context
    assert "device_token_hash" not in text

    # Explicit alert ID is included even when it is older than the 24h window.
    old_alert = Alert(
        agent_id=test_agent.agent_id,
        timestamp=datetime(2020, 1, 1, tzinfo=timezone.utc),
        severity="low", process_name="old.exe", event_type="LEGACY",
        description="Historic alert referenced by id",
    )
    db_session.add(old_alert)
    await db_session.commit()
    ctx2 = await ai_context.build_context(
        db_session, admin_user, f"What happened with alert {old_alert.id}?"
    )
    alert_labels = [c["label"] for c in ctx2["citations"] if c["kind"] == "alert"]
    assert any("Historic alert referenced by id" in label for label in alert_labels)


@pytest.mark.asyncio
async def test_summary_scope_omits_raw_records(db_session, test_user, test_agent: Agent):
    now = datetime.now(timezone.utc)
    db_session.add(Alert(
        agent_id=test_agent.agent_id, timestamp=now, severity="critical",
        process_name="secret.exe", event_type="MALWARE",
        description="Sensitive raw alert description should not be shown to viewer",
    ))
    db_session.add(Incident(title="Sensitive incident title", severity="high", status="open"))
    await db_session.commit()

    ctx = await ai_context.build_context(db_session, test_user, "Show me all alerts")
    assert ctx["scope"] == "summary"
    assert [c["ref"] for c in ctx["citations"]] == ["S1"]
    assert "Sensitive raw alert description" not in ctx["text"]
    assert "Sensitive incident title" not in ctx["text"]
    assert "secret.exe" not in ctx["text"]
    assert "counts only" in ctx["text"]
    assert "open_alerts=" in ctx["text"]
