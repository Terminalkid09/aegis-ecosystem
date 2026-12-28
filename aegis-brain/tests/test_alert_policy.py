"""Policy di rischio e chiusura triage senza suppression generiche."""
import types
import pytest

from app.rules.rule_definitions import rule_suspicious_execution_path, stamp_result
from app.services.alert_policy import (
    should_skip_known_signed_app_path,
    should_skip_trusted_noisy_rule,
)


def _event(**kw):
    base = {
        "agent_id": "00000000-0000-0000-0000-000000000001",
        "timestamp": "2026-09-20T10:00:00+00:00",
        "event_type": "PROCESS_CREATED",
        "process_name": "Code.exe",
        "process_path": r"C:\Users\vic\Downloads\VSCode\Code.exe",
        "signature": "authenticode-trusted",
        "publisher": "Microsoft Corporation",
    }
    base.update(kw)
    from app.api.schemas.common import EventSchema
    return EventSchema(**base)


class FakeRedis:
    def __init__(self):
        self.stored = {}

    async def setex(self, key, ttl, val):
        self.stored[key] = ttl

    async def exists(self, key):
        return key in self.stored

    async def delete(self, key):
        self.stored.pop(key, None)


def test_s004_trusted_keeps_low_confidence_after_stamp():
    ev = _event()
    r = rule_suspicious_execution_path(ev)
    assert r.triggered
    assert r.confidence == "low"
    assert r.severity == "LOW"
    stamp_result(rule_suspicious_execution_path, r)
    assert r.confidence == "low"
    assert should_skip_trusted_noisy_rule("AEGIS-S004", r, ev)


def test_s004_unsigned_still_actionable():
    ev = _event(signature="unsigned:hash-mismatch", publisher=None)
    r = rule_suspicious_execution_path(ev)
    stamp_result(rule_suspicious_execution_path, r)
    assert r.severity == "HIGH"
    assert not should_skip_trusted_noisy_rule("AEGIS-S004", r, ev)


def test_known_signed_app_code_from_downloads():
    ev = _event()
    assert should_skip_known_signed_app_path(ev, "AEGIS-S004")


def test_static_alert_reason_is_readable_and_not_duplicated():
    from app.api.schemas.common import EventSchema
    from app.services.telemetry_service import (
        _compose_static_alert_reason,
        _format_prevalence,
    )

    ev = EventSchema(
        agent_id="00000000-0000-0000-0000-000000000001",
        timestamp="2026-12-18T16:02:40+00:00",
        event_type="PROCESS_CREATED",
        parent_process_name="aegis-agent.exe",
        process_name="powershell.exe",
    )
    res = types.SimpleNamespace(rule_id="AEGIS-S009", confidence="low")
    ctx = {"prevalence": {"process": "powershell.exe", "seen_count": 1, "hash": None}}
    reason = _compose_static_alert_reason(res, {"identity": {"trusted": False}}, ev, ctx)
    assert "Reason:" not in reason
    assert "{" not in reason and "'process'" not in reason
    assert "Rule=AEGIS-S009" in reason
    assert "Confidence=low" in reason
    assert "Prevalence: process=powershell.exe, seen=1" in reason
    assert "Lineage=aegis-agent.exe->powershell.exe" in reason
    assert _format_prevalence(None) == "unknown"


@pytest.mark.asyncio
async def test_resolve_does_not_mute_same_detection(client, admin_auth_headers,
                                                    db_session, test_agent, monkeypatch):
    """Risolvere un alert non crea una suppression di 7 giorni per la stessa
    detection; anche eventuali chiavi legacy non devono nascondere alert."""
    from app.database.models import Alert
    from app.services import telemetry_service as ts

    fake = FakeRedis()
    monkeypatch.setattr(ts, "redis_client", fake)

    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", process_name="Code.exe",
        event_type="PROCESS_CREATED", description="test s004",
        evidence={"rules": [{"id": "AEGIS-S004"}]},
    )
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": True}, headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["is_resolved"] is True
    assert body["triage_muted_seconds"] == 0
    assert body["process_killed"] is False
    assert not any(k.startswith("sup:triage:") for k in fake.stored)

    # Anche una chiave legacy gia' presente in Redis non deve piu' nascondere
    # la stessa detection: il triage non scrive e non legge quel muting.
    fake.stored[f"sup:triage:{test_agent.agent_id}:legacy"] = 604800
    same = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", process_name="Code.exe",
        event_type="PROCESS_CREATED", description="same detection",
        evidence={"rules": [{"id": "AEGIS-S004"}]},
    )
    assert not await ts._skip_new_alert(test_agent.agent_id, same)


@pytest.mark.asyncio
async def test_reopen_clears_ingest_cooldown_without_creating_mute(
    client, admin_auth_headers, db_session, test_agent, monkeypatch
):
    from app.database.models import Alert
    from app.services import telemetry_service as ts

    fake = FakeRedis()
    monkeypatch.setattr(ts, "redis_client", fake)
    cooldown_key = f"sup:alert:{test_agent.agent_id}:static:HIGH:Code.exe"
    fake.stored[cooldown_key] = 3600

    alert = Alert(
        agent_id=test_agent.agent_id, severity="HIGH", process_name="Code.exe",
        event_type="PROCESS_CREATED", description="already resolved",
        evidence={"rules": [{"id": "AEGIS-S004"}]}, is_resolved=True,
    )
    db_session.add(alert)
    await db_session.commit()
    await db_session.refresh(alert)

    r = await client.patch(
        f"/api/v1/telemetry/alerts/{alert.id}/resolve",
        json={"resolved": False}, headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["is_resolved"] is False
    assert body["triage_muted_seconds"] == 0
    assert cooldown_key not in fake.stored
    assert not any(k.startswith("sup:triage:") for k in fake.stored)
