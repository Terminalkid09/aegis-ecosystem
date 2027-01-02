"""SentinelX rule proposals: breadth, negative controls, dedupe and approval."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import uuid

import pytest
from sqlalchemy import select

from app.database.models import Agent, Alert, CustomRule
from app.rules.heuristic_engine import custom_rule_matches
from app.services.sentinelx_rule_proposals import generate_rule_proposals


def _alert(
    alert_id, agent_id, when, *, process="updater.exe", parent="powershell.exe",
    command="powershell.exe -enc SQBFAFgAAGgA", path=r"C:\Users\alice\AppData\Local\Temp\updater.exe",
    severity="HIGH", event_type="PROCESS_CREATED", evidence=None,
):
    ev = {
        "command_line": command,
        "parent_process_name": parent,
        "process_path": path,
    }
    if evidence:
        ev.update(evidence)
    return SimpleNamespace(
        id=alert_id, agent_id=agent_id, timestamp=when,
        event_type=event_type, process_name=process, process_path=path,
        parent_process_name=parent, severity=severity,
        description="behavioral detection", evidence=ev, is_resolved=False,
        mitre_tactic_id="TA0003", mitre_tactic="Persistence",
        mitre_technique_id="T1059.001", mitre_technique="PowerShell",
    )


def _cluster(start=None):
    base = start or datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
    return [
        _alert(1, "agent-a", base),
        _alert(
            2, "agent-b", base + timedelta(days=1),
            command="powershell.exe -enc QQBFAFgAAGgA",
        ),
        _alert(
            3, "agent-b", base + timedelta(days=2),
            command="powershell.exe -enc RQBFAFgAAGgA",
        ),
    ]


def test_generator_accepts_broad_cluster_and_generalizes_indicators():
    result = generate_rule_proposals(_cluster())
    assert len(result["items"]) == 1
    proposal = result["items"][0]
    validation = proposal["validation"]
    assert validation["broad_applicability"] is True
    assert validation["gate"] == "pass"
    assert validation["positive_events"] == 3
    assert validation["positive_matched"] == 3
    assert validation["distinct_agents"] == 2
    assert validation["distinct_days"] == 3
    assert validation["negative_controls"] >= 7
    assert validation["negative_matches"] == 0
    assert validation["conditions_count"] >= 2
    fields = [c["target_field"] for c in proposal["conditions"]["conditions"]]
    assert "process_name" in fields
    assert "parent_process_name" in fields
    assert "command_line" in fields
    command = next(
        c for c in proposal["conditions"]["conditions"] if c["target_field"] == "command_line"
    )
    assert "-enc" in command["pattern"]
    for cond in proposal["conditions"]["conditions"]:
        assert "SQBFAFgA" not in cond["pattern"]
        assert "alice" not in cond["pattern"]
        assert "agent-a" not in cond["pattern"]


def test_generator_rejects_single_case_and_single_host_day():
    one = _cluster()[:1]
    result = generate_rule_proposals(one)
    assert result["items"] == []
    assert result["rejections"][0]["reason"] == "insufficient_support"
    assert result["rejections"][0]["support"] == 1

    base = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
    same_host_day = [
        _alert(10 + i, "agent-a", base + timedelta(minutes=i))
        for i in range(3)
    ]
    result = generate_rule_proposals(same_host_day)
    assert result["items"] == []
    assert result["rejections"][0]["reason"] == "insufficient_breadth_single_host_or_day"
    assert result["rejections"][0]["distinct_agents"] == 1
    assert result["rejections"][0]["distinct_days"] == 1


def test_proposed_rule_matches_new_variant_not_benign_or_protected():
    proposal = generate_rule_proposals(_cluster())["items"][0]
    rule = SimpleNamespace(
        target_field=proposal["target_field"], pattern=proposal["pattern"],
        conditions=proposal["conditions"], whitelist=None,
    )
    variant = {
        "process_name": "updater.exe", "parent_process_name": "powershell.exe",
        "command_line": "powershell.exe -enc ZQB2AGkAbA==",
        "process_path": r"C:\\Users\\bob\\AppData\\Local\\Temp\\updater.exe",
    }
    assert custom_rule_matches(rule, variant) is True
    benign_same_process = dict(variant, command_line="updater.exe --check")
    assert custom_rule_matches(rule, benign_same_process) is False
    other_parent = dict(variant, parent_process_name="explorer.exe")
    assert custom_rule_matches(rule, other_parent) is False
    protected = {
        "process_name": "svchost.exe", "parent_process_name": "services.exe",
        "command_line": "svchost.exe -k netsvcs -p",
        "process_path": r"C:\\Windows\\System32\\svchost.exe",
    }
    assert custom_rule_matches(rule, protected) is False


def test_generator_rejects_volatile_literal_and_benign_controls():
    base = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
    # Same exact IP/URL in command cannot become a broad rule; the generalizer
    # keeps only stable tokens, so no IP appears in the pattern.
    cluster = [
        _alert(
            20 + i, "agent-a" if i % 2 == 0 else "agent-b",
            base + timedelta(days=i),
            command="powershell.exe -enc SQBFAFgA http://198.51.100.7/p.bin",
            evidence={"remote_ip": "198.51.100.7"},
        )
        for i in range(3)
    ]
    result = generate_rule_proposals(cluster)
    assert len(result["items"]) == 1
    patterns = " ".join(
        c["pattern"] for c in result["items"][0]["conditions"]["conditions"]
    )
    assert "198.51.100.7" not in patterns

    benign_like = [
        _alert(
            30 + i, "agent-a" if i % 2 == 0 else "agent-b",
            base + timedelta(days=i),
            process="notepad.exe", parent="explorer.exe",
            path=r"C:\Windows\System32\notepad.exe",
            command="notepad.exe",
        )
        for i in range(3)
    ]
    result = generate_rule_proposals(benign_like)
    assert result["items"] == []
    assert result["rejections"][0]["reason"] == "matches_benign_controls"
    assert result["rejections"][0]["negative_matches"] >= 1


def test_generator_skips_protected_system_process_and_dedupes_existing_rule():
    base = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
    protected_cluster = [
        _alert(
            40 + i, "agent-a" if i % 2 == 0 else "agent-b",
            base + timedelta(days=i), process="svchost.exe", parent="services.exe",
            path=r"C:\Windows\System32\svchost.exe", command="svchost.exe -k netsvcs",
        )
        for i in range(3)
    ]
    result = generate_rule_proposals(protected_cluster)
    assert result["items"] == []
    assert result["stats"]["clusters"] == 0

    first = generate_rule_proposals(_cluster())
    proposal = first["items"][0]
    existing = SimpleNamespace(
        id=99, target_field=proposal["target_field"], pattern=proposal["pattern"],
        conditions=proposal["conditions"],
    )
    second = generate_rule_proposals(_cluster(), existing_rules=[existing])
    assert second["items"] == []
    assert second["rejections"][0]["reason"] == "duplicate_existing_rule"
    assert second["rejections"][0]["duplicate_of_rule_id"] == 99


@pytest.mark.asyncio
async def test_scan_and_approve_api_creates_inactive_rule_with_audit(
    client, admin_auth_headers, db_session, test_agent
):
    other_agent = Agent(
        agent_id=uuid.uuid4(), hostname="second-host", os_type="windows",
        agent_type="unified",
    )
    db_session.add(other_agent)
    await db_session.commit()
    await db_session.refresh(other_agent)
    base = datetime.now(timezone.utc) - timedelta(days=3)
    for idx, (agent, when) in enumerate([
        (test_agent, base),
        (other_agent, base + timedelta(days=1)),
        (test_agent, base + timedelta(days=2)),
    ]):
        ev = {
            "command_line": f"powershell.exe -enc SQBFAFgA{idx}",
            "parent_process_name": "powershell.exe",
            "process_path": r"C:\Users\alice\AppData\Local\Temp\updater.exe",
        }
        alert = Alert(
            agent_id=agent.agent_id, severity="HIGH", pid=5000 + idx,
            process_name="updater.exe", process_path=ev["process_path"],
            parent_process_name="powershell.exe", event_type="PROCESS_CREATED",
            description="repeated updater behavior", timestamp=when, evidence=ev,
        )
        db_session.add(alert)
    await db_session.commit()

    r = await client.get("/api/v1/sentinelx/rule-proposals", headers=admin_auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["items"] == []

    r = await client.post("/api/v1/sentinelx/rule-proposals/scan", headers=admin_auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body["items"]) == 1
    proposal = body["items"][0]
    assert proposal["validation"]["broad_applicability"] is True
    assert proposal["validation"]["distinct_agents"] == 2
    assert proposal["status"] == "proposed"

    r = await client.post(
        f"/api/v1/sentinelx/rule-proposals/{proposal['id']}/approve",
        json={"reason": "validated on multiple hosts"},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    approved = r.json()
    assert approved["created"] is True
    assert approved["rule"]["is_active"] is False
    assert approved["rule"]["conditions"] == proposal["conditions"]
    rule = (await db_session.execute(
        select(CustomRule).where(CustomRule.id == approved["rule"]["id"])
    )).scalars().first()
    assert rule is not None and rule.is_active is False
    assert rule.auto_remediation is None

    # Idempotent approval does not create a duplicate rule.
    r = await client.post(
        f"/api/v1/sentinelx/rule-proposals/{proposal['id']}/approve",
        json={"reason": "repeat"},
        headers=admin_auth_headers,
    )
    assert r.status_code == 200, r.text
    assert r.json()["created"] is False
    rules = (await db_session.execute(
        select(CustomRule).where(CustomRule.name.like("SentinelX:%"))
    )).scalars().all()
    assert len(rules) == 1

    history = await client.get(
        "/api/v1/sentinelx/rule-proposals?status=approved",
        headers=admin_auth_headers,
    )
    assert history.status_code == 200, history.text
    assert len(history.json()["items"]) == 1


@pytest.mark.asyncio
async def test_scan_and_approve_require_manage_permission(
    client, user_auth_headers, db_session
):
    r = await client.post("/api/v1/sentinelx/rule-proposals/scan", headers=user_auth_headers)
    assert r.status_code == 403
    r = await client.post(
        "/api/v1/sentinelx/rule-proposals/sx-rule-missing/approve",
        json={}, headers=user_auth_headers,
    )
    assert r.status_code == 403
