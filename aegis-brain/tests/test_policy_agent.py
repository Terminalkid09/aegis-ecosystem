"""WS-N N7: aegis_agent provider over the real command queue (Redis) + ack state."""
import uuid
from datetime import timedelta

import pytest
import redis.asyncio as redis

from app.core.redis_utils import get_redis_url
from app.core.security import hash_password
from app.database.models import Agent
from app.models.policy import PolicyRuleDevice, utc_now
from app.services.command_queue import (
    command_queue_name, dead_letter_queue_name, pop_commands, processing_queue_name,
)
from app.services.policy import service
from app.services.policy.aegis_agent import expected_ruleset_hash
from app.services.policy.constants import PolicyError, PolicyStateError
from app.services.policy.providers import RuleView

AGENT_RULE = {
    "action": "block", "selector": "ip", "value": "192.0.2.77",
    "ttl_s": 300, "scope": "ingress", "reason": "block test address on endpoint",
    "provider": "aegis_agent", "target_type": "agent",
}


async def _clean(agent_id: str, rc):
    for key in (
        command_queue_name(agent_id), processing_queue_name(agent_id),
        dead_letter_queue_name(agent_id),
    ):
        await rc.delete(key)


@pytest.fixture
async def real_redis():
    rc = redis.from_url(get_redis_url(), decode_responses=True)
    try:
        await rc.ping()
    except Exception:
        await rc.aclose()
        pytest.skip("real Redis is required for agent policy delivery tests")
    yield rc
    await rc.aclose()


@pytest.mark.asyncio
async def test_unknown_agent_target_is_rejected(db_session):
    with pytest.raises(PolicyError) as exc:
        await service.create_rule(db_session, {
            **AGENT_RULE, "target": str(uuid.uuid4()),
        }, "admin")
    assert str(exc.value).startswith("unknown target: no agent matches agent")


@pytest.mark.asyncio
async def test_agent_delivery_ack_apply_rollback_and_hash_mismatch(
    db_session, test_agent, real_redis,
):
    agent_id = str(test_agent.agent_id)
    await _clean(agent_id, real_redis)
    rule = await service.create_rule(db_session, {
        **AGENT_RULE, "target": agent_id,
    }, "admin")
    await service.approve_rule(db_session, rule.id, "admin")
    applied = await service.apply_rule(db_session, rule.id, "admin")
    assert applied.state == "delivering"
    cmds = await pop_commands(real_redis, agent_id, 10)
    assert len(cmds) == 1
    cmd = cmds[0]
    assert cmd["command"] == "POLICY_APPLY"
    policy = cmd["policy"]
    assert policy["op"] == "apply" and policy["policy_id"] == rule.id
    assert policy["dry_run"] is False and policy["nonce"] == rule.nonce
    assert policy["match"]["src_cidr"] == "192.0.2.77/32" or policy["match"]["src_cidr"] == "192.0.2.77"
    # Device ack with the hash the real applier would compute.
    expected = expected_ruleset_hash(RuleView.from_any(rule), "linux")
    ok = await service.handle_agent_ack(
        db_session, test_agent.agent_id, "POLICY_APPLY", "ok",
        f"policy_id={rule.id} state=applied ruleset_hash={expected}",
    )
    assert ok is True
    await db_session.refresh(rule)
    assert rule.state == "applied" and rule.applied_at is not None
    dev = (await db_session.execute(
        PolicyRuleDevice.__table__.select().where(PolicyRuleDevice.rule_id == rule.id)
    )).first()
    assert dev.status == "applied" and dev.applied_ruleset_hash == expected

    rolled = await service.rollback_rule(db_session, rule.id, "admin")
    assert rolled.state == "pending_rollback"
    rb = await pop_commands(real_redis, agent_id, 10)
    assert rb and rb[0]["command"] == "POLICY_ROLLBACK"
    assert rb[0]["policy"]["op"] == "rollback"
    ok = await service.handle_agent_ack(
        db_session, test_agent.agent_id, "POLICY_ROLLBACK", "ok",
        f"policy_id={rule.id} state=pending ruleset_hash=",
    )
    assert ok is True
    await db_session.refresh(rule)
    assert rule.state == "rolled_back"

    # Hash mismatch is failed, never "probably fine".
    rule2 = await service.create_rule(db_session, {**AGENT_RULE, "target": agent_id}, "admin")
    await service.approve_rule(db_session, rule2.id, "admin")
    await service.apply_rule(db_session, rule2.id, "admin")
    await pop_commands(real_redis, agent_id, 10)
    ok = await service.handle_agent_ack(
        db_session, test_agent.agent_id, "POLICY_APPLY", "ok",
        f"policy_id={rule2.id} state=applied ruleset_hash=deadbeef",
    )
    assert ok is True
    await db_session.refresh(rule2)
    _rows = (await db_session.execute(
        PolicyRuleDevice.__table__.select().where(PolicyRuleDevice.rule_id == rule2.id)
    )).all()
    assert rule2.state == "failed"
    assert "mismatch" in (rule2.last_error or "")
    await _clean(agent_id, real_redis)


@pytest.mark.asyncio
async def test_offline_device_at_ttl_expiry_is_pending_rollback_not_expired(
    db_session, test_agent, real_redis,
):
    agent_id = str(test_agent.agent_id)
    await _clean(agent_id, real_redis)
    rule = await service.create_rule(db_session, {**AGENT_RULE, "target": agent_id}, "admin")
    await service.approve_rule(db_session, rule.id, "admin")
    await service.apply_rule(db_session, rule.id, "admin")
    # Agent never pops/acks: rule expires while the device is offline.
    rule.expires_at = utc_now() - timedelta(seconds=1)
    await db_session.commit()
    processed = await service.expire_due_rules(db_session)
    assert processed >= 1
    await db_session.refresh(rule)
    assert rule.state == "pending_rollback"
    queued = await pop_commands(real_redis, agent_id, 10)
    assert len(queued) == 2  # original apply + expiry rollback
    rollback = [c for c in queued if c.get("command") == "POLICY_ROLLBACK"]
    assert rollback and rollback[0]["policy"]["op"] == "rollback"
    ok = await service.handle_agent_ack(
        db_session, test_agent.agent_id, "POLICY_ROLLBACK", "ok",
        f"policy_id={rule.id} state=pending ruleset_hash=",
    )
    assert ok is True
    await db_session.refresh(rule)
    assert rule.state == "expired"
    await _clean(agent_id, real_redis)


@pytest.mark.asyncio
async def test_apply_ack_with_unknown_device_os_fails_closed(
    db_session, test_agent, real_redis,
):
    agent_id = str(test_agent.agent_id)
    await _clean(agent_id, real_redis)
    rule = await service.create_rule(db_session, {**AGENT_RULE, "target": agent_id}, "admin")
    await service.approve_rule(db_session, rule.id, "admin")
    await service.apply_rule(db_session, rule.id, "admin")
    await pop_commands(real_redis, agent_id, 10)
    test_agent.os_type = "unknown-os"
    await db_session.commit()
    ok = await service.handle_agent_ack(
        db_session, test_agent.agent_id, "POLICY_APPLY", "ok",
        f"policy_id={rule.id} state=applied ruleset_hash=anything",
    )
    assert ok is True
    await db_session.refresh(rule)
    assert rule.state == "failed"
    assert "cannot be verified" in (rule.last_error or "")
    row = (await db_session.execute(
        PolicyRuleDevice.__table__.select().where(PolicyRuleDevice.rule_id == rule.id)
    )).first()
    assert row.status == "failed"
    await _clean(agent_id, real_redis)


@pytest.mark.asyncio
async def test_group_rollback_waits_for_all_devices(db_session, test_agent, real_redis):
    second = Agent(
        agent_id=uuid.uuid4(), hostname="test-host-2", os_type="linux",
        agent_type="unified", meta={"group": "duo"},
        device_token_hash=hash_password("agent-secret-2"),
    )
    test_agent.meta = {"group": "duo"}
    db_session.add(second)
    await db_session.commit()
    ids = [str(test_agent.agent_id), str(second.agent_id)]
    for agent_id in ids:
        await _clean(agent_id, real_redis)
    rule = await service.create_rule(db_session, {
        **AGENT_RULE, "target_type": "group", "target": "duo",
    }, "admin")
    await service.approve_rule(db_session, rule.id, "admin")
    await service.apply_rule(db_session, rule.id, "admin")
    for agent_id in ids:
        cmds = await pop_commands(real_redis, agent_id, 10)
        assert cmds and cmds[0]["command"] == "POLICY_APPLY"
    expected = expected_ruleset_hash(RuleView.from_any(rule), "linux")
    for agent_id in ids:
        ok = await service.handle_agent_ack(
            db_session, agent_id, "POLICY_APPLY", "ok",
            f"policy_id={rule.id} state=applied ruleset_hash={expected}",
        )
        assert ok is True
    await db_session.refresh(rule)
    assert rule.state == "applied"
    rolled = await service.rollback_rule(db_session, rule.id, "admin")
    assert rolled.state == "pending_rollback" and rolled.pending_target_state == "rolled_back"
    for agent_id in ids:
        cmds = await pop_commands(real_redis, agent_id, 10)
        assert cmds and cmds[0]["command"] == "POLICY_ROLLBACK"
    # First device confirms: the rule must stay pending_rollback, not rolled_back.
    ok = await service.handle_agent_ack(
        db_session, ids[0], "POLICY_ROLLBACK", "ok",
        f"policy_id={rule.id} state=pending ruleset_hash=",
    )
    assert ok is True
    await db_session.refresh(rule)
    assert rule.state == "pending_rollback"
    assert rule.pending_target_state == "rolled_back"
    rows = {
        str(r.device_id): r for r in (await db_session.execute(
            PolicyRuleDevice.__table__.select().where(PolicyRuleDevice.rule_id == rule.id)
        )).all()
    }
    assert rows[ids[0]].status == "expired"
    assert rows[ids[1]].status == "pending_rollback"
    # Second device confirms: only now can the rule become rolled_back.
    ok = await service.handle_agent_ack(
        db_session, ids[1], "POLICY_ROLLBACK", "ok",
        f"policy_id={rule.id} state=pending ruleset_hash=",
    )
    assert ok is True
    await db_session.refresh(rule)
    assert rule.state == "rolled_back"
    assert rule.pending_target_state is None
    for agent_id in ids:
        await _clean(agent_id, real_redis)


@pytest.mark.asyncio
async def test_group_apply_partial_failure_fails_rule_immediately(
    db_session, test_agent, real_redis,
):
    win = Agent(
        agent_id=uuid.uuid4(), hostname="test-host-win", os_type="windows",
        agent_type="unified", meta={"group": "mixed"},
        device_token_hash=hash_password("agent-secret-win"),
    )
    test_agent.meta = {"group": "mixed"}
    db_session.add(win)
    await db_session.commit()
    ids = [str(test_agent.agent_id), str(win.agent_id)]
    for agent_id in ids:
        await _clean(agent_id, real_redis)
    rule = await service.create_rule(db_session, {
        **AGENT_RULE, "scope": "egress", "target_type": "group", "target": "mixed",
    }, "admin")
    await service.approve_rule(db_session, rule.id, "admin")
    applied = await service.apply_rule(db_session, rule.id, "admin")
    assert applied.state == "failed"
    assert "inbound rules only" in (applied.last_error or "")
    rows = {
        str(r.device_id): r for r in (await db_session.execute(
            PolicyRuleDevice.__table__.select().where(PolicyRuleDevice.rule_id == rule.id)
        )).all()
    }
    assert rows[str(win.agent_id)].status == "failed"
    assert rows[str(test_agent.agent_id)].status == "pending"
    for agent_id in ids:
        await pop_commands(real_redis, agent_id, 10)
        await _clean(agent_id, real_redis)


@pytest.mark.asyncio
async def test_expiry_retries_rollback_after_queue_failure(
    db_session, test_agent, real_redis, monkeypatch,
):
    import app.services.policy.aegis_agent as agent_mod

    agent_id = str(test_agent.agent_id)
    await _clean(agent_id, real_redis)
    rule = await service.create_rule(db_session, {**AGENT_RULE, "target": agent_id}, "admin")
    await service.approve_rule(db_session, rule.id, "admin")
    await service.apply_rule(db_session, rule.id, "admin")
    await pop_commands(real_redis, agent_id, 10)
    rule.expires_at = utc_now() - timedelta(seconds=1)
    await db_session.commit()

    original = agent_mod.enqueue_command

    async def fail_enqueue(*args, **kwargs):
        return {"queued": False, "depth": 10, "limit": 10}

    monkeypatch.setattr(agent_mod, "enqueue_command", fail_enqueue)
    await service.expire_due_rules(db_session)
    await db_session.refresh(rule)
    assert rule.state == "pending_rollback"
    assert "pending" in (rule.last_error or "")
    row = (await db_session.execute(
        PolicyRuleDevice.__table__.select().where(PolicyRuleDevice.rule_id == rule.id)
    )).first()
    assert row.status == "failed"

    # The next expiry run retries the failed delivery instead of skipping it.
    monkeypatch.setattr(agent_mod, "enqueue_command", original)
    await service.expire_due_rules(db_session)
    queued = await pop_commands(real_redis, agent_id, 10)
    rollback = [c for c in queued if c.get("command") == "POLICY_ROLLBACK"]
    assert len(rollback) == 1
    row = (await db_session.execute(
        PolicyRuleDevice.__table__.select().where(PolicyRuleDevice.rule_id == rule.id)
    )).first()
    assert row.status == "pending_rollback"
    ok = await service.handle_agent_ack(
        db_session, test_agent.agent_id, "POLICY_ROLLBACK", "ok",
        f"policy_id={rule.id} state=pending ruleset_hash=",
    )
    assert ok is True
    await db_session.refresh(rule)
    assert rule.state == "expired"
    await _clean(agent_id, real_redis)


async def test_dry_run_for_agent_shows_exact_device_invocation(db_session, test_agent):
    rule = await service.create_rule(db_session, {
        **AGENT_RULE, "target": str(test_agent.agent_id),
    }, "admin")
    dry = await service.dry_run_rule(db_session, rule.id)
    assert "# C11 command POLICY_APPLY" in dry["dry_run"]
    assert '"dry_run":true' in dry["dry_run"]
    assert "nft -c -f - && nft -f -" in dry["dry_run"]
    assert "ip saddr 192.0.2.77/32" in dry["dry_run"] or "ip saddr 192.0.2.77" in dry["dry_run"]
    with pytest.raises(PolicyStateError):
        await service.apply_rule(db_session, rule.id, "admin")
