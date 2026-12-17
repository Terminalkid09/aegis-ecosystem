"""WS-N N7: aegis_agent provider over the real command queue (Redis) + ack state."""
import uuid
from datetime import timedelta

import pytest
import redis.asyncio as redis

from app.core.redis_utils import get_redis_url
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
