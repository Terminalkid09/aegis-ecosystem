"""Manual YARA rule API: fail-closed validation and no silent scan truncation."""
from unittest.mock import AsyncMock

import pytest

from app.api.v1 import yara as yara_api
from app.database.models import YaraRule
from app.services import yara_engine

VALID_RULE = 'rule manual_valid { strings: $s = "xyz" condition: $s }'


@pytest.mark.asyncio
async def test_manual_rule_rejects_broken_structure_even_without_compiler(client, admin_auth_headers):
    for content in (
        "rule broken { condition: true",
        "rule broken { condition: }",
        "rule broken { strings: $s = \"x\" }",
        "not a yara rule at all",
    ):
        response = await client.post(
            "/api/v1/yara/rules", headers=admin_auth_headers,
            json={"name": "broken_rule", "content": content, "is_active": True},
        )
        assert response.status_code == 422, content
        assert "YARA" in response.json()["detail"] or "yara" in response.json()["detail"]


@pytest.mark.asyncio
async def test_manual_rule_uses_native_compiler_when_available(client, admin_auth_headers, monkeypatch):
    monkeypatch.setattr(yara_engine, "validate_rule_source", lambda _content: "syntax error: boom")
    response = await client.post(
        "/api/v1/yara/rules", headers=admin_auth_headers,
        json={"name": "native_rejected", "content": VALID_RULE, "is_active": True},
    )
    assert response.status_code == 422
    assert "boom" in response.json()["detail"]


@pytest.mark.skipif(not yara_engine.YARA_AVAILABLE, reason="yara-python is unavailable on this host")
@pytest.mark.asyncio
async def test_native_compiler_rejects_invalid_condition_syntax(client, admin_auth_headers):
    response = await client.post(
        "/api/v1/yara/rules", headers=admin_auth_headers,
        json={
            "name": "native_bad", "is_active": True,
            "content": 'rule native_bad { strings: $s = "x" condition: $s and }',
        },
    )
    assert response.status_code == 422
    assert "Invalid YARA rule syntax" in response.json()["detail"]


@pytest.mark.asyncio
async def test_scan_refuses_implicit_truncation_and_requires_explicit_subset(
    client, admin_auth_headers, db_session, test_agent, monkeypatch,
):
    rules = [
        YaraRule(
            name=f"bulk_rule_{i}", content=f'rule bulk_rule_{i} {{ condition: true }}',
            is_active=True, severity="high", source="manual", managed=False,
            checksum=f"{i:064d}",
        )
        for i in range(51)
    ]
    db_session.add_all(rules)
    await db_session.flush()
    fake_send = AsyncMock()
    monkeypatch.setattr(yara_api, "send_command_to_agent", fake_send)
    url = f"/api/v1/yara/agents/{test_agent.agent_id}/scan"

    response = await client.post(url, headers=admin_auth_headers, json={"targets": ["/tmp/sample"]})
    assert response.status_code == 422
    assert "exceed the per-scan limit" in response.json()["detail"]
    assert fake_send.await_count == 0

    response = await client.post(
        url, headers=admin_auth_headers,
        json={"targets": ["/tmp/sample"], "rule_ids": [rules[0].id, 99999999]},
    )
    assert response.status_code == 422
    assert "missing or inactive" in response.json()["detail"]
    assert fake_send.await_count == 0

    response = await client.post(
        url, headers=admin_auth_headers,
        json={"targets": ["/tmp/sample"], "rule_ids": [rules[0].id]},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["rules_sent"] == 1
    assert body["rules_available"] == 51
    assert body["rule_ids"] == [rules[0].id]
    assert body["truncated"] is False
    assert body["syntax_validated_by_compiler"] is yara_engine.YARA_AVAILABLE
    assert fake_send.await_count == 1
    command = fake_send.await_args.args[1]
    assert command["command"] == "YARA_SCAN"
    assert command["rules_yara"] == rules[0].content
