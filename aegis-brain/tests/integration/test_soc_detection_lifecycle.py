"""Detection proposal lifecycle with mandatory corpus backtest and rule diff."""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import func, select

from app.core.security import create_access_token, hash_password
from app.database.models import (
    AuditLog,
    CustomRule,
    SocDetectionProposalTransition,
    User,
)
from app.services import soc_detection_lifecycle


def _valid_report() -> dict:
    return {
        "corpus": "ap127-redacted-corpus-2026-12",
        "corpus_sha256": "a" * 64,
        "rule_version": "1.0.0",
        "tp": 8,
        "fp": 2,
        "fn": 2,
        "tn": 88,
        "notes": "lab backtest",
    }


async def _role_headers(db_session, role: str) -> dict:
    suffix = uuid.uuid4().hex[:8]
    user = User(
        username=f"{role}-{suffix}",
        email=f"{role}-{suffix}@example.com",
        password_hash=hash_password("testpass123"),
        role=role,
        active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    token, _, _ = create_access_token(subject=str(user.id), role=user.role)
    return {"Authorization": f"Bearer {token}"}


async def _create_case_and_proposal(client, admin_auth_headers) -> tuple[int, int]:
    case_resp = await client.post(
        "/api/v1/soc/hunting/cases",
        json={"title": "Lifecycle hunting case"}, headers=admin_auth_headers,
    )
    assert case_resp.status_code == 200, case_resp.text
    case_id = case_resp.json()["id"]
    proposal_resp = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals",
        json={
            "title": "Detect NetDbg DLL write",
            "description": "Hunt finding promoted to a reviewed proposal",
            "severity": "HIGH",
            "target_field": "file_name",
            "pattern": r"lxdhk\.dll",
            "conditions": [
                {"field": "process_name", "operator": "equals", "value": "netdbg.exe"}
            ],
        },
        headers=admin_auth_headers,
    )
    assert proposal_resp.status_code == 200, proposal_resp.text
    proposal = proposal_resp.json()
    assert proposal["status"] == "draft"
    return case_id, proposal["id"]


@pytest.mark.asyncio
async def test_proposal_lifecycle_requires_backtest_admin_and_audit(
    client, db_session, admin_auth_headers, user_auth_headers
):
    case_id, proposal_id = await _create_case_and_proposal(client, admin_auth_headers)
    analyst = await _role_headers(db_session, "analyst")
    before_rules = int((await db_session.execute(
        select(func.count(CustomRule.id)))).scalar() or 0)

    # draft -> approved is not a valid transition.
    early = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition",
        json={"to_status": "approved", "backtest_report": _valid_report()},
        headers=admin_auth_headers,
    )
    assert early.status_code == 400
    assert "invalid proposal transition draft -> approved" in early.text

    reviewed = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition",
        json={"to_status": "reviewed", "note": "reviewed in hunting session"},
        headers=analyst,
    )
    assert reviewed.status_code == 200, reviewed.text
    reviewed_body = reviewed.json()
    assert reviewed_body["proposal"]["status"] == "reviewed"
    assert reviewed_body["transition"]["from_status"] == "draft"
    assert reviewed_body["transition"]["to_status"] == "reviewed"
    assert reviewed_body["transition"]["backtest_report"] is None
    assert reviewed_body["transition"]["rule_diff"] is None

    # Analyst cannot approve and the failed attempt leaves the proposal reviewed.
    analyst_approve = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition",
        json={"to_status": "approved", "backtest_report": _valid_report()},
        headers=analyst,
    )
    assert analyst_approve.status_code == 403
    assert "admin" in analyst_approve.text

    missing_report = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition",
        json={"to_status": "approved"},
        headers=admin_auth_headers,
    )
    assert missing_report.status_code == 400
    assert "backtest_report is required" in missing_report.text

    bad_reports = [
        {key: value for key, value in _valid_report().items() if key != "corpus_sha256"},
        {**_valid_report(), "corpus_sha256": "not-a-sha256"},
        {**_valid_report(), "tp": 0, "fp": 0, "fn": 0, "tn": 0},
        {**_valid_report(), "tp": -1},
        {**_valid_report(), "unexpected": "field"},
        {**_valid_report(), "corpus": ""},
    ]
    for report in bad_reports:
        resp = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition",
            json={"to_status": "approved", "backtest_report": report},
            headers=admin_auth_headers,
        )
        assert resp.status_code == 400, report
        history = await client.get(
            f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transitions",
            headers=admin_auth_headers,
        )
        assert history.status_code == 200
        assert history.json()["current_status"] == "reviewed"
        assert history.json()["total"] == 1
        assert history.json()["allowed_next"] == ["approved"]

    approved = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition",
        json={
            "to_status": "approved",
            "note": "corpus backtest accepted",
            "backtest_report": _valid_report(),
        },
        headers=admin_auth_headers,
    )
    assert approved.status_code == 200, approved.text
    approved_body = approved.json()
    assert approved_body["proposal"]["status"] == "approved"
    assert approved_body["proposal"]["rule_created"] is False
    assert approved_body["proposal"]["rule_activated"] is False
    transition = approved_body["transition"]
    assert transition["from_status"] == "reviewed"
    assert transition["to_status"] == "approved"
    report = transition["backtest_report"]
    assert report["corpus"] == "ap127-redacted-corpus-2026-12"
    assert report["corpus_sha256"] == "a" * 64
    assert report["rule_version"] == "1.0.0"
    assert report["tp"] == 8 and report["fp"] == 2 and report["fn"] == 2 and report["tn"] == 88
    assert report["samples"] == 100
    assert report["precision"] == 0.8
    assert report["recall"] == 0.8
    assert report["false_positive_rate"] == round(2 / 90, 4)
    diff = transition["rule_diff"]
    assert diff["before"] is None
    assert diff["after"]["target_field"] == "file_name"
    assert diff["after"]["pattern"] == r"lxdhk\.dll"
    assert diff["after"]["conditions"][0]["value"] == "netdbg.exe"
    assert diff["backtest_rule_version"] == "1.0.0"
    assert diff["proposal_rule_version"] == "proposal-v1"
    assert "target_field" in diff["changed_fields"]
    assert diff["rule_created"] is False
    assert diff["rule_activated"] is False

    # Approval does not create or modify any detection rule.
    assert int((await db_session.execute(
        select(func.count(CustomRule.id)))).scalar() or 0) == before_rules

    # approved can only go to inactive; inactive is terminal.
    bad_back = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition",
        json={"to_status": "reviewed"}, headers=admin_auth_headers,
    )
    assert bad_back.status_code == 400
    inactive = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition",
        json={"to_status": "inactive", "note": "superseded"},
        headers=analyst,
    )
    assert inactive.status_code == 200, inactive.text
    assert inactive.json()["proposal"]["status"] == "inactive"
    assert inactive.json()["transition"]["backtest_report"] is None
    terminal = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition",
        json={"to_status": "approved", "backtest_report": _valid_report()},
        headers=admin_auth_headers,
    )
    assert terminal.status_code == 400

    history = await client.get(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transitions",
        headers=admin_auth_headers,
    )
    assert history.status_code == 200, history.text
    body = history.json()
    assert body["current_status"] == "inactive"
    assert body["allowed_next"] == []
    assert body["total"] == 3
    assert [(item["from_status"], item["to_status"]) for item in body["items"]] == [
        ("draft", "reviewed"), ("reviewed", "approved"), ("approved", "inactive"),
    ]
    stored = list((await db_session.execute(
        select(SocDetectionProposalTransition)
        .where(SocDetectionProposalTransition.proposal_id == proposal_id)
    )).scalars().all())
    assert len(stored) == 3

    audits = list((await db_session.execute(
        select(AuditLog)
        .where(AuditLog.action == "soc_detection_proposal_transition")
        .order_by(AuditLog.id.asc())
    )).scalars().all())
    assert len(audits) == 3
    approval_audit = audits[1]
    assert approval_audit.details["to_status"] == "approved"
    assert approval_audit.details["backtest_corpus"] == "ap127-redacted-corpus-2026-12"
    assert approval_audit.details["backtest_corpus_sha256"] == "a" * 64
    assert approval_audit.details["rule_created"] is False
    assert approval_audit.details["rule_activated"] is False

    # RBAC and auth on the lifecycle endpoints.
    forbidden = await client.post(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition",
        json={"to_status": "reviewed"}, headers=user_auth_headers,
    )
    assert forbidden.status_code == 403
    unauth = await client.get(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transitions")
    assert unauth.status_code in {401, 403}
    missing = await client.get(
        f"/api/v1/soc/hunting/cases/{case_id}/proposals/999999/transitions",
        headers=admin_auth_headers,
    )
    assert missing.status_code == 404


def test_backtest_report_validation_bounds():
    normalized = soc_detection_lifecycle.validate_backtest_report(_valid_report())
    assert normalized["samples"] == 100
    assert normalized["precision"] == 0.8
    with pytest.raises(ValueError, match="object"):
        soc_detection_lifecycle.validate_backtest_report(["not", "an", "object"])
    with pytest.raises(ValueError, match="missing required"):
        soc_detection_lifecycle.validate_backtest_report({"corpus": "x"})
    with pytest.raises(ValueError, match="SHA-256"):
        soc_detection_lifecycle.validate_backtest_report({**_valid_report(), "corpus_sha256": "x"})
    with pytest.raises(ValueError, match="at least one"):
        soc_detection_lifecycle.validate_backtest_report(
            {**_valid_report(), "tp": 0, "fp": 0, "fn": 0, "tn": 0})
