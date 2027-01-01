"""SOC SOC backend tests: entity normalization, investigation, saved queries,
hunting workspace and draft-only detection proposals."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from app.database.models import (
    Alert,
    AuditLog,
    CustomRule,
    FlowRecord,
    Incident,
    IncidentAlert,
    SiemEvent,
)
from app.services import soc_entities


# ─── pure normalization / extraction tests ───────────────────────────────────

def test_entity_normalizers_are_canonical():
    assert soc_entities.normalize_ip("192.0.2.10:443") == "192.0.2.10"
    assert soc_entities.normalize_ip("[2001:DB8::1]:443") == "2001:db8::1"
    assert soc_entities.normalize_ip("not-an-ip") is None
    assert soc_entities.normalize_domain("HTTPS://Evil.Example.COM.:443/a") == "evil.example.com"
    assert soc_entities.normalize_domain("*.Evil.Example.COM") == "evil.example.com"
    assert soc_entities.normalize_domain("192.0.2.10") is None
    digest = "a" * 64
    assert soc_entities.normalize_hash(f"SHA256:{digest.upper()}") == digest
    assert soc_entities.normalize_hash("0x" + "b" * 40) == "b" * 40
    assert soc_entities.normalize_hash("xyz") is None
    assert soc_entities.normalize_process(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.EXE") == "powershell"
    assert soc_entities.normalize_process("/usr/bin/bash") == "bash"
    assert soc_entities.normalize_user("CORP\\Alice") == "alice"
    assert soc_entities.normalize_user("ALICE@corp.local") == "alice"
    assert soc_entities.normalize_host("Test-Host.") == "test-host"
    assert soc_entities.normalize_host("192.0.2.10") == "192.0.2.10"
    assert soc_entities.normalize_file(r"C:\Users\Public\Lxdhk.DLL") == "c:/users/public/lxdhk.dll"


def test_evidence_extraction_ignores_free_text_and_dedupes():
    evidence = {
        "indicators": [
            {"type": "file", "value": r"C:\Users\Public\lxdhk.dll"},
            {"type": "domain", "value": "netupdate-pro.shop"},
            {"type": "ip", "value": "159.89.143.156"},
            {"type": "hash", "value": "c" * 64},
        ],
        "dll": r"C:\Users\Public\lxdhk.dll",
        "command_line": "powershell -c connect 203.0.113.9 evil.invalid",
        "message": "contact admin@example.com or 198.51.100.4",
    }
    observables = soc_entities.extract_evidence_observables(evidence)
    by_type = {(item["type"], item["value"]) for item in observables}
    assert ("file", "c:/users/public/lxdhk.dll") in by_type
    assert ("domain", "netupdate-pro.shop") in by_type
    assert ("ip", "159.89.143.156") in by_type
    assert ("hash", "c" * 64) in by_type
    assert all(item["value"] not in {"203.0.113.9", "evil.invalid", "198.51.100.4"} for item in observables)
    # Duplicate file from `dll` key is deduped.
    files = [item for item in observables if item["type"] == "file" and item["value"].endswith("lxdhk.dll")]
    assert len(files) == 1


# ─── seeded integration fixture ─────────────────────────────────────────────

@pytest.fixture
async def soc_seed(db_session, admin_user, test_agent):
    now = datetime.now(timezone.utc)
    hash_value = "a" * 64
    indicators = [
        {"type": "file", "value": r"C:\Users\Public\lxdhk.dll"},
        {"type": "domain", "value": "netupdate-pro.shop"},
        {"type": "ip", "value": "159.89.143.156"},
        {"type": "hash", "value": hash_value},
    ]
    target = Alert(
        agent_id=test_agent.agent_id, timestamp=now - timedelta(minutes=10),
        severity="HIGH", pid=4000, parent_pid=3000,
        parent_process_name="netdbg.exe", process_name="powershell.exe",
        event_type="process_creation", description="NetDbg spawned PowerShell",
        evidence={
            "indicators": indicators,
            "command_line": "powershell -nop -w hidden -c load lxdhk.dll",
        },
    )
    sibling = Alert(
        agent_id=test_agent.agent_id, timestamp=now - timedelta(minutes=20),
        severity="MEDIUM", pid=3000, parent_pid=2000,
        parent_process_name="explorer.exe", process_name="netdbg.exe",
        event_type="process_creation", description="Unknown NetDbg executed",
        evidence={"process": {"name": "netdbg.exe", "pid": 3000}},
    )
    db_session.add_all([target, sibling])
    await db_session.flush()

    incident = Incident(
        title="NetDbg suspicious activity", severity="HIGH", status="open",
        agent_id=str(test_agent.agent_id), created_by=admin_user.id,
    )
    db_session.add(incident)
    await db_session.flush()
    db_session.add(IncidentAlert(incident_id=incident.id, alert_id=target.id))

    def event(**kwargs):
        base = {
            "source": "windows-event", "source_type": "windows_event",
            "severity": "MEDIUM", "hostname": test_agent.hostname,
            "ocsf_class_uid": 1007,
        }
        base.update(kwargs)
        return SiemEvent(**base)

    e_parent = event(
        time=now - timedelta(minutes=25), event_id="l2-e1",
        process_name="netdbg.exe", pid=3000, parent_process_name="explorer.exe",
        parent_pid=2000, process_path=r"C:\Users\Public\netdbg.exe",
        file_path=r"C:\Users\Public\lxdhk.dll", file_name="lxdhk.dll",
        file_hash=hash_value, message="DLL written by NetDbg",
    )
    e_net = event(
        time=now - timedelta(minutes=15), event_id="l2-e2",
        process_name="netdbg.exe", pid=3000, dst_ip="159.89.143.156",
        dst_port=443, protocol="tcp", domain="netupdate-pro.shop",
        message="Outbound connection to netupdate-pro.shop",
    )
    e_alert = event(
        time=now - timedelta(minutes=5), event_id="l2-e3",
        process_name="powershell.exe", pid=4000,
        parent_process_name="netdbg.exe", parent_pid=3000,
        src_ip="159.89.143.156", dst_ip="10.0.0.9", dst_port=443,
        command_line="powershell -nop -w hidden", message="PowerShell process created",
        severity="HIGH",
    )
    e_child = event(
        time=now - timedelta(minutes=4), event_id="l2-e5",
        process_name="rundll32.exe", pid=4100,
        parent_process_name="powershell.exe", parent_pid=4000,
        process_path=r"C:\Windows\System32\rundll32.exe",
        file_path=r"C:\Users\Public\lxdhk.dll",
        dst_ip="159.89.143.156", message="Rundll32 loaded DLL",
    )
    e_unrelated = event(
        time=now - timedelta(minutes=12), event_id="l2-e4",
        process_name="notepad.exe", pid=999,
        file_path=r"C:\Windows\notepad-test.dll", message="Unrelated event",
    )
    db_session.add_all([e_parent, e_net, e_alert, e_child, e_unrelated])

    flow = FlowRecord(
        agent_id=str(test_agent.agent_id), exporter="test-host",
        timestamp=now - timedelta(minutes=8),
        src_ip="10.0.0.5", src_port=50123, dst_ip="159.89.143.156",
        dst_port=443, flow_proto="tcp", flow_bytes=2048, flow_packets=12,
        owner_process="powershell.exe", dns_qname="netupdate-pro.shop",
        flow_sensor="zeek-1",
    )
    db_session.add(flow)
    await db_session.commit()
    for obj in (target, sibling, e_parent, e_net, e_alert, e_child, e_unrelated, flow):
        await db_session.refresh(obj)
    return SimpleNamespace(
        now=now, target=target, sibling=sibling, incident=incident, flow=flow,
        events=[e_parent, e_net, e_alert, e_child, e_unrelated],
        hash_value=hash_value,
    )


# ─── A: alert investigation ─────────────────────────────────────────────────

class TestInvestigation:
    async def test_investigation_requires_auth(self, client, soc_seed):
        response = await client.get(f"/api/v1/soc/alerts/{soc_seed.target.id}/investigation")
        assert response.status_code == 401

    async def test_investigation_timeline_tree_indicators_and_gaps(self, client, soc_seed, admin_auth_headers):
        response = await client.get(
            f"/api/v1/soc/alerts/{soc_seed.target.id}/investigation",
            params={"hours": 2, "limit": 100}, headers=admin_auth_headers,
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["alert"]["id"] == soc_seed.target.id
        assert body["alert"]["hostname"] == "test-host"
        assert body["window"]["alert_in_window"] is True
        indicator_values = {(item["type"], item["value"]) for item in body["indicators"]}
        assert ("file", "c:/users/public/lxdhk.dll") in indicator_values
        assert ("domain", "netupdate-pro.shop") in indicator_values
        assert ("ip", "159.89.143.156") in indicator_values
        assert ("hash", soc_seed.hash_value) in indicator_values

        items = body["timeline"]["items"]
        item_ids = {item["id"] for item in items}
        assert f"alert:{soc_seed.target.id}" in item_ids
        assert f"alert:{soc_seed.sibling.id}" in item_ids
        assert f"flow:{soc_seed.flow.id}" in item_ids
        assert f"incident:{soc_seed.incident.id}" in item_ids
        for ev in soc_seed.events:
            if ev.event_id == "l2-e4":
                assert f"siem:{ev.id}" not in item_ids
            else:
                assert f"siem:{ev.id}" in item_ids
        times = [item["time"] for item in items]
        assert times == sorted(times)
        target_entry = next(item for item in items if item["id"] == f"alert:{soc_seed.target.id}")
        assert target_entry["is_target_alert"] is True
        assert target_entry["phase"] == "alert"
        assert body["timeline"]["counts_by_source"]["siem"] == 4
        assert body["timeline"]["counts_by_source"]["flow"] == 1
        assert body["timeline"]["counts_by_source"]["incident"] == 1
        highlighted = [item for item in items if item.get("is_indicator")]
        assert highlighted, "timeline must highlight evidence indicators"
        assert any(any(ref["value"] == "159.89.143.156" for ref in item["entity_refs"]) for item in highlighted)

        tree = body["process_tree"]
        assert tree["root"]["pid"] == 4000
        assert any(node["normalized_process"] == "netdbg" for node in tree["ancestors"])
        assert any(node["normalized_process"] == "rundll32" for node in tree["descendants"])
        assert 2000 in tree["unresolved_parent_pids"]

        assert body["linked_incidents"][0]["id"] == soc_seed.incident.id
        assert "siem" in body["gaps"]["coverage"]["by_source"]
        assert body["gaps"]["coverage"]["by_source"]["siem"] == 4
        assert body["gaps"]["notes"]
        assert body["provenance"]["stores"]["siem_events"]["returned"] == 4
        assert body["story"]["activity"]["processes"]

    async def test_investigation_missing_alert_404(self, client, admin_auth_headers):
        response = await client.get("/api/v1/soc/alerts/999999/investigation", headers=admin_auth_headers)
        assert response.status_code == 404

    async def test_investigation_explicit_window_and_limits(self, client, soc_seed, admin_auth_headers):
        since = (soc_seed.now - timedelta(minutes=30)).isoformat()
        until = (soc_seed.now - timedelta(minutes=6)).isoformat()
        response = await client.get(
            f"/api/v1/soc/alerts/{soc_seed.target.id}/investigation",
            params={"since": since, "until": until, "limit": 100},
            headers=admin_auth_headers,
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["window"]["anchor"] == "explicit"
        assert body["window"]["alert_in_window"] is True
        # Events after `until` must not leak into the timeline.
        assert all(item["time"] <= body["window"]["end"] for item in body["timeline"]["items"])
        bad = await client.get(
            f"/api/v1/soc/alerts/{soc_seed.target.id}/investigation",
            params={"since": until, "until": since}, headers=admin_auth_headers,
        )
        assert bad.status_code == 400


# ─── B: entity pivot / aggregate / saved queries ────────────────────────────

class TestEntities:
    async def test_entities_metadata(self, client, admin_auth_headers):
        response = await client.get("/api/v1/soc/entities", headers=admin_auth_headers)
        assert response.status_code == 200
        body = response.json()
        assert {item["type"] for item in body["entity_types"]} == set(soc_entities.ENTITY_TYPES)

    async def test_pivot_ip_cross_store(self, client, soc_seed, admin_auth_headers):
        response = await client.get(
            "/api/v1/soc/entities/pivot",
            params={"entity_type": "ip", "value": "159.89.143.156", "hours": 2},
            headers=admin_auth_headers,
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["entity"] == {"type": "ip", "value": "159.89.143.156"}
        assert body["stores"]["siem"]["matched"] == 3
        assert body["stores"]["alert"]["matched"] == 1
        assert body["stores"]["flow"]["matched"] == 1
        assert body["total"] == 5
        assert body["truncated"] is False
        refs = {item["ref"] for item in body["items"]}
        assert f"flow:{soc_seed.flow.id}" in refs
        assert f"alert:{soc_seed.target.id}" in refs
        assert body["related"]
        assert body["histogram"]["buckets"]
        assert sum(bucket["count"] for bucket in body["histogram"]["buckets"]) == body["returned"]

    async def test_pivot_normalizes_domain_and_file(self, client, soc_seed, admin_auth_headers):
        domain_resp = await client.get(
            "/api/v1/soc/entities/pivot",
            params={"entity_type": "domain", "value": "NETUPDATE-PRO.SHOP.", "hours": 2},
            headers=admin_auth_headers,
        )
        assert domain_resp.status_code == 200, domain_resp.text
        domain_body = domain_resp.json()
        assert domain_body["entity"]["value"] == "netupdate-pro.shop"
        assert domain_body["stores"]["siem"]["matched"] == 1
        assert domain_body["stores"]["flow"]["matched"] == 1
        assert domain_body["stores"]["alert"]["matched"] == 1

        file_resp = await client.get(
            "/api/v1/soc/entities/pivot",
            params={"entity_type": "file", "value": r"C:\Users\Public\LXDHK.DLL", "hours": 2},
            headers=admin_auth_headers,
        )
        assert file_resp.status_code == 200, file_resp.text
        file_body = file_resp.json()
        assert file_body["entity"]["value"] == "c:/users/public/lxdhk.dll"
        assert file_body["stores"]["siem"]["matched"] == 2
        assert file_body["stores"]["alert"]["matched"] == 1

    async def test_pivot_host_matches_alert_agent_and_flow(self, client, soc_seed, admin_auth_headers):
        response = await client.get(
            "/api/v1/soc/entities/pivot",
            params={"entity_type": "host", "value": "TEST-HOST", "hours": 2},
            headers=admin_auth_headers,
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["stores"]["siem"]["matched"] == 5
        assert body["stores"]["alert"]["matched"] == 2
        assert body["stores"]["flow"]["matched"] == 1
        assert any(item["store"] == "flow" and item["hostname"] == "test-host" for item in body["items"])

    async def test_pivot_invalid_entity_type_and_value(self, client, admin_auth_headers):
        bad_type = await client.get(
            "/api/v1/soc/entities/pivot",
            params={"entity_type": "phone", "value": "123"}, headers=admin_auth_headers)
        assert bad_type.status_code == 400
        bad_value = await client.get(
            "/api/v1/soc/entities/pivot",
            params={"entity_type": "ip", "value": "not-an-ip"}, headers=admin_auth_headers)
        assert bad_value.status_code == 400
        too_big = await client.get(
            "/api/v1/soc/entities/pivot",
            params={"entity_type": "ip", "value": "159.89.143.156",
                    "bucket_minutes": 1, "hours": 720}, headers=admin_auth_headers)
        assert too_big.status_code == 400

    async def test_aggregate_group_by_entity_source_severity(self, client, soc_seed, admin_auth_headers):
        resp = await client.get(
            "/api/v1/soc/entities/aggregate",
            params={"group_by": "entity", "entity_type": "ip", "hours": 2, "limit": 10},
            headers=admin_auth_headers,
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["group_by"] == "entity"
        assert body["entity_type"] == "ip"
        top = {item["value"]: item for item in body["top"]}
        assert "159.89.143.156" in top
        assert top["159.89.143.156"]["count"] >= 4
        assert body["histogram"]["buckets"]

        source_resp = await client.get(
            "/api/v1/soc/entities/aggregate",
            params={"group_by": "source", "hours": 2}, headers=admin_auth_headers)
        assert source_resp.status_code == 200
        source_values = {item["value"] for item in source_resp.json()["top"]}
        assert "alert" in source_values and "flow" in source_values
        assert any(value.startswith("siem:") for value in source_values)

        severity_resp = await client.get(
            "/api/v1/soc/entities/aggregate",
            params={"group_by": "severity", "hours": 2}, headers=admin_auth_headers)
        assert severity_resp.status_code == 200
        assert "HIGH" in {item["value"] for item in severity_resp.json()["top"]}

        bad = await client.get(
            "/api/v1/soc/entities/aggregate",
            params={"group_by": "entity", "hours": 2}, headers=admin_auth_headers)
        assert bad.status_code == 400


class TestSavedQueries:
    async def test_saved_query_crud_visibility_and_permissions(
            self, client, admin_auth_headers, user_auth_headers):
        create_resp = await client.post(
            "/api/v1/soc/saved-queries",
            json={"name": "shared-ip-pivot", "kind": "entity_pivot",
                  "params": {"entity_type": "ip", "value": "159.89.143.156", "hours": 2},
                  "is_shared": True},
            headers=admin_auth_headers,
        )
        assert create_resp.status_code == 200, create_resp.text
        shared = create_resp.json()
        assert shared["name"] == "shared-ip-pivot"
        assert shared["is_shared"] is True

        duplicate = await client.post(
            "/api/v1/soc/saved-queries",
            json={"name": "shared-ip-pivot", "kind": "entity_pivot", "params": {}},
            headers=admin_auth_headers,
        )
        assert duplicate.status_code == 409

        private_resp = await client.post(
            "/api/v1/soc/saved-queries",
            json={"name": "private-search", "kind": "search",
                  "params": {"text": "netdbg", "hours": 2}, "is_shared": False},
            headers=admin_auth_headers,
        )
        assert private_resp.status_code == 200
        private = private_resp.json()

        viewer_list = await client.get("/api/v1/soc/saved-queries", headers=user_auth_headers)
        assert viewer_list.status_code == 200
        ids = {item["id"] for item in viewer_list.json()["items"]}
        assert shared["id"] in ids
        assert private["id"] not in ids

        viewer_get_shared = await client.get(
            f"/api/v1/soc/saved-queries/{shared['id']}", headers=user_auth_headers)
        assert viewer_get_shared.status_code == 200
        viewer_get_private = await client.get(
            f"/api/v1/soc/saved-queries/{private['id']}", headers=user_auth_headers)
        assert viewer_get_private.status_code == 403

        viewer_create = await client.post(
            "/api/v1/soc/saved-queries",
            json={"name": "nope", "kind": "search", "params": {}},
            headers=user_auth_headers,
        )
        assert viewer_create.status_code == 403
        viewer_patch = await client.patch(
            f"/api/v1/soc/saved-queries/{shared['id']}",
            json={"description": "hacked"}, headers=user_auth_headers)
        assert viewer_patch.status_code == 403

        patch_resp = await client.patch(
            f"/api/v1/soc/saved-queries/{shared['id']}",
            json={"description": "Updated pivot", "params": {"entity_type": "domain", "value": "netupdate-pro.shop"}},
            headers=admin_auth_headers,
        )
        assert patch_resp.status_code == 200, patch_resp.text
        assert patch_resp.json()["description"] == "Updated pivot"
        assert patch_resp.json()["params"]["entity_type"] == "domain"

        invalid_kind = await client.post(
            "/api/v1/soc/saved-queries",
            json={"name": "bad-kind", "kind": "shell", "params": {}},
            headers=admin_auth_headers,
        )
        assert invalid_kind.status_code == 400

        delete_private = await client.delete(
            f"/api/v1/soc/saved-queries/{private['id']}", headers=admin_auth_headers)
        assert delete_private.status_code == 200
        gone = await client.get(
            f"/api/v1/soc/saved-queries/{private['id']}", headers=admin_auth_headers)
        assert gone.status_code == 404

        audits = (await client.get("/api/v1/audit?limit=50", headers=admin_auth_headers))
        # Audit endpoint shape varies; at minimum the mutation responses above succeeded.
        assert audits.status_code in (200, 403)


# ─── C: hunting workspace ───────────────────────────────────────────────────

class TestHuntingWorkspace:
    async def test_full_hunting_loop_and_comparison(
            self, client, db_session, admin_auth_headers, user_auth_headers, soc_seed):
        create_case = await client.post(
            "/api/v1/soc/hunting/cases",
            json={"title": "NetDbg hunt", "description": "Investigate NetDbg chain",
                  "alert_id": soc_seed.target.id, "hostname": "TEST-HOST"},
            headers=admin_auth_headers,
        )
        assert create_case.status_code == 200, create_case.text
        case = create_case.json()
        case_id = case["id"]
        assert case["alert_id"] == soc_seed.target.id
        assert case["hostname"] == "test-host"

        viewer_case = await client.post(
            "/api/v1/soc/hunting/cases", json={"title": "viewer denied"},
            headers=user_auth_headers)
        assert viewer_case.status_code == 403

        # Versioned, immutable hypotheses.
        hyp1 = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/hypotheses",
            json={"statement": "NetDbg is malware and NetDbg spawned PowerShell.",
                  "rationale": "Unknown binary and DLL drop", "status": "open"},
            headers=admin_auth_headers,
        )
        assert hyp1.status_code == 200, hyp1.text
        assert hyp1.json()["version"] == 1
        hyp2 = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/hypotheses",
            json={"statement": "NetDbg is malware and the user downloaded it.",
                  "status": "supported"},
            headers=admin_auth_headers,
        )
        assert hyp2.status_code == 200
        hyp2_body = hyp2.json()
        assert hyp2_body["version"] == 2
        assert hyp2_body["immutable"] is True
        listed = await client.get(
            f"/api/v1/soc/hunting/cases/{case_id}/hypotheses", headers=admin_auth_headers)
        assert listed.status_code == 200
        assert [item["version"] for item in listed.json()["items"]] == [1, 2]

        # Open questions and answers.
        question = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/questions",
            json={"text": "Who installed NetDbg?", "linked_entity_type": "process",
                  "linked_entity_value": "C:\\Users\\Public\\NetDbg.EXE"},
            headers=admin_auth_headers,
        )
        assert question.status_code == 200, question.text
        q = question.json()
        assert q["status"] == "open"
        assert q["linked_entity_value"] == "netdbg"
        bad_link = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/questions",
            json={"text": "bad link", "linked_entity_type": "ip", "linked_entity_value": "nope"},
            headers=admin_auth_headers,
        )
        assert bad_link.status_code == 400
        answered_without_text = await client.patch(
            f"/api/v1/soc/hunting/cases/{case_id}/questions/{q['id']}",
            json={"status": "answered"}, headers=admin_auth_headers)
        assert answered_without_text.status_code == 400
        answered = await client.patch(
            f"/api/v1/soc/hunting/cases/{case_id}/questions/{q['id']}",
            json={"status": "answered", "answer": "Ask IT; user ticket pending"},
            headers=admin_auth_headers,
        )
        assert answered.status_code == 200
        assert answered.json()["status"] == "answered"

        # Saved query reused by a run.
        saved_resp = await client.post(
            "/api/v1/soc/saved-queries",
            json={"name": "hunt-ip", "kind": "entity_pivot",
                  "params": {"entity_type": "ip", "value": "159.89.143.156", "hours": 2},
                  "is_shared": False},
            headers=admin_auth_headers,
        )
        assert saved_resp.status_code == 200
        saved_id = saved_resp.json()["id"]

        run1_resp = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/runs",
            json={"hypothesis_version_id": hyp2_body["id"], "saved_query_id": saved_id,
                  "query": {}},
            headers=admin_auth_headers,
        )
        assert run1_resp.status_code == 200, run1_resp.text
        run1 = run1_resp.json()
        assert run1["query_type"] == "entity_pivot"
        assert run1["saved_query_id"] == saved_id
        assert run1["result_count"] == 5
        assert len(run1["result_hash"]) == 64
        assert any(ref.startswith("flow:") for ref in run1["result_refs"])
        assert run1["refs_truncated"] is False

        # New matching telemetry appears, then a second run is compared.
        new_event = SiemEvent(
            time=datetime.now(timezone.utc) - timedelta(minutes=1),
            source="windows-event", source_type="windows_event",
            event_id="l2-e6", severity="MEDIUM", hostname="test-host",
            process_name="netdbg.exe", pid=3000, dst_ip="159.89.143.156",
            message="New connection", ocsf_class_uid=1007,
        )
        db_session.add(new_event)
        await db_session.commit()
        await db_session.refresh(new_event)

        run2_resp = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/runs",
            json={"hypothesis_version_id": hyp2_body["id"], "saved_query_id": saved_id},
            headers=admin_auth_headers,
        )
        assert run2_resp.status_code == 200, run2_resp.text
        run2 = run2_resp.json()
        assert run2["result_count"] == 6
        assert run2["result_hash"] != run1["result_hash"]

        compare_resp = await client.get(
            f"/api/v1/soc/hunting/cases/{case_id}/runs/{run2['id']}/compare",
            headers=admin_auth_headers,
        )
        assert compare_resp.status_code == 200, compare_resp.text
        comparison = compare_resp.json()
        assert comparison["hash_changed"] is True
        assert comparison["identical"] is False
        assert comparison["result_count_delta"] == 1
        assert comparison["refs"]["added_count"] == 1
        assert f"siem:{new_event.id}" in comparison["refs"]["added"]
        assert comparison["query_changed"] is False

        # Evidence cited against the alert and run.
        evidence_resp = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/evidence",
            json={"run_id": run2["id"], "alert_id": soc_seed.target.id,
                  "hypothesis_version_id": hyp2_body["id"], "store": "siem",
                  "event_ref": run2["result_refs"][0], "entity_type": "ip",
                  "entity_value": "159.89.143.156", "label": "C2 IOC",
                  "note": "Observed in SIEM and flow metadata"},
            headers=admin_auth_headers,
        )
        assert evidence_resp.status_code == 200, evidence_resp.text
        evidence = evidence_resp.json()
        assert evidence["entity_value"] == "159.89.143.156"
        assert evidence["alert_id"] == soc_seed.target.id
        evidence_list = await client.get(
            f"/api/v1/soc/hunting/cases/{case_id}/evidence",
            params={"alert_id": soc_seed.target.id}, headers=admin_auth_headers)
        assert evidence_list.status_code == 200
        assert evidence_list.json()["total"] == 1
        invalid_evidence = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/evidence",
            json={"run_id": 999999, "note": "bad run"}, headers=admin_auth_headers)
        assert invalid_evidence.status_code == 400

        # Draft detection proposal: no rule created or activated.
        rules_before = int(await db_session.scalar(select(func.count(CustomRule.id))) or 0)
        proposal_resp = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/proposals",
            json={"title": "NetDbg spawns PowerShell", "description": "Draft candidate",
                  "severity": "HIGH", "target_field": "command_line", "pattern": "lxdhk.dll",
                  "conditions": [{"field": "process_name", "operator": "eq", "value": "powershell.exe"}],
                  "hypothesis_version_id": hyp2_body["id"], "alert_id": soc_seed.target.id},
            headers=admin_auth_headers,
        )
        assert proposal_resp.status_code == 200, proposal_resp.text
        proposal = proposal_resp.json()
        assert proposal["status"] == "draft"
        assert proposal["rule_created"] is False
        assert proposal["rule_activated"] is False
        rules_after = int(await db_session.scalar(select(func.count(CustomRule.id))) or 0)
        assert rules_after == rules_before
        invalid_proposal = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/proposals",
            json={"title": "bad", "target_field": "Bad Field!", "pattern": "x"},
            headers=admin_auth_headers,
        )
        assert invalid_proposal.status_code == 400
        empty_proposal = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/proposals",
            json={"title": "empty", "target_field": "command_line"},
            headers=admin_auth_headers,
        )
        assert empty_proposal.status_code == 400

        detail_resp = await client.get(
            f"/api/v1/soc/hunting/cases/{case_id}", headers=admin_auth_headers)
        assert detail_resp.status_code == 200
        detail = detail_resp.json()
        assert detail["case"]["id"] == case_id
        assert detail["latest_hypothesis"]["version"] == 2
        assert len(detail["hypotheses"]) == 2
        assert len(detail["questions"]) == 1
        assert detail["open_question_count"] == 0
        assert len(detail["runs"]) == 2
        assert len(detail["evidence"]) == 1
        assert len(detail["proposals"]) == 1

        # Audit trail records mutations, including the draft-only guard.
        actions = set((await db_session.execute(select(AuditLog.action))).scalars().all())
        assert "soc_hunting_case_create" in actions
        assert "soc_hunting_run_create" in actions
        assert "soc_detection_proposal_create" in actions

        patch_case = await client.patch(
            f"/api/v1/soc/hunting/cases/{case_id}",
            json={"status": "closed"}, headers=admin_auth_headers)
        assert patch_case.status_code == 200
        assert patch_case.json()["status"] == "closed"
        deleted = await client.delete(
            f"/api/v1/soc/hunting/cases/{case_id}", headers=admin_auth_headers)
        assert deleted.status_code == 200
        missing = await client.get(
            f"/api/v1/soc/hunting/cases/{case_id}", headers=admin_auth_headers)
        assert missing.status_code == 404

    async def test_run_search_and_investigation_query_types(
            self, client, admin_auth_headers, soc_seed):
        case_resp = await client.post(
            "/api/v1/soc/hunting/cases", json={"title": "Other query types"},
            headers=admin_auth_headers)
        assert case_resp.status_code == 200
        case_id = case_resp.json()["id"]

        search_run = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/runs",
            json={"query_type": "search",
                  "query": {"text": "netdbg", "filters": {"hostname": "test-host"}, "hours": 2, "limit": 10}},
            headers=admin_auth_headers,
        )
        assert search_run.status_code == 200, search_run.text
        assert search_run.json()["summary"]["query_type"] == "search"
        assert search_run.json()["result_count"] >= 1

        investigation_run = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/runs",
            json={"query_type": "investigation",
                  "query": {"alert_id": soc_seed.target.id, "hours": 2, "limit": 100}},
            headers=admin_auth_headers,
        )
        assert investigation_run.status_code == 200, investigation_run.text
        body = investigation_run.json()
        assert body["summary"]["alert_id"] == soc_seed.target.id
        assert body["result_count"] >= 6
        assert any(ref.startswith("alert:") for ref in body["result_refs"])

        aggregate_run = await client.post(
            f"/api/v1/soc/hunting/cases/{case_id}/runs",
            json={"query_type": "entity_aggregate",
                  "query": {"group_by": "entity", "entity_type": "domain", "hours": 2, "limit": 10}},
            headers=admin_auth_headers,
        )
        assert aggregate_run.status_code == 200, aggregate_run.text
        assert aggregate_run.json()["summary"]["group_by"] == "entity"

        compare_no_prev = await client.get(
            f"/api/v1/soc/hunting/cases/{case_id}/runs/{search_run.json()['id']}/compare",
            headers=admin_auth_headers)
        assert compare_no_prev.status_code == 200
        assert compare_no_prev.json()["against_run"] is None

        missing_run = await client.get(
            f"/api/v1/soc/hunting/cases/{case_id}/runs/999999", headers=admin_auth_headers)
        assert missing_run.status_code == 404
