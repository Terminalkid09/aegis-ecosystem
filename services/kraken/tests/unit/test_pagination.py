from unittest.mock import AsyncMock, patch

import pytest

from app.core.config import settings
from app.models.models import AnalysisJob, AttackEvent, MalwareSample


def _ikey():
    return {"X-Internal-API-Key": settings.INTERNAL_API_KEY}


@pytest.mark.asyncio
async def test_events_list_declares_total_page_and_page_size(client, auth_headers):
    with patch(
        "app.services.attack_service.telegram_service.send_alert",
        new_callable=AsyncMock,
    ):
        for index in range(3):
            response = await client.post(
                "/api/v1/events/ingest",
                headers=_ikey(),
                json={
                    "sensor_type": "ssh",
                    "attacker_ip": "203.0.113.77",
                    "attacker_port": 41000 + index,
                    "sensor_port": 2222,
                    "session_id": f"paged-event-{index}",
                },
            )
            assert response.status_code == 201, response.text

    page1 = await client.get(
        "/api/v1/events/?attacker_ip=203.0.113.77&skip=0&limit=2",
        headers=auth_headers,
    )
    assert page1.status_code == 200
    assert isinstance(page1.json(), list)
    assert len(page1.json()) == 2
    assert page1.headers["x-total-count"] == "3"
    assert page1.headers["x-page-size"] == "2"
    assert page1.headers["x-page"] == "1"

    page2 = await client.get(
        "/api/v1/events/?attacker_ip=203.0.113.77&skip=2&limit=2",
        headers=auth_headers,
    )
    assert page2.status_code == 200
    assert len(page2.json()) == 1
    assert page2.headers["x-total-count"] == "3"
    assert page2.headers["x-page"] == "2"


@pytest.mark.asyncio
async def test_ops_lists_declare_pagination_headers(
    client, admin_auth_headers, db_session
):
    created_campaign = await client.post(
        "/api/v1/ops/campaigns",
        json={"name": "paged-campaign"},
        headers=admin_auth_headers,
    )
    assert created_campaign.status_code == 201, created_campaign.text
    created_topology = await client.post(
        "/api/v1/ops/topologies",
        json={"name": "paged-topology", "spec": {"hosts": 1}},
        headers=admin_auth_headers,
    )
    assert created_topology.status_code == 201, created_topology.text
    created_sensor = await client.post(
        "/api/v1/ops/sensors",
        json={"name": "paged-sensor", "config": {}},
        headers=admin_auth_headers,
    )
    assert created_sensor.status_code == 201, created_sensor.text
    created_run = await client.post(
        "/api/v1/ops/lab-runs",
        json={
            "scenario_id": "paged-scenario",
            "topology_id": created_topology.json()["id"],
        },
        headers=admin_auth_headers,
    )
    assert created_run.status_code == 201, created_run.text

    event = AttackEvent(
        session_id="paged-sample-event",
        attacker_ip="203.0.113.88",
        attacker_port=42000,
        sensor_type="ftp",
        sensor_port=2121,
    )
    db_session.add(event)
    await db_session.flush()
    db_session.add(
        MalwareSample(
            event_id=event.id,
            filename="sample.bin",
            sha256="a" * 64,
            path="/tmp/sample.bin",
            size=4,
        )
    )
    db_session.add(
        AnalysisJob(
            job_id="paged-analysis-job",
            sha256="b" * 64,
            filename="job.bin",
            size=4,
            status="completed",
            report={},
        )
    )
    await db_session.commit()

    endpoints = (
        "/api/v1/ops/analysis-jobs",
        "/api/v1/ops/campaigns",
        "/api/v1/ops/sensors",
        "/api/v1/ops/topologies",
        "/api/v1/ops/lab-runs",
        "/api/v1/ops/samples",
    )
    for endpoint in endpoints:
        response = await client.get(
            f"{endpoint}?limit=1&offset=0", headers=admin_auth_headers
        )
        assert response.status_code == 200, (endpoint, response.text)
        assert isinstance(response.json(), list)
        assert "x-total-count" in response.headers, endpoint
        assert response.headers["x-page-size"] == "1", endpoint
        assert response.headers["x-page"] == "1", endpoint
        assert int(response.headers["x-total-count"]) >= 1, endpoint

    # Existing callers that pass no pagination params keep the old shape.
    legacy = await client.get("/api/v1/ops/campaigns", headers=admin_auth_headers)
    assert legacy.status_code == 200
    assert isinstance(legacy.json(), list)
    assert legacy.headers["x-total-count"] == str(len(legacy.json()))


@pytest.mark.asyncio
async def test_analysis_jobs_filter_by_status_and_query_with_matching_total(
    client, admin_auth_headers, db_session
):
    db_session.add_all([
        AnalysisJob(
            job_id="filter-job-failed",
            sha256="f" * 64,
            filename="invoice-failed.exe",
            size=4,
            status="failed",
            report={},
            error="timeout",
        ),
        AnalysisJob(
            job_id="filter-job-completed",
            sha256="c" * 64,
            filename="report-completed.pdf",
            size=4,
            status="completed",
            report={},
        ),
    ])
    await db_session.commit()

    failed = await client.get(
        "/api/v1/ops/analysis-jobs?status=failed", headers=admin_auth_headers
    )
    assert failed.status_code == 200
    assert [row["job_id"] for row in failed.json()] == ["filter-job-failed"]
    assert failed.headers["x-total-count"] == "1"

    by_name = await client.get(
        "/api/v1/ops/analysis-jobs?q=REPORT-COMPLETED", headers=admin_auth_headers
    )
    assert by_name.status_code == 200
    assert [row["job_id"] for row in by_name.json()] == ["filter-job-completed"]
    assert by_name.headers["x-total-count"] == "1"

    by_sha = await client.get(
        "/api/v1/ops/analysis-jobs?q=ffffffff", headers=admin_auth_headers
    )
    assert by_sha.status_code == 200
    assert [row["job_id"] for row in by_sha.json()] == ["filter-job-failed"]

    no_match = await client.get(
        "/api/v1/ops/analysis-jobs?status=completed&q=invoice",
        headers=admin_auth_headers,
    )
    assert no_match.status_code == 200
    assert no_match.json() == []
    assert no_match.headers["x-total-count"] == "0"
