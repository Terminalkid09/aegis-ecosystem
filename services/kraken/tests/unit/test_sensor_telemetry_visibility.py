"""K3 telemetry visibility: stale nodes never report listeners as listening."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import delete

from app.models.models import SensorTelemetry


@pytest.mark.asyncio
async def test_stale_node_downgrades_enabled_listener_status(
    client, db_session, viewer_auth_headers
):
    node_id = "k3-stale-visibility"
    old = datetime.now(timezone.utc) - timedelta(hours=1)
    rows = [
        SensorTelemetry(
            node_id=node_id, sensor="http", profile="web-api", version="1.0.0",
            enabled=True, listener_up=True, listener_reason=None, reported_at=old,
        ),
        SensorTelemetry(
            node_id=node_id, sensor="ssh", profile="web-api", version="1.0.0",
            enabled=True, listener_up=False, listener_reason="bind failed",
            reported_at=old,
        ),
        SensorTelemetry(
            node_id=node_id, sensor="ftp", profile="web-api", version="1.0.0",
            enabled=False, listener_up=False, listener_reason="not in profile",
            reported_at=old,
        ),
    ]
    try:
        db_session.add_all(rows)
        await db_session.commit()
        listing = await client.get(
            "/api/v1/ops/sensors/telemetry", headers=viewer_auth_headers
        )
        assert listing.status_code == 200
        node = next(n for n in listing.json()["nodes"] if n["node_id"] == node_id)
        assert node["status"] == "stale"
        by_name = {item["sensor"]: item for item in node["sensors"]}
        assert by_name["http"]["listener_up"] is True
        assert by_name["http"]["status"] == "stale"
        assert by_name["http"]["reason"] == "telemetry stale"
        assert by_name["http"]["node_status"] == "stale"
        assert by_name["ssh"]["listener_up"] is False
        assert by_name["ssh"]["status"] == "stale"
        assert by_name["ssh"]["reason"] == "bind failed"
        assert by_name["ftp"]["status"] == "disabled"
        assert by_name["ftp"]["reason"] == "not in profile"
        assert by_name["rdp"]["status"] == "disabled"
    finally:
        await db_session.execute(
            delete(SensorTelemetry).where(SensorTelemetry.node_id == node_id)
        )
        await db_session.commit()
