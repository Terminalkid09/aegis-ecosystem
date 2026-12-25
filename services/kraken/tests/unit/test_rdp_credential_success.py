"""RDP session/login events must keep the credential outcome in storage."""
import uuid

import pytest
from sqlalchemy import select

from app.models.models import CredentialAttempt
from app.schemas.schemas import SensorEventIn
from app.services.attack_service import ingest_sensor_event


@pytest.mark.asyncio
async def test_ingest_persists_rdp_credential_success_flag(db_session):
    success_sid = f"rdp-ok-{uuid.uuid4().hex[:8]}"
    success = await ingest_sensor_event(
        db_session,
        SensorEventIn(
            sensor_type="rdp",
            attacker_ip="203.0.113.50",
            attacker_port=52506,
            sensor_port=3389,
            session_id=success_sid,
            username="administrator",
            credential_success=True,
            commands=["RDP session success"],
        ),
    )
    credential = (
        await db_session.execute(
            select(CredentialAttempt).where(CredentialAttempt.event_id == success.id)
        )
    ).scalars().first()
    assert credential is not None
    assert credential.username == "administrator"
    assert credential.success is True

    failed_sid = f"rdp-no-{uuid.uuid4().hex[:8]}"
    failed = await ingest_sensor_event(
        db_session,
        SensorEventIn(
            sensor_type="rdp",
            attacker_ip="203.0.113.50",
            attacker_port=1,
            sensor_port=3389,
            session_id=failed_sid,
            username="administrator",
            credential_success=False,
            commands=["RDP authentication failed"],
        ),
    )
    failed_credential = (
        await db_session.execute(
            select(CredentialAttempt).where(CredentialAttempt.event_id == failed.id)
        )
    ).scalars().first()
    assert failed_credential is not None
    assert failed_credential.success is False
