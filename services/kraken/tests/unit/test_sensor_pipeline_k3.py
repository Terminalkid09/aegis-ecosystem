"""K3 sensor pipeline residuals: redaction, replay, telemetry visibility, secrets."""
import json
import uuid

import pytest
from sqlalchemy import delete, func, select

from app.core import metrics as kraken_metrics
from app.core.config import settings
from app.core.redaction import MAX_TEXT, redact_command
from app.models.models import (
    AttackCommand,
    AttackEvent,
    CredentialAttempt,
    Outbox,
    SensorTelemetry,
)
from app.schemas.schemas import SensorEventIn
from app.services import attack_service
from app.services.attack_service import get_session_timeline, ingest_sensor_event
from honeypot import runner, telemetry
from honeypot.sensors import ssh_sensor


@pytest.fixture(autouse=True)
def _reset_telemetry():
    telemetry.reset()
    yield
    telemetry.reset()


@pytest.fixture(autouse=True)
async def _clean_pipeline_rows(db_session):
    async def wipe():
        await db_session.execute(
            delete(SensorTelemetry).where(SensorTelemetry.node_id.like("k3-%"))
        )
        await db_session.execute(
            delete(Outbox).where(Outbox.event_id.like("%k3-pipe-%"))
        )
        events = (
            await db_session.execute(
                select(AttackEvent).where(AttackEvent.session_id.like("k3-pipe-%"))
            )
        ).scalars().all()
        for event in events:
            await db_session.execute(
                delete(AttackCommand).where(AttackCommand.event_id == event.id)
            )
            await db_session.execute(
                delete(CredentialAttempt).where(CredentialAttempt.event_id == event.id)
            )
            await db_session.execute(
                delete(AttackEvent).where(AttackEvent.id == event.id)
            )
        await db_session.commit()

    await wipe()
    yield
    await wipe()


def _metric(name, labels=None):
    return kraken_metrics.registry.get_sample_value(name, labels) or 0.0


def test_redaction_masks_cookie_header_url_credentials_and_session_tokens():
    assert redact_command(
        "curl -H 'Cookie: sessionid=abc123; theme=dark' http://198.51.100.4/x"
    ) == "curl -H 'Cookie: ***' http://198.51.100.4/x"
    assert redact_command(
        "git clone https://alice:ghp_secret@example.com/repo.git"
    ) == "git clone https://alice:***@example.com/repo.git"
    assert redact_command(
        "curl 'https://h.test/login?sessionid=abc123&x=1'"
    ) == "curl 'https://h.test/login?sessionid=***&x=1'"
    assert redact_command(
        "POST /login with csrftoken=csrf-secret; keep=yes"
    ) == "POST /login with csrftoken=***; keep=yes"
    combined = redact_command(
        "curl -H 'Cookie: sessionid=abc123' --token=csrf-secret "
        "https://alice:ghp_secret@example.com/x"
    )
    for secret in ("abc123", "ghp_secret", "csrf-secret"):
        assert secret not in combined
    assert redact_command("https://host.example:8080/path") == "https://host.example:8080/path"


def test_redaction_masks_unterminated_quotes_cut_by_text_limit():
    secret = "S" * (MAX_TEXT + 64)
    cases = [
        'password="' + secret,
        "Cookie: '" + secret,
        "export API_TOKEN='" + secret,
        "--password \"" + secret,
        "redis-cli -a '" + secret,
        "sshpass -p \"" + secret,
    ]
    for raw in cases:
        safe = redact_command(raw)
        assert "S" * 32 not in safe
        assert "***" in safe


@pytest.mark.asyncio
async def test_timeline_provenance_redaction_and_replay_are_deterministic(
    db_session, monkeypatch
):
    monkeypatch.setattr(settings, "AEGIS_INGEST_ENABLED", True)
    sent = []

    async def capture(payload):
        sent.append(payload)

    monkeypatch.setattr(attack_service.telegram_service, "send_alert", capture)
    sid = f"k3-pipe-{uuid.uuid4().hex[:10]}"
    raw_ntlm = "alice::CORP:0011223344556677:" + "ab" * 32
    payload = SensorEventIn(
        sensor_type="smb",
        attacker_ip="203.0.113.88",
        attacker_port=44444,
        sensor_port=445,
        session_id=sid,
        username="alice",
        password="plain-password-never-stored",
        ntlm_hash=raw_ntlm,
        credential_success=True,
        commands=[
            "id",
            "curl -H 'Cookie: sessionid=cookie-secret' https://alice:ghp_secret@example.com/x",
            "tool --token=token-secret",
        ],
    )

    first = await ingest_sensor_event(db_session, payload)
    second = await ingest_sensor_event(db_session, payload)
    assert second.id == first.id
    command_count = await db_session.scalar(
        select(func.count(AttackCommand.id)).where(AttackCommand.event_id == first.id)
    )
    assert command_count == 3
    outbox_rows = (
        await db_session.execute(
            select(Outbox).where(Outbox.event_id.like(f"%{sid}%"))
        )
    ).scalars().all()
    assert outbox_rows

    stored_commands = (
        await db_session.execute(
            select(AttackCommand.command)
            .where(AttackCommand.event_id == first.id)
            .order_by(AttackCommand.id)
        )
    ).scalars().all()
    assert stored_commands == [
        "id",
        "curl -H 'Cookie: ***' https://alice:***@example.com/x",
        "tool --token=***",
    ]
    credential = (
        await db_session.execute(
            select(CredentialAttempt).where(CredentialAttempt.event_id == first.id)
        )
    ).scalars().first()
    assert credential.password.startswith("hmac-sha256:")
    assert credential.password != "plain-password-never-stored"
    assert credential.ntlm_hash == raw_ntlm

    timeline = await get_session_timeline(db_session, sid)
    provenance = timeline["provenance"]
    assert provenance["observed"]
    assert provenance["inferred"]
    assert provenance["not_observed"]
    assert "insert times" in provenance["capture_model"]
    assert timeline["items"][0]["data"]["session_id"] == sid
    assert [item["kind"] for item in timeline["items"]] == [
        "session", "credential", "command", "command", "command"
    ]
    assert timeline["items"][1]["data"]["ntlm_hash_present"] is True
    # Rows redacted at ingest are already safe in storage; the per-item flag
    # only marks legacy rows masked while reading the timeline.
    assert [item["data"]["redacted"] for item in timeline["items"] if item["kind"] == "command"] == [
        False, False, False
    ]
    serialized_timeline = json.dumps(timeline)
    for secret in (
        "plain-password-never-stored", "cookie-secret", "ghp_secret",
        "token-secret", raw_ntlm,
    ):
        assert secret not in serialized_timeline
    # Telegram receives no password or NTLM material.
    assert sent
    assert "password" not in sent[0]
    assert "ntlm_hash" not in sent[0]
    assert "plain-password-never-stored" not in json.dumps(sent[0])
    assert raw_ntlm not in json.dumps(sent[0])
    # Outbox carries redacted commands and no password/NTLM material.
    outbox_text = json.dumps([row.payload for row in outbox_rows])
    for secret in (
        "plain-password-never-stored", "cookie-secret", "ghp_secret",
        "token-secret", raw_ntlm,
    ):
        assert secret not in outbox_text


@pytest.mark.asyncio
async def test_ingest_endpoint_replay_and_malformed_inputs(
    client, db_session, analyst_auth_headers
):
    sid = f"k3-pipe-api-{uuid.uuid4().hex[:8]}"
    headers = {"X-Internal-API-Key": settings.INTERNAL_API_KEY}
    body = {
        "sensor_type": "http",
        "attacker_ip": "203.0.113.90",
        "attacker_port": 44445,
        "sensor_port": 8080,
        "session_id": sid,
        "commands": ["GET /login?password=api-secret HTTP/1.1"],
    }
    first = await client.post("/api/v1/events/ingest", headers=headers, json=body)
    assert first.status_code == 201, first.text
    first_id = first.json()["id"]
    replay = await client.post("/api/v1/events/ingest", headers=headers, json=body)
    assert replay.status_code == 201, replay.text
    assert replay.json()["id"] == first_id
    count = await db_session.scalar(
        select(func.count(AttackCommand.id)).where(AttackCommand.event_id == first_id)
    )
    assert count == 1
    timeline = await client.get(
        f"/api/v1/events/{sid}/timeline", headers=analyst_auth_headers
    )
    assert timeline.status_code == 200
    assert timeline.json()["items"][0]["data"]["session_id"] == sid
    assert "api-secret" not in timeline.text

    malformed = [
        {**body, "session_id": f"k3-pipe-bad-{i}", **override}
        for i, override in enumerate([
            {"sensor_type": "bogus"},
            {"attacker_ip": "not-an-ip"},
            {"session_id": "short"},
            {"attacker_port": 0},
            {"commands": "not-a-list"},
        ])
    ]
    for item in malformed:
        res = await client.post("/api/v1/events/ingest", headers=headers, json=item)
        assert res.status_code == 422, (item, res.text)
        if isinstance(item.get("session_id"), str) and item["session_id"].startswith("k3-pipe-bad-"):
            existing = await db_session.scalar(
                select(AttackEvent.id).where(AttackEvent.session_id == item["session_id"])
            )
            assert existing is None


@pytest.mark.asyncio
async def test_post_ingest_records_http_422_as_visible_drop(monkeypatch):
    class _Resp:
        status_code = 422

    class _Client:
        async def post(self, url, json=None, headers=None):
            return _Resp()

    async def _get():
        return _Client()

    monkeypatch.setattr(ssh_sensor, "_get_http_client", _get)
    monkeypatch.setattr(ssh_sensor, "_API_BASE", "http://kraken.test/api/v1")
    assert await ssh_sensor._post_ingest({"sensor_type": "http"}) is False
    entry = {e["sensor"]: e for e in telemetry.snapshot()}["http"]
    assert entry["events_dropped"] == 1
    assert entry["last_error"] == "http_422"
    assert entry["last_ingest_ok"] is False


@pytest.mark.asyncio
async def test_disabled_profile_stays_visible_and_unknown_bucket_is_kept(
    client, viewer_auth_headers, monkeypatch
):
    key = "k3-internal-key-" + "z" * 32
    monkeypatch.setattr(settings, "INTERNAL_API_KEY", key)
    headers = {"X-Internal-API-Key": key}

    empty_report = {
        "node_id": "k3-empty-node",
        "profile": "empty",
        "version": "1.0.0",
        "enabled": [],
        "sensors": [],
    }
    res = await client.post("/api/v1/sensors/telemetry", json=empty_report, headers=headers)
    assert res.status_code == 200
    assert res.json() == {"status": "ok", "node_id": "k3-empty-node", "sensors": 0}
    listing = await client.get(
        "/api/v1/ops/sensors/telemetry", headers=viewer_auth_headers
    )
    assert listing.status_code == 200
    node = next(n for n in listing.json()["nodes"] if n["node_id"] == "k3-empty-node")
    assert node["status"] == "online"
    assert node["enabled"] == []
    assert len(node["sensors"]) == len(telemetry.KNOWN_SENSORS)
    assert {item["status"] for item in node["sensors"]} == {"disabled"}
    assert {item["reason"] for item in node["sensors"]} == {"not in profile"}
    assert _metric("kraken_sensor_listener_up", {"sensor": "ssh"}) == 0.0

    unknown_report = {
        "node_id": "k3-unknown-node",
        "profile": "web-api",
        "version": "1.0.0",
        "enabled": ["http"],
        "sensors": [
            {"sensor": "http", "listener_up": True, "events_ingested": 1},
            {
                "sensor": "unknown",
                "events_dropped": 2,
                "last_error": "http_422",
            },
        ],
    }
    res = await client.post("/api/v1/sensors/telemetry", json=unknown_report, headers=headers)
    assert res.status_code == 200
    assert res.json()["sensors"] == 2
    listing = await client.get(
        "/api/v1/ops/sensors/telemetry", headers=viewer_auth_headers
    )
    node = next(n for n in listing.json()["nodes"] if n["node_id"] == "k3-unknown-node")
    by_name = {item["sensor"]: item for item in node["sensors"]}
    assert by_name["unknown"]["events_dropped"] == 2
    assert by_name["unknown"]["last_error"] == "http_422"
    assert by_name["unknown"]["status"] == "disabled"
    assert by_name["http"]["status"] == "listening"
    assert _metric("kraken_sensor_events_dropped", {"sensor": "unknown"}) == 2.0

    # A sensor removed from a later snapshot is deleted and its gauges reset.
    res = await client.post(
        "/api/v1/sensors/telemetry",
        json={"node_id": "k3-unknown-node", "enabled": ["http"], "sensors": [
            {"sensor": "http", "listener_up": True, "events_ingested": 1}
        ]},
        headers=headers,
    )
    assert res.status_code == 200
    assert _metric("kraken_sensor_events_dropped", {"sensor": "unknown"}) == 0.0
    assert _metric("kraken_sensor_listener_up", {"sensor": "unknown"}) == 0.0


@pytest.mark.asyncio
async def test_enrolled_heartbeat_ignores_malformed_config_without_posting(monkeypatch):
    class _BadJsonResponse:
        status_code = 200

        def json(self):
            raise ValueError("not json")

    class _BadVersionResponse:
        status_code = 200

        def json(self):
            return {"version": "not-an-int", "config": {}}

    class _Client:
        def __init__(self, response):
            self.response = response
            self.calls = []

        async def get(self, url, headers=None):
            self.calls.append(("GET", url))
            return self.response

        async def post(self, url, json=None, headers=None):
            self.calls.append(("POST", url))
            return self.response

    monkeypatch.setenv("SENSOR_NODE_ID", "node-1")
    monkeypatch.setenv("SENSOR_KEY", "ks_test_key")
    for response in (_BadJsonResponse(), _BadVersionResponse()):
        client = _Client(response)
        assert await runner._enrolled_heartbeat(client, "web-api", ["http"]) is None
        assert [call[0] for call in client.calls] == ["GET"]
def test_redaction_masks_login_form_password_fields():
    cases = (
        "POST /login body_sample=user=alice&password=body-secret",
        "POST /login body_sample=user=alice&pass=short-secret",
        "POST /RDWeb/Pages/en-US/login.aspx body_sample=DomainUserName=CORP%5Cerin&UserPass=rd-secret",
        "login passcode=otp-secret",
        "login passphrase=phrase-secret",
    )
    combined = " ".join(cases)
    safe = redact_command(combined)
    for secret in (
        "body-secret", "short-secret", "rd-secret", "otp-secret", "phrase-secret",
    ):
        assert secret not in safe
    assert "UserPass=***" in safe
def test_redaction_masks_json_login_fields():
    raw = (
        '{"username":"alice","password":"json-secret","ok":true} '
        '{"UserPass":"json-pass-secret"} '
        '{"api_key":"json-key-secret"}'
    )
    safe = redact_command(raw)
    for secret in ("json-secret", "json-pass-secret", "json-key-secret"):
        assert secret not in safe
    assert '"password":***' in safe
    assert '"UserPass":***' in safe
    assert '"api_key":***' in safe
