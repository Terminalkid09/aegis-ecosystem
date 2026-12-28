from __future__ import annotations

import importlib.util
from pathlib import Path

from app.schemas.schemas import SensorEventIn

MODULE_PATH = Path(__file__).resolve().parents[2] / "rdp" / "log_shipper.py"
spec = importlib.util.spec_from_file_location("rdp_log_shipper", MODULE_PATH)
assert spec and spec.loader
shipper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shipper)


def _line(commands, prefix):
    return next((item for item in commands if item.startswith(prefix)), None)


def test_parse_pam_failed_login():
    record = shipper.parse_log_line(
        "Nov 21 17:00:00 host sshd[1]: Failed password for administrator "
        "from 203.0.113.9 port 4444 ssh2"
    )
    assert record is not None
    assert record["attacker_ip"] == "203.0.113.9"
    assert record["attacker_port"] == 4444
    assert record["username"] == "administrator"
    assert record["result"] == "failed"


def test_parse_pam_accepted_login():
    record = shipper.parse_log_line(
        "Nov 21 17:00:00 host sshd[1]: Accepted password for admin "
        "from 198.51.100.7 port 5555 ssh2"
    )
    assert record is not None
    assert record["result"] == "success"
    assert record["username"] == "admin"


def test_parse_xrdp_connection_without_credentials():
    record = shipper.parse_log_line(
        "[20261121-17:00:00] [INFO ] Socket 12: AF_INET6 connection received "
        "from ::ffff:192.0.2.10 port 33333"
    )
    assert record is not None
    assert record["result"] == "connection"
    assert record["username"] is None
    assert record["attacker_ip"] == "::ffff:192.0.2.10"


def test_build_event_never_contains_password_and_is_bounded():
    record = shipper.parse_log_line(
        "Failed password for kraken from 203.0.113.50 port 2222 ssh2"
    )
    event = shipper.build_event(record, sensor_port=3389)
    assert event is not None
    assert event["sensor_type"] == "rdp"
    assert event["sensor_port"] == 3389
    assert event["attacker_port"] == 2222
    assert event["session_id"].startswith("rdp-")
    assert "password" not in event
    commands = event["commands"]
    assert all(len(item) <= 512 for item in commands)
    context = _line(commands, "context[observed]")
    assert context is not None
    assert 'protocol="rdp"' in context
    assert 'mode="real-xrdp-container"' in context
    assert 'interaction="container-service"' in context
    assert 'high_interaction="false"' in context
    assert 'vm_isolation="false"' in context
    assert f'peer="203.0.113.50:2222"' in context
    assert "RDP authentication failed" in _line(commands, "event[observed]")
    assert _line(commands, "missing[evidence]") is not None
    # The payload still validates against the frozen event schema.
    validated = SensorEventIn(**event)
    assert validated.commands == commands


def test_invalid_ip_is_rejected():
    record = shipper.parse_log_line(
        "Failed password for x from not-an-ip port 2222 ssh2"
    )
    assert record is None
    assert shipper.build_event({"attacker_ip": "not-an-ip"}) is None


def test_connection_is_not_a_command_and_dedupes_across_source_ports():
    first = shipper.parse_log_line(
        "[20261121-17:00:00] [INFO ] Socket 12: AF_INET6 connection received "
        "from ::ffff:192.0.2.10 port 33333"
    )
    second = shipper.parse_log_line(
        "[20261121-17:00:01] [INFO ] Socket 13: AF_INET6 connection received "
        "from ::ffff:192.0.2.10 port 44444"
    )
    event_a = shipper.build_event(first, sensor_port=3389)
    event_b = shipper.build_event(second, sensor_port=3389)

    assert event_a["commands"] == []
    assert event_b["commands"] == []
    assert event_a["session_id"] == event_b["session_id"]


def test_authentication_ports_are_distinct_sessions():
    first = shipper.parse_log_line(
        "Failed password for kraken from 203.0.113.50 port 2222 ssh2"
    )
    second = shipper.parse_log_line(
        "Failed password for kraken from 203.0.113.50 port 3333 ssh2"
    )

    assert shipper.build_event(first)["session_id"] != shipper.build_event(second)["session_id"]


def test_parse_real_xrdp_sesman_authfail_with_ip():
    record = shipper.parse_log_line(
        "[20261225-12:41:35] [INFO ] AUTHFAIL: user=administrator "
        "ip=::ffff:172.23.0.3 time=1798202495"
    )
    assert record is not None
    assert record["result"] == "failed"
    assert record["raw_kind"] == "authentication"
    assert record["attacker_ip"] == "::ffff:172.23.0.3"
    assert record["username"] == "administrator"
    event = shipper.build_event(record, sensor_port=3389)
    assert event is not None
    commands = event["commands"]
    assert "RDP authentication failed" in _line(commands, "event[observed]")
    assert 'username="administrator"' in _line(commands, "event[observed]")
    assert event["session_id"].startswith("rdp-")
    assert event["credential_success"] is False
    assert "password" not in event


def test_parse_real_xrdp_sesman_access_granted_with_ip_and_port():
    record = shipper.parse_log_line(
        "[20261225-12:41:48] [INFO ] ++ created session (access granted): "
        "username administrator, ip ::ffff:172.23.0.3:52506 - socket: 12"
    )
    assert record is not None
    assert record["result"] == "success"
    assert record["raw_kind"] == "session"
    assert record["attacker_ip"] == "::ffff:172.23.0.3"
    assert record["attacker_port"] == 52506
    assert record["username"] == "administrator"
    event = shipper.build_event(record, sensor_port=3389)
    assert event is not None
    assert "RDP session success" in _line(event["commands"], "event[observed]")
    assert event["attacker_port"] == 52506
    assert event["session_id"].startswith("rdp-")
    assert event["credential_success"] is True


def test_session_event_keeps_its_command():
    event = shipper.build_event(
        {
            "attacker_ip": "203.0.113.50",
            "attacker_port": 1,
            "username": "kraken",
            "result": "success",
            "source": "xrdp-sesman",
            "raw_kind": "session",
        }
    )

    assert any("RDP session success" in item for item in event["commands"])
    assert _line(event["commands"], "context[observed]") is not None


def test_unattributable_session_line_is_skipped_and_reported(monkeypatch, capsys):
    posted = []
    monkeypatch.setattr(shipper, "_post_event", lambda payload: posted.append(payload) or True)
    shipper._handle_line(
        "session started successfully for user administrator",
        "xrdp-sesman.log",
    )
    assert posted == []
    err = capsys.readouterr().err
    assert "skipped record without attributable source IP" in err


def test_context_uses_configured_profile_and_never_claims_high_interaction(monkeypatch):
    monkeypatch.setattr(shipper, "RDP_PROFILE", "smb-ad")
    record = shipper.parse_log_line(
        "Failed password for kraken from 203.0.113.50 port 2222 ssh2"
    )
    event = shipper.build_event(record, sensor_port=3389)
    context = _line(event["commands"], "context[observed]")
    assert 'profile="smb-ad"' in context
    assert 'vm_isolation="false"' in context
    assert 'high_interaction="false"' in context
    for item in event["commands"]:
        assert "Password123!" not in item
        assert "WrongPass" not in item
