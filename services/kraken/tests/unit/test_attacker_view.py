from app.services.attacker_view import build_attacker_view, interpret_action, SENSOR_VIEWS
from honeypot import identity


def test_sensor_views_cover_all_nine_decoy_hosts():
    assert len(SENSOR_VIEWS) == 9
    hosts = {view["sensor"]: view["hostname"] for view in SENSOR_VIEWS}
    assert hosts["ssh"] == identity.HOSTNAMES["ssh"]
    assert hosts["redis"] == identity.HOSTNAMES["redis"]
    assert all(view["why_attacker_targets"] for view in SENSOR_VIEWS)


def test_interpret_action_maps_discovery_and_credentials():
    discovery = interpret_action("whoami && uname -a", "ssh", "command")
    assert discovery["id"] == "T1033"
    assert discovery["tactic"] == "Discovery"
    credential = interpret_action("credential attempt for admin", "ssh", "credential")
    assert credential["id"] == "T1110"


def test_build_attacker_view_enriches_without_leaking_secrets():
    payload = {
        "items": [
            {
                "timestamp": "2026-01-01T00:00:00+00:00",
                "session_id": "s1",
                "attacker_ip": "203.0.113.9",
                "sensor_type": "mysql",
                "kind": "command",
                "summary": "select * from users",
                "redacted": False,
            },
            {
                "timestamp": "2026-01-01T00:00:01+00:00",
                "session_id": "s1",
                "attacker_ip": "203.0.113.9",
                "sensor_type": "ssh",
                "kind": "credential",
                "summary": "credential attempt for root (accepted decoy)",
            },
        ],
        "counts": {"by_sensor": {"mysql": 1, "ssh": 1}, "by_kind": {"command": 1, "credential": 1}},
    }
    view = build_attacker_view(payload)
    assert view["counts"]["actions"] == 2
    assert view["counts"]["by_tactic"]["Collection"] == 1
    assert view["counts"]["by_technique"]["T1110"] == 1
    assert view["what_attacker_sees"]["estate"]["domain"] == identity.DOMAIN
    assert "password" not in view["actions"][1]
