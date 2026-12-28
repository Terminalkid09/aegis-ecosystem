"""Isolated proof scripts must verify their own cleanup, not global Docker churn."""
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPTS))

from isolated_docker import cleanup_evidence  # noqa: E402

PROOF_SCRIPTS = (
    "k2_real_integration.py",
    "k2_s3_real_integration.py",
    "k3_rdp_live_probe.py",
    "k5_browser_smoke.py",
    "k6_backup_restore_drill.py",
    "benchmark_kraken.py",
)


def test_cleanup_evidence_ignores_external_container_churn():
    result = cleanup_evidence(
        "kraken-s3it",
        ["aegis-w3-kraken", "aegis-postgres"],
        ["aegis-w3-kraken", "brainv5-verify-pg"],
        {"containers": [], "volumes": [], "networks": []},
    )
    assert result["shared_stack"]["unchanged"] is False
    assert result["shared_stack"]["added_outside"] == ["brainv5-verify-pg"]
    assert result["shared_stack"]["removed_outside"] == ["aegis-postgres"]
    assert result["cleanup"]["own_running"] == []
    assert result["cleanup"]["clean"] is True


def test_cleanup_evidence_fails_on_own_leftovers_or_running_prefix():
    leftovers = {"containers": ["kraken-rdpit-abc-pg"], "volumes": [], "networks": []}
    result = cleanup_evidence("kraken-rdpit", [], [], leftovers)
    assert result["cleanup"]["clean"] is False

    result = cleanup_evidence(
        "kraken-rdpit", [], ["kraken-rdpit-abc-api"], {"containers": [], "volumes": [], "networks": []}
    )
    assert result["cleanup"]["own_running"] == ["kraken-rdpit-abc-api"]
    assert result["cleanup"]["clean"] is False

    # A different Kraken stack (shared or another test) is not our resource.
    result = cleanup_evidence(
        "kraken-rdpit", [], ["aegis-w3-kraken"], {"containers": [], "volumes": [], "networks": []}
    )
    assert result["cleanup"]["own_running"] == []
    assert result["cleanup"]["clean"] is True


def test_proof_scripts_do_not_assert_global_shared_stack_equality():
    for name in PROOF_SCRIPTS:
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        assert "cleanup_evidence(" in text, name
        assert 'assert evidence["shared_stack"]["unchanged"]' not in text, name
