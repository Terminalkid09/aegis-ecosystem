"""Evidenza di attestazione valida per i test (target-bound e fresca)."""
from datetime import datetime, timezone


def attestation_evidence(remediation, **overrides):
    evidence = {
        "target": remediation.target,
        "observed_state": "expected_state_confirmed",
        "method": "endpoint_verification",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "agent_id": str(remediation.agent_id),
        "alert_id": remediation.alert_id,
        "remediation_id": remediation.id,
    }
    evidence.update(overrides)
    return evidence
