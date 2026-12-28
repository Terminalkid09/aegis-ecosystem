# Brain: alerts and incidents close only after verified remediation

date: 2026-12-25
commit: working tree on `feat/brain`, base `532eda333aa5800a2814e0b395e6f74494ecaf3c` (no commits created)
image tag: source tree (no container image rebuilt)
host: Windows 11 dev host, Python 3.15.2, Docker Desktop; disposable Postgres 16-alpine on `127.0.0.1:25432` and Redis 7-alpine on `127.0.0.1:26379` (project `aegis-brain-it-20261225`, created for this run and removed afterwards)

command:
- `cd aegis-brain && ../../../.venv315/Scripts/python.exe -m pytest tests -q` with `TEST_DATABASE_URL`/`DATABASE_URL` on the disposable `aegis_test` database, `REDIS_URL=redis://127.0.0.1:26379/0`, `AEGIS_TEST_REDIS_URL=redis://127.0.0.1:26379/15`, `REQUIRE_INTEGRATION=1`, and `AEGIS_ENROLL_TOKEN_FILE` unset -> exit 0
- targeted phase 1 run: `pytest tests/test_alert_policy.py tests/test_alert_resolve_truth.py tests/integration/test_telemetry.py -q` (same disposable environment) -> exit 0
- E2E: `python -m uvicorn app.main:app --host 127.0.0.1 --port 28091` with the disposable DB/Redis, real Alembic `upgrade head`, `python -m app.admin bootstrap admin@aegis.local ...`; HTTP script `e2e_phase1.py` (scratch, not committed) -> exit 0
- `python -m ruff check` on the 9 changed Python files -> exit 0; `python -m ruff check app tests` -> exit 1 (10 pre-existing `F401` in files outside this change)
- `python -m bandit -q` on the changed app surface -> 16 Low `B110` (`try/except: pass`) already present in the touched legacy files, 0 Medium/High; the new helper has no findings

raw output:
- `raw/brain-phase1-tests-2026-12-25.txt`: full Brain suite, **1100 passed, 8 skipped, 28 warnings in 125.67s**
- `raw/brain-phase1-e2e-2026-12-25.txt`: E2E PASS log and final JSON summary

result:
- Phase 1 targeted tests: **36 passed** (resolve without remediation and no implicit kill; refusal for `pending/queued/completed/executed/failed/rolled_back/expired`; accept for `ok/success/verified`; ACK scoped to alert+agent and non-resolving; failed ACK keeps block; bulk resolve skips unverified and mutes 0; viewer/responder 403, analyst/admin 200; idempotent resolve; incident closure guard; remediation classification).
- Full Brain suite: **1100 passed, 8 skipped** on the final code tree.
- Live E2E against a running Brain: health ready 200; login/enroll/telemetry/alert/incident real HTTP calls; incident with open alert -> **409**; resolve alert -> **200** with `is_resolved=true`, `process_killed=false`, `triage_muted_seconds=0`; incident resolved -> 200 with `resolved_at`; queued remediation -> resolve **409** and incident close **409**; agent ACK `KILL_PROCESS ok` -> 200, alert still unresolved; resolve then **200**; incident closed **200**; audit rows contain `refused_unverified_remediation`, `resolved`, `remediation_ack`, and 2 `refused_unverified_closure`; Redis scan `sup:triage:*` -> empty; second resolve -> 200 idempotent.
- Docker cleanup: containers, network `aegis-brain-it-20261225_default` and volume `aegis-brain-it-20261225_pgdata` removed by exact project/volume name; existing stacks (`aegisfe-e2e`, `aegis-w3`, `aegis`, `aegis-ui-*`) were not stopped, rebuilt or modified.

changes measured:
- `PATCH /api/v1/telemetry/alerts/{id}/resolve` no longer sends `KILL_PROCESS` and no longer creates a 7-day triage suppression; it requires `triage` permission, locks the alert, rejects with 409 + audit when any linked remediation is not verified, and records actor, `decided_at`, and remediation evidence in audit.
- `_skip_new_alert` applies only the explicit lab process allowlist; the 1-hour ingest cooldown (`ALERT_SUPPRESS_TTL=3600`) remains anti-storm and does not hide repeat detections after triage. Reopen clears only the ingest cooldown.
- Remediation enqueue writes `queued` (`redis_consumer.py`, `playbook_engine._send_agent_command`); only `ok`/`success`/`verified` are treated as verified outcomes. ACK updates the remediation matched by `alert_id` + authenticated `agent_id` under lock and does not resolve the alert.
- `PATCH /api/v1/soc/incidents/{id}` refuses `resolved`/`closed` with 409 while linked alerts are unresolved or linked remediations are unverified, and audits the refusal before returning.
- API response shape and DB migrations were not changed: legacy `ResolveAlertResponse` fields remain at 0/false for C1 compatibility.

does not prove:
- Real agent execution, command delivery, firewall/host apply, rollback, or process kill on a Windows/Linux target: the E2E seeds a `queued` remediation row directly in the disposable DB and exercises the real ACK HTTP endpoint; it proves Brain API/DB/Redis state, authorization, audit and refusal behavior, not endpoint enforcement.
- Multi-worker concurrency or lock contention: the E2E used one uvicorn process; integration tests cover lock usage at the code path level.
- Frontend/UI rendering of the changed error/audit fields (frontend not modified and not viewed).
- The 8 skipped tests are not counted as passes; their existing skip conditions were not changed by this task.
- SentinelX/OSINT, SIEM, disposition classification, and the later remediation rollback/apply vertical slice are outside this phase and were not tested here.
