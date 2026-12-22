# Clean demo — isolated test environment setup (Phase 6)

To avoid contaminating the production audit, every demo uses a separate
**test tenant** (`is_test=true`).

## Test tenant

- Every user created by automated tests (`pytest`, `scripts/e2e_*.py`) has a
  username containing `test` or `e2e` → `AuditLog.is_test = true`.
- `GET /audit/logs?exclude_test=true` hides test records; `include_test=true`
  (default) shows them for debugging.
- E2E telemetry events use an `agent_id` with a test prefix and are filtered by
  `fleet.py` site `test`.

## Initialize a clean demo

```bash
# 1. Delete test data only (never real audit records)
psql -h localhost -U postgres -d aegis -c "
  DELETE FROM incident_alerts WHERE alert_id IN (SELECT id FROM alerts WHERE agent_id IN (SELECT agent_id FROM agents WHERE hostname LIKE 'test-%'));
  DELETE FROM alerts WHERE agent_id IN (SELECT agent_id FROM agents WHERE hostname LIKE 'test-%');
  DELETE FROM telemetry WHERE device_id IN (SELECT agent_id FROM agents WHERE hostname LIKE 'test-%');
  DELETE FROM agents WHERE hostname LIKE 'test-%';
  UPDATE audit_logs SET is_test = true WHERE username ILIKE '%test%' OR username ILIKE '%e2e%';
"
# 2. Or rebuild from scratch (lab only, never on a pilot with real data)
./scripts/run_integration_tests.py --collect-only  # verify -q
docker compose down -v
docker compose up -d --build
# 3. Verify the demo
curl -sk http://localhost:8000/api/v1/audit/logs?exclude_test=true | jq length
# must return only production audit records (0 on a clean install)
```

## Immutable production audit

- `audit_logs` has no API `DELETE` (read-only `GET`).
- Retention purge (`RETENTION_AUDIT_DAYS=365`) never deletes real audit records
  when `is_test=false` unless `confirm=true` and `backup_verified=true`.
- The encrypted GPG backup includes audit records and revocations.

## Tenant isolation in code

- `app/core/audit.py:log_audit(is_test=...)` infers the flag automatically.
- `app/api/v1/audit.py` filters by `is_test`.
- `conftest.py` sets `AEGIS_TENANT=test` for tests.

## Release tour (live demo, tags only)

The console page **Release Tour** (`/api/v1/demo/tour`) is generated, never
recorded: every number on it is what the API answered during a real run of the
SIEM corpus, and it exists only for a tagged release.

1. Tag the release commit: `git tag vX.Y.Z` (or pass `--tag`).
2. With the stack running and `AEGIS_API_KEY` set:
   `python scripts/demo.py --tag vX.Y.Z`.
   The script sends the same corpus used by the SIEM tests
   (`aegis-brain/tests/corpus/logs`), measures `stored`, `sigma`, `correlation`,
   `alerts` and writes `aegis-brain/demo/release-tour.json`.
3. The tag workflow runs the same script on its ephemeral stack, uploads the
   file, and the release job ships it inside the brain image and in the release
   bundle. The page is then available at that tag with no manual step.

`GET /api/v1/demo/tour` returns **404** when the image has no tour: a
development build never shows numbers it did not measure. `--dry-run` prints
the plan without sending payloads or writing files.

## Live walkthrough media (5.0)

![Aegis 5.0 live walkthrough](assets/demo/aegis-5.0-demo.gif)

The GIF is the inline preview of the live walkthrough (19.3 s, 720x450, 5 fps)
recorded against the running `aegis-w3` stack: login, dashboard, SentinelX,
ATT&CK Coverage, Firewall, DNS, Kraken wrapper, Kraken native multi-host lab
`redteam-range` start/stop, back to dashboard. Real login/SSO and live data; no
route mocks and no synthetic numbers. The WebM source
(`assets/demo/aegis-5.0-demo.webm`, 1440x900, 2.2 MB) is kept for local
playback; GitHub does not play WebM inline.

### Light theme

![Light theme dashboard](assets/demo/20-light-dashboard.png)

![Light theme SentinelX](assets/demo/20b-light-sentinelx.png)

### Mobile 390x844

![Mobile dashboard](assets/demo/21-mobile-dashboard.png)

![Mobile navigation drawer](assets/demo/21b-mobile-nav.png)

![Mobile SentinelX](assets/demo/21c-mobile-sentinelx.png)

### Kraken native multi-host lab

![Kraken native multi-host lab active](assets/demo/19-kraken-native-lab.png)

The panel shows `redteam-range` active with two hosts and four loopback
listeners; the lab is stopped before the capture ends. See
[Kraken lab](KRAKEN_LAB.md) and
[Kraken lab evidence](benchmarks/5.0/kraken-lab.md) (loopback-only listeners,
admin start/stop, bounded events and evidence export).

The full screenshot index is in [assets/demo/README.md](assets/demo/README.md).
Recapture with `frontend/scripts/capture-demo-walkthrough.mjs`; token contrast is
checked by `frontend/scripts/check-contrast.mjs`.

## Limits

- Without `AEGIS_TENANT=test`, a manual event with a normal username is written
  to production. For a demo, always create users with a `test` suffix.
