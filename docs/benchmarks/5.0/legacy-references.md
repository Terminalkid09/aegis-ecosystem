# Legacy references — inventory and burn-down

Wave 1, WS-L L1. One row per file that names `aegis-guard`, `NodeTrace` or
`aegis-link`, with the decision taken for it. Generated from the tree at
`5.0/w1-removal` on 2026-12-01 with:

```bash
git grep -c -I -E 'aegis-guard|NodeTrace|aegis-link' -- <code and doc extensions>
```

**Totals today: 333 matching lines in 89 files**
(of which 92 lines in 23 files are Markdown/CSV prose:
that half is WS-D's, and `ws_check.sh l` deliberately does not count it).

The burn-down target is **0 lines in 0 files** on the code side; `ws_check.sh l`
prints it live. This file changes only when a row's decision changes.

| File | Lines | Names | Kind | Decision | Owner |
|---|---:|---|---|---|---|
| `aegis.bat` | 31 | NodeTrace, aegis-guard | build | delete the legacy build blocks | WS-L (L4) |
| `.github/workflows/ci.yml` | 27 | NodeTrace, aegis-guard, aegis-link | CI | delete the job/steps, its path filter, its artefact and every `needs:` entry | WS-L (L2) |
| `CHANGELOG.md` | 20 | NodeTrace, aegis-guard | documentation | keep the history; the `Removed` line is the gatekeeper's | gatekeeper |
| `build.bat` | 19 | NodeTrace, aegis-guard | build | delete the legacy build blocks | WS-L (L4) |
| `scripts/pack-artifacts.py` | 17 | NodeTrace, aegis-guard | script | delete the legacy branches inside the script | WS-L (L4) |
| `scripts/setup.py` | 14 | NodeTrace, aegis-guard, aegis-link | script | delete the legacy branches inside the script | WS-L (L4) |
| `docs/PLAN_5.0.md` | 12 | NodeTrace, aegis-guard, aegis-link | documentation | rewrite the prose in the same PR as the code | WS-D |
| `docs/RELEASES.md` | 12 | NodeTrace, aegis-guard | documentation | rewrite the prose in the same PR as the code | WS-D |
| `scripts/install-agents-autostart.ps1` | 10 | NodeTrace, aegis-guard | script | delete the legacy branches inside the script | WS-L (L4) |
| `docs/youtrack_tickets.csv` | 8 | NodeTrace, aegis-guard | documentation | rewrite the prose in the same PR as the code | WS-D |
| `aegis-brain/app/api/v1/discovery.py` | 7 | NodeTrace, aegis-guard | Brain code | rewrite the branch: the legacy row must stay readable, the legacy agent must not be implied | WS-A (L3 hands the edit) |
| `scripts/ws_check.sh` | 7 | NodeTrace, aegis-guard, aegis-link | script | keep — this is the counter; its extension list already excludes Markdown | WS-L |
| `aegis-agent/internal/config/config.go` | 6 | NodeTrace, aegis-guard | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-brain/app/services/telemetry_service.py` | 5 | NodeTrace, aegis-guard | Brain code | rewrite the branch: the legacy row must stay readable, the legacy agent must not be implied | WS-A (L3 hands the edit) |
| `aegis-brain/tests/test_deploy_security.py` | 5 | aegis-guard | test | adjust the assertion to the new truth, never weaken it (gatekeeper approves tests) | WS-L (L3) |
| `docker-compose.yml` | 5 | aegis-link | Compose | gatekeeper edit: service, volume, port, `AEGIS_LINK_*`; `config -q` on all four | gatekeeper |
| `scripts/audit_report.py` | 5 | NodeTrace, aegis-guard, aegis-link | script | delete the legacy branches inside the script | WS-L (L4) |
| `scripts/pilot.py` | 5 | NodeTrace, aegis-guard | script | delete the legacy branches inside the script | WS-L (L4) |
| `UPGRADING.md` | 4 | NodeTrace, aegis-link | documentation | rewrite the prose in the same PR as the code | WS-D |
| `docs/BENCHMARK.md` | 4 | NodeTrace, aegis-guard | documentation | rewrite the prose in the same PR as the code | WS-D |
| `docs/RELEASE_GATE_4.3.md` | 4 | NodeTrace | documentation | keep — a historical measurement is not a live reference | none |
| `docs/THREAT_MODEL.md` | 4 | NodeTrace, aegis-link | documentation | rewrite the prose in the same PR as the code | WS-D |
| `scripts/ha_failure_drill.sh` | 4 | aegis-link | script | delete the legacy branches inside the script | WS-L (L4) |
| `SECURITY.md` | 3 | NodeTrace, aegis-guard, aegis-link | documentation | rewrite the prose in the same PR as the code | WS-D |
| `aegis-agent/internal/agent/agent_test.go` | 3 | aegis-guard | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-brain/app/api/schemas/common.py` | 3 | NodeTrace | Brain code | rewrite the branch: the legacy row must stay readable, the legacy agent must not be implied | WS-A (L3 hands the edit) |
| `scripts/bench_agent_ab.py` | 3 | NodeTrace, aegis-guard | script | delete the legacy branches inside the script | WS-L (L4) |
| `scripts/link_load.py` | 3 | aegis-link | script | delete the file with its driver | WS-L (L4) |
| `scripts/live_agent_profiles.py` | 3 | aegis-guard | script | delete the legacy branches inside the script | WS-L (L4) |
| `scripts/release-smoke.py` | 3 | aegis-guard | script | delete the legacy branches inside the script | WS-L (L4) |
| `CONTRIBUTING.md` | 2 | aegis-guard, aegis-link | documentation | rewrite the prose in the same PR as the code | WS-D |
| `aegis-agent/internal/config/config_test.go` | 2 | NodeTrace, aegis-guard | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-agent/internal/update/manager_test.go` | 2 | aegis-guard | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-brain/app/api/v1/nodetrace.py` | 2 | NodeTrace | Brain code | delete the file | WS-L (L3) |
| `aegis-brain/app/api/v1/telemetry.py` | 2 | NodeTrace, aegis-guard | Brain code | rewrite the branch: the legacy row must stay readable, the legacy agent must not be implied | WS-A (L3 hands the edit) |
| `aegis-brain/app/services/playbook_engine.py` | 2 | aegis-guard | Brain code | rewrite the branch: the legacy row must stay readable, the legacy agent must not be implied | WS-A (L3 hands the edit) |
| `aegis-brain/tests/test_alert_policy.py` | 2 | NodeTrace | test | adjust the assertion to the new truth, never weaken it (gatekeeper approves tests) | WS-L (L3) |
| `aegis-ebpf/README.md` | 2 | NodeTrace | agent schema | reword the comment/schema description only | WS-S |
| `docker-compose.ha.yml` | 2 | aegis-link | Compose | gatekeeper edit: service, volume, port, `AEGIS_LINK_*`; `config -q` on all four | gatekeeper |
| `docs/HA.md` | 2 | aegis-link | documentation | rewrite the prose in the same PR as the code | WS-D |
| `docs/OPERATIONS.md` | 2 | NodeTrace, aegis-link | documentation | rewrite the prose in the same PR as the code | WS-D |
| `docs/PILOT_RUNBOOK.md` | 2 | aegis-guard | documentation | rewrite the prose in the same PR as the code | WS-D |
| `docs/archive/benchmarks-4.3/agents-ab.json` | 2 | aegis-guard | documentation | keep — a historical measurement is not a live reference | none |
| `docs/archive/benchmarks-4.3/link-load-50k.md` | 2 | aegis-link | documentation | keep — a historical measurement is not a live reference | none |
| `docs/runbooks/agent-compromised.md` | 2 | NodeTrace | documentation | rewrite the prose in the same PR as the code | WS-D |
| `infra/prometheus/prometheus.yml` | 2 | aegis-link | observability | delete the scrape target | WS-L |
| `scripts/gen_sbom.py` | 2 | aegis-guard, aegis-link | script | delete the legacy branches inside the script | WS-L (L4) |
| `scripts/release-bundle.py` | 2 | NodeTrace, aegis-link | script | delete the legacy branches inside the script | WS-L (L4) |
| `.github/workflows/packaging.yml` | 1 | aegis-link | CI | delete the job/steps, its path filter, its artefact and every `needs:` entry | WS-L (L2) |
| `README.md` | 1 | aegis-link | documentation | rewrite the prose in the same PR as the code | WS-D |
| `aegis-agent/cmd/aegis-agent/guard_live_test.go` | 1 | NodeTrace | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-agent/internal/agent/agent.go` | 1 | NodeTrace | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-agent/internal/agent/lock.go` | 1 | NodeTrace | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-agent/internal/config/derive_test.go` | 1 | NodeTrace | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-agent/internal/identity/secret.go` | 1 | NodeTrace | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-agent/internal/identity/token.go` | 1 | NodeTrace | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-agent/internal/kernel/probe.go` | 1 | NodeTrace | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-agent/internal/telemetry/telemetry.go` | 1 | NodeTrace | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-agent/internal/transport/client.go` | 1 | NodeTrace | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-agent/internal/update/manager.go` | 1 | NodeTrace | agent code | delete the dead config branch and the legacy test string, no behaviour change | WS-G (gatekeeper approves the file) |
| `aegis-brain/alembic/versions/0007_modern_deploy_total.py` | 1 | aegis-guard | migration | keep — migration history, no new migration (C4) | none |
| `aegis-brain/alembic/versions/0019_alert_evidence.py` | 1 | NodeTrace | migration | keep — migration history, no new migration (C4) | none |
| `aegis-brain/app/api/v1/enroll.py` | 1 | aegis-guard | Brain code | rewrite the branch: the legacy row must stay readable, the legacy agent must not be implied | WS-A (L3 hands the edit) |
| `aegis-brain/app/database/models.py` | 1 | aegis-guard | Brain code | rewrite the branch: the legacy row must stay readable, the legacy agent must not be implied | WS-A (L3 hands the edit) |
| `aegis-brain/app/services/alert_policy.py` | 1 | NodeTrace | Brain code | rewrite the branch: the legacy row must stay readable, the legacy agent must not be implied | WS-A (L3 hands the edit) |
| `aegis-brain/app/services/enrollment.py` | 1 | aegis-guard | Brain code | rewrite the branch: the legacy row must stay readable, the legacy agent must not be implied | WS-A (L3 hands the edit) |
| `aegis-brain/app/services/telegram_notifier.py` | 1 | NodeTrace | Brain code | rewrite the branch: the legacy row must stay readable, the legacy agent must not be implied | WS-A (L3 hands the edit) |
| `aegis-brain/tests/integration/test_nodetrace.py` | 1 | NodeTrace | test | adjust the assertion to the new truth, never weaken it (gatekeeper approves tests) | WS-L (L3) |
| `aegis-brain/tests/integration/test_syslog_listener.py` | 1 | aegis-link | test | adjust the assertion to the new truth, never weaken it (gatekeeper approves tests) | WS-L (L3) |
| `aegis-brain/tests/stress_test_locust.py` | 1 | NodeTrace | test | adjust the assertion to the new truth, never weaken it (gatekeeper approves tests) | WS-L (L3) |
| `aegis-brain/tests/test_ingest_batch_resilience.py` | 1 | NodeTrace | test | adjust the assertion to the new truth, never weaken it (gatekeeper approves tests) | WS-L (L3) |
| `aegis-brain/tests/test_pki.py` | 1 | aegis-guard | test | adjust the assertion to the new truth, never weaken it (gatekeeper approves tests) | WS-L (L3) |
| `aegis-brain/tests/test_release_bundle.py` | 1 | aegis-guard | test | adjust the assertion to the new truth, never weaken it (gatekeeper approves tests) | WS-L (L3) |
| `aegis-ebpf/event.schema.json` | 1 | NodeTrace | agent schema | reword the comment/schema description only | WS-S |
| `docker-compose.observability.yml` | 1 | aegis-link | Compose | gatekeeper edit: service, volume, port, `AEGIS_LINK_*`; `config -q` on all four | gatekeeper |
| `docker-compose.prod.yml` | 1 | aegis-link | Compose | gatekeeper edit: service, volume, port, `AEGIS_LINK_*`; `config -q` on all four | gatekeeper |
| `docs/PLAN_4.4.md` | 1 | NodeTrace | documentation | rewrite the prose in the same PR as the code | WS-D |
| `docs/PRODUCTION_VALIDATION.md` | 1 | aegis-link | documentation | rewrite the prose in the same PR as the code | WS-D |
| `docs/ROADMAP_LIVE_VALIDATION.md` | 1 | NodeTrace | documentation | rewrite the prose in the same PR as the code | WS-D |
| `docs/benchmarks/5.0/index.md` | 1 | aegis-link | documentation | rewrite the prose in the same PR as the code | WS-D |
| `docs/os-validation/NOT-RUN.md` | 1 | NodeTrace | documentation | rewrite the prose in the same PR as the code | WS-D |
| `docs/os-validation/README.md` | 1 | NodeTrace | documentation | rewrite the prose in the same PR as the code | WS-D |
| `packaging/windows/server/ak.ps1` | 1 | aegis-link | packaging | remove the unit and its env block; keep the package name (C7) | WS-L (L4) |
| `scripts/build-server-deb.sh` | 1 | aegis-link | script | delete the legacy branches inside the script | WS-L (L4) |
| `scripts/build-server-msi.ps1` | 1 | aegis-link | script | delete the legacy branches inside the script | WS-L (L4) |
| `scripts/dev_preflight.py` | 1 | aegis-guard | script | delete the legacy branches inside the script | WS-L (L4) |
| `scripts/generate_diagrams.py` | 1 | aegis-link | script | delete the legacy branches inside the script | WS-L (L4) |
| `scripts/soak_7d.py` | 1 | aegis-link | script | delete the legacy branches inside the script | WS-L (L4) |
| `scripts/test-installers.ps1` | 1 | aegis-guard | script | delete the legacy branches inside the script | WS-L (L4) |

## Order the rows are worked in

1. **CI and build entry points** (`ci.yml`, `aegis.bat`, `build.bat`): until they stop
   naming the legacy trees, every later deletion leaves a red pipeline.
2. **`scripts/ws_check.sh` never drops to 0 by accident**: it is the counter, not a
   reference to remove. The number it prints is the burn-down.
3. **Compose and packaging are gatekeeper edits**, requested in the PR, not made
   inside the deletion commit.
4. **Brain code and tests after the directories are unreferenced**, so an assertion
   changes once, against the final truth.
5. **Docs last** (WS-D), in the same PR as the code they describe — a doc that
   describes a module that no longer exists is a defect on the same list as a
   failing test.

## What is deliberately kept

- `docs/archive/**` — policy: the archive is history.
- `docs/archive/benchmarks-4.3/**`, `docs/RELEASE_GATE_4.3.md` — a measurement of what 4.3
  shipped, not a claim about 5.0.
- `aegis-brain/alembic/versions/**` — migrations are history (C4). No new migration
  drops tables.
- `syslog_events` and its migration — the table stays: A7 gives it a writer.
- Redis keys (`aegis:events`, `aegis:commands:*`, rate-limit, blacklist) — Decision 5
  removes Link's *access*, not the state.

## Count log

| Date | Lines | Files | What happened |
|---|---:|---:|---|
| 2026-12-01 | 333 | 89 | L1 inventory, before any deletion |
