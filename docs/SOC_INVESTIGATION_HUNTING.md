# SOC investigation and hunting workspace

Status: 2027-01-02. Backend/API/test implementation for the SOC L2 analyst loop
and UI integration in the SOC Workbench page and Log Sources. Priority-2 SIEM
slices (correlation rules, detection lifecycle/backtest, scheduled hunts, ingest
SLO/history) are documented below. The UI exposes correlation rules/matches,
scheduled hunts, detection proposals and ingest-health/SLO/history; background
worker/scheduler daemon, automatic snapshot capture and retention trend remain
separate follow-up work.

## What it covers

The feature adds three linked capabilities on top of the existing `timeline`,
`siem_store`, `alerts`, `flow_records` and `incidents` stores. It does not
copy telemetry and it never changes firewall, DNS, alert or detection rules.

### A. Alert-centric investigation

`GET /api/v1/soc/alerts/{alert_id}/investigation`

- Configurable UTC window (`hours`, or explicit `since`/`until`). The default
  window is the last 24 hours before `now`; if the default window does not
  contain the alert, the window is anchored around the alert and the response
  says `window.anchor = "alert"`.
- Reuses `timeline.query_timeline` for deception/incident context and
  `siem_store._row_out` for targeted SIEM serialization.
- Focused SIEM query runs only for the alert's normalized process, file,
  hash, domain, IP and user observables (plus the alert PID on the same host),
  bounded by `siem_limit`; host alone is not used as a broad filter when a
  stronger observable exists.
- Related alerts (same agent history), flows (IP/domain/process/host), linked
  incidents and linked timeline context are merged into one ascending
  timeline. Each item has `source`, `phase` (`before_alert`/`alert`/
  `after_alert`), `provenance`, `link`, `entity_refs` and `is_indicator`.
- Evidence observables are normalized and highlighted when they appear in the
  timeline: DLL/file paths, domains, IPs, hashes, processes and users. Free
  text such as `command_line` and `message` is not scraped for observables.
- `process_tree` merges alert fields, sibling alerts and SIEM process rows.
  Parents that were not observed in the window stay in
  `process_tree.unresolved_parent_pids`.
- `gaps` contains event interval gaps, per-source coverage, truncation notes
  and factual missing-data notes. Truncation is explicit
  (`total_items` versus `returned_items`, relevant query limits).
- `story` contains factual activity counters (processes, files, network, DNS,
  users, hosts) and phase counts. It is not an automatic verdict.

### B. Normalized entities, pivot and aggregate

`GET /api/v1/soc/entities`  
`GET /api/v1/soc/entities/pivot?entity_type=...&value=...`  
`GET /api/v1/soc/entities/aggregate?group_by=entity|source|severity`

Supported entity types: `ip`, `domain`, `hash`, `process`, `user`, `host`,
`file`. Values are normalized at query time (see the `/soc/entities` metadata
endpoint for the exact rules).

- Pivot returns matching items from `siem_events`, `alerts` and
  `flow_records` with per-store matched counts, bounded `limit`, `truncated`,
  co-occurring `related` entities, a time histogram (`basis: returned_items`)
  and provenance.
- Alert and flow rows do not have dedicated user/domain/hash columns:
  alert evidence is pre-filtered in SQL and verified in Python; flow rows
  without a field contribute no match for that type.
- Aggregate scans at most 2,000 recent rows per store in the window and
  returns top values with counts, per-store split, first/last seen and a
  histogram. `truncated` is true when any store scan or the top list was cut.
- Windows are capped at 90 days (`MAX_WINDOW_DAYS`); explicit
  `bucket_minutes` must keep the histogram at 500 buckets or fewer.

### Saved queries

`GET/POST /api/v1/soc/saved-queries`  
`GET/PATCH/DELETE /api/v1/soc/saved-queries/{id}`

Saved queries store only bounded query definitions (`kind`: `search`,
`entity_pivot`, `entity_aggregate`, `investigation`), never result rows.
Owners edit/delete their queries; shared queries are readable by all
authenticated users. Mutations require the `triage` permission and are
audited.

### Ingest source health

`GET /api/v1/soc/ingest-health` is read-only and requires an authenticated
user. Query parameters: `stale_after_seconds` (default 3600, min 60, max
604800) and `lookback_seconds` (default 86400, min 60, max 604800). For each
registered `LogSource`, the response includes `state` (`healthy`, `stale`,
`degraded`, `no_data`, `disabled`), `last_event_at`, `age_seconds`,
`lag_seconds` (same event-age measure; not a pipeline lag metric),
`recent_events` in the lookback window, `events_total`, `events_invalid`,
`events_dropped` (explicitly equal to rejected invalid lines not stored;
`dropped_semantics = rejected_invalid_lines_not_stored`), `invalid_ratio` and
`last_error`. Recent SIEM sources with no registry row are listed separately
in `unregistered_recent`. `summary` gives counts by state and SLO statuses;
`overall` is `ok`, `degraded` or `unknown`. Each item also carries `slo`,
`slo_status` (`not_configured`, `disabled`, `ok`, `breach`), `slo_compliant`
and `slo_breaches` (`stale`, `no_data`, `min_recent_events`,
`invalid_ratio`). The endpoint does not mutate sources, events, alerts or
rules.

Per-source SLO configuration: `GET /api/v1/soc/ingest-health/slo`,
`PUT/DELETE /api/v1/soc/ingest-health/slo/{source_name}`. Thresholds are
`stale_after_seconds` (60..604800), `min_recent_events` (0..1000000) and
`max_invalid_ratio` (0..1); at least one threshold is required, `enabled`
defaults to true and a disabled SLO reports `slo_status = disabled` with no
breaches. Mutations require triage permission and write
`soc_ingest_slo_update` / `soc_ingest_slo_delete` audit rows.

Explicit health snapshots: `POST /api/v1/soc/ingest-health/snapshot` stores
one row per registered source with health, lag, drop and SLO result without
changing `LogSource` counters or `SiemEvent` rows (`soc_ingest_health_snapshot`
audit). `GET /api/v1/soc/ingest-health/history` returns bounded history for an
optional `source_name`, `hours` 1..168 and `limit` 1..500 (newest first).
Snapshots are captured only on explicit calls; there is no background capture
job or retention status yet. The Log Sources panel exposes freshness/lag, SLO
badges/configuration, explicit snapshot capture and 24h history. Deleting an SLO
removes the config but keeps existing snapshot rows (source FK is `SET NULL`,
source name is stored).

### C. Hunting workspace

Under `/api/v1/soc/hunting/cases`:

- Cases: CRUD, optional alert/incident/host anchors.
- Hypotheses: versioned and immutable (`version` 1, 2, ...); revise by adding
  a new version.
- Questions: open/answered/deferred with optional normalized linked entity;
  `answered` requires an answer.
- Runs: execute a bounded saved query or inline `search`, `entity_pivot`,
  `entity_aggregate` or `investigation` query. A run stores the query, compact
  summary, SHA-256 `result_hash`, `result_count` and up to 200 comparable
  `result_refs` (`refs_truncated` says when refs were cut). No raw bulk event
  payload is stored in the run.
- Compare: `GET .../runs/{run_id}/compare?against_run_id=...` returns added,
  removed and common refs, result-count delta, hash/query change flags and
  truncation honesty; if `against_run_id` is omitted it compares with the
  previous run in the same case.
- Evidence: cite an event ref, alert, run, hypothesis, entity, label or note;
  list filter by `alert_id`.
- Detection proposals are created as `draft` records; the transition ledger
  in section E moves their status through `draft -> reviewed -> approved -> inactive`.
  The API exposes no activate/apply path to `CustomRule` and no `CustomRule` is
  created or modified. Tests assert the rule count is unchanged and creation
  audit records `rule_created: false`, `rule_activated: false`.

### D. Correlation rules

Under `/api/v1/soc/correlation`:

- `GET/POST /rules`, `GET/PATCH /rules/{id}`: correlation definitions are
  versioned per rule name (new immutable version on change), with allowlisted
  stages and operators. Rule updates are audited (`soc_correlation_rule_update`).
- `POST /evaluate`: bounded evaluation (`limit_rules` 1..500, `max_events`
  100..50000), dry-run preview supported, audited
  (`soc_correlation_evaluate`). Matching chains create a deduplicated Alert
  with `event_type = CORRELATION_RULE` and a `SocCorrelationMatch` row via a
  synthetic `correlation-rules` logsource agent; the dedupe key is SHA-256 of
  rule id/version, entity and chain event rows. No playbook, response or rule
  mutation is called. There is no background worker yet; the SOC Workbench
  exposes bounded dry-run/run evaluation and enable/disable controls.

### E. Detection proposal lifecycle and backtest

- `POST /api/v1/soc/hunting/cases/{case_id}/proposals/{proposal_id}/transition`
  enforces strict transitions `draft -> reviewed -> approved -> inactive` and
  records a `SocDetectionProposalTransition` row; audit action
  `soc_detection_proposal_transition`.
- Approval requires admin role and a validated backtest report: labelled
  corpus name, 64-hex SHA-256 manifest hash, `rule_version`, positive
  `tp`/`fp`/`fn`/`tn` samples and computed precision/recall/FPR. A rule diff
  snapshot is attached automatically.
- The transition only records lifecycle state and backtest evidence; it does
  not create or activate `CustomRule` rows. Activation remains a separate
  explicit admin change.

### F. Scheduled hunts and saved-query change detection

- `GET/POST /api/v1/soc/hunting/cases/{case_id}/schedules`,
  `GET/PATCH /api/v1/soc/hunting/schedules/{schedule_id}`,
  `POST /api/v1/soc/hunting/schedules/{schedule_id}/run`,
  `GET /api/v1/soc/hunting/schedules/{schedule_id}/runs` and
  `POST /api/v1/soc/hunting/schedules/run-due`.
- Schedules are opt-in (`enabled` defaults to false), reuse an owned saved query
  (private saved queries require ownership), have interval 60..604800 seconds
  and bounded run-due batches (limit 1..100).
- Each run executes the saved query through `soc_hunting.create_run`, compares
  the result SHA-256 hash and count with the previous run, and records
  `first_run`, `changed`, `unchanged` or `error`. First run or change adds a
  draft `SocHuntingEvidence` case note (`scheduled_hunt_baseline` or
  `scheduled_hunt_change`) with run ID, hashes and counts; unchanged runs add
  no note. No Alert, suppression, playbook or `CustomRule` mutation is created.
  The endpoint runs due schedules only when called; there is no background
  scheduler daemon. The SOC Workbench exposes manual run and explicit run-due.

## Permissions and audit

- All reads require authentication (`get_current_user`).
- All mutations require `require_perm("triage")` and write an audit row
  (`soc_*` actions, including `soc_correlation_rule_create/update`,
  `soc_correlation_evaluate`, `soc_detection_proposal_transition`,
  `soc_hunt_schedule_create/update/run`, `soc_hunt_schedules_run_due`,
  `soc_ingest_slo_update/delete` and `soc_ingest_health_snapshot`; proposal
  approval additionally requires the admin role).
- No module function calls firewall, DNS, alert, rule or containment APIs.

## Data model

Additive migration `0035_soc_investigation_hunting` adds seven tables:
`soc_saved_queries`, `soc_hunting_cases`, `soc_hunting_hypotheses`,
`soc_hunting_questions`, `soc_hunting_runs`, `soc_hunting_evidence`,
`soc_detection_proposals`. Priority-2 extensions add: `0036_soc_correlation_rules`
(`soc_correlation_rules`, `soc_correlation_matches`),
`0037_soc_detection_proposal_transitions` (`soc_detection_proposal_transitions`),
`0038_soc_hunt_schedules` (`soc_hunt_schedules`, `soc_hunt_schedule_runs`) and
`0039_soc_ingest_slo_history` (`soc_ingest_slos`, `soc_ingest_health_snapshots`).
Downgrades drop each migration's tables in reverse dependency order.

## Verification

```bash
# Focused integration suite (PostgreSQL + Redis disposable required)
REQUIRE_INTEGRATION=1 pytest tests/integration/test_soc_workbench.py \
  tests/integration/test_soc_ingest_health.py \
  tests/integration/test_soc_correlation_engine.py \
  tests/integration/test_soc_detection_lifecycle.py \
  tests/integration/test_soc_scheduled_hunts.py \
  tests/integration/test_soc_ingest_slo_history.py -q

# Migration round trip for priority-2 tables
alembic upgrade head
alembic downgrade 0035
alembic upgrade head
```

Last verified: 2026-12-31 — **26 passed** (15 workbench, 4 ingest health,
3 correlation engine, 2 detection lifecycle, 1 scheduled hunts, 1 ingest
SLO/history) on disposable PostgreSQL/Redis; migration round trip
0035 -> 0039 created all 7 priority-2 tables, downgrade to 0035 removed them
(0), re-upgrade created 7 again; `ruff check` passed. No UI, browser E2E or
background scheduler/worker daemon was run for these backend slices; the full
Brain suite was last green before these additive slices and was not rerun in
this slice cycle.

## UI integration (2027-01-02)

- **SOC Workbench** (`frontend/src/components/pages/SocWorkbench.tsx`) is reachable from navigation and shortcut `g i` and has three tabs: Correlation (rules, enable/disable, dry-run/run evaluation, matches), Scheduled Hunts (saved-query schedules, manual run, run-due, run history/change notes) and Detection Proposals (case selector, transition `draft -> reviewed -> approved -> inactive`, mandatory backtest fields for approval, transition history).
- **Log Sources** includes `SocIngestHealthPanel`: per-source freshness/lag/volume, SLO status/configuration, explicit snapshot capture and 24h snapshot history; no mutation of ingest data or alert/rule/firewall state.
- Alert list/detail shows aggregation `seen_count`, `dedup_key`, `first_seen` and `last_seen` separately from fleet prevalence.
- Verification: `frontend/e2e/soc-workbench.spec.ts` 3 passed inside the full real-backend Playwright run **69 passed, 9 skipped, 0 failed** (2027-01-02, 1.7m). The 9 skips are env/condition-gated existing tests (`E2E_KRAKEN_DOWN`, `E2E_LIVE_POLICY`, `E2E_LIVE_SENTINELX`, `E2E_SSO`, standalone navigation with `E2E_KRAKEN=1`, and the empty SentinelX verdict condition); no new or masked skips.
- Limits: no background scheduler/worker daemon, automatic snapshot capture or retention trend; no manual visual/screen-reader review in this wave; approval does not activate `CustomRule`.
