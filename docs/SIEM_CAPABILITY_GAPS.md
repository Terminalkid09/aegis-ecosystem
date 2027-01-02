# SIEM capability gaps and proposals (post SOC workbench)

Status: 2027-01-02. This list separates delivered backend increments from
remaining gaps; it follows the SOC investigation/hunting workbench
(`docs/SOC_INVESTIGATION_HUNTING.md`) and reuses the existing Brain, SIEM,
alert, incident, timeline, flow and audit stores. No automatic firewall, DNS,
alert or rule mutation is proposed; any action remains approval-gated.

## Already present or partially present

- Alert-centric investigation timeline, process tree, indicators, gaps and
  provenance (`/api/v1/soc/alerts/{id}/investigation`).
- Normalized entity pivot/aggregate and saved queries
  (`/api/v1/soc/entities`, `/api/v1/soc/saved-queries`).
- Hunting cases with versioned hypotheses, comparable runs, evidence and
  draft-only detection proposals (`/api/v1/soc/hunting/cases`).
- SIEM event store, log/search API, retention and syslog/source inventory.
- Read-only log-source health API (`/api/v1/soc/ingest-health`): per-source
  freshness, event-age/lag, parser error, recent volume, invalid/ratio,
  dropped-line semantics and unregistered recent sources (2026-12-31).
- Backend priority-2 SIEM slices (2026-12-31): versioned correlation rules with
  bounded evaluation and deduplicated alerts, detection proposal lifecycle
  with mandatory backtest and rule diff, opt-in scheduled hunts with hash/count
  change notes, and ingest SLO config plus explicit snapshot history. The SOC
  Workbench and Log Sources now expose correlation rules/matches, scheduled
  hunts, proposal lifecycle/backtest and ingest health/SLO badges/history. No
  background scheduler/worker daemon, pipeline drop trend or retention status
  yet.
- Alert disposition audit, incident workflow, containment approval and
  remediation truth checks.
- SentinelX/OSINT enrichment and draft rule proposals.

## Proposed capabilities, in priority order

| Priority | Capability | Gap today | Smallest useful increment | Dependencies / limits |
|---|---|---|---|---|
| P0 (backend + UI delivered 2026-12-31/2027-01-02) | Correlation rule engine (stateful sequences) | Versioned rules, allowlisted stages/operators, bounded evaluation with dry-run, deduplicated `CORRELATION_RULE` alerts and match ledger exist; SOC Workbench UI exposes rules/matches with dry-run/run and enable/disable; missing background worker/scheduler, explicit replay/backpressure semantics and false-positive calibration corpus | Add a bounded scheduled evaluator with explicit replay and dead-letter limits; keep response manual | Durable state is in PostgreSQL match/alert rows; pipeline throughput and backpressure are not yet tested under load |
| P0 (backend + UI delivered 2026-12-31/2027-01-02) | Hunt-to-detection lifecycle | Strict `draft -> reviewed -> approved -> inactive` transitions, admin-only approval, validated backtest report, rule diff snapshot and transition audit exist; SOC Workbench exposes proposal transitions with required backtest fields; actual `CustomRule` activation flow remains separate | Add reviewed activation UX and explicit CustomRule rollout as a separate approved change | No auto-activation; activation still requires a separate admin/change path |
| P0 (backend + UI delivered 2026-12-31/2027-01-02) | Scheduled hunts and saved-query change detection | Opt-in schedules, manual run and bounded run-due batches compare count/SHA-256 and add baseline/change case notes; SOC Workbench exposes schedule controls, manual/run-due and run history; no background scheduler daemon, alert creation, suppression | Add a bounded scheduler loop/worker with ownership and operational metrics; keep no-suppression default | Scheduler daemon not built; run-due is invoke-only (UI calls explicitly); saved-query ownership enforced |
| P0 (backend + UI delivered 2026-12-31/2027-01-02) | Log-source health and ingest SLOs | Health API includes freshness, event-age/lag, invalid/ratio, rejected-line drop counters, unregistered sources; per-source SLO configuration, evaluation and explicit snapshot history exist; Log Sources panel exposes SLO badges/config, snapshots and 24h history; missing retention status, pipeline drop metrics and scheduled capture | Add retention visibility and bounded background snapshot capture; keep read-only health semantics | Sensor/pipeline metrics are separate; `events_dropped` means rejected invalid lines, not storage-pipeline loss; snapshot remains explicit |
| P1 | Query language and search UX | L2 exposes parameterized entity/search APIs, but no analyst query language with field filters, boolean logic and time ranges | Versioned query AST with limits and allowlisted fields; parser tests; translate to store queries; saved-query compatibility | Must preserve tenant/RBAC scoping and query cost limits |
| P1 | Identity and asset context graph | Entities are normalized per event; AD/LDAP/Entra identities, asset ownership and criticality are not linked | Local CSV/API import of users, hosts, owners and criticality with provenance/TTL; join into entity pivot and investigation; show conflicts as unknown, not guessed | No external provider credentials; data minimization |
| P1 | IOC/threat-intel store with provenance | SentinelX queries external providers; there is no local, versioned IOC set with TTL and source confidence | Add IOC sets (`ip`, `domain`, `hash`, `url`) with source, first/last seen, TTL and confidence; match in SIEM/search with hit evidence; never turn missing data into `clean` | Provider credentials remain optional; avoid personal data in external lookups |
| P1 | Detection rule backtesting and drift report | Lab-v2 and external corpus scripts exist; no routine per-rule before/after report on operational data | CI/local command that runs a rule set against labelled corpus splits and prints per-rule TP/FP/FN, sensor-quality and scenario deltas; fail on regressions | Depends on final redacted operational corpus and thresholds agreed before tuning |
| P1 | Evidence export and chain of custody | Evidence is linked in DB, but no signed/redacted export for incident handoff | Bounded export bundle containing alert/case metadata, timeline refs, hashes and redaction receipt; audit every export | No raw sensitive dumps; legal/privacy policy needed |
| P2 | Multi-tenant / data-scope isolation | Roles exist; row-level tenant/site isolation is not a complete model | Explicit site/tenant column and query guard tests on SIEM/alerts/cases; default deny for cross-site access | Requires schema/API contract change and migration review |
| P2 | Cold storage and retention search | Partitioned SIEM retention exists; no cold archive search or legal hold | Export closed partitions to checksummed archive; restore/search workflow with manifest and expiry | Storage/ops budget and restore drills |
| P2 | SOAR-like response catalog | Containment exists with approval; no catalog of approved, reversible response actions with dry-run and verification | Typed action catalog (existing commands only) with dry-run, approval, TTL, ACK, rollback and verification state; no new automatic action | Device applier and live disposable host tests |
| P2 | MITRE coverage with evidence | Detection docs list mappings; no live coverage view tied to tested rules and corpus results | Coverage matrix per rule/tactic with test status, corpus hits and known gaps; exportable JSON | Needs backtesting data and honest `not tested` states |

## Suggested next slices

1. **Operator surface for delivered backend slices** (delivered UI 2027-01-02): SOC Workbench exposes correlation rules/matches, proposal lifecycle/backtest and schedules/change notes; Log Sources exposes ingest health, SLO badges/config and explicit snapshot history. Wire the existing bounded `run-due` and snapshot endpoints to an explicit scheduler only after loading and failure behaviour is defined.
2. **Scheduler/worker hardening** (P0 residual): bounded background execution
   for correlation evaluation, scheduled hunts and ingest snapshots with
   backpressure, retry/dead-letter and audit; keep no automatic response.
3. **Query language and search UX** (P1): versioned query AST with limits and
   allowlisted fields, saved-query compatibility, then explainable SIEM search.
4. **Detection rule backtesting and drift report** (P1): per-rule
   TP/FP/FN and scenario/sensor-quality deltas on the final redacted corpus;
   fail on regressions before expanding MITRE coverage evidence.

Each slice should keep additive migrations, RBAC/audit on mutations, no
automatic response, redacted fixtures, and explicit limits for anything not
verified on a real provider or elevated host.
