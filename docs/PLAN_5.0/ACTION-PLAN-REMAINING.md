# 5.0 — action plan for the waves still open

Rewritten 2026-12-16 on `5.0/ws-s-schema` (HEAD `a0b6866`, PR #35 open, 26 commits
ahead of `dev` at `99b3f5b`). Every number below was produced by a command on this
branch, not copied from a brief. `PLAN_5.0.md` remains the scope and the budget;
the briefs remain the per-task detail. This file is the execution order.

---

## 1. Where the tree actually is (measured 2026-12-16)

| Probe | Command | Result |
|---|---|---|
| Branch / PR | `gh pr list --state open` | #35 `5.0/ws-s-schema`, merge state CLEAN, not merged |
| Commits on the branch | `git rev-list --count origin/dev..HEAD` | 26 |
| Legacy references | `bash scripts/ws_check.sh l` | 0 real references (fixtures only) |
| Schema freeze | `grep 'schema: frozen' docs/PLAN_5.0/STATUS.md` | frozen: `7575321`, reopened once for R1 and closed again; `netflow` + `flow_exporter` amendment recorded |
| WS-S / WS-A / WS-G / WS-R | `docs/PLAN_5.0/STATUS.md` | 7/7, 7/7, 8/8, 9/9 recorded done, with the live clauses named in §3 |
| Flow storage | `alembic/versions/0027_flow_records.py`; `app/api/v1/flows.py` | `flow_records` table, `NETWORK_FLOW` ingest branch, bounded `GET /api/v1/flows` |
| NetFlow collector | `app/services/netflow_collector.py` | v5 and v9/IPFIX parser, ACL, replay dedup, DB sink; opt-in, default off |
| WS-U | `git log --oneline -1`; `docs/benchmarks/5.0/ui-audit.md` | U1 done (`a0b6866`): 25 pages, 7 132 lines audited; U2–U6 open |
| WS-DT | `ls aegis-brain/app/rules`; `docs/benchmarks/5.0/` | 0/6: rules exist, no `detection-baseline.md` yet |
| WS-N | `ls aegis-brain/app/services/policy`; `app/api/v1/policy.py` | 0/9: no policy store, no Brain API |
| WS-H | `ls aegis-brain/app/services/honeytoken` | 0/6: not started; `DECOY_ACCESS` reserved in the schema |
| WS-K | `ls services/kraken/profiles` | 0/7: Kraken runs as 4.x, no scenario file or profiles |
| WS-D | `ls docs/ARCHITECTURE.md docs/DOCS_MAP.md` | 0/7: both missing; 4 diagram sets exist under `docs/diagrams/` |
| Frontend build | `cd frontend && npm run lint && tsc -b` | lint 0 errors / 24 warnings; `tsc -b` exit 0 |
| E2E coverage | `frontend/e2e/pages.spec.ts` | 23 of 24 routed screens (missing `demo`, which is tag-gated); 559 lines across 7 specs |
| Agent capabilities | `go run ./cmd/aegis-agent -profile unified -check` | `flows=etw enforcement=advfirewall server=https://aegis.local`; profiles: sensor, endpoint, unified, router |
| Gate series | `docs/RELEASES.md` §5 | 1 of 20 consecutive green dispatches |
| Lab stack | `docker compose -p aegis up -d --build` | build/recreate attempted on 2026-12-16; result recorded at the end of §1 |

**What this means for the order.** Wave 1 is complete on the branch inside PR #35
but is not on `dev` yet. Wave 2 work must not be merged ahead of #35: every
stream in Wave 2 reads the frozen schema and the flow/collector/storage code that
#35 carries.

---

## 2. What is open, stream by stream (measured)

| Stream | Wave | Done | Open | Effort left (PD) | Blocked by |
|---|---|---|---|---|---|
| WS-U | 2 | U1 | U2–U6 (tokens, rebuilt screens, bundle, Kraken tokens, keyboard) | 12–15 | — |
| WS-DT | 2 | — | DQ1–DQ6 | 8–10 | labelled corpus for a real FP/FN claim (fixture only today) |
| WS-N | 2 | — | N0–N8 | 10–13 | R5 Brain upload half is N5; R7/R8 live apply needs a privileged host |
| WS-H | 2 | — | H1–H6 | 10–12 | WS-N N7/N8 wire; real Windows + Linux read evidence |
| WS-K | 2 | — | K1–K7 | 8–10 | — |
| WS-D | 0–3 | — | D1–D7 | 6–8 | continuous |
| WS-SA / WS-SK | 3 | — | audits | 8 | feature freeze of Wave 2 |
| WS-P | 3 | — | P1–P7 | 7–8 | signing material (P4), Wave 3 |
| WS-C | 3 | — | C1–C5 | 3 | — |
| WS-Q | 0–3 | — | 7-day soak, corpus request, final evidence | continuous | wall clock |
| Gate (P8) | 0–1 | row 10 | 19 more daily dispatches | wall clock | one per day |

---

## 3. Wave 1 — complete on the branch, closed live clauses still named

Done and recorded in `STATUS.md` with their commands (not repeated here):

- **S1–S7**: sensor inventory, S2 ETW burst delta, kernel explicit fallback with
  `KERNEL_MODULE_CHANGE`, bounded network scan, schema promoted to
  `docs/EVENT_SCHEMA_V2.md`, `DECOY_ACCESS` reserved, volume budget, schema
  frozen twice (final `7575321`).
- **A1, A3, A4, A2+A5+A6**: retention lease, queue overflow signal, argv-only
  `arp`, HA doc/drill surface, AI import guard, retention/limit docs.
- **G1–G8**: retry edges, secret hygiene, heartbeat sensor mode, update honesty,
  sensor-only outbox, router profile spool budget, `-check` capability line.
- **R0–R8**: design, `NETWORK_FLOW` frozen, Linux conntrack/AF_PACKET/proc
  sources, Windows ETW + TCP owner table, DNS qname only, bounded capture
  device half, host budget, Linux nftables and Windows advfirewall appliers.
- **WS-NF + flow storage**: `netflow` enum + `flow_exporter`, collector core,
  `flow_records` migration 0027, ingest branch, `/api/v1/flows`, retention.
- **L1–L7, A7/A7b**: legacy removal and syslog in the Brain (already on `dev`).

Named live clauses that stay open inside the evidence files (not hidden, not
claimed as done):

| Clause | File that names it | Needed to close |
|---|---|---|
| R2 NAT boundary 500 flows | `flow-capture.md` | privileged Linux host with CAP_NET_ADMIN |
| R3 elevated ETW burst | `s2-windows-etw-burst.md` | elevated Windows session |
| R4 live dnsmasq/unbound | `flow-capture.md` | a managed resolver host |
| R7/R8 live apply + reboot hash | `flow-capture.md` | privileged Linux and elevated Windows host |
| G2 hard-kill transcript, G6 10-minute outage transcript | `router.md`, `spool.md` (not yet created) | service-host VM |
| A2 two-replica kill drill | `HA.md` | two Brain replicas up |
| 20 green gate dispatches | `RELEASES.md` §5 | 19 daily manual dispatches |

**Wave 1 exit gate**: PR #35 merged to `dev` with full CI green, then the 19
remaining daily dispatches. Nothing in Wave 2 may merge before #35.

---

## 4. Wave 2 audit (measured on this branch)

### WS-U U1 audit — what the screen verification covers

- `frontend/e2e/pages.spec.ts` clicks all 23 sidebar entries and fails on any
  HTTP >= 400, on the error boundary, or on a `<main>` body under 40 chars.
- `smoke.spec.ts` covers unauthenticated behaviour, registration policy and the
  readiness strip; `session.spec.ts`, `users.spec.ts`, `kraken.spec.ts`,
  `sso.spec.ts` cover their flows.
- Not covered by the suite: `demo` (`ReleaseTour`, tag-gated by design) and the
  `LoginModal` happy path is exercised by the setup, not by an assertion inside
  `pages.spec.ts`.
- U1 ranked VaultX and ReleaseTour as removal/demotion candidates; that decision
  belongs to U3 kickoff.

### WS-DT (0/6) — real starting point

- Rules live in `aegis-brain/app/rules/` (12 Python files, including the Sigma
  compiler/engine/matcher and `rule_definitions.py`) and the service engines at
  `app/services/{heuristic_engine,anomaly_engine,correlation,incident_grouping,suppressions,detection_context}.py`.
- Corpus: `aegis-brain/tests/corpus/` with `benign.jsonl` (12), `suspicious.jsonl`
  (12), `malformed.jsonl` (6) plus `regression/` and `validation/` splits, each
  with a `manifest.json` and sha256. `scripts/detection_quality_corpus.py`
  measures TP/FN/FP per host-day and enforces `--min-recall 0.95 --max-fpr 0.05`.
- Missing: `docs/benchmarks/5.0/detection-baseline.md` (DQ1), per-rule table
  (DQ2), suppression/dedupe guarantee tests (DQ3), single severity source (DQ4),
  deterministic correlation tests (DQ5), corpus requirement section (DQ6).
- Honest limit: the fixture has 12 benign and 12 malicious rows; it can prove
  engine regression, not a production FP/FN claim. DQ1 must say so and name the
  corpus checksum; a real claim needs the operator's labelled corpus (WS-Q).

### WS-N (0/9) — agent readiness check before policy code

Verified on the agent (`5.0/ws-s-schema`) with `-check` and tests:

| What WS-N needs | Where it exists now | State |
|---|---|---|
| Flow data to select source/destination | `NETWORK_FLOW` frozen §4a: 5-tuple, direction, state, counters, owner, `dns_qname`, `flow_sensor`, `flow_exporter` | available |
| DNS qname for domain rules | R4 parser + dnsmasq tail + correlation window 120 s | available (live resolver clause open) |
| Rule delivery channel | C11 wire; `transport.Command` carries the policy payload | available |
| Linux applier | R7 `BuildNFTScript`, `ApplyLinux`, `RollbackLinux`, fixed `inet aegis` table, `nft -c -f` before apply | builder/dry-run tested; live apply open |
| Windows applier | R8 `BuildNetshAddArgs/`Delete`/`ShowArgs`, `Aegis-<policy_id>`, argv only | builder tested; live apply needs elevation |
| Packet capture session | R5 device half: three caps, watermark refusal, sweep | Brain upload half open (belongs to WS-N N5) |
| Profiles | `sensor`, `endpoint`, `unified`, `router`; `-check` prints `flows=` and `enforcement=` | available; `unified` on this host: `flows=etw enforcement=advfirewall` |

Conclusion: the agent has the profiles and the fields WS-N needs. Two gaps are
WS-N's own work: the Brain-side capture session/upload (R5 second half) and the
rule store + approval + provider connectors. No second collector is needed.

Missing: everything in `aegis-brain/app/services/policy/**`, `app/api/v1/policy.py`,
`app/models/policy*.py`, migration, provider connectors (`nftables` host,
`pfsense`, `aws_sg`, DNS sinkhole, `aegis_agent`), and the evidence file
`docs/benchmarks/5.0/network-policy.md`.

### WS-H (0/6) — real starting point

Missing `aegis-agent/internal/guard/honeytoken/**`, `app/services/honeytoken/**`,
`app/api/v1/honeytoken.py`, `app/models/honeytoken*.py`, the `DECOY_ACCESS`
producer, the registry table and the evidence file
`docs/benchmarks/5.0/honeytoken-mechanisms.md`. It must wait for N7/N8 for
containment, and consumes the FIM watch primitive instead of duplicating it.

### WS-K (0/7) — real starting point

Kraken exists under `services/kraken/` with `app/{api,core,db,models,schemas,services,templates}`,
templates `base/dashboard/events/login/operations/plugins/reports/sso`, a
`tests/` tree with unit and integration sets, and its own compose service.
Missing: C6 scenario schema + runner (K1), `profiles/{smb-ad,web-api,office-appliance}.yaml`,
profile-only listeners (K2), Linux source-IP preservation proof (K3), retention
job (K4), bounded label cardinality (K5), pagination envelope (K6), multi-host
design-only section (K7). K1 and K2 are the foundation: everything else reads
the profile the runner loads.

### WS-U (U2–U6) — real starting point

- Tokens: `frontend/src/index.css` is the Tailwind entry; there is no `@theme`
  block yet and no `frontend/src/lib/design-tokens.ts` / `.json` (U5 input).
- Raw hex: 10 hits, all in `DashboardOverview.tsx`; severity colour is local to
  `Timeline.tsx` (`SEVERITY` record) — U2's single map is not defined yet.
- Bundle: the audit tracks a 682 kB chunk (U4); no `React.lazy` split has been
  measured yet — the current bundle numbers must be re-measured before/after.
- Screens: 24 routed screens in `App.tsx` `PAGE_MAP`; 23 covered by
  `pages.spec.ts`. Rebuild order is ranked in `docs/benchmarks/5.0/ui-audit.md`
  (fleet → triage → timeline → dashboard → …).
- Not in the user's requested order for this pass, but required before the
  Wave 2 gate: U2–U6. Recorded here so it is not lost.

### WS-D (0/7) — real starting point

- `docs/DOCS_MAP.md` and `docs/ARCHITECTURE.md` do not exist.
- `docs/diagrams/` has multiple `.drawio`/`.png`/`.svg` sets; the D5 rule says
  `.drawio` is the only edit point and `.svg` is embedded.
- Existing docs to keep true in place: `README.md`, `docs/OPERATIONS.md`,
  `docs/HA.md`, `docs/PILOT_RUNBOOK.md`, `docs/EVENT_SCHEMA_V2.md`,
  `docs/THREAT_MODEL.md`, `UPGRADING.md`, `CHANGELOG.md` (gatekeeper).
- D6 runbooks must gain: scenario profiles, policy approval flow with dry-run
  and TTL, new metrics, the two soak modes, the "wrong scope rule" incident path,
  the capture session from the operator side.

---

## 5. Wave 3 audit (design only, not started)

- **WS-SA / WS-SK**: read-only audits after the feature freeze; no code yet.
- **WS-P**: packaging not started (`packaging/` work, MSI/deb/ipk matrix,
  install/uninstall, 4.3.0 → 5.0.0 upgrade); signing preflight exists
  (`scripts/generate_signing_keys.py --verify`), production keys are the
  operator's (P4).
- **WS-C**: cleanup not started; no build-output inventory yet.
- **WS-Q**: evidence directory exists (`docs/benchmarks/5.0/`); 7-day formal soak
  and the labelled corpus request are open; the corpus available today is the
  24-row synthetic fixture plus splits.
- **Gate**: 1 of 20 consecutive manual dispatches recorded; 19 daily dispatches
  remain and cannot be compressed. The formal soak (7 days) and the dispatches
  are the two wall-clock items.
- **Prereqs**: P4 signing keys (operator), P5 Windows host (available), P6
  second Redis replica (`docker-compose.ha.yml` + drill script), P7
  `pg_stat_statements` (not loaded), P8 wall clock.

---

## 6. Execution order for Wave 2

1. **Merge PR #35** (Wave 1 on `dev`), then the 19 daily dispatches continue.
2. **WS-DT**: DQ1 baseline first (fixture labelled as regression only, checksum
   recorded), then DQ2 rule table, DQ3 guarantees, DQ4 single severity, DQ5
   deterministic grouping, DQ6 corpus request. Verify with `ws_check.sh dt`
   (needs `AEGIS_ENROLL_TOKEN_FILE` readable in the shell or the container
   env used by the CI matrix).
3. **WS-N**: N0 design, N1 store + TTL, N2 nftables host provider, N3 pfsense and
   aws_sg connectors, N4 DNS sinkhole, N5 API + capture-session upload + device
   status, N6 evidence, N7/N8 `aegis_agent` delivery. The agent-side R7/R8 and
   the C11 command fields already exist; do not add a second wire.
4. **WS-H**: H1 registry, H2 generation, H3 read detection (4663 / ETW file /
   inotify open, honest `none`), H4 alert + proposal, H5 bounded response, H6
   evidence. Needs N7/N8 in place.
5. **WS-K**: K1 scenario runner + profiles, K2 profile-only listeners, K3 Linux
   source IP, K4 retention job, K5 bounded labels, K6 pagination, K7 design-only
   multi-host.
6. **WS-D**: D1 DOCS_MAP, D2 single source of truth + ARCHITECTURE, D3 commands
   run, D4 honest claims, D5 diagrams `.svg` + captions, D6 runbooks, D7 release
   notes draft.
7. **WS-U U2–U6** remain part of Wave 2 and must not be dropped from the wave
   gate; the audit is the input, the rebuild is still open.

---

## 7. How one PR is done, every time

1. Branch from the Wave 1 branch (or `dev` after #35 merges): `5.0/<stream>-<slug>`.
2. Read `docs/PLAN_5.0/CONTRACTS.md` and the brief before the first commit.
3. One logical change per commit, English, no attribution trailers.
4. Run the verification named in the brief before the PR; its output is the
   `check:` line in `STATUS.md`.
5. Documentation that the change made untrue is edited in the same PR.
6. PR, full CI green, merge commit; if a merge is blocked only by an external
   registry timeout, record it and rerun the failed job — do not weaken a gate.
7. Measurable claims go in `docs/benchmarks/5.0/` with date, commit, host,
   command and a `does not prove` line.
