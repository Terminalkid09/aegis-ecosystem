# Frontend readiness matrix — integration branch (2026-12-26)

Scope: frontend views in the Aegis console and the Kraken UI, verified from
the frontend lane on branch `feat/integration-frontend-network-flow`.
This matrix records what is verified, what is not, and who owns each gap.
It is not a GA certification: gates marked `BLOCKED` or `NOT STARTED`
remain open. States: `PASS`, `FAIL`, `BLOCKED`, `NOT STARTED`.

Environment rule: the live stack (`127.0.0.1:13000`) was never touched.
Every mutating or live test used isolated disposable stacks
(`suiteux`, `krakenalone`) or a locally built Windows agent enrolled
against the isolated Brain. All were removed afterwards.

## 1. Integration record

| Item | Value |
|---|---|
| Source branches | `feat/frontend` (HEAD `731394f`), `feat/network-flow` (HEAD `c8a1fa5`) |
| Integration branch | `feat/integration-frontend-network-flow` (from `feat/frontend` HEAD) |
| Merge | `f2e5847` `merge(feat): integrate network-flow lane into frontend integration branch` (no-ff) |
| Conflicts | None — base `8613137` shared, both lanes touch disjoint files (frontend/Kraken vs `aegis-agent` + network report) |
| Source branches | Unchanged, no rewrite |

Frontend FOLLOW-UP commit (presentation fixes + regression):

| Commit | Subject |
|---|---|
| `f2e5847` | merge(feat): integrate network-flow lane into frontend integration branch |
| (next) | fix(frontend): keep unknown flow counters out of zero traffic |

## 2. NETWORK_FLOW presentation verification

Producer contract source: `docs/benchmarks/5.0/network-flow-quality.md`
(network lane) — honest absences, `direction: unknown` for loopback or
both/neither local, no counters without `nf_conntrack_acct=1` or on
Windows, DNS only as resolver-log enrichment.

### 2.1 Five presentation areas

| Area | Verdict | Evidence |
|---|---|---|
| Counters absent/null/non-numeric not zero; zero-traffic + `zeroOnly` require both numeric zero | **FAIL → FIXED** | Was: `isZeroTraffic` coerced null to 0, so null-counter flows carried the "zero traffic" badge and matched `zeroOnly`. Fix: both counters must be finite numbers equal to 0. Regression in `flow-filters.spec.ts` (null-counter flow: exactly one "zero traffic" badge; `zeroOnly` matches only the numeric-zero flow). Verified UI + real agent data (§2.2) |
| Same-`flow_id` updates not discarded | **PASS** | UI renders every record the API returns (key includes timestamp, no `flow_id` dedup; `visible` is filter-only). Regression: two records sharing `flow_id` both render with their own byte counts (4.0 KB / 8.0 KB in UI test) |
| `direction: unknown` preserved; loopback/ambiguous never forced | **PASS** | `flowValue` renders raw direction; direction filter offers `unknown` exactly; regression selects `unknown` and matches only the Windows flow. Real data: loopback rows show `unknown`, no inbound/outbound on them |
| DNS as enrichment, sensor provenance shown | **PASS** | qname renders as data beside process; `flow_sensor` visible in every row; footer states "observation, not a verdict"; DNS empty state explains when names appear (resolver query or exporter). Coverage card shows API-reported capabilities only |
| Missing fields / Linux-Windows differences without invented values | **FAIL → FIXED** | Was: missing ports rendered as `*` (wildcard). Fix: non-numeric ports render `unknown`, consistent with bytes. Timestamps → "unknown time", endpoint → "unknown endpoint", process/state → `unknown` (unchanged). Real Windows rows show `unknown` bytes/ports and resolved owner (e.g. `node.exe`), not placeholders |

### 2.2 Test evidence (three levels, not mixed)

| Level | What ran | Result |
|---|---|---|
| UI tests (route-mocked flows + real auth session) | `flow-filters.spec.ts` (extended): filters, zero/unknown semantics, same-`flow_id` updates, `unknown` direction | PASS |
| Integration with real backend | Isolated Brain (docker) + real Aegis frontend (nginx): ingest + cockpit + flows API + UI render | PASS (§2.1, `kraken.spec.ts` 3 passed, `flow-filters` passed) |
| End-to-end agent → Brain → Frontend | Windows agent binary built from the merged tree (`go build`), enrolled with a static key against the **isolated** Brain, `proc` flow producer sent real TCP rows; UI check on the same isolated stack: rows present, owner resolved, `unknown` bytes, no "zero traffic", `unknown` direction, no console errors | PASS (7/7 checks). Closes the network lane's G11 on this host. Linux conntrack live counters stay with the network lane (needs privileged Linux netns + `nf_conntrack_acct`) |
| Producer contract | `python aegis-ebpf/check-contract.py` → ALL PASS; `go test ./internal/flow/... ./internal/agent/... ./internal/event/...` ok on the merged tree | PASS |

Limits: the end-to-end ran on Windows (`flow_sensor=proc`, no
counters by platform design). Linux live conntrack counters, AF_PACKET
and router/OpenWrt transit remain network-lane gates (G3/G9) and are not
certified here.

## 3. View readiness (frontend lane)

| View | Verdict | Evidence / owner |
|---|---|---|
| Firewall / DNS flows + guided filters | PASS | §2.1–2.2 |
| Alerts (detail, evidence, timestamps) | PASS | `alertQuality` helpers: evidence quality, event/received separation, dispositions; states verified in earlier UI work (not re-run here — no regression suspected) |
| Incidents | PASS | loading/error/empty/stale states via `PageState`, retry (earlier work; not re-run) |
| Timeline | PASS | loading/error/empty/stale + virtualised list, keyboard (earlier work; not re-run) |
| Dashboard (CPU/RAM mapping, chart honesty, missing-data honesty) | PASS | `e2e/missing-data-honesty.spec.ts`: posture `Not available` and `—` counters while alert counts are missing (isolated stack `fga`, 2026-12-27) |
| Kraken standalone UI | PASS | `docs/KRAKEN_UI_VERIFICATION_FE.md` §2.2 (21/21 checks, isolated) |
| Kraken suite + cockpit + SSO drill-through | PASS | same annex §3 (3 passed); cockpit missing-data honesty covered by `e2e/missing-data-honesty.spec.ts` (unknown severity, `—` stats, isolated stack `fga`) |
| Screen-reader technology run | BLOCKED | No assistive-technology run available; needs a manual AT pass (e.g. NVDA/JAWS + keyboard-only sweep). Not a frontend-lane breakage |
| Retention / S3 / packaging / backup | NOT STARTED (frontend) | Owned by the Kraken lane; evidence in `docs/KRAKEN_CLAIM_MATRIX.md`, not re-certified here |

## 4. Handoffs

1. **Network lane:** Linux live gates G3 (conntrack counters live),
   G9 (router/OpenWrt), G7 (Windows ETW/UDP/IPv6 parity) — producer-side,
   unchanged by this integration.
2. **Kraken lane:** claim-matrix gates (retention/S3/packaging) and the
   per-session deep link inside Kraken; UI files newly overlap on merge
   reconciliation with `feat/kraken` (see Kraken annex §5).
3. **Coordinator:** merge `feat/integration-frontend-network-flow` into the
   integration line; then re-run §2.2 on the merged tree.
