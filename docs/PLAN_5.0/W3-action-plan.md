# W3 — action plan

`W1-action-plan.md` and `ACTION-PLAN-REMAINING.md` did this job for the earlier
waves. The briefs say **what** must be true in each stream; this file says
**in what order one serial agent does Wave 3, in which files, and what is
already measured or still open today**.

Everything in §1 was re-run on `dev` (`5ff13a3`) on 2026-12-17, after all Wave 2
streams merged. Nothing here is "probably still true".

---

## 1. Where Wave 2 actually left us

Wave 2 pull requests merged on `dev`: #42 WS-N gaps, #43 WS-H gaps, #44 WS-U
U3/U5/U6, #45 WS-DT DQ6 lab corpus, #46 WS-K compose `SENSOR_PROFILE`, #47 WS-D
D3/D5/D7. No pull request is open.

### 1.1 Integrated `dev` test results (measured 2026-12-17)

| Check | Command | Integrated result on `dev` | Isolated result before merge |
|---|---|---|---|
| Go agent | `cd aegis-agent && go test ./...` | exit 0; all packages ok | CI green on PRs |
| Brain tests | `cd aegis-brain && env -u AEGIS_ENROLL_TOKEN_FILE ../.venv315/Scripts/python.exe -m pytest tests -q` | **725 passed, 277 skipped, 1 failed**; the failure is platform-specific (see below) | CI Linux `Build & Test` green on all merged PRs |
| Kraken tests | container `aegis-kraken:local`, `pytest tests/unit -q --no-cov` | **154 passed** | unit subset 5 passed (tokens), 16 passed (profiles) before merge |
| Kraken U5 live import | container with `design-tokens.json` mounted at `/app/design-tokens.json` | `tokens_ok 1 True True` (version 1, severity/chart vars present) | 5 passed on PR #44 |
| Frontend lint/types/build | `npm run lint`, `npx tsc -b`, `npm run build` | oxlint 0 warnings / 0 errors; `tsc -b` exit 0; build exit 0; largest gzip chunk `DashboardOverview` 114.56 kB | PR #44: 0 warnings, build exit 0, 114.33 kB |
| Keyboard E2E | `npx playwright test e2e/keyboard.spec.ts --project=chromium --reporter=line` | **24 passed** | 24 passed on PR #44 |
| Live API smoke | `python scripts/api_smoke.py --base http://127.0.0.1:8000 --email … --password …` | **ALL PASS** (21 checks), migrated DB at `0029 (head)` | earlier lab smoke passed pre-merge |
| DQ6 lab corpus | `detection_quality_corpus.py <split> --enforce` for all 3 splits | all 3 exit 0; metrics and `corpus_sha256` **identical** to committed raw reports | 3 splits exit 0 on PR #45 |
| Docs/compose checks | `bash scripts/ws_check.sh d p` | 6 ok, 0 failed (docs links, compose, 3 shell syntax) | `ws_check.sh p` 5 ok on PR #46; `d` 1 ok on PR #47 |
| Sensor compose env | `docker compose --profile kraken config --format json` | `SENSOR_PROFILE=web-api`, `SENSOR_PROTOCOLS` absent | `web-api` / absent on PR #46 |
| Rebuilt Brain container | `docker compose -p aegis up -d aegis-brain aegis-frontend` | healthy; telemetry fix from #43 is in the new image | pre-fix container replaced |

**Open defect from the integrated run (Windows-only, not a Wave 2 regression):**
`aegis-brain/tests/test_policy_providers.py::test_nft_script_is_literal_argv_and_hash_is_stable`
asserts the literal path `/tmp/aegis-pol_test1.nft`; on Windows `tempfile`
returns `C:\Users\…\Temp\…`, so the assertion fails locally while Linux CI is
green. Fix the expected path from `tempfile.gettempdir()` in an appointed
test-portability change before RC; do not weaken the assertion. Also the
earlier host `scripts/ws_check.sh dt` failure is only the shell's
`AEGIS_ENROLL_TOKEN_FILE` pointing at a container path; unsetting it gives the
suite above.

### 1.2 Current Wave 3 starting state

| Stream | State on `dev` today | Evidence / gap |
|---|---|---|
| WS-SA | 0/7, not started | no `docs/SECURITY_REVIEW_5.0.md`; audit read-only until freeze |
| WS-SK | 0/7, not started | no `docs/SECURITY_REVIEW_KRAKEN_5.0.md` |
| WS-P | 0/7, not started | `packaging/` exists; `scripts/verify_release_signatures.py` does not exist yet (P2 creates it); `signing_preflight.py --profile all` exits 1 with 4 missing operator secrets |
| WS-C | 0/5, not started | no `pyproject.toml` widened-selector baseline; CL3 inventory not written; Windows test path defect above |
| WS-Q | 0/7, continuous | `docs/benchmarks/5.0/index.md` still says `missing` for files that exist; no `report-2026-12-17.md`; `syslog.md`, `spool.md`, `soak-7d.md` are **missing**; `scripts/ap127_evidence.py` does not exist |
| WS-D | 7/7, continuous | D3 inventory, D5 re-export and D7 draft are on `dev`; release notes stay draft until gatekeeper approves |
| Gate series | **2 of 20** consecutive green dispatches (rows 10–11) | **18 daily dispatches remain** — wall clock, cannot be compressed |
| Formal 7-day soak | not started | needs RC image and dedicated host; `soak_7d.md` missing |

### 1.3 External inputs still open (not code tasks)

| id | Input | Blocks |
|---|---|---|
| **P4** | `AEGIS_WINDOWS_PFX_BASE64`, `AEGIS_MSI_PFX_PASSWORD`, `AEGIS_GPG_PRIVATE_KEY`, `AEGIS_GPG_KEY_ID` (± cosign identity) | production signing and P2 positive path; pilot path remains explicitly labelled — ask operator only when the production tag needs them |
| **P5** | published `v4.3.0` assets are reachable (GitHub release `v4.3.0`, 70 assets); a Windows host that can run the installer/upgrade with elevation (UAC) | P5 upgrade execution on Windows and live elevated agent checks; CI clean-host unprivileged install/uninstall still runs |
| **P6** | second host / managed PostgreSQL + Redis | multi-host failover drill (Q4); same-host HA is already recorded |
| **P7** | `pg_stat_statements` in `shared_preload_libraries` | slow-query row in baseline/Q6 |
| **P8** | wall clock | 18 remaining daily gate dispatches and the 7-day soak |
| **Q-corpus** | operator/pilot labelled corpus with real provenance | production AP-127 claim only; lab corpus `lab-corpus-v1` is checked in and is not a production rate |
| **AP-126** | authorized isolated lab/sample | real malware detonation evidence |
| **N3** | pfsense/AWS endpoints + credentials | live provider validation; contract tests remain mocked |
| **devices** | OpenWrt hardware, MDM tenant, elevated Windows/Linux hosts | hardware/MDM/live policy/capture clauses stay `not executed` with the missing device named |

No blocking question is needed to start the audits, WS-Q refresh or pilot-path
packaging. The only operator inputs to request before the production tag are
P4 (signing material) and confirmation of the soak host; ask for them when the
RC is ready, not now.

---

## 2. Composition and serial order

Wave 3 is semi-serial: **WS-SA + WS-SK audits and WS-Q run in parallel first
(read-only), then fixes by appointment, then WS-P, then WS-C, then RC freeze
and the formal soak**. The gatekeeper owns merges, `CHANGELOG.md`, version
literals, `docker-compose*.yml`, route registration, dependencies and wave
gates.

```
WS-SA (read-only) ─┐
WS-SK (read-only) ─┼─→ fix PRs by appointment (serial, gatekeeper assigns files)
WS-Q (continuous) ─┘                         ↓
                                   WS-P P1 → P2 → P3 → P4 → P5 → P7 → P6
                                              ↓
                                   WS-C CL1 → CL2 → CL3 → CL4 → CL5
                                              ↓
                                   RC freeze → 7-day soak (no merges) → tag
```

Why this order:

1. **Audits before packaging and cleanup.** The briefs require auditing the code
   that ships, after the feature freeze. Fixing an audit finding before WS-P
   means the packages contain the fixed code; running WS-C first would mix
   behaviour fixes with cleanup, which the WS-C brief forbids.
2. **WS-Q runs alongside everything.** The evidence index/report can be fixed
   now; the formal soak starts only on the frozen RC and nothing merges during
   it. The remaining daily gate dispatches continue in parallel from `dev`.
3. **WS-P before WS-C.** Packaging touches `.github/workflows/**`,
   `packaging/**`, `deploy/**`, `scripts/build-*`; WS-C touches anything and
   would otherwise conflict with packaging. WS-P acceptance is release-blocking;
   WS-C is the only stream allowed to slip to 5.0.1.
4. **RC freeze last.** After P7 and CL5 merge, cut the RC, run `soak_7d.py` for
   seven full days with no merges, then verify the tag run.

---

## 3. Phase A — audits and evidence (start now, read-only)

### WS-SA — security appraisal, Aegis

- Branch `5.0/ws-sa-audit`; **read-only** until fixes are assigned.
- Scope statement first, then read the whole surface: `aegis-brain/app/`
  (including the A7 UDP syslog listener), `aegis-agent/` including
  `internal/{flow,capture,policyapply}/`, `.github/workflows/`, `scripts/`,
  `docker-compose*.yml`, `deploy/`, `infra/`, `Caddyfile*`.
- Target classes from the brief: enrollment/replay and `X-Forwarded-For`
  bypass, JWT/OIDC/session/CSRF, object-level authorization on id routes,
  secrets in argv/logs/responses, syslog rate limit/queue/parse path, flow
  capture caps/upload/expiry, C11 policy command replay/idempotency/hash,
  ingest trust boundary, command allowlist/audit, container privileges/socket,
  action pinning/supply chain, AI prompt injection.
- Deliverable: `docs/SECURITY_REVIEW_5.0.md` with scope, rubric, findings
  table (file:line, exploitation path, preconditions, fix, verification), one
  section per Critical/High, executive summary; findings exported to YouTrack
  through the existing path.
- Verify: `bash scripts/ws_check.sh sa` plus the specific regression test per
  fix. Fixes only after the gatekeeper assigns files; any accepted risk carries
  owner, reason and date.

### WS-SK — security appraisal, Kraken

- Branch `5.0/ws-sk-audit`; **read-only** until fixes are assigned.
- Targets from the brief: protocol-engine escape (asyncssh, pyftpdlib,
  impacket, xrdp, sandbox-backed shells), path traversal/injection/
  deserialization, sandbox/broker boundary and Docker socket, compose default
  exposure and profile publication, captured credential storage/export,
  upload handling, Kraken auth/API/stored XSS, retention-vs-evidence deletion,
  pinned protocol-library CVEs.
- Deliverable: `docs/SECURITY_REVIEW_KRAKEN_5.0.md` with the same finding
  structure plus **"safe to expose publicly: yes/no/with which profile"**;
  findings exported to YouTrack.
- Verify: `bash scripts/ws_check.sh sk` plus one regression test per fix; a
  trivially escapable decoy cannot ship with a silent accepted note.

### WS-Q — evidence (continuous, start immediately)

- Branch `5.0/ws-q-w3`; owns `docs/benchmarks/5.0/**` and evidence scripts.
- **Q0 refresh:** update `docs/benchmarks/5.0/index.md` to real states — the
  evidence files that exist are present with their date/commit/raw output;
  mark `syslog.md`, `spool.md`, `soak-7d.md` as **missing** with the owner and
  reason; mark any missing command/raw output as `draft`, not `missing`.
- **Q5 weekly report:** add `docs/benchmarks/5.0/report-2026-12-17.md` with the
  Wave 2 merge list, integrated results from §1, gate series 2/20 and the open
  inputs from §1.3. This is the only file a release claim may be sourced from.
- **Q3 corpus gate:** record that the checked-in `lab-corpus-v1` is
  lab-generated (120/120/24 per split, manifest checksums, 6 FP/split from
  AEGIS-S014) and explicitly not an operator/production claim; keep the
  operator-corpus request open as Q-corpus.
- **Q1/Q4:** continuous regression soak can start on `dev`; formal 7-day soak
  starts on the frozen RC; multi-host failover and restore drill stay named as
  needing P6/disposable instance. Do not compress or approximate a missing
  measurement.
- **Q6:** every before/after claim (UI bundle/FCP, benchmark) needs two
  measurements with raw output; the existing UI numbers already have their
  evidence file and must not be restated without the path.
- Verify: `bash scripts/ws_check.sh q` reports the tree; each STATUS block
  contains the raw output path.

---

## 4. Phase B — fixes by appointment (after audit reports)

- The gatekeeper triages each Critical/High finding and assigns files to the
  owning stream; no fix PR starts before assignment.
- Rules: fix the cause and add the regression test that fails without the fix;
  no frozen-contract change (C1–C11) inside a fix PR; no weakening a test
  assertion; an accepted finding carries owner, reason and date.
- First appointment candidate outside audits: the Windows path failure in
  `aegis-brain/tests/test_policy_providers.py:52` — build the expected path
  from `tempfile.gettempdir()` and prove it on Windows and Linux (test-only,
  no behaviour change).
- Every fix runs `scripts/ws_check.sh sa` or `sk` as applicable, plus its test.

---

## 5. Phase C — packaging (WS-P, one owner, serial)

Owns `.github/workflows/**`, `packaging/**`, `deploy/**`, `scripts/build-*`,
`install.sh`, `install.ps1`; must not touch application code,
`docker-compose*.yml` or package names.

1. **P1 — one commit, both packages.** MSI and deb built from the same commit;
   the release carries that commit in `PILOT_SIGNING.txt` / release notes and
   the tag run records the same `GITHUB_SHA` in both packaging jobs and the
   release body.
2. **P2 — signing preflight in front of the build.** Wire
   `scripts/signing_preflight.py` as the first packaging/release step;
   production path = Authenticode timestamp + `signtool verify /pa`,
   GPG-signed deb + `gpg --verify`, cosign bundle matching `SHA256SUMS.txt`;
   pilot path is explicitly labelled and never attached to a production
   release. Create `scripts/verify_release_signatures.py --tag v5.0.0` with a
   negative test on a corrupted `SHA256SUMS.txt`. P4 missing → pilot path is
   published and says pilot; positive path waits for P4.
3. **P3 — workflow hygiene.** Pin every action by SHA; no secret in a workflow
   a fork PR can trigger; no retry loops or `continue-on-error` on a gate;
   `e2e` stays in `needs` of release; branch protection unchanged.
4. **P4 — asset surface.** Every published asset has one line in
   `docs/RELEASES.md` saying why it exists and who consumes it; verify
   `python scripts/release-bundle-selftest.py` and
   `python scripts/release-smoke.py --require-agent` on the new asset set and
   state the asset count with the justification table.
5. **P5 — clean-host lifecycle.** Add Kraken install with a scenario profile,
   policy-engine dry-run smoke, and upgrade from the previous published
   version; `build-opkg.sh` produces `x86_64` and `arm64` from the same commit
   (record sizes), `armv7`/`mipsle` build and are published only when a device
   exists, otherwise marked `not executed`; server package has no `aegis-link`.
   `v4.3.0` release is reachable (70 assets); Windows upgrade needs elevation
   (UAC) — record `not executed` with the missing host if unavailable, never
   hand-build an old package.
6. **P7 — one command install, uninstall leaves nothing.** One artefact name
   per target (msi/deb/ipk + sha256 + signature sidecar), non-interactive and
   idempotent install/upgrade, uninstall removes service, identity, spool,
   quarantine, scheduled task and the `Aegis` firewall group without touching
   operator rules/data/config; `-check` runs first; clean-runner lifecycle
   selftest install → check → enrol → stop → upgrade → uninstall → assert
   empty file/service lists (re-install keeps same agent id).
7. **P6 — release checklist.** Write `docs/RELEASE_CHECKLIST_5.0.md` with one
   command per step and a box ticked only with attached output; execute during
   the tag run.

Verify: `bash scripts/ws_check.sh p`; tag run green on first attempt; never
weaken a gate.

---

## 6. Phase D — cleanup (WS-C, after packaging)

Owns anything, **no behaviour change**; must not touch package names, public
signatures used across modules, frozen contracts C1–C11, or any test assertion.

1. **CL1 — lint at the real level.** Fix the 25 `AEGIS-OPS-004` warnings;
   enable a wider selector per directory (start with unused imports and
   unreachable code) in `pyproject.toml` with a comment on why that level and
   not the next; no rule that needs behaviour change.
2. **CL2 — dead code and duplicated helpers.** Delete only provably unreachable
   functions in `aegis-brain/app/` and `services/kraken/app/`; anything used by
   a script/doc/packaging file is not dead; unify time/sha256/severity helpers
   (severity must match C2); verify dependencies before removing.
3. **CL3 — repository hygiene, inventory only.** Inventory `dist/`, `release/`,
   `.tmp/`, the two stray `Caddyfile;C` / `Caddyfile.mtls;C` files and `*.bak`
   env files with creator, references and recommendation; do not delete
   `aegis-guard`/`NodeTrace` (already gone; a reference is a WS-L bug).
4. **CL4 — frontend cleanup.** `oxlint` at current level, unused components,
   `any` introduced outside feature streams; no styling changes.
5. **CL5 — comments and naming.** Leave existing Italian comments alone; new
   comments English and explain why; rename only local variables and private
   functions.

Verify: `bash scripts/ws_check.sh c`; every file touched is listed in the
STATUS block. Only WS-C may slip to 5.0.1.

---

## 7. Phase E — RC freeze, seven-day soak, tag

1. **RC freeze:** after audits/fixes, WS-P and WS-C merge, cut the release
   candidate. If schedule is at risk, name the artefact `5.0.0-rc`, never
   compress the soak.
2. **Formal seven-day soak:** run `python scripts/soak_7d.py` on a dedicated
   host with the RC image; sampling gaps are rejected, not hidden; record
   `docs/benchmarks/5.0/soak-7d.md` with date, commit/image, host, command,
   raw output and `does not prove`. **No merges during the soak.**
3. **Gate series:** 18 more consecutive green `Compose E2E Gate` dispatches are
   wall clock; record rows in `docs/RELEASES.md` §5 and do not count a red row
   as green.
4. **Tag verification:** tag run green on first attempt, same `GITHUB_SHA` in
   both packages and release body, pilot label present when P4 is absent,
   `verify_release_signatures.py --tag v5.0.0`, `release-bundle-selftest.py`
   and `release-smoke.py --require-agent` pass on the published assets.
5. **Claims:** release notes keep the 4.3 structure (proven / not proven /
   operator input / not-allowed) and the gatekeeper approves final wording and
   writes `CHANGELOG.md`; no production detection rate without the operator
   corpus checksum, no HA beyond the drilled topology, no certified
   containment, no compressed soak.

**Wave 3 exit gate:** criticals closed or accepted with owner/reason/date; tag
run green first attempt; soak recorded; no merge during soak; documents match
the final tree.

---

## 8. What goes wrong (and the answer)

| Risk | Answer now |
|---|---|
| P4 signing keys never arrive | Ship pilot path explicitly labelled; production tag waits; never attach test-signed MSI to a production release |
| Soak host not available | RC named `5.0.0-rc`; do not compress seven days; record `not executed` and the missing host |
| 4.3.0 upgrade host lacks UAC | CI clean-host runs; local upgrade records `not executed` with the missing elevated host |
| Audit finds a High near freeze | Gatekeeper fixes by appointment if behaviour-local; otherwise explicit accepted risk with owner/reason/date, or defer with the claim named |
| Operator corpus still absent | Keep lab AP-127 result labelled lab-only; production detection claim stays out of the release notes |
| Multi-host/pfsense/AWS/OpenWrt/MDM unavailable | Record `not executed` with the exact missing input/device; contract tests stay labelled mocked/design-only |
| WS-C slips | Ship without WS-C and carry it to 5.0.1; it has no user-visible value |

---

## 9. First ninety minutes

1. Create `5.0/ws-q-w3`; refresh `docs/benchmarks/5.0/index.md` and write
   `docs/benchmarks/5.0/report-2026-12-17.md` from §1; run
   `bash scripts/ws_check.sh q`.
2. Create `5.0/ws-sa-audit` and `5.0/ws-sk-audit`; write the scope statements
   first, then start the read-only surface inventory.
3. Record the `signing_preflight.py --profile all` exit 1 output (4 missing
   names only, never values) and confirm `gh release view v4.3.0` (70 assets).
4. Keep the daily `Compose E2E Gate` dispatch running; record each row in
   `docs/RELEASES.md` §5 (currently 2/20).
5. Open the Windows path test-portability finding as an appointed test-only
   fix; do not bundle it into WS-C.

No new question is blocking today. Ask the operator only when needed: P4
signing material before the production tag, and the dedicated soak host before
the RC soak.
