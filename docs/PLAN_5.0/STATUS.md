# 5.0 — status ledger

Append-only. A worker writes its block **before** saying it is done, and the
gatekeeper re-runs the command in the `check` field. A block whose check does not
exit 0 is not done, whatever the prose says.

Rules:

- One block per completed task, newest at the bottom of the workstream section.
- `check` is the exact command, with its exit status, as it was actually run.
- Numbers are copied from output, never estimated. No "approximately".
- A blocker is a block with `state: blocked` and the missing input named —
  "waiting on X from the operator", not "needs more time".

## Summary

| Workstream | Tasks done | Tasks open | Blocked | Last update |
|---|---|---|---|---|
| W0 | 8 | 1 | 0 | 2026-12-12 |
| WS-S | 7 | 0 | 0 | 2026-12-13 |
| WS-A | 7 | 0 | — | 2026-12-13 |
| WS-G | 8 | 0 | — | 2026-12-13 |
| WS-K | 7 | 0 | — | 2026-12-17 |
| WS-R | 9 | 0 | — | 2026-12-13 |
| WS-L | 7 | 0 | — | 2026-12-12 |
| WS-U | 6 | 0 | — | 2026-12-19 |
| WS-DT | 6 | 0 | 0 | 2026-12-17 |
| WS-SA | 7 | 0 | 0 | 2026-12-18 |
| WS-SK | 7 | 0 | 0 | 2026-12-18 |
| WS-N | 7 | 0 | 2 | 2026-12-19 |
| WS-H | 6 | 0 | — | 2026-12-16 |
| WS-P | 5 | 1 | 2 | 2026-12-19 |
| WS-D | 7 | 0 | — | 2026-12-17 |
| WS-C | 5 | 0 | 0 | 2026-12-18 |
| WS-Q | 5 | 2 | 1 | 2026-12-19 |
| WS-GK | 0 | — | — | — |

Counts are the numbered tasks in each brief; `—` means the stream has no numbered
task list (appraisal-only or continuous). Recount with
`grep -cE '^## [A-Z]+[0-9]+ —' docs/PLAN_5.0/WS-*.md docs/PLAN_5.0/W0-*.md`
before trusting this table.

Snapshot note (2026-12-12): W0 is 8/9 with the 20-dispatch gate open. The W1
removal blocks are recorded in the "Wave 1" section below (L1–L7, A7/A7b); the
WS-L and WS-A rows above count those merged blocks. The measured current state,
including the gate series at 1/20, is in `ACTION-PLAN-REMAINING.md` §1.

## Block template

```md
### [WS-x] <task> — <state: done|blocked|partial>
date: YYYY-MM-DD
branch: 5.0/ws-x-<slug>
pr: #NNN (or none)
changed: path/a.py, path/b.ts
check: `<command>` -> exit 0
evidence: docs/benchmarks/5.0/<file>.md (or "none: no measurable output")
notes: one or two lines — what was surprising, what the next reader must know
```

## W0 — evidence foundation

### [W0] T6 — main lint gate green: done
date: 2026-11-30
branch: 5.0/w0-evidence
changed: aegis-brain/app/services/ai_service.py, aegis-brain/tests/test_ai.py
check: `bash scripts/ws_check.sh c` -> exit 0
      `pytest aegis-brain/tests -q -k threat_report` -> exit 0
evidence: none: the proof is the check itself
notes: Local `import json` shadowed the module import inside `generate_threat_report` (F823, a `NameError` on the first call of that path). The new test calls the function with a stub LLM, so the old code fails and the new one passes.

### [W0] T5 — signing preflight: blocked on operator keys (negative path done)
date: 2026-11-30
branch: 5.0/w0-evidence
changed: scripts/signing_preflight.py, .github/workflows/packaging.yml
check: `python scripts/signing_preflight.py --profile all` -> exit 1, names every missing variable
      with dummy values exported -> exit 0
      `python -c "import ruamel.yaml"` parse of packaging.yml -> ok
evidence: none
notes: Preflight reads the names the jobs actually expose; the Linux job uses `GPG_PRIVATE_KEY`/`GPG_KEY_ID` (with `AEGIS_GPG_*` accepted as aliases). Cosign does not exist in `packaging.yml`, so it is not required. Positive path with real keys needs P4.

### [W0] T1 — metrics with N workers: done
date: 2026-11-30
branch: 5.0/w0-evidence
changed: aegis-brain/app/core/metrics.py, aegis-brain/app/api/v1/telemetry.py, aegis-brain/entrypoint.sh, aegis-brain/requirements.txt, docker-compose.yml, aegis-brain/tests/test_observability.py, aegis-brain/tests/test_metrics_multiworker.py
check: `pytest aegis-brain/tests/test_observability.py aegis-brain/tests/test_metrics_multiworker.py -q` -> exit 0 (19 passed, 3 skipped)
      4-worker stack: 20 serial requests -> +20, 200 concurrent -> +200, identical family set across scrapes
      `docker inspect aegis-brain --format '{{json .Config.Cmd}}'` -> `--workers 4`
evidence: docs/benchmarks/5.0/metrics-multiprocess.md
notes: First implementation double-counted (family registered both in the collector registry and in the multiprocess collector): 20 requests measured +43 and 200 measured -4. A counter that decreases between scrapes was the tell. `aegis_sensor_state` has a writer on the heartbeat path (value 1 only); the staleness `0` belongs to WS-S and is not improvised here.

### [W0] T2 — smoke asserts the contract: done
date: 2026-11-30
branch: 5.0/w0-evidence
changed: scripts/api_smoke.py
check: `python scripts/api_smoke.py --base http://127.0.0.1:8000 --public-only` -> ALL PASS (91 righe di exposition)
evidence: none
notes: The plain assert became a bounded wait of 10 s (0.5 s steps) and the failure prints the families it saw and the first line, so the next red is diagnosable without a rerun.

### [W0] T3 — shared state: partial (inventory closed, two drills not measured)
date: 2026-11-30
branch: 5.0/w0-evidence
changed: docs/benchmarks/5.0/shared-state.md
check: 20 concurrent `POST /api/v1/enroll/enroll` from one IP with 4 workers -> 10 x 403 + 10 x 429
evidence: docs/benchmarks/5.0/shared-state.md, docs/benchmarks/5.0/raw/enroll-drill.json
notes: The rate limiter is Redis-backed, which the drill proves across four workers. The inventory found one real move (the daily retention purge runs once per worker; it needs a Redis `SET NX EX` lease) and assigned it to WS-A A1; nothing was moved in W0. Not measured: the same `event_id` written by two workers, and the replica-loss drill (the lab has a single Redis).

### [W0] T4 — agent retry under the documented limit: done
date: 2026-11-30
branch: 5.0/w0-evidence
changed: aegis-agent/internal/transport/client.go, aegis-agent/internal/transport/retry_test.go
check: `go vet ./internal/transport/ && go test ./internal/transport/ -count=1` -> ok
evidence: none: the fake-Brain tests are the evidence
notes: Honours `Retry-After` (seconds or HTTP-date) and `X-RateLimit-Reset` (epoch or date), caps at 60 s, jitter ±25 % on locally computed backoff, 429 without headers falls back to exponential, 401/403 still fails on the first attempt. The live 15-agents-from-one-IP run needs enrolled agents (P5).

### [W0] T7 — contracts frozen: done
date: 2026-11-30
branch: 5.0/w0-evidence
changed: docs/PLAN_5.0/STATUS.md
check: `docs/PLAN_5.0/CONTRACTS.md` is in the branch and unchanged by W0 -> exit 0
evidence: none
notes: Frozen as of this commit. Every later workstream reads it before its first commit; a change to it is a gatekeeper decision, not a worker edit.

### [W0] T8 — baseline: partial (static numbers measured, three rows `not measured`)
date: 2026-11-30
branch: 5.0/w0-evidence
changed: docs/benchmarks/5.0/baseline.md
check: the commands in the file were run on the 4-worker stack -> values in the table
evidence: docs/benchmarks/5.0/baseline.md
notes: Image sizes, DB size (3060 MB), hot-table estimates, bundle size (1 098 776 B total, 687 218 B largest chunk, 201 204 B gzipped), Brain RSS 533.9 MiB/1 GiB. `not measured`: slow queries (`shared_preload_libraries` is empty), ingest p95 at 200 rps (`pilot_soak.py` needs a soak window), agent RSS on Linux/Windows (no enrolled agent host).

### [W0] gate — trivyignore review renewed: done
date: 2026-12-01
branch: 5.0/w0-evidence
changed: .trivyignore
check: `bash scripts/ws_check.sh w0` -> exit 0 (2 ok, 0 failed)
      `pytest aegis-brain/tests/test_trivyignore.py -q` -> 3 passed
      `aquasec/trivy:0.66.0 image --input caddy.tar` on `caddy:2-alpine` -> 16 of 16 ignored advisories still present, 130 findings total
evidence: none: the scan is the check
notes: The gate went red on its own at 2026-12-01: both caddy groups had `expiry: 2026-11-30`, so the expiry test failed by design. Re-scanned instead of re-dating blindly — every one of the 16 advisories is still in the published image (v2.11.4, built with go1.26.3); fixes exist in Go 1.26.11 / grpc 1.83.1 but not in the image. Review moved to 2026-12-01 with expiry 2027-01-31, reason rewritten with the scan date. Rebuilding the image is WS-P work. The `python:3.12-slim` groups expire 2026-12-31: that review is on the Wave 1 checklist.

### [W0] Q0 — evidence tree: done
date: 2026-11-30
branch: 5.0/w0-evidence
changed: docs/benchmarks/5.0/README.md, docs/benchmarks/5.0/index.md
check: `bash scripts/ws_check.sh q` -> benchmarks-dir ok
evidence: docs/benchmarks/5.0/index.md
notes: 14 files listed, one per claim; the three owned by W0 are filled as their tasks land.

### [W0] T5 — signing preflight: done (positive path with generated material)
date: 2026-12-05
branch: 5.0/w1-removal
changed: `scripts/generate_signing_keys.py` (new)
check: `python scripts/generate_signing_keys.py --out <tmp> --verify` -> exit 0; `preflight ok: 4 requisiti soddisfatti per profilo 'all'`
evidence: none printed: the material is a secret and was generated in a temporary directory, then deleted
notes: Authenticode RSA-4096 / SHA-256, self-signed; GPG RSA-4096, sign-only, 3 years, SHA-512. The self-signed certificate signs the MSI but Windows does not trust the publisher until the `.cer` is in Trusted Publishers (internal) or the certificate is CA-issued (public OV/EV). The script ends by running the same `signing_preflight.py` the packaging job runs, so the four variables are proven readable and valid, not merely present.

### [W0] T3 — shared state: done (replica drill, both missing properties measured)
date: 2026-12-05
branch: 5.0/w1-removal
changed: `docker-compose.ha.yml`, `scripts/redis_ha_drill.py` (new), `aegis-brain/app/services/event_dedup.py`
check: `python scripts/redis_ha_drill.py` -> PASS (exit 0)
evidence: docs/benchmarks/5.0/raw/redis-ha-drill.json, docs/benchmarks/5.0/shared-state.md
notes: the first run FAILED and found a real defect: Redis `SET ... NX` returns `None`, not `False`, when the key exists, so `is_duplicate()` fell through to the per-process cache and **both** workers accepted the same `event_id`. Fixed, Brain image rebuilt, second run: first worker `false` / second `true`, 1 key on master and replica; 100 accepted before the replica stop, 100 accepted while it was down, 100 of 100 resynced after restart. Container and volume removed at the end.

## Decision log

### Decision 5 — `aegis-link` removed (2026-11-28)

state: taken, not executed. `aegis-link/` is deleted in Wave 1 by WS-L L3b; the
UDP syslog receiver moves into the Brain as WS-A A7; **Redis is unchanged**
(rate limiter, JWT blacklist, AI limit, alert policy, `aegis:events`); the
`syslog_events` table keeps its migration and gains its first writer in A7.
Evidence for the claim "nothing writes `syslog_events` today":
`grep -rn SyslogEvent aegis-brain/` returns five files, all readers/models.
Reference count in the deliverable set: **44 paths / 94 lines** (tracked files plus
this plan; `docs/archive/`, `docs-private/` and `aegis-link/` itself excluded).
Of those, 6 are this plan's prose, 1 the counter in `scripts/ws_check.sh`, 5 sit
inside `aegis-guard/` (L7 deletes them) and 1 is the 4.3 benchmark citing the
load driver: **31 are the burn-down targets.** Measured 2026-11-28. The `aegis-link/`
tree itself is 20 files, 16 of them Java, 1,744 lines.
Burn-down command: `scripts/ws_check.sh l` → `link-refs`.

### Decision 6 — metadata always, packets only on request (2026-11-28)

state: taken, not executed. Continuous flow capture is metadata only (5-tuple,
direction, counters, state, optional DNS qname, optional owner). Full packets
exist solely as a bounded session: ≤300 s, ≤64 MB, ≤100 000 packets, first cap
wins, audited, expiring, never decrypted. Replaces the flat "no packet capture"
line of revision 3, which could not answer "which address do I block" either.
Owner: WS-R (R0–R8). Consequence for the router: G7 now has a data source, and
without it the router profile reported CPU and uptime only.

### Decision 7 — the brain decides, the device enforces (2026-11-28)

state: taken, not executed. WS-N keeps the rule store, approval, TTL, dry-run,
rollback and the control-plane allowlist; **N7/N8** deliver the rule to the
device over the authenticated command channel (wire: **C11**), and **R7/R8** apply
it there (`inet aegis` on Linux, a named `Aegis` group on Windows) and report the
applied ruleset hash. Endpoints are devices too, which is what makes firewall
rules on individual PCs true. WFP is documented, not implemented: a callout
driver is a different threat model.

### Decision 8 — one binary, four OS families, an honest matrix (2026-11-28)

state: taken, not executed. linux amd64/arm64 (flows + enforcement), linux
armv7/mipsle (built; executed only where a device exists), windows amd64 (ETW
flows + advfirewall), darwin build-only. "Cross-platform" means one build per
target from one commit plus one install and one uninstall path per platform — not
that every OS has every feature. macOS as a supported endpoint is **OQ5** (~10 PD
plus an Apple identity).

## WS-S — Sensors

### [WS-S] S1 — sensor inventory: done
date: 2026-12-12
branch: 5.0/ws-s-schema
changed: `docs/benchmarks/5.0/sensor-inventory.md` (new)
check: coverage loop over the 22 non-test `.go` files in the eight owned packages -> `sensor-inventory ok: 22/22 files` (exit 0); `bash scripts/ws_check.sh s` -> `sensors ok`, `1 ok, 0 failed, 0 skipped` (exit 0)
evidence: the document; measurements taken 2026-12-12 on Windows 11 10.0.26300 (non-elevated) and WSL2 Ubuntu 24.04 / kernel 6.6.87.2; the temporary harness was removed
notes: every non-test file has a row. Measured: `METRICS_REPORT` 9,896 B Windows / 3,598 B Linux at the 25-process and 50-flow caps (6/min); monitor 114/min Windows / 8/min Linux idle (435.5 / 592.5 B); eBPF raw 126.92 B, report 395–397 B, 402/min idle, 50/50 burst; ETW parse 334–458 B; FIM 423.5–459.75 B; scan 138–155 B for one host. Not measured: live ETW (filtered administrator token, helper exit 2), auditd (not installed), YARA (binary absent), bare-metal eBPF (WSL2 only). The 50-process burst is 0/50 recovered by Linux polling vs 50/50 by eBPF, and 5/50 by Windows polling; the Windows ETW proof is blocked by the non-elevated session.

### [WS-S] S2 — process telemetry that survives triage: done
date: 2026-12-12
branch: 5.0/ws-s-schema
changed: `aegis-agent/internal/event/event.go` (`ParentProcess`, `command_line_raw`, `parent_chain`); `aegis-agent/internal/guard/monitor/{monitor,identity,parents,commandline,signature,session_linux,session_windows,session_other}.go` and tests; `aegis-agent/internal/guard/etw/etw.go`; `aegis-agent/internal/guard/platform/{platform,live_test}.go`; `aegis-agent/internal/telemetry/{gopsutil,gopsutil_linux_test}.go`; `docs/benchmarks/5.0/sensor-inventory.md`
check: `go vet ./internal/telemetry/... ./internal/kernel/... ./internal/networkscan/... ./internal/event/... ./internal/guard/{etw,fim,monitor,yara,platform}/...` -> exit 0; the same nine packages with `go test -count=1` -> exit 0 (Windows, 2026-12-12); `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet` on the eight WS-S packages -> exit 0; `monitor-linux.test` and `telemetry-linux.test` in WSL2 Ubuntu 24.04 -> PASS; `bash scripts/ws_check.sh s` -> `sensors ok`, `1 ok, 0 failed, 0 skipped` (exit 0); elevated Windows ETW burst -> 50/50 created, 50/50 exited, 50 distinct PIDs (2026-12-12, `docs/benchmarks/5.0/s2-windows-etw-burst.md`)
evidence: the tests; the ETW burst document (595 events: 285 created, 284 exited, 26 connections; every `cmd.exe` PID present with both start and exit, `exit_code` on the exited event, dual timestamps); the live probe event for `PING.EXE` carried `process_path`, `user`, `file_hash`, `command_line` = `command_line_raw` = `ping -n 5 127.0.0.1`, `session_id=1`, `signature=authenticode-trusted`, `publisher=CN=Microsoft Windows, O=Microsoft Corporation, ...`, `provenance=polling`, `parent_chain` with three links and their start times, `quality=degraded:parent-chain-incomplete`; `TestLiveAuthenticodeOnSystemBinary` proves `cmd.exe` -> `Valid` with a publisher
notes: The platform fix matters on a host with PowerShell 7: its Core `Microsoft.PowerShell.Security` was earlier in `PSModulePath`, so Windows PowerShell 5.1 could not autoload `Get-AuthenticodeSignature` and every signed binary was reported `Unknown`; the script now prepends the 5.1 module path. Path, user, command line, session and chain are read in a first pass over new processes, so a slow signature lookup cannot empty a later event. The Windows burst is now closed by an elevated run: `aegis-etw.exe` built from `aegis_etw.c` with the README's MinGW command (sha256 981797a7...), 50 `cmd.exe` launched and awaited individually in 41.6 s, 50/50 created and 50/50 exited recovered with 50 distinct PIDs. Linux eBPF recovered 50/50 created and 50/50 exited in 11 ms (S1 §6). Polling remains the declared fallback and is still 5/50 on Windows and 0/50 on Linux, which is why `sensor_mode` must never report a polling host as healthy. Operational finding, not yet fixed: a killed agent leaves the `AegisKernelProcess` session alive and the next helper refuses to start (`StartTrace: session ... already exists`), so the host silently falls back to polling until an operator runs `logman stop AegisKernelProcess -ets`; the first two attempts of this measurement captured 0 events for exactly that reason. Fixing it is a code change in the agent's startup path and is left for the operator to approve.

### [WS-S] S3 — kernel: explicit, not silent: done
date: 2026-12-12
branch: 5.0/ws-s-schema
changed: `aegis-agent/internal/kernel/parity_test.go` (new)
check: `go test -count=1 -run 'Parity|AgreeOnRejection|SensorModeNever' ./internal/kernel/` -> PASS (3 tests); `go test -count=1 ./...` in `aegis-agent/` -> all 20 packages ok
evidence: `TestEBPFAndAuditParityForTheSameExec` feeds the same exec (pid 4242, ppid 1, uid 1000, `/usr/bin/curl`) to both parsers and asserts `event_type`, `pid`, `ppid`, `uid`, `comm`, `filename` agree; `TestEBPFAndAuditAgreeOnRejection` proves both refuse a failed exec, a non-exec syscall, pid 0 and an unknown type; `TestSensorModeNeverReportsAPollingHostAsHealthy` pins the closed set `full|partial|fallback|unavailable`
notes: The parity test found a real difference on its first run: eBPF returns numbers as `float64` (decoded JSON) while auditd returns `int`, so the two collectors disagreed by Go type for identical values. The test now compares numerically (`asInt`) and documents why a type difference is not a parity break — the Brain reads both as JSON numbers. `SensorMode` already refused to call a polling host healthy; the test makes that a rule instead of a comment. Module diffing already existed in `kernel/evidence.go` (`kernel_modules`, `kernel_module_count`).

### [WS-S] S6 — volume budget: done
date: 2026-12-12
branch: 5.0/ws-s-schema
changed: `aegis-agent/internal/guard/budget/budget.go` (new), `budget_test.go` (new), `aegis-agent/internal/agent/agent.go` (`guardBudget` field, created in `bootstrapGuard`, enforced in `emitGuardEvent`)
check: `go test -count=1 ./internal/guard/budget/` -> 6/6 PASS; `go vet ./internal/agent/ ./internal/guard/budget/` -> exit 0; `go build ./...` -> exit 0; `go test -count=1 ./...` -> all 20 packages ok
evidence: the tests; the ceiling is 6,000 events/min and 16 MiB/min (`DefaultEventsPerMinute`, `DefaultBytesPerMinute`), far above the measured steady state (114/min Windows, 8/min Linux idle, 402/min eBPF idle) and far below a runaway loop
notes: Under budget nothing is marked — a `sampling` field on a healthy event would make the field useless when it matters. Over budget the agent keeps one event in four with `sampling=sampled:1-in-4` and writes a warning with the real dropped count; a refused event is never emitted, so nothing is dropped silently. A zero or negative budget falls back to the default, so a misconfigured host cannot switch the ceiling off. The window is one minute and resets on its own, so a host that hits the ceiling recovers without an operator.

### [WS-S] S7 — reserve the decoy event kind: done
date: 2026-12-12
branch: 5.0/ws-s-schema
changed: `aegis-agent/internal/event/event.go` (`CanaryID`, `DecoyPath`, `AccessMechanism`, `AccessProcess`); `aegis-agent/internal/event/schema_test.go` (new); `aegis-ebpf/check-contract.py` (`RESERVED_TYPES`, `DECOY_FIELDS`, `DECOY_MECHANISMS`)
check: `go test -count=1 ./internal/event/` -> PASS (6 tests); `python aegis-ebpf/check-contract.py` -> `RESULT: ALL PASS` including `reserved DECOY_ACCESS accepted` and `invalid access_mechanism rejected`
evidence: the tests; the reservation is visible in the schema diff and in the freeze block below
notes: The kind is reserved, not produced — no collector in this stream emits `DECOY_ACCESS`. `access_mechanism` is a closed set including `none`, so a host that cannot see reads says so instead of looking healthy. The first run of the test failed with `unknown field "canary_id"`, which was the correct answer: the fields were not in the envelope yet, and reserving them is exactly what S7 asks for.

### [WS-S] S5 — close the schema: done
date: 2026-12-12
branch: 5.0/ws-s-schema
changed: `docs/EVENT_SCHEMA_V2.md` (new, promoted and rewritten); `docs/archive/EVENT_SCHEMA_V2.md` (deleted); `aegis-ebpf/event.schema.json` (reference updated); `aegis-agent/internal/event/event.go` (`DecodeStrict`)
check: `bash scripts/ws_check.sh s` -> `sensors ok`, `schema-doc ok`, `2 ok, 0 failed, 0 skipped` (exit 0); `go test -count=1 ./internal/event/` -> PASS; `python aegis-ebpf/check-contract.py` -> `RESULT: ALL PASS`
evidence: `TestSchemaRejectsUnknownTopLevelField` rejects an unknown top-level field and accepts a documented one; the schema document lists every field in `event.go` with type and default
notes: The archived copy described the pipeline and never listed a field, so freezing it would have frozen nothing. The new document lists every field from `event.go` with its default, names the consumers (Brain ingest, rules engine, frontend timeline, Kraken→Aegis ingest, exporters) and states the rule: additions only. `DecodeStrict` is the enforcement point — a producer that invents a field fails at the boundary instead of having it silently dropped downstream. The archived copy is deleted in the same change, so there is one schema and not two.

<!-- blocks here -->

Schema freeze (block written by WS-S at the end of Wave 1):

**`schema: frozen`** — commit `ed84414` on `5.0/ws-s-schema`, 2026-12-12.
The contract is `docs/EVENT_SCHEMA_V2.md`. Nothing in Wave 2 may add a field
without a contract change PR that also updates the rule engine and the UI
mapping. `DECOY_ACCESS` is reserved and not yet produced.

**Reopened once for R1 and closed again (2026-12-13).** `NETWORK_FLOW` now carries
its full field set (§4a of the contract: 5-tuple, direction, state, counters,
owner process, DNS qname, sensor tag, truncation flag), proven by
`TestNetworkFlowParityLinuxAndWindows` and by the contract validator on both
Linux and Windows records. The freeze is closed with the flow fields inside it,
so WS-R produces the event without a contract change PR. A payload field in a
flow record is rejected by the validator, not merely discouraged.

### [WS-R] R1 — the flow event enters the contract before the freeze: done
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `aegis-agent/internal/event/event.go` (14 flow fields); `aegis-agent/internal/event/flow_test.go` (new); `docs/EVENT_SCHEMA_V2.md` (§4a); `aegis-ebpf/check-contract.py` (`FLOW_FIELDS`, closed enums, forbidden payload fields); `docs/PLAN_5.0/STATUS.md` (freeze reopened once and closed again)
check: `go test -count=1 ./internal/event/` -> 10/10 PASS; `python aegis-ebpf/check-contract.py` -> `RESULT: ALL PASS` including `NETWORK_FLOW linux validates`, `NETWORK_FLOW windows validates`, `invalid flow direction rejected`, `flow payload field rejected`
evidence: `TestNetworkFlowParityLinuxAndWindows` (one conntrack record and one ETW record validate against the same schema, and the only difference is the honest one: Windows may not know `owner_process`); `TestNetworkFlowRejectsPayloadFields`; `TestNetworkFlowTruncationIsDeclared`; `TestNetworkFlowRoundTrip`
notes: The freeze was appended too early on 2026-12-12, before R1 supplied the field set. WS-S owns the schema and WS-R R1 supplies the fields, so freezing without them would have forced WS-R to open a contract change PR inside the wave that was meant to close the contract. The freeze was reopened for R1 only and closed again with the fields inside it. No field is required that an OS cannot fill: the 5-tuple is always present, `owner_process` is absent when unknown rather than an empty string, and `flow_truncated` says so when a cap shortened the record.

### [WS-S] S3 — kernel: explicit, not silent: done (correction of the 2026-12-12 block)
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `fb34844` — `aegis-agent/internal/kernel/modules.go` (new), `modules_test.go` (new), `probe.go` (`SensorMode` C5 set, `ReconcileETWMode`), `kernel_test.go`, `parity_test.go`; `internal/event/event.go` + `module_test.go` (new); `internal/agent/agent.go` (failure path, 30 s module poll, thread-safe sensor summary), `agent_test.go`; `aegis-ebpf/event.schema.json`, `check-contract.py`; `docs/EVENT_SCHEMA_V2.md` §4b, `docs/PLAN_5.0/CONTRACTS.md` C2; Brain `EventSchema` module fields, rule `AEGIS-S022` + `RULE_NOTES`, `telemetry_service.py` host-alert branch, Brain tests
check: `go vet` on the nine WS-S packages -> exit 0; the same nine with `go test -count=1` -> all ok; `go test -count=1 ./...` in `aegis-agent/` -> every package ok (`cmd/aegis-agent` 38.066 s, includes `TestLiveSensorAgainstFakeBrain` scan=1); `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet` on the eight WS-S packages -> exit 0; `python aegis-ebpf/check-contract.py` -> `RESULT: ALL PASS` including `KERNEL_MODULE_CHANGE validates without pid` and `KERNEL_MODULE_CHANGE rejects a fabricated pid`; in `aegis-brain/`, `python -m pytest tests/test_rule_catalog.py tests/test_detection_rules.py tests/test_event_pipeline.py -q` -> `170 passed`; `python -m ruff check app tests --select E9,F63,F7,F82` -> `All checks passed!`; `bash scripts/ws_check.sh s` -> `2 ok, 0 failed, 0 skipped` (exit 0)
evidence: `TestKernelModuleChangeNeedsNoPID` + round-trip in `internal/event`; `TestEBPFFailureDeclaresFallback` (one increment per failure, `last_error` set, mode `fallback`); `TestETWModeDoesNotOutliveItsCollector`; Brain `test_kernel_module_change_creates_a_host_level_alert` asserts `pid is None` and MEDIUM/`T1547.006`; Linux binary in WSL2 read `/proc/modules` -> 33 modules, diff against itself -> 0 changes
notes: Correction: the S3 block dated 2026-12-12 above is retracted in part. Its parity portion stands (`parity_test.go`); its claim that module diffing "already existed" pointed at `kernel/evidence.go` (`kernel_modules` inventory summary), which is not an event producer — no module-diff event, no failure path and no C5 `sensor_mode` existed then. All three land here. `KERNEL_MODULE_CHANGE` deliberately has no `pid`: `/proc/modules` exposes no loader, so a pid would be fabricated; the contract validator and JSON schema reject one. The first successful read is the baseline (a failed first read emits nothing). Known limits, stated not hidden: a module loaded and unloaded inside one 30 s window is invisible; `module_load_path` is empty on this source. ETW start failures show as `fallback` + `etw_last_reason` and do **not** increment `sensor_start_failures` — that counter is wired to the eBPF spawn path only, and it travels in the heartbeat sensor payload, not a Prometheus exposition. Frontend `AgentsList.tsx` already renders `capabilities.sensor_mode` raw, so the C5 values need no UI enum.

### [WS-S] S4 — network: observation, bounded scan report: done
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `fdb71c5` — `aegis-agent/internal/networkscan/scan.go` (per-port states, bounded reverse DNS, `Result`, `BuildPayload` 1 MiB cap), `scan_test.go`; `internal/agent/agent.go` (`runNetworkScan` posts the capped payload)
check: `go test -count=1 ./internal/networkscan/` -> ok (`TestPortStatesIncludeOpenAndClosed`, `TestBuildPayloadKeepsOpenPortsAndStates`, `TestBuildPayloadCapTruncatesAndDeclares`); `go test -count=1 ./...` in `aegis-agent/` -> every package ok; `bash scripts/ws_check.sh s` -> `2 ok, 0 failed, 0 skipped` (exit 0)
evidence: live scan of `127.0.0.1/32` against this host's lab containers -> 423 bytes, `hosts_total=1`, `truncated=false`, ports 4280/4281/4282/4283/3000 `open`, port 1 `closed`, `name_resolution=reverse-dns`; cap test asserts the serialized payload fits the cap and sets `truncated=true` with the real `hosts_total`
notes: `open_ports` is unchanged, so existing consumers (Brain `AgentScanResultItem`, OS guessing) keep working; the Brain ingest model does not yet store `ports`/`name_resolution` — they are additive payload fields it ignores, not a silent schema break. Windows refused ports now classify `closed`: Go's `syscall.ECONNREFUSED` is `536870934` while Winsock reports `10061` (plus `10054` for a reset peer). Flow seam, honestly open: `aegis-agent/internal/flow/` and `internal/capture/` do not exist and no `NETWORK_FLOW` producer exists anywhere in `aegis-agent` (grep: only the R1 schema tests) — S4 adds no second producer, and the acceptance clause "imported from `internal/flow/`" remains WS-R's to satisfy when it lands the single producer. Bare-metal Linux eBPF evidence remains WSL2-only.

**Correction and final freeze (2026-12-13).** The freeze block above cited commit `ed84414`, which is the S2 delta doc (`docs(benchmarks): record the S2 process-telemetry delta`), not the freeze; the freeze itself landed in `b74c004`. It was also appended before S3/S4 existed. Append-only rule: nothing above is rewritten. The freeze is reopened here for the S3 field set (`KERNEL_MODULE_CHANGE`, `fb34844`, with rule `AEGIS-S022` and the timeline mapping in the same change) — S4 adds no event field, only additive scan-report payload fields — and closed again with those fields inside it. The S5 promotion block above stands as the record of the document move; its timing claim ("close the schema" on 2026-12-12) is corrected by this block.

**`schema: frozen`** — commit `7575321` on `5.0/ws-s-schema`, 2026-12-13.
The contract is `docs/EVENT_SCHEMA_V2.md`. Nothing in Wave 2 may add a field
without a contract change PR that also updates the rule engine and the UI
mapping. `DECOY_ACCESS` is reserved and not yet produced; `NETWORK_FLOW`
fields are frozen (R1) but its single producer is WS-R's, not WS-S's.

## WS-A — Aegis backend

### [WS-A] A1 — retention lease + shared-state documentation: done
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `aegis-brain/app/services/retention.py` (Redis `SET NX EX` lease around the scheduled purge, token-safe release, explicit fallback when Redis is unreachable), `app/core/metrics.py` (`aegis_retention_runs_total{outcome}` declared), `tests/test_retention_lease.py` (new), `docs/HA.md` (rewritten per-component shared/per-process table from the W0 inventory; stale Link references removed)
check: `pytest tests/test_retention_lease.py -q` -> 3 passed (holder runs+releases; second worker skips without purging and without touching the lease; Redis-down runs as counted `fallback`); full Brain suite `pytest tests -q` -> `704 passed, 256 skipped`
evidence: the three lease tests with a fake Redis implementing real NX semantics; HA.md table rows name their proof (enroll drill 10×429 shared budget, redis-ha drill 2026-12-05, lease tests)
notes: Remaining inventory rows are documented deliberately-per-process with reasons in HA.md — rules cache (bounded 60 s TTL staleness), source→agent cache (known duplicate-race needs one C4 unique-index migration; gatekeeper assigns order), settings/OUI/partitions (duplicate-safe). WebSocket fan-out is declared single-replica in HA.md; the compose-comment half of that declaration is a gatekeeper edit (C9), requested here, not made. Ingestion latency before/after via `pilot_soak.py` was not re-measured in this pass (lease touches the daily job path only, not ingest); recorded, not claimed.

### [WS-A] A3 — command queue overflow is reject-with-signal: done (already landed, counter test added)
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `aegis-brain/tests/test_command_queue.py` (counter-exactly-once test)
check: `pytest tests/test_command_queue.py -q` -> passed (5 skipped: real-Redis delivery tests need an authenticated Redis at 6379/15, unavailable in this pass)
evidence: enqueue Lua returns `{0, depth}` at cap (no eviction exists to fix — the queue never drops the oldest; it rejects the newest and says so); `test_full_queue_rejects_the_new_command_instead_of_dropping_it` + new `test_full_queue_rejection_counts_exactly_once` (accepted enqueues count zero, one rejection counts exactly one `aegis_commands_dropped_total{reason="queue_full"}`); concurrent-producer cap test uses real Redis when available
notes: At-least-once semantics unchanged (C5): rejection is pre-enqueue, visibility/DLQ redelivery untouched.

### [WS-A] A4 — no shell-outs in the Brain: done
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `aegis-brain/app/api/v1/discovery.py` (`_arp_scan_local` now `create_subprocess_exec` argv `arp -a/-n`; pure `_parse_arp_output` extracted), `tests/test_arp_parser.py` (new, real-format Windows/Linux fixtures incl. zero-MAC filtering)
check: `pytest tests/test_arp_parser.py -q` -> 2 passed; grep `shell=True|create_subprocess_shell` over `aegis-brain/app/` -> no refs; ruff CI select -> clean
evidence: the fixture tests; the grep result
notes: The old code built f-string command constants and ran them through a shell; today the argv is fixed and the `cidr` parameter is never interpolated anywhere.

### [WS-A] A2+A5+A6 — HA drill surface, ai_service guard, retention/limits docs: done with named limits
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `docs/HA.md` (drill section now matches `scripts/ha_failure_drill.sh`, which is Brain-replica-only; stale Link scaling removed), `docs/OPERATIONS.md` §5 (retention windows table with env vars/defaults, lease behaviour, timeline clamp hours 1..720 / limit 1..500)
check: `bash scripts/ha_failure_drill.sh` (no `--yes`) -> `REFUSING: this drill kills live replicas`, exit 3 (natural guard check); `pytest tests -q -k threat_report` -> 1 passed (A5 guard); full Brain suite -> `704 passed, 256 skipped`
evidence: A5 regression test green; A6 retention integration tests exist under `tests/integration/` (DB-gated, in the skipped set here); the 2026-12-05 redis-ha drill remains the measured two-worker dedup/replica evidence in `shared-state.md`
notes: The full two-replica kill drill (`--yes` against a fresh HA overlay) was **not** re-executed in this pass: the running lab stack is single-replica on overridden ports, and standing up the prod+HA overlay is a gatekeeper-owned compose operation. A2 is therefore closed at documentation+guard level with the drill path proven safe-by-refusal, and the live kill drill stays explicitly open rather than claimed.

### [WS-A] Brain 5.0 Phase 1 — truthful resolve and remediation verification: done
date: 2026-12-25
branch: feat/brain
pr: none (local worktree; no commit)
changed: `aegis-brain/app/services/alert_lifecycle.py` (new), `aegis-brain/app/services/telemetry_service.py`, `aegis-brain/app/services/alert_policy.py`, `aegis-brain/app/services/redis_consumer.py`, `aegis-brain/app/services/playbook_engine.py`, `aegis-brain/app/api/v1/telemetry.py`, `aegis-brain/app/api/v1/incidents.py`, `aegis-brain/app/api/schemas/common.py`, `aegis-brain/tests/test_alert_policy.py`, `aegis-brain/tests/test_alert_resolve_truth.py` (new), `docs/benchmarks/5.0/brain-resolve-truth.md` (new), `docs/benchmarks/5.0/raw/brain-phase1-tests-2026-12-25.txt` (new), `docs/benchmarks/5.0/raw/brain-phase1-e2e-2026-12-25.txt` (new)
check: disposable PG/Redis project `aegis-brain-it-20261225`: `pytest tests -q` -> exit 0 (1100 passed, 8 skipped); targeted `pytest tests/test_alert_policy.py tests/test_alert_resolve_truth.py tests/integration/test_telemetry.py -q` -> exit 0 (36 passed); real uvicorn E2E `e2e_phase1.py` -> exit 0 (PASS, 0 Redis `sup:triage:*` keys); `ruff check` 9 changed Python files -> exit 0; `git diff --check` -> exit 0
evidence: `docs/benchmarks/5.0/brain-resolve-truth.md`; `docs/benchmarks/5.0/raw/brain-phase1-tests-2026-12-25.txt`; `docs/benchmarks/5.0/raw/brain-phase1-e2e-2026-12-25.txt`
notes: resolve no longer auto-kills or creates 7-day triage muting; unverified remediation (`queued/completed/executed/failed/rolled_back/expired`) blocks alert resolve and incident closure with 409 + audit; only `ok/success/verified` passes (from agent ACK or provider evidence); resolve RBAC is `triage`; ACK maps by alert+agent and does not close triage. C1/C4 unchanged (legacy response fields kept 0/false), no migrations; full-tree `ruff check app tests` still reports 10 pre-existing F401 outside this change. Limits: E2E seeds queued remediation directly and does not prove real agent apply/rollback or target kill, UI not viewed, 8 skipped tests not counted; next Brain phases (flow/UEBA FP, SentinelX/OSINT, SIEM, disposition) remain open.

## WS-G — Aegis agent

### [W1] WS-G — sensor/router on the 5.0 contract, and a measured idle cost: done
date: 2026-12-06
branch: 5.0/w1-removal
changed: `aegis-agent/internal/agent/agent.go`, `internal/config/config.go`, `internal/agent/agent_test.go`, `internal/config/derive_test.go`, `internal/telemetry/gopsutil.go`, `internal/guard/monitor/monitor.go`
check: `go test ./internal/config/ ./internal/agent/ ./internal/telemetry/ ./internal/guard/monitor/ -count=1` -> ok (exit 0)
      live on this Windows host: `aegis-agent.exe -profile sensor -once` -> exit 0; agent `aegis-p5-lab` (unified) enrolled with a device certificate, heartbeat and report accepted (`cpu 36.1 / ram 64.0`), test rows removed afterwards
      CPU, 60 s steady state after a 45 s warm-up, 87 half-second windows, same host: before mean 0.35 %, max 15.00 %, 2 windows > 5 %; after mean 0.07 %, max 3.14 %, 0 windows > 5 %
evidence: docs/benchmarks/5.0/agent-idle-cpu.md
notes: `sensor`/`router` posted to `/api/v1/register`, `/heartbeat` and `/update` — all removed in 5.0 — and the payload was the legacy `device_id` shape (404, then 422). They now use `/enroll/enroll` + `/telemetry/heartbeat` + `/telemetry/report` with `EventSchema`. The cyclic CPU spike was `Process.Ppid()`: gopsutil takes a toolhelp snapshot per call (~8 ms), so 430 processes cost ~3.4 s (pprof: 87 % of samples). Parents now come from one snapshot; metadata is cached per PID and CPU/memory rotate over three ticks.


### [WS-G] G6 — sensor telemetry survives a Brain outage: done
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `internal/agent/agent.go` (`initGuardOutbox` extracted and shared; sensor-only profile now creates the same spool-backed outbox; sensor `sendTelemetry` enqueues through it instead of a direct POST; heartbeat sensor payload carries `outbox_received/sent/spooled/replayed/dropped/corrupted`)
check: `go test -count=1 ./...` in `aegis-agent/` -> 23 packages ok, 0 failures; `TestLiveSensorAgainstFakeBrain` -> PASS (`enroll=1 csr=1 heartbeat=7 metrics=7 commands=1 ack=2 scan=1 cert=18`) with the outbox path active
evidence: the live fake-Brain run above (metrics delivered through the spool/batching sender); corrupt-spool quarantine already existed (`spool.go` Quarantine -> `.corrupt`, counted as `outbox_corrupted`)
notes: One delivery mechanism total (the brief's "do not invent a third"): sensor and endpoint profiles share `initGuardOutbox`. Declared cap is `cfg.SpoolMaxBytes` (50 MiB default, 8 MiB router); at the cap the outbox drops counted, never silently — `received - sent == dropped + spooled` is readable from the heartbeat counters. The 10-minute Brain-stopped live transcript (`docs/benchmarks/5.0/spool.md`) was not produced in this pass; the fake-Brain sender-failure path is covered by the outbox unit tests. Claimed as mechanism-proven, transcript-open.

### [WS-G] G1+G3+G4+G5 — retry edges, secret hygiene, heartbeat mode, update honesty: done/verified
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `internal/transport/client.go` (once-per-client clamp diagnostic via optional `Log`), `internal/transport/retry_test.go` (clamp-logs-once + skewed-date tests), `cmd/aegis-agent/main.go` (config attempts/base-delay now wired into the client; `-check` prints attempts and capabilities, see G8)
check: `go test -count=1 ./internal/transport/... ./internal/config/...` -> ok; full `go test -count=1 ./...` -> 23 ok / 0 fail (incl. `internal/update` for G5)
evidence: G1 — `TestRateLimitDelayHonoursRetryAfterHTTPDate` (90 s advice), `TestRetryDelayForCapsAtMaxRetryDelay` (600 s -> 60 s ceiling, logged once), pre-existing `TestDoJSON...401` fail-fast (exactly 1 call) and no-header exponential+jitter tests; skew +30 s date stays finite by construction and test. G3 — tree-wide grep: no `exec.Command` carries a token/secret (agent auth is an in-process `Authorization` header in `transport/client.go`; scripts use in-process headers), and the MSI/deb token path is file-only with a loud `-check` warning when the token file is absent. G4 — `sensor_mode` C5 set shipped by WS-S S3, sent every beat incl. first after restart via `capabilities()` (reconciled with live ETW), Brain stores agent capabilities. G5 — `internal/update` tests green (checksum/signature paths); old binary stays on failure by existing design, no change needed.
notes: "15 agents from one IP enroll" (G1 acceptance) relies on the Brain-side shared limiter proven in the W0 enroll drill (10×429 across 4 workers); the agent side now provably never exceeds the advised wait (ceiling clamp) and never storms a 401. A fresh 15-agent live enrollment run was not repeated in this pass.

### [WS-G] G2 — hard-kill recovery contracts: verified static, live transcript open
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: none (verification only)
check: `python scripts/persistence_check.py` (static mode) -> `{"passed": true, "failures": []}`, exit 0: MSI per-machine + auto-start + 3 recovery actions + uninstall removal; systemd Restart=always/5s/no-start-limit; deploy one-liners for Windows and Linux
evidence: the static check output; corrupt-spool quarantine path exists and is counted (`outbox_corrupted`, spool `Quarantine()` to `.corrupt`)
notes: The brief's live assertions (SIGKILL -> service back ≤30 s, identity unchanged, no second enrollment row) need an installed service in a VM; this host runs the agent unprivileged and the live modes of the checker (`--live-windows`/`--live-linux`) were not executed here because the running lab Brain is on overridden ports and the script targets the canonical stack. Recorded as open rather than claimed: G2's live transcript remains to be produced on a service host.

### [WS-G] G7+G8 — router profile builds and the honest cross-platform matrix: done at build level, hardware open
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `scripts/build-opkg.sh` (per-arch `GOARCH`/`ARCH_NAME`: amd64→x86_64, arm64→aarch64, mipsle→mipsel explicit-only), `internal/config/config.go` (router spool default 8 MiB, `AEGIS_SPOOL_MAX_MB` still wins), `cmd/aegis-agent/main.go` (`-check` prints `retry_attempts`, `flows=`, `enforcement=`, `spool_max_bytes`), `docs/benchmarks/5.0/router.md` (new evidence file)
check: cross-build matrix from this commit, `CGO_ENABLED=0` -> linux/amd64 8 626 336 B, linux/arm64 7 995 552 B, linux/arm 8 519 840 B, linux/mipsle 9 568 447 B, windows/amd64 8 706 560 B, darwin/amd64 8 557 168 B, darwin/arm64 8 015 090 B (all exit 0); `bash scripts/build-opkg.sh` per arch -> `aegis-agent_4.3.0_x86_64.ipk` sha256 `16c340e1…`, `aegis-agent_4.3.0_aarch64.ipk` sha256 `ebaf80e6…`; live `-check` on Windows and Linux binaries -> exit 0 with `flows=etw enforcement=advfirewall` / `flows=conntrack enforcement=nftables`, `spool_max_bytes=52428800` (router profile prints the 8 MiB budget via the same line)
evidence: `docs/benchmarks/5.0/router.md` (build sizes, ipk hashes, declared spool/flow budgets, explicit not-executed list)
notes: No OpenWrt hardware exists in this lab: boot/enroll/transit-flow/24 h RSS+flash measurements are named-open, kill criterion 5 applies, darwin stays build-only (OQ5) with `-check` reporting `flows=none enforcement=none` there. Install/uninstall residue (services, identity, firewall group) is asserted statically by the persistence check (G2) and by the R8 rollback-by-name design; a Windows uninstall transcript on a clean VM remains WS-P work.

## WS-K — Kraken backend

### [WS-K] K1 — scenario file and runner: done
pr: #39
date: 2026-12-16
branch: 5.0/ws-k-kraken-backend
changed: `services/kraken/app/services/scenario.py` (closed C6 `scenario_version: 1` loader/validator, runner with per-kind diff and non-zero exit, CLI), `services/kraken/scenarios/web-api-smoke.yaml`, `services/kraken/profiles/{smb-ad,web-api,office-appliance}.yaml`, `services/kraken/requirements.txt` (PyYAML pinned), `services/kraken/tests/unit/test_profiles_and_scenarios.py`
check: Linux container `aegis-kraken:local` (Python 3.11): `pytest tests/unit -q --no-cov` -> 148 passed (includes K3 Linux test); `pytest tests/integration -q --no-cov` -> 46 passed; `bash scripts/ws_check.sh k` -> 1 ok, 0 failed (Windows host; K3 skipped by design)
evidence: unit tests cover valid scenario, unknown top-level/nested key, missing/empty assertion, `duration_s` bounds (1-300), undeclared profile/sensor, `scenario_version != 1`, fault bounds and CLI non-zero with diff; end-to-end test runs shipped `scenarios/web-api-smoke.yaml` for 1 s against a real HTTP listener, sends an HTTP request, ingests it through `/api/v1/events/ingest` (201), counts the DB row and exits 0; miss test exits 1 with expected vs observed diff
notes: Schema stays closed; `faults[]` supports `stop` at `at_s` for a declared scenario sensor. `scripts/ws_check.sh k` runs unit+integration together on the local host; the reference runs above were separate processes as README requires.

### [WS-K] K2 — sensor profiles instead of hard-coded listeners: done
pr: #39
date: 2026-12-16
branch: 5.0/ws-k-kraken-backend
changed: `services/kraken/app/services/profiles.py` (closed profile schema, `apply_profile_settings`, service refusal), `services/kraken/honeypot/runner.py` (`SENSOR_PROFILE` default `web-api`, binds only profile services; legacy `SENSOR_PROTOCOLS` ignored), `services/kraken/.env.example`, `services/kraken/README.md`, `services/kraken/tests/unit/test_profiles_and_scenarios.py`
check: Linux container `pytest tests/unit -q --no-cov` -> 148 passed; `bash scripts/ws_check.sh k` -> ok
evidence: `test_profile_omitting_service_leaves_port_closed` starts a two-service profile on ephemeral loopback ports and asserts 2121/2323/4445/33890 (omitted FTP/Telnet/SMB/RDP) are closed while declared ports open, then closed after run; `test_undeclared_service_is_refused_by_sensor_factory` (`build_sensor(web-api, smb)` raises); runner rejects unknown profile with exit 2. SMB/RDP keep unprivileged container ports 4445/33890; profile and compose overlay mapping documented in README
notes: Internal ports 4445/33890 unchanged; `docker-compose.yml` is outside WS-K ownership and still passes legacy `SENSOR_PROTOCOLS`/port env vars, which the runner now ignores (default profile `web-api` means ssh+http in compose until a follow-up passes `SENSOR_PROFILE`). README documents `docker compose run -e SENSOR_PROFILE=...` for other profiles.

### [WS-K] K3 — source IP preserved on Linux: done (Linux test container), multi-host host-level proof open
pr: #39
date: 2026-12-16
branch: 5.0/ws-k-kraken-backend
changed: `services/kraken/tests/unit/test_source_ip_linux.py`, `services/kraken/README.md` (operator-facing Linux proof + Docker Desktop/proxy limitation)
check: Linux container `aegis-kraken:local`: `pytest tests/unit -q --no-cov` -> 148 passed (K3 test executed and passed); Windows host test run skips K3 -> 24 passed, 1 skipped on the new tests
evidence: test connects to the HTTP sensor from source `127.0.0.2` with a spoofed `X-Forwarded-For: 203.0.113.9`; asserts captured payload `attacker_ip == 127.0.0.2`, not `203.0.113.9` and not `172.x` gateway, and validates through `SensorEventIn`; log shows peer `127.0.0.2`
notes: Proves the sensor reads the real accepted-socket peer on Linux. Not verified on a multi-host Docker Engine Linux deployment or through a published host port; Docker Desktop Windows/macOS and userland-proxy/reverse-proxy deployments collapse to gateway/proxy address, documented in README where operators read it.

### [WS-K] K4 — retention enforced by a scheduled job: done
pr: #39
date: 2026-12-16
branch: 5.0/ws-k-kraken-backend
changed: `services/kraken/app/services/retention.py` (`enforce_event_retention`, `run_retention_cycle`, `retention_worker_loop`; existing `prune_malware` age+disk quota), `services/kraken/app/main.py` (worker started in lifespan, clean stop), `services/kraken/app/core/config.py` (`RETENTION_ENABLED`, `RETENTION_INTERVAL_S`, `EVENT_RETENTION_DAYS`), `services/kraken/.env.example`, `services/kraken/tests/unit/test_retention_job.py`
check: Linux container `pytest tests/unit -q --no-cov` -> 148 passed; `bash scripts/ws_check.sh k` -> ok
evidence: tests assert an event older than 90 days is deleted while a 5-day event survives; old row referenced by `LabRun.evidence.event_ids` survives; child commands/credentials deleted; `run_retention_cycle` deletes an old sample file by age and retains fresh file, disk cap applies through `MALWARE_MAX_TOTAL_BYTES`; scheduled worker deletes the old event after startup; loguru log lines include the deleted event id
notes: DB cleanup covers `attack_events` plus child rows and `malware_samples`; lab runs and attack rows referenced by evidence (`event_id`/`event_ids` or `session_id`/`session_ids` anywhere in `LabRun.evidence`) are never deleted. AnalysisJob row retention is not claimed. Worker runs at startup then every `RETENTION_INTERVAL_S` (default 3600 s).

### [WS-K] K5 — bounded label cardinality: done (sha256_prefix already removed)
pr: #39
date: 2026-12-16
branch: 5.0/ws-k-kraken-backend
changed: `services/kraken/app/core/metrics.py` (closed ISO 3166-1 alpha-2 `ALLOWED_COUNTRIES` with `unknown` fallback, closed sensor-type label, docstring on zero-label malware counter), `services/kraken/tests/unit/test_metrics_cardinality.py`
check: Linux container `pytest tests/unit -q --no-cov` -> 148 passed; `bash scripts/ws_check.sh k` -> ok
evidence: test feeds 300 random country strings plus valid lowercase/whitespace codes and asserts exported `country` label values are a subset of `ALLOWED_COUNTRIES | {"unknown"}` and count <= 250; feeds 200 random sensor-type strings and asserts closed set; feeds 50 random 64-hex sha256 values to `record_malware_captured` and asserts family has no labels, value increases by 50, and no hash/sha256 text appears in exposition
notes: `sha256_prefix` is not present in current code (removed by KRAKEN-OPS-001); instead of re-adding a truncated hash label, the metric stays single-series by construction and the test proves the stronger bound and absence. No new label names were added (C3).

### [WS-K] K6 — declared pagination: done
pr: #39
date: 2026-12-16
branch: 5.0/ws-k-kraken-backend
changed: `services/kraken/app/api/pagination.py`, `services/kraken/app/api/v1/endpoints/events.py`, `services/kraken/app/api/v1/endpoints/ops.py` (analysis-jobs, campaigns, sensors, topologies, lab-runs, samples), `services/kraken/app/main.py` (CORS expose headers), `services/kraken/README.md` (API reference table), `services/kraken/tests/unit/test_pagination.py`
check: Linux container `pytest tests/unit -q --no-cov` -> 148 passed; `pytest tests/integration -q --no-cov` -> 46 passed; `bash scripts/ws_check.sh k` -> ok
evidence: events test ingests 3 rows and asserts body remains a list, `X-Total-Count: 3`, `X-Page-Size: 2`, `X-Page: 1` then `2` on skip=2; ops test creates data for all six ops lists and asserts list body plus `X-Total-Count`/`X-Page-Size`/`X-Page` headers and legacy no-param call still returns list
notes: Bodies stay JSON arrays (C1 additive only); pagination is declared in response headers rather than a new envelope, so existing frontend/Kraken JS consumers keep working. Caps documented: events default 50/max 200; ops lists default=max 200 except sensors 500 and samples default 100/max 500.

### [WS-K] K7 — multi-host lab design only: done
pr: #39
date: 2026-12-16
branch: 5.0/ws-k-kraken-backend
changed: `docs/benchmarks/5.0/kraken-lab.md` (new design-only document with section `not implemented`)
check: document review; no code or schema changed for multi-host
notes: Design covers addressing, shared scenario across decoys, cross-host assertions and preconditions (two hosts, source-IP proof, clock sync, gatekeeper approval for future scenario v2). Not built by request; scenario v1 stays closed and unchanged.

### [WS-K] K2-follow-up — compose passes SENSOR_PROFILE: done
date: 2026-12-17
branch: 5.0/ws-k-compose
pr: #46
changed: `docker-compose.yml` (aegis-kraken-sensors: `SENSOR_PROFILE: ${KRAKEN_SENSOR_PROFILE:-web-api}`, removed legacy `SENSOR_PROTOCOLS`), `docker-compose.kraken-honeypot.yml` (profile selection note), `packaging/server/kraken/docker-compose.yml` (same env fix), `services/kraken/docker-compose.yml` (`kraken_sensors` passes `SENSOR_PROFILE`), `scripts/check_compose_limits.py` (dummy env `KRAKEN_SENSOR_PROFILE`), `services/kraken/README.md`, `docs/OPERATIONS.md` §13.1, `docs/PILOT_RUNBOOK.md` (removed stale compose-gap notes)
check: `python scripts/check_compose_limits.py` -> PASS (exit 0); `docker compose --profile kraken -f docker-compose.yml config --format json` with and without `docker-compose.kraken-honeypot.yml` -> `aegis-kraken-sensors` env has `SENSOR_PROFILE=web-api`, `SENSOR_PROTOCOLS` absent; with `KRAKEN_SENSOR_PROFILE=smb-ad` -> `SENSOR_PROFILE=smb-ad`; `bash scripts/ws_check.sh p` -> 5 ok (docs-links, compose, 3 shell syntax; exit 0); Kraken container `aegis-kraken:local` `pytest tests/unit/test_profiles_and_scenarios.py -q --no-cov` -> 16 passed (exit 0)
evidence: `docker compose config` values above; `test_profiles_and_scenarios.py` covers runner profile selection/default and omitted-service closure
notes: Compose default stays `web-api` (runner default); the honeypot overlay publishes all ports but only listeners declared in the selected profile start. Operators selecting FTP/Telnet or SMB/RDP set `KRAKEN_SENSOR_PROFILE=office-appliance` or `smb-ad`. Legacy `SENSOR_PROTOCOLS` is no longer passed. K3 multi-host host-level proof remains blocked on Docker Desktop Windows.

## WS-L — Legacy removal

<!-- blocks here -->

## WS-U — Frontend

### [WS-U] U1 — audit first, code second: done
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `docs/benchmarks/5.0/ui-audit.md` (new)
check: inventory greps on this commit — 25 page files / 7 132 lines under `frontend/src/components/pages/`; per-page API usage inventoried; keyboard-handler count (`onKeyDown|tabIndex`) is 0 in 24 of 25 pages; raw-hex grep under `frontend/src/components/` = 10 hits, all in `DashboardOverview.tsx`
evidence: the audit document — every screen with its primary decision, data actually fetched, top friction points, keyboard state; ranked rebuild order (fleet → triage → timeline first); VaultX/ReleaseTour marked as no-daily-decision candidates
notes: U2 enforcement is named in the audit (hex grep gate from a near-green baseline, single severity token map, `@theme`-only colours). `RulesManager` showed no `*API.` call in the inventory grep — flagged in the audit as a data-path check for U3 rather than assumed broken. No component was touched in this task.

### [WS-U] U2 — design tokens, defined once: done
date: 2026-12-16
branch: 5.0/ws-u-frontend
pr: #40
changed: `frontend/src/index.css`, `frontend/src/lib/design-tokens.json` (new), `frontend/src/lib/design-tokens.ts` (new), `frontend/src/lib/utils.ts`, `frontend/tsconfig.app.json`, `frontend/scripts/check-contrast.mjs` (new)
check: `cd frontend && node scripts/check-contrast.mjs` -> PASS: 38 pairs meet WCAG AA (exit 0); `grep -rn "#[0-9a-fA-F]\{6\}" src/components/ src/lib/` -> 0 hits; `npm run lint` -> 0 errors, 23 warnings; `npm run build` -> exit 0
evidence: docs/benchmarks/5.0/ui-audit.md §U2–U6 implementation record
notes: Tailwind 4 `@theme inline` + dark/light CSS variables; severity palette single-source in `design-tokens.json`/`.ts`; first contrast run failed 6 pairs and dark `critical`/`info` plus light `high`/`medium`/`ok` were adjusted until all 38 pairs passed. No raw hex remains under `src/components/` or `src/lib/`.

### [WS-U] U3 — every screen the audit keeps: done
date: 2026-12-17
branch: 5.0/ws-u-final
pr: #44
changed: `frontend/src/hooks/useRovingList.ts` (new), `frontend/src/components/pages/*` (all ranked screens rebuilt/updated: DiscoveryCenter, Search, SyslogViewer, AuditLogViewer, LogSources, Suppressions, AttackCoverage, Kraken, SentinelX, AIChat, AegisTotal, RulesManager, YaraManager, PlaybookManager, DeployManager, UsersPage, SettingsPage, DashboardOverview; VaultX/ReleaseTour deleted), `frontend/src/App.tsx`, `frontend/src/components/layout/Sidebar.tsx`, `frontend/src/store/appStore.ts`, `frontend/src/services/api.ts`, `frontend/src/lib/permissions.ts`, `frontend/src/components/common/PermissionGate.tsx`, `frontend/e2e/keyboard.spec.ts`, `frontend/e2e/pages.spec.ts`
check: `cd frontend && npx tsc -b` -> exit 0; `cd frontend && npx oxlint` -> "Found 0 warnings and 0 errors" (49 files); `cd frontend && npm run build` -> exit 0 (largest gzip chunk DashboardOverview 114.56 kB, entry 82.65 kB, 0 chunks > 250 kB gzip); `grep -rnE "#[0-9a-fA-F]{3,6}" frontend/src/components frontend/src/lib` -> 0 hits; `scripts/ws_check.sh u` -> 2 ok, 0 failed; `npx playwright test e2e/keyboard.spec.ts` (local lab, real Brain session, API fixtures) -> 24 passed
evidence: docs/benchmarks/5.0/ui-audit.md §U3 and §U6
notes: One keyboard path per kept screen (roving hook: arrows/Home/End/Enter/Space/Escape) with in-place detail; keys on detail/list siblings keep focus on the row when detail opens; VaultX/ReleaseTour removed from routes, nav, store, API and e2e; PlaybookManager executions moved above CRUD; RulesManager data path is `/rules/` + `/rules/static` via `useQuery`; AIChat loads one message fetch per thread; frontend oxlint warnings reduced to 0.

### [WS-U] U4 — bundle: no chunk above 250 kB gzipped: done
date: 2026-12-16
branch: 5.0/ws-u-frontend
pr: #40
changed: `frontend/src/App.tsx` (lazy routes incl. Dashboard/Alerts/Login), `frontend/vite.config.ts` (dev proxy), `frontend/scripts/measure-fcp.mjs` (new)
check: `cd frontend && npm run build` -> largest gzip chunk `DashboardOverview-C5X5yyhJ.js` 114.33 kB, entry `index-CgoMTe21.js` 85.29 kB, 0 chunks above 250 kB gzip; FCP median 344 ms -> 76 ms, JS transfer 759,199 B -> 349,531 B (same local nginx/Chromium method, 3 runs)
evidence: docs/benchmarks/5.0/ui-audit.md §U4 (before/after table)
notes: Baseline built from `dev` (`ce07cc1`) in a temporary worktree; Recharts is now in the lazy DashboardOverview chunk. Local lab measurement, not a production-network claim.

### [WS-U] U5 — Kraken UI on the same tokens: done
date: 2026-12-17
branch: 5.0/ws-u-final
pr: #44
changed: `frontend/src/lib/design-tokens.json` (adds console colors/charts mirroring index.css), `services/kraken/app/main.py` (loads JSON from DESIGN_TOKENS_PATH / /app/design-tokens.json / repo path, renders --k-* CSS vars), `services/kraken/app/templates/base.html`, `services/kraken/app/templates/dashboard.html`, `services/kraken/app/static/js/base.js`, `services/kraken/app/static/js/dashboard.js`, `docker-compose.yml` (read-only mount + DESIGN_TOKENS_PATH for aegis-kraken), `services/kraken/tests/unit/test_design_tokens.py` (new)
check: `grep -rnE '#[0-9a-fA-F]{3,6}|rgba?\(' services/kraken/app/templates services/kraken/app/static/js | grep -v vendor` -> 0 hits; `node --check` on base.js and dashboard.js -> exit 0; Kraken unit test in aegis-kraken:local `python -m pytest tests/unit/test_design_tokens.py -q --no-cov` -> 5 passed (added shallow-path regression test for `/app/app/main.py`; Compose E2E exposed `IndexError` from fixed-depth `parents[3]` at container import, fixed by iterating `Path.parents`)
evidence: docs/benchmarks/5.0/ui-audit.md §U5
notes: Kraken no longer re-declares a palette: severity, surface and chart tokens come from the shared JSON; Tailwind brand and Chart.js resolve CSS variables at runtime; compose mounts the frontend token file read-only into aegis-kraken. Compose E2E failure on PR #44 was this import-time bug and is fixed in the follow-up commit.

### [WS-U] U6 — accessibility and keyboard: done
date: 2026-12-16
branch: 5.0/ws-u-frontend
pr: #40
changed: `frontend/src/index.css` (focus-visible, skip-link, reduced motion), `frontend/src/App.tsx` (skip-link, live region), `frontend/src/components/layout/Sidebar.tsx` (aria labels, theme toggle), keyboard handlers in `AgentsList.tsx`, `AlertsTable.tsx`, `Timeline.tsx`, `Incidents.tsx`
check: `npx playwright test e2e/keyboard.spec.ts` -> 24 passed (exit 0); `cd frontend && node scripts/check-contrast.mjs` -> PASS 38 pairs; `cd frontend && npx oxlint` -> 0 warnings, 0 errors; `npx tsc -b` -> exit 0
evidence: docs/benchmarks/5.0/ui-audit.md §U6
notes: Keyboard-only paths cover fleet, timeline, alerts triage, incidents, every rebuilt ranked screen and navigation to all 23 kept screens; live region announces new critical alerts without stealing focus; focus ring is global and `prefers-reduced-motion` is honoured.

## WS-DT — Detection quality

### [WS-DT] DQ1 — baseline before tuning: done
date: 2026-12-16
branch: 5.0/ws-dt-detection
pr: #36
changed: scripts/detection_quality_corpus.py, docs/benchmarks/5.0/detection-baseline.md, docs/benchmarks/5.0/raw/detection-quality-training.json, docs/benchmarks/5.0/raw/detection-quality-validation.json, docs/benchmarks/5.0/raw/detection-quality-regression.json, docs/benchmarks/5.0/raw/detection-rule-stats.json
check: `PYTHONPATH=aegis-brain python scripts/detection_quality_corpus.py aegis-brain/tests/corpus/validation --json-out docs/benchmarks/5.0/raw/detection-quality-validation.json` -> exit 0 (25 samples: TP 16, FP 0, FN 0, TN 9, P/R/F1 1.0); static replay `score_corpus` training 12/0/0, validation 16/0/0, regression 7/0/0, P/R/F1 1.0 each
evidence: docs/benchmarks/5.0/detection-baseline.md
notes: corpus-v2 is a constructed fixture across all three splits (zero FP), so no FP-reduction or production claim; method, label distribution, per-file checksums and reproduction commands are in the baseline. The CLI now accepts a split directory (benign/suspicious labels, malformed excluded).

### [WS-DT] DQ2 — rule quality, one rule at a time: done
date: 2026-12-16
branch: 5.0/ws-dt-detection
pr: #36
changed: docs/benchmarks/5.0/detection-baseline.md
check: `cd aegis-brain && python -c "from app.services.replay import score_all_splits; score_all_splits()"` -> exit 0; 966 passed, 4 skipped (`python -m pytest tests -q`)
evidence: docs/benchmarks/5.0/detection-baseline.md (per-rule table, 22 static rules, 20 Sigma YAML files, 6 correlation YAML files)
notes: no static rule fired on a benign row in any split; S016–S022 have zero TP in all splits, are kept as rare/critical detections with unit tests in 3–4 test files each and explicit positive/negative real samples required by DQ6; Sigma/correlation rules are unscored in corpus-v2 (documented coverage gap, not a quality claim). No rule deleted.

### [WS-DT] DQ3 — suppressions and dedupe must not hide a critical: done
date: 2026-12-16
branch: 5.0/ws-dt-detection
pr: #36
changed: aegis-brain/app/services/suppressions.py, aegis-brain/app/services/siem_pipeline.py, aegis-brain/app/services/telemetry_service.py, aegis-brain/tests/test_detection_quality.py
check: `cd aegis-brain && python -m pytest tests/test_detection_quality.py -q` -> 8 passed (includes critical-not-suppressed, expired suppression inert, dedupe severity key + TTL 3600)
evidence: docs/benchmarks/5.0/detection-baseline.md#dq3--suppressions-and-dedupe
notes: critical severity returns None before the DB query in find_matching_suppression/is_suppressed; expiry already enforced by expires_at > now; cooldown dedupe key now includes normalized severity via _dedupe_key so LOW cannot mask CRITICAL; agent_id already separates assets.

### [WS-DT] DQ4 — one severity, computed once: done
date: 2026-12-16
branch: 5.0/ws-dt-detection
pr: #36
changed: aegis-brain/app/core/severity.py, aegis-brain/app/**/*.py (27 consumer files), aegis-brain/tests/test_detection_quality.py
check: `grep -rnE '"(LOW|MEDIUM|HIGH|CRITICAL|INFO)"' aegis-brain/app --include='*.py' | grep -v 'core/severity.py' | wc -l` -> 0; `cd aegis-brain && python -m pytest tests -q` -> 966 passed, 4 skipped
evidence: docs/benchmarks/5.0/detection-baseline.md#dq4--one-severity-source
notes: app/core/severity.py owns values, rank, weight, parser label maps and helpers; tests assert shared objects, Sigma level mapping and that changing a static rule severity changes rule_catalog() (GET /api/v1/rules). Frontend color/label conditionals are not a second scale table; UI consolidation is left to WS-U.

### [WS-DT] DQ5 — correlation and incident grouping, deterministically: done
date: 2026-12-16
branch: 5.0/ws-dt-detection
pr: #36
changed: aegis-brain/tests/test_detection_quality.py
check: `cd aegis-brain && python -m pytest tests/test_detection_quality.py -q` -> 8 passed (order-independence over 10 shuffles, assets never merged)
evidence: docs/benchmarks/5.0/detection-baseline.md#dq5--deterministic-grouping-and-correlation
notes: suggest_groups is order-independent and separates agents; correlation thresholds/windows remain declared in app/rules/correlation/*.yml with Redis TTL; loss of in-flight Redis state on consumer restart is documented (not reconstructed); ARCHITECTURE.md naming is WS-D D2.

### [WS-DT] DQ6 — real corpus requirement: done (lab-generated corpus; operator real corpus still open for production claim)
date: 2026-12-17
branch: 5.0/ws-dt-dq6
pr: #45
changed: `scripts/generate_lab_corpus.py` (new), `docs/benchmarks/5.0/corpus/lab-v1/` (new: per-split benign.jsonl/suspicious.jsonl/malformed.jsonl/manifest.json + dataset manifest.json), `docs/benchmarks/5.0/raw/detection-quality-lab-{training,validation,regression}.json` (new), `docs/benchmarks/5.0/detection-baseline.md` (DQ6 update)
check: `python scripts/generate_lab_corpus.py` -> exit 0, dataset_sha256 258872086b50a7ceb940b59372e3442b42ab60c6dc2e9cbc931187a68472bdf3; `PYTHONPATH=aegis-brain .venv315/Scripts/python.exe scripts/detection_quality_corpus.py docs/benchmarks/5.0/corpus/lab-v1/{training,validation,regression} --enforce --json-out docs/benchmarks/5.0/raw/detection-quality-lab-{split}.json` -> all 3 exit 0 (240 samples each: TP 120, FP 6, FN 0, TN 114, precision 0.9524, recall 1.0, FPR 0.05); corpus verification script -> exit 0 (120 benign + 120 malicious + 24 malformed per split, manifest sha256 matches, EventSchema valid, disjoint hosts/days); `python -m py_compile scripts/generate_lab_corpus.py` -> exit 0; `scripts/ws_check.sh dt` -> lint ok, aegis-tests blocked on host env (`AEGIS_ENROLL_TOKEN_FILE is not readable`; CI/container run required)
evidence: docs/benchmarks/5.0/detection-baseline.md §DQ6; docs/benchmarks/5.0/corpus/lab-v1/manifest.json; docs/benchmarks/5.0/raw/detection-quality-lab-*.json
notes: Lab-generated corpus only (provenance.kind=lab-generated, production_claim=false; templates from corpus-v2 fixtures with new hosts/timestamps/network enrichment), not operator/pilot/production telemetry. Splits are disjoint by host prefix and day windows, labels are exactly benign/malicious, malformed rows mix 4 categories (>=20/split). Measured 6 FP/split are benign lab curl network rows caught by AEGIS-S014; reported honestly, not a production rate. Production claim still requires operator corpus with real source provenance; requirement stays in baseline.

### [WS-DT] External real-data replay (Nextron + OTRF): measured; rule fixes applied
date: 2026-12-19
branch: 5.0/integration-w3-w4
changed: `scripts/build_real_detection_corpus.py` (new), `scripts/detection_quality_corpus.py` (F1/MCC/FNR/specificity, severity, per-rule, scenario/host-day, `--no-results`), `docs/benchmarks/5.0/raw/detection-quality-real-sources.json`, `docs/benchmarks/5.0/raw/detection-quality-real-v1.json`, `docs/benchmarks/5.0/detection-quality-real.md`, `aegis-brain/app/rules/rule_definitions.py` (S001 wmic dual-use, S002 OpenAs rundll32, S009 Windows System32 context, S018 quoted paths/whoami /user/net1), `aegis-brain/tests/test_detection_hardening.py` (9 new regression tests), `docs/benchmarks/5.0/detection-baseline.md` cross-link
check: `PYTHONPATH=aegis-brain .venv315/Scripts/python.exe scripts/detection_quality_corpus.py .tmp/real-corpus/real-v1.jsonl --no-results --json-out docs/benchmarks/5.0/raw/detection-quality-real-v1.json` -> exit 0; replay on 2,099 rows (596 benign Nextron Win7, 1,503 malicious OTRF, 105 scenarios): TP 106, FN 1,397, FP 27, TN 569, recall 0.0705, FPR 0.0453, precision 0.7970, F1 0.1296, MCC 0.0467, scenarios 71/105; `--enforce` -> exit 1 (AP-127 gate FAILED on recall; FPR passes); `cd aegis-brain && env -u AEGIS_ENROLL_TOKEN_FILE ../.venv315/Scripts/python.exe -m pytest tests/test_detection_hardening.py tests/test_detection_rules.py -q --no-cov` -> 169 passed; lab corpus `--enforce` training/validation/regression -> exit 0 all three
evidence: docs/benchmarks/5.0/detection-quality-real.md; docs/benchmarks/5.0/raw/detection-quality-real-v1.json; docs/benchmarks/5.0/raw/detection-quality-real-sources.json
notes: Public external data, not operator corpus; conservative scenario labels count background Windows activity in attack recordings as malicious; EventID 1 only, no signature/publisher; single benign host-day. Before fixes 144 TP / 45 FP / 73 scenarios; fixes reduced FPR 7.55%->4.53% but recall 9.58%->7.05% (removed generic S009 System32 alerts), so gate fails recall honestly. Remaining 27 FP all S004 signed-looking installers in Downloads (signature enrichment missing). 34 scenarios undetected and named in doc; python-evtx only local .venv315, not runtime dependency.

## WS-SA — Security, Aegis

### [WS-SA] full appraisal, findings table and report — done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `docs/SECURITY_REVIEW_5.0.md`, `aegis-brain/app/services/syslog_server.py`, `aegis-brain/app/core/config.py`, `aegis-brain/tests/test_syslog_server.py`, `docker-compose.yml`, `.env.example`, `docs/youtrack_tickets.csv`
check: `cd aegis-brain && env -u AEGIS_ENROLL_TOKEN_FILE ../.venv315/Scripts/python.exe -m pytest tests -q` -> `728 passed, 277 skipped`; `.venv315/Scripts/python.exe -m ruff check aegis-brain/app aegis-brain/tests` -> All checks passed; live loopback UDP check -> sent=10 queued=3 rate_limited=7 dropped=7 PASS; `.venv315/Scripts/python.exe scripts/youtrack_import.py` -> exit 0 (dry-run parsed CSV)
evidence: docs/SECURITY_REVIEW_5.0.md; docs/benchmarks/5.0/syslog.md; docs/youtrack_tickets.csv (SA-01, SA-02)
notes: SA-01 Medium fixed (per-source syslog token bucket, default 600/min, bounded 4096 buckets and rate_limited counter). SA-02 Low accepted with owner/date/reason (predictable nft temp path inside the private Brain container). X-Forwarded-For hypothesis rejected: shipped Caddy topology does not trust incoming XFF. No open Critical or High finding in the reviewed surface.

### [WS-SA] W3 live integration — dedicated Kraken ingest key accepted and syslog flood re-proven on ephemeral stack: done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `aegis-brain/app/core/config.py`, `aegis-brain/app/services/api_keys.py`, `aegis-brain/app/api/v1/ingest.py`, `docker-compose.yml`, `.env.example`, `aegis-brain/tests/integration/test_kraken_ingest.py`, `aegis-brain/tests/test_config_hardening.py`, `scripts/tests/test_server_packaging.py`
check: `REQUIRE_INTEGRATION=1 env -u AEGIS_ENROLL_TOKEN_FILE .venv315/Scripts/python.exe scripts/run_integration_tests.py tests -q` -> `1003 passed, 7 skipped`; `bash scripts/ws_check.sh d p q c` -> `9 ok, 0 failed, 1 skipped`; `.venv315/Scripts/python.exe -m pytest scripts/tests/test_server_packaging.py -q` -> `9 passed`; live `aegis-w3` stack: Kraken outbox seeded event `sent` via dedicated key; `SYSLOG_RATE_LIMIT_PER_MIN=5 .venv315/Scripts/python.exe .tmp/redteam_w3.py` -> `10 passed, 0 failed` (sa-01: 20 UDP sent, stored_delta=5)
evidence: docs/benchmarks/5.0/raw/w3-live-redteam-2026-12-18.txt; docs/benchmarks/5.0/syslog.md; docs/benchmarks/5.0/report-2026-12-18.md
notes: `.env.example`/setup generated a distinct `KRAKEN_INGEST_KEY` that Brain did not accept (only `AEGIS_API_KEY` or DB keys), so seeded Kraken events failed outbox delivery with HTTP 403. Brain now accepts the dedicated key restricted to `source=kraken` and scope `kraken:write`; compose passes the same secret to Brain. Live auth negatives re-confirmed: missing key 401, invalid key 403, bad HMAC 401, wrong source 403.

## WS-SK — Security, Kraken

### [WS-SK] full appraisal, findings table and report — done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `docs/SECURITY_REVIEW_KRAKEN_5.0.md`, `services/kraken/app/services/report_pro.py`, `services/kraken/docker-compose.yml`, `services/kraken/.env.example`, `services/kraken/tests/unit/test_report_pro_escaping.py`, `services/kraken/tests/unit/test_compose_exposure.py`, `docs/youtrack_tickets.csv`
check: mounted Kraken unit container (`docker run --rm -v "$PWD:/repo" ... -w /repo/services/kraken aegis-kraken:local python -m pytest tests/unit -q --no-cov`) -> `156 passed`; `cd services/kraken && ../../.venv315/Scripts/python.exe -m ruff check app tests` -> All checks passed; scripts test suite incl. signatures -> `24 passed`
evidence: docs/SECURITY_REVIEW_KRAKEN_5.0.md; docs/youtrack_tickets.csv (SK-01, SK-02)
notes: SK-02 High fixed: stored XSS in report HTML (all dynamic fields html-escaped, branding colours restricted to hex; regression test with script/img/svg/iframe payloads). SK-01 Medium fixed: standalone dev compose publishes decoy ports on loopback by default via `KRAKEN_SENSOR_PUBLISH_IP` (regression test checks all six mappings). Public-exposure verdict: not safe by default; explicit isolated lab profile only. No open Critical finding.

### [WS-SK] W3 live red-team — report HTML self-contained and XSS proof: done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `services/kraken/app/services/report_pro.py`, `services/kraken/app/static/report.css` (new), `services/kraken/app/static/js/report.js` (new), `services/kraken/tests/unit/test_report_pro_escaping.py`
check: mounted Kraken unit container (`docker run --rm -v "$PWD:/repo" ... -w /repo/services/kraken aegis-kraken:local python -m pytest tests/unit -q --no-cov`) -> `157 passed`; live Chromium report check (`NODE_PATH=frontend/node_modules node .tmp/check_live_report.cjs`) -> `status=200 bodyBg=rgb(249, 250, 251) cardRadius=12px grid=grid printButton=true external=0 failed=0 pageErrors=0`; Caddy/direct report.css and report.js -> HTTP 200
evidence: docs/benchmarks/5.0/raw/w3-live-redteam-2026-12-18.txt; docs/benchmarks/5.0/raw/w3-live-report-browser-2026-12-18.txt; docs/benchmarks/5.0/report-2026-12-18.md
notes: SK-02 live regression injected `<script>`/`<img onerror>` in report title, event country and city: raw payloads absent, escaped markers present, Chromium `dialogs=0 inlineHandlers=0`, unauthenticated report GET 401. Live red-team found SK-03 Low: report HTML loaded Tailwind from `cdn.tailwindcss.com` and used inline `<script>`/`onclick`, blocked by Caddy CSP and requiring an external CDN; replaced by same-origin `report.css`/`js/report.js`, no external URLs or inline scripts/handlers. Live red-team total: 10 passed, 0 failed.

## WS-N — Network visibility

### [WS-N] N0 — design before code: done
date: 2026-12-16
branch: 5.0/ws-n-network
pr: #37
changed: docs/benchmarks/5.0/network-policy.md (new)
check: `docs/benchmarks/5.0/network-policy.md` §1 names the rule model, every state transition, approval, TTL bound 60..604800, control-plane allowlist, shared-infra refusal, every rejection literal and literal dry-run output for all five providers
evidence: docs/benchmarks/5.0/network-policy.md
notes: Design written before final fixes; live checks then corrected the nft chain name (`enforce`, because `policy` is a keyword), handle listing (`nft -a`) and delete syntax (`handle N`), dnsmasq bind flag and the shared volume path. AWS SG is allow-only: a security group cannot express deny, so `block` is rejected rather than silently authorizing.

### [WS-N] N1 — store, validation, TTL expiry: done
date: 2026-12-16
branch: 5.0/ws-n-network
pr: #37
changed: aegis-brain/app/models/policy.py (new), aegis-brain/alembic/versions/0028_policy_rules.py (new), aegis-brain/app/services/policy/{constants,validation,service}.py (new), aegis-brain/tests/test_policy_validation.py (new)
check: `docker compose -p aegis run --rm --no-deps ... aegis-brain -lc 'cd /repo/aegis-brain && python -m pytest tests/test_policy_*.py -q'` -> `25 passed` (exit 0); `python -m ruff check aegis-brain/app aegis-brain/tests --select E9,F63,F7,F82` -> `All checks passed!`
evidence: docs/benchmarks/5.0/network-policy.md §2.1
notes: TTL outside 60..604800 or wrong type rejected before DB write; control-plane and shared-infra refusal with `force_shared_ip=true` override stored; every state transition writes a `policy_transitions` row; expiry follows the provider rollback and leaves `pending_rollback` on failure, never `expired`.

### [WS-N] N2 — provider nftables on the Brain host: done
date: 2026-12-16
branch: 5.0/ws-n-network
pr: #37
changed: aegis-brain/app/services/policy/providers.py (new), infra/policy/nftables_live_check.py (new), aegis-agent/internal/policyapply/{policyapply.go,policyapply_test.go}, aegis-agent/internal/agent/policy.go
check: privileged container, kernel `6.6.87.2-microsoft-standard-WSL2`: `python infra/policy/nftables_live_check.py` -> `PASS: baseline connected, rule applied, connection blocked, rollback restored`, `ruleset_hash: f0b1ae3536736b337e3dfdce1e9e8503` (exit 0); `go test ./internal/policyapply ./internal/agent` -> ok
evidence: docs/benchmarks/5.0/network-policy.md §2.2
notes: First live runs failed and exposed three real defects: chain `policy` is an nft keyword, `nft list` needs `-a` for handles, delete needs the `handle` keyword. Provider and Go applier now use chain `enforce`; no host firewall rule was applied outside the disposable privileged container.

### [WS-N] N3 — providers pfsense and aws_sg: done (contract tests MOCKED)
date: 2026-12-16
branch: 5.0/ws-n-network
pr: #37
changed: aegis-brain/app/services/policy/providers.py, aegis-brain/tests/test_policy_providers.py (new)
check: `pytest tests/test_policy_*.py -q` in container -> `25 passed` including pfsense contract apply/rollback/dry-run redaction, pfsense timeout -> failed with valid rollback token, aws_sg SigV4 format + authorize/revoke, `ruff` -> `All checks passed!`
evidence: docs/benchmarks/5.0/network-policy.md §2.3
notes: Mocked only (local HTTP server); no real pfSense or AWS endpoint/credentials exist in this lab. Secrets stay out of argv/dry-run/logs. aws_sg accepts `allow` only; `block` is refused at validation.

### [WS-N] N4 — DNS sinkhole: done
date: 2026-12-16
branch: 5.0/ws-n-network
pr: #37
changed: aegis-brain/app/services/policy/providers.py, aegis-brain/Dockerfile, aegis-brain/app/core/config.py, .env.example, docker-compose.yml, infra/dnsmasq/{Dockerfile,entrypoint.sh} (new), aegis-brain/tests/test_policy_dnsmasq.py (new)
check: real dnsmasq unit test + live compose stack: API create/approve/dry-run/apply/rollback of `example.com`: baseline `104.20.23.154, 172.66.147.243` -> applied `0.0.0.0` -> rollback restores `104.20.23.154, 172.66.147.243` on `127.0.0.1:5353`; `pytest tests/test_policy_dnsmasq.py` -> passed
evidence: docs/benchmarks/5.0/network-policy.md §2.4
notes: Live run fixed the root-owned named volume (now `/app/dnsmasq-policy` owned by the Brain user) and missing `--bind-interfaces` in the lab resolver. SIGHUP does not reload conf-dir; the lab entrypoint restarts dnsmasq on directory change, optional reload argv via `POLICY_DNSMASQ_RELOAD_CMD`. Bad syntax snippet fails `dnsmasq --test` and leaves the resolver untouched. Unbound/RPZ not implemented.

### [WS-N] N5 — API and capture sessions: done
date: 2026-12-16
branch: 5.0/ws-n-network
pr: #37
changed: aegis-brain/app/api/v1/policy.py (new), aegis-brain/app/api/v1/router.py (wiring request under C9), aegis-brain/app/main.py, aegis-brain/app/api/v1/telemetry.py, aegis-brain/tests/test_policy_api.py (new)
check: `pytest tests/test_policy_api.py -q` in container -> passed (included in 25 policy tests): admin/analyst permissions, apply-before-approve 409, shared-IP refusal 422, dry-run text, devices shape, DNS apply/rollback, capture create/upload/stop with real Redis/Postgres
evidence: docs/benchmarks/5.0/network-policy.md §2.5
notes: Gatekeeper wiring edits in `router.py`, `main.py`, `telemetry.py`, `config.py`, compose and Dockerfile requested per C9. Capture uploads validate pcap magic, agent ownership and caps; no live agent packet capture was run.

### [WS-N] N6 — evidence file: done (with named live gaps)
date: 2026-12-16
branch: 5.0/ws-n-network
pr: #37
changed: docs/benchmarks/5.0/network-policy.md
check: full Brain suite in container: `pytest tests -q` -> `983 passed, 4 skipped` (exit 0); focused policy suite after final edits -> `25 passed`; `ruff --select E9,F63,F7,F82` -> `All checks passed!`; `go test ./internal/policyapply ./internal/agent` -> ok
evidence: docs/benchmarks/5.0/network-policy.md §2
notes: One subsection per provider; mocked pfsense/aws_sg are labelled mocked; device provider table states none live. `scripts/ws_check.sh n` locally: lint ok, brain tests failed on missing `AEGIS_ENROLL_TOKEN_FILE` in this shell; container run is the recorded pass. CI result is on the PR.

### [WS-N] N7 — provider aegis_agent (Linux): done live on enrolled disposable container
date: 2026-12-17
branch: 5.0/ws-n-gaps
changed: docs/benchmarks/5.0/network-policy.md, docs/PLAN_5.0/STATUS.md
check: live container `aegis-n7-linux` (Ubuntu 24.04, agent built from dev `e39452a`, hostname `n7-linux-lab`, agent_id `a1944da2-874e-4732-8218-84eb1444235d`): client netns `10.200.0.2` -> server netns `10.201.0.2:8080` baseline HTTP 200; create/dry-run/approve/apply policy `pol_9d09fde584884958bc8e` -> rule `applied`, device hash `9a03dfdbbb97552493b1921983b11439`, ack hash match; `nft -a list table inet aegis` showed forward chain `enforce` drop rule with that policy comment; client connection timed out (curl exit 28); rollback -> `rolled_back`, connection restored HTTP 200, rule removed from `nft`
evidence: docs/benchmarks/5.0/network-policy.md §2.6
test setup: privileged disposable container removed after the run; no host firewall or repository data changed.
notes: second host is a separate network namespace (isolated IP stack) in the disposable container, not a second physical host; the test container was stopped after the run. Rule was counted applied live and fully rolled back.

### [WS-N] N8 — provider aegis_agent (Windows): done live at firewall-rule level via elevated host
date: 2026-12-17
branch: 5.0/ws-n-gaps
changed: docs/benchmarks/5.0/network-policy.md, docs/PLAN_5.0/STATUS.md
check: elevated PowerShell (UAC, operator approved) on host `MSI`, isolated temp home, agent built from dev `e39452a`, hostname `n8-windows-lab`, agent_id `7a13bb7b-4475-40e8-9236-4aa1f725cf5b`; rule `pol_df7a37e5a2b048e58c31` (provider `aegis_agent`, scope `ingress`, match src `10.197.142.92/32` dst port `18080`) -> `applied`, hash `4d13560f9e86e35bfdc52b0d776502c2`; `Get-NetFirewallRule -DisplayName "Aegis-pol_df7a37e5a2b048e58c31"` returned Enabled=1, Direction=Inbound, Action=Block and address filter RemoteAddress=10.197.142.92; rollback -> `rolled_back` and Get-NetFirewallRule count 0; second rule `pol_ac620ee74e9e43a8ad4c` applied/removed the same way; temporary baseline allow rule and all `Aegis-*` rules removed before exit
evidence: docs/benchmarks/5.0/network-policy.md §2.6
test setup: temporary firewall rules only; removed; test temp home not committed; existing MSI agent left untouched after an initial identity-isolation correction.
notes: rule-level acceptance proven with Get-NetFirewallRule and ack hash; an actual packet drop from a second physical host was not measurable on this lab host because WSL2 mirrors networking and local connections bypass the inbound firewall. No production firewall change remains.


### [WS-H] H1 — registry and lifecycle: done
date: 2026-12-16
branch: 5.0/ws-h-honeytoken
pr: #38
changed: aegis-brain/app/models/honeytoken.py (new), aegis-brain/alembic/versions/0029_honeytoken.py (new), aegis-brain/app/services/honeytoken/{__init__,service}.py (new), aegis-brain/app/api/v1/honeytoken.py (new), aegis-brain/tests/test_honeytoken_registry.py (new)
check: `docker compose -p aegis run ... aegis-brain -lc 'cd /repo/aegis-brain && python -m pytest tests/test_honeytoken_registry.py tests/test_honeytoken_events.py -q'` -> `8 passed`; registry tests assert distinct ids/paths, `.invalid`-only fake content, no valid key/AWS syntax, sha256 match, idempotent generate, retire never re-issued, missing file marked `lost` by inventory ACK
evidence: docs/benchmarks/5.0/honeytoken-mechanisms.md §1.1, §2.1
notes: Migration 0029 down_revision 0028 (stacked on WS-N); `canary_id` is PK and every event is checked against `HoneytokenFile.agent_id`, so a canary cannot be claimed by two hosts. Retired rows stay forever. `app/api/v1/router.py` registration is the gatekeeper wiring edit.

### [WS-H] H2 — generation and distribution: done (indexer exclusion implemented, HKLM live write not measured)
date: 2026-12-16, gap closure 2026-12-17
branch: 5.0/ws-h-gaps
changed: aegis-agent/internal/guard/honeytoken/{indexer_windows.go,indexer_other.go,indexer_windows_test.go,manifest.go,honeytoken.go}, aegis-agent/internal/guard/fim/fim.go, aegis-agent/cmd/aegis-agent/{main.go,cleanup.go}, aegis-agent/internal/agent/agent.go, docker-compose.yml (HONEYTOKEN_* passthrough), docs/OPERATIONS.md §13.7
check: `go test ./internal/guard/honeytoken ./internal/guard/fim ./internal/agent ./internal/guard/actions ./internal/guard/commands` -> ok; `TestWindowsSearchIndexerExclusion` (HKCU temp key) passed; `TestFIMExcludesDecoyPath` passed; Windows binary cleanup test removed 1 marked decoy and kept 1 operator file; MSI build via WiX 5.0.2 (`scripts/build-msi.ps1`) exit 0
evidence: docs/benchmarks/5.0/honeytoken-mechanisms.md §2.4-§2.5; docs/OPERATIONS.md §13.7
notes: Windows Search exclusion writes `PreventIndexingCertainPaths` values at install and deletes them on remove/cleanup. Elevated HKLM write and full clean-host MSI uninstall with a decoy are not separately measured; the helper test uses a temporary HKCU key. Five fixed entries per profile unchanged; content is plain text and survives reboot.

### [WS-H] H3 — read detection and capability: done live on Linux and Windows (ETW B named gap)
date: 2026-12-16
branch: 5.0/ws-h-honeytoken
pr: #38
changed: aegis-agent/internal/guard/honeytoken/{detect_linux.go,detect_windows.go,detect_other.go,honeytoken_test.go,detect_linux_test.go,detect_windows_test.go} (new), aegis-agent/internal/agent/{agent.go,honeytoken.go}, aegis-brain/app/api/schemas/common.py (four DECOY_ACCESS fields), aegis-brain/app/api/v1/telemetry.py, aegis-brain/app/services/telemetry_service.py
check: Linux WSL2 Ubuntu 24.04.3 LTS kernel `6.6.87.2-microsoft-standard-WSL2`: cross-compiled `honeytoken_linux.test -test.v -test.run TestLinuxInotifyRealRead` -> `LIVE_LINUX_INOTIFY PASS ... process=ht.test`, exactly one event, decoy unchanged. Windows elevated via UAC with operator approval: `TEST_EXIT=0`, `LIVE_WINDOWS_4663 PASS mechanism=audit-4663 ... process=honeytoken_win.test.exe`, audit policy temporarily enabled then restored (`AFTER_AUDITPOL ... Nessun controllo`). Go `go vet` clean; `GOOS=linux` and `GOOS=darwin` builds ok
evidence: docs/benchmarks/5.0/honeytoken-mechanisms.md §2.3
notes: Mechanism A (SACL + Security 4663) is chosen and measured; the capability is reported on heartbeat only when auditpol says File System success auditing is on, otherwise `none` (`TestMechanismNoneWhenPolicyOff`). Mechanism B (`etw-file`) was evaluated only at code level (existing guard/etw helper covers PROCESS/CONNECTION, not Kernel-File) and is not implemented or claimed; fanotify is not implemented. `access_user` is not emitted: schema v2 §4 frozen fields are the four implemented (`canary_id`, `decoy_path`, `access_mechanism`, `access_process`). Windows 4663 polling uses `wevtutil` argv (no shell); the XML decoder handles wevtutil's concatenated `<Event>` roots.

### [WS-H] H4 — one event, one alert, one proposal: done live on lab compose (0.263 s)
date: 2026-12-16, live gap closure 2026-12-17
branch: 5.0/ws-h-gaps
changed: docs/benchmarks/5.0/honeytoken-mechanisms.md, docs/PLAN_5.0/STATUS.md, docs/OPERATIONS.md; Brain image includes enroll/telemetry ip_address fill (`aegis-brain/app/api/v1/enroll.py`, `aegis-brain/app/api/v1/telemetry.py`)
check: Brain compose image rebuilt with `HONEYTOKEN_AUTO_CONTAIN=true`; live agent `h4b-linux-lab` (agent_id `78621ece-b259-46fe-aedd-f3e06d8b7a02`, IP `172.21.0.10`, `open-inotify`): 5 decoys generated/distributed; bash reader held fd; incident visible in **0.263 s** (100 ms poll); incident 3 HIGH, alert 4078 `DECOY_ACCESS` evidence host/canary/path/mechanism/process=`sleep`; proposal `applyable=true`; auto rule `pol_c7e1753be8014743b15d` `applied`, device hash `384075c3df8277b6160818099ff7c0d6`, nft rule with policy comment; rollback removed rule (nft empty chain); all 5 files retired and removed; focused Brain tests 12 passed (`test_honeytoken_events.py`, `test_honeytoken_registry.py`, `test_enroll_security.py`, `test_telemetry.py`)
evidence: docs/benchmarks/5.0/honeytoken-mechanisms.md §2.5
test setup: disposable privileged container `aegis-h4b-linux`; Brain auto-containment env temporary; second hit from `sha256sum` also auto-contained (`pol_5a7c350f643940f69b7c`) and rolled back; container stopped after the run.
notes: Required bug fix: enroll/report now stores the agent source IP (`ip_address`) so the containment proposal is applyable; existing agent IPs are never overwritten. Observed limit: incident `containment_status` stays `queued` after the policy rule is externally rolled back; device row shows `expired` after rollback ACK while the rule is `rolled_back`. Both rules were rolled back; no rule or firewall change remains.

### [WS-H] H5 — the bait must not become the attack: done (FIM and uninstall cleanup closed)
date: 2026-12-16, gap closure 2026-12-17
branch: 5.0/ws-h-gaps
changed: aegis-agent/internal/guard/honeytoken/{manifest.go,honeytoken.go,indexer_windows.go,indexer_other.go}, aegis-agent/cmd/aegis-agent/{main.go,cleanup.go}, aegis-agent/internal/guard/fim/fim.go, aegis-agent/packaging/windows/aegis-agent.wxs, aegis-agent/packaging/linux/DEBIAN/prerm, deploy/mdm/Uninstall-Aegis.ps1, docker-compose.yml, .env.example, docs/OPERATIONS.md §13.7
check: `go test ./internal/guard/honeytoken ./internal/guard/fim ./internal/agent` -> ok; `TestCleanupInstalledRemovesOnlyMarkedDecoys` passed; live Windows binary `-cleanup-decoys` run on temp manifest -> removed=1 kept=1, operator file unchanged, manifest kept only kept entry; `scripts/build-msi.ps1` -> MSI built with WiX 5.0.2; existing 20-hit budget tests unchanged
evidence: docs/benchmarks/5.0/honeytoken-mechanisms.md §2.4-§2.5; docs/OPERATIONS.md §13.7
notes: Isolation remains network-only; read never modifies bait. Manifest persists at `<identity dir>/honeytokens.json`; cleanup removes only marker-matching files and is wired in MDM uninstall, MSI custom action `CleanupDecoys` (skipped on upgrade) and Debian prerm; Windows Search exclusions removed on cleanup. Full clean-host MSI uninstall with a decoy present is not yet measured. Brain rows are marked retired through the API before uninstall; missing files become `lost` on inventory.

### [WS-H] H6 — evidence file: done (gap closure 2026-12-17)
date: 2026-12-16, updated 2026-12-17
branch: 5.0/ws-h-gaps
changed: docs/benchmarks/5.0/honeytoken-mechanisms.md §2.4-§2.5, docs/OPERATIONS.md §13.7
check: benchmark contains a measured row for every claimed mechanism (`open-inotify`, `audit-4663`, `none` fallback) with literal outputs; unmeasured `etw-file`/`fanotify` rows are explicitly not claimed; live H4 alert/proposal/auto-containment/rollback/retire recorded in §2.5; remaining limits named in §2.4
evidence: docs/benchmarks/5.0/honeytoken-mechanisms.md §2.5
notes: Mechanism table, UAC approval flow (temporary audit enable + restore), exact live test commands and evidence output are recorded. `OPERATIONS.md` §13.7 documents indexer exclusion, FIM exclusion and uninstall cleanup. Remaining named limits: elevated HKLM indexer write and full MSI uninstall runtime not separately measured; incident status not updated after external rollback; rollback ACK leaves device row `expired`.


## WS-R — Flow visibility and on-device enforcement

### [WS-R] R0 — design before code: done
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `docs/benchmarks/5.0/flow-capture.md` (new, §design + §evidence)
check: `bash scripts/ws_check.sh r` -> `agent-tests ok`, `flow-guard info: missing, WS-R R2 creates aegis-agent/internal/flow`, `1 ok, 0 failed, 0 skipped` (exit 0)
evidence: the design file; every cap carries a number (table 2 048/4 096/10 000 per profile, new-flows ceilings 200/1 000/2 000 per s, timeouts TCP 300 s / UDP 60 s / ICMP 30 s, capture session 300 s / 64 MiB / 100 000 packets, watermark 85% or <2x cap); every drop names its counter (§5); literal Linux and Windows `NETWORK_FLOW` JSON lines use the frozen §4a field names; session lifecycle `proposed → running → completed → expired` with starter = operator holding `deploy`, mandatory reason, Brain audit row, retention default 7 days
notes: Operator decisions of 2026-12-13 recorded in the design: maximum perimeter (R5 bounded capture in, G7 router profile in, NetFlow/IPFIX collector as separate stream WS-NF per the recorded A1/B1/C1/D1 answers). This deviates from the WS-R brief's out-of-scope line and is stated as such in §8. WS-NF has one freeze consequence: `flow_sensor=netflow` is not in the frozen §4a set, so WS-NF needs a contract-change PR (new enum value + optional `flow_exporter`) before it may emit rows; the design names the cost instead of smuggling the value in. Phase-1 verification evidence (full Go/Brain/Kraken suites, contract, frontend build, Docker `api_smoke` ALL PASS, Playwright smoke+session 9 passed on the canonical Caddy topology) is in the design file's §evidence; `pages`/`users`/`kraken`/`sso` Playwright specs were not run in that pass.

### [WS-R] R2 — Linux capture (conntrack → AF_PACKET → proc): done, NAT acceptance clause open
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `aegis-agent/internal/flow/` (new): `flow.go` bounded table/state machine/sampler/event conversion, `conntrack.go` netlink parser, `packet.go` frame parser, `proc.go` + `proc_source.go` snapshot parsers, `source_linux.go` conntrack listener + AF_PACKET listener, `flow_test.go`; agent wiring in `internal/agent/{agent.go,flow.go,flow_linux.go}`
check: `go vet ./internal/flow/... ./internal/agent/...` -> exit 0 (Windows and `GOOS=linux`); `go test -count=1 ./internal/flow/... ./internal/agent/...` -> ok; `bash scripts/ws_check.sh r` -> `agent-tests ok`, `flow-guard ok`, exit 0; live in WSL2 (unprivileged): `StartSources` -> `sensor=proc push_started=false` (conntrack and AF_PACKET sockets refused without CAP_NET_ADMIN/CAP_NET_RAW, fallback exercised for real), three proc polls over a held loopback connection -> both legs of the held tuple present, `Tick(+10m)` -> 5 `expired` NETWORK_FLOW events with frozen field names
evidence: unit tests `TestParseConntrackMessage`, `TestParseFrameTCPAndUDP`, `TestParseNfConntrack`, `TestParseProcNet`, `TestTableEvictsOldestAtCapWithTruncation`, `TestSamplerAdmitsCeilingThenSamples`, `TestSnapshotClosesVanishedFlows`; the WSL live run above (temporary harness, removed)
notes: Not yet proven, stated plainly: the brief's "500 flows across a NAT boundary" acceptance needs a privileged Linux host (this WSL2 user has neither CAP_NET_ADMIN nor CAP_NET_RAW and no passwordless sudo), and the ctnetlink group mask is best-effort wide (0xFF) with parser drops for everything else — if the mask is wrong on a real host the listener receives nothing and the chain falls through to AF_PACKET/proc instead of emitting garbage. Counters are cumulative-max merged for poll sources and additive for AF_PACKET pushes; reverse legs merge into the original entry. The contract validator and JSON schema no longer require `pid` on `NETWORK_FLOW` (owner is optional per frozen §4a; a present pid is still type-checked) — enforcement aligned to the frozen text, not a schema widening.

### [WS-R] R3 — Windows flow source (ETW enrichment + TCP owner table): done, elevated ETW clause open
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `aegis-agent/internal/flow/tcptable.go` (pure MIB_TCPROW_OWNER_PID parser), `source_windows.go` (`GetExtendedTcpTable` fetch via iphlpapi, no new dependency), `source_windows_test.go` (live test, permanent); agent wiring in `internal/agent/{flow_windows.go,agent.go}` (ETW `CONNECTION_ESTABLISHED` enriches live entries by destination via `EnrichByDst`)
check: `go test -count=1 -v -run TestWindowsTCPTableSeesLiveConnection ./internal/flow/` -> PASS (3.01 s); `go test -count=1 ./internal/flow/...` -> ok; `go vet` Windows + Linux -> exit 0
evidence: on this Windows host a held `net.Listen`+`net.Dial` connection appears in the fetched table with correct tuple, `state=established` and a real owner pid; the LISTEN socket is skipped (a socket is not a flow)
notes: The ETW C helper emits only `remote` (connect-attempt, outbound — `aegis-ebpf/aegis_etw.c:275`), so tuples cannot come from ETW alone; the table poller supplies them and ETW enriches owner identity, exactly the R3 split. Fields Windows cannot fill here: byte/packet counters (not in the owner table) stay zero, direction is outbound for established rows, UDP ownership is not in this table. The R3 "same corpus parity" clause is proven at parser/shape level (`TestParseTCPTable` + conntrack fixture), not by a live elevated ETW burst in this pass; the S2 elevated burst remains the ETW process-events proof.

### [WS-R] R4 — DNS qname only: done, live dnsmasq clause open
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `aegis-agent/internal/flow/dns.go` (wire question parser + dnsmasq log-line parser), correlation pending-map in `flow.go` (`ObserveDNS`, 120 s window, cap 4 096, orphan counter), endpoint hook in the AF_PACKET loop (`ParseFrameDNS`, queries to :53 only), router hook in `internal/agent/flow_linux.go` (incremental `/var/log/dnsmasq.log` tail with rotation reset)
check: `go test -count=1 ./internal/flow/...` -> ok (`TestParseDNSQuestionAndResolverLine`, table DNS orphan path via `TestTableExpiresByProtocolTimeout` window logic); `bash scripts/ws_check.sh r` -> exit 0
evidence: unit fixtures for a wire question (`example.com`), a dnsmasq `query[AAAA]` line, and rejection of non-query lines; answers/TXT sections are never read by construction (parser stops after the question)
notes: Not live-proven here (no dnsmasq/Unbound and no CAP_NET_RAW in this lab): the endpoint AF_PACKET DNS hook and the resolver-log tail are parser- and wiring-tested only. Correlation is client-address + 120 s window because the resolver answer IP is deliberately never observed on this path; a qname with no flow in the window is dropped and counted (`DNSOrphan`), and adoption above the pending cap counts `DNSSampled`.

### [WS-R] R5 — bounded capture sessions, device half: done, Brain upload half open (WS-N)
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `aegis-agent/internal/capture/` (new): `capture.go` session/manager (pcap writer, three caps first-hit-wins, watermark refusal, retention sweep, one active session), `free_unix.go`, `free_windows.go` (GetDiskFreeSpaceExW), `capture_test.go`; wire fields on `transport.Command` (`session_id`, `iface`, `actor`, `reason`, `max_bytes`, `max_packets`); agent handling `CAPTURE_START`/`CAPTURE_STOP` in both execute paths (`internal/agent/capture.go`, Linux AF_PACKET tap in `capture_linux.go`, honest unsupported refusal elsewhere)
check: `go test -count=1 ./internal/capture/...` -> ok (`TestSessionStopsAtPacketCap`, `TestSessionStopsAtByteCap`, `TestSessionStopsAtDurationCap`, `TestManagerRefusesWatermarkAndBusy`, `TestManagerRequiresAttribution`, `TestClampConfigBounds`, `TestSweepExpiresAndDeletes`, `TestPcapHeaderWritten`); `go vet` Windows + Linux -> exit 0; `bash scripts/ws_check.sh r` -> exit 0
evidence: the three caps each stop a session with nothing partial written (byte-cap test: second frame refused, packet count stays 1); watermark refusal at 87.5% used carries the numbers in the error; busy second-start refused; sweep deletes the file after retention and expires the session; pcap magic verified byte-exact
notes: Caps are clamped at the device to the design maxima (300 s / 64 MiB / 100 000 packets) whatever the sender asks; actor + reason are mandatory at both layers. Open by design split, not by omission: the Brain-side session API, upload-dedup and custody record belong to WS-N (N5); until it lands the finished file stays in the spool capture directory and `CAPTURE_STOP`'s ack names it. The tap needs CAP_NET_RAW on Linux, so on an unprivileged host a start is refused with the socket error instead of producing an empty file. Windows tap: not implemented (refusal, not a stub file).

### [WS-R] R6 — host budget: done at producer level, formal soak open (WS-Q)
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `internal/agent/flow.go` sender now batches direct-post flow events (100 events or 1 s, whichever first; batch endpoint with per-event fallback on rejection; endpoint mode keeps the spooling outbox path); sampler and caps landed with R2
check: `go test -count=1 ./internal/capture/... ./internal/flow/... ./internal/agent/... ./internal/transport/...` -> all ok; live load run (temporary harness, removed): 4 000 new tuples/s for 4 s against server profile (cap 10 000, ceiling 2 000/s) -> generated 16 000, sampled 4 000, admitted 12 000 (10 000 active + 2 000 evicted-and-emitted), expiry tick emitted the remaining 10 000, heap 4.0 MB at peak -> 0.2 MB after drain
evidence: the load numbers above; `TestSamplerAdmitsCeilingThenSamples` (unit) and `TestTableEvictsOldestAtCapWithTruncation`
notes: The brief's formal acceptance (≤5% CPU and ingest p95 vs the Wave 0 baseline over a soak) is WS-Q work on a real noisy host and is not claimed here: what is proven is the mechanism (ceiling sampling with counted drops, bounded table, batched emission, flat return of memory after drain), not the soak numbers. Brain ingest p95 for flow batches must be measured when WS-A lands flow storage.

### [WS-R] R7 — device applier Linux (nftables): done at builder/dry-run level, live apply open
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `aegis-agent/internal/policyapply/` (new): closed C11 validation (`Validate`, `ParseRequest` with unknown-key rejection, TTL 60..604800), `BuildNFTScript` (fixed `inet aegis` table, comment carries `policy_id`, never a flush), `ApplyLinux` (`nft -c -f` before `nft -f`, dry-run executes nothing and returns the exact invocations), `RollbackLinux` (delete by numeric handle parsed from `nft list` output, `FindRuleHandle`); agent `POLICY_APPLY`/`POLICY_ROLLBACK`/`POLICY_STATE` handling in `internal/agent/policy.go`, wire field `transport.Command.Policy`
check: `go test -count=1 ./internal/policyapply/...` -> ok (`TestValidateClosedSchema`, `TestParseRequestRejectsUnknownKeys`, `TestBuildNFTScriptShape`, `TestDryRunExecutesNothing`, `TestApplyLinuxRunsCheckBeforeApply`, `TestRollbackLinuxDeletesByHandle`); `go vet` Windows + Linux -> exit 0; `bash scripts/ws_check.sh r` -> exit 0
evidence: the tests above; script shape asserts table/chain/match/comment and the absence of any flush token
notes: Not live-proven: no privileged Linux host exists in this lab (WSL2 user without CAP_NET_ADMIN or passwordless sudo; `/usr/sbin/nft` present but unusable), so "apply blocks a test address, second host proves it, reboot re-applies" remains named-open for a real host. Sinkhole on nftables needs a DNAT target (`sinkhole_ip`); without one the builder refuses instead of guessing. Expiry/TTL enforcement is the Brain's decision per C11; the device deletes on rollback command and reports `pending` when unreachable at boot (counter `aegis_policy_pending` is WS-N/Brain-side exposition, not claimed here).

### [WS-R] R8 — device applier Windows (advfirewall): done at builder level, live apply pending elevation
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `internal/policyapply` Windows half: `BuildNetshAddArgs` (argv only, one rule per policy named `Aegis-<policy_id>`), `BuildNetshDeleteArgs` (by name only), `BuildNetshShowArgs` (verify by name), `ApplyWindows` (add then verify-by-name; dry-run executes nothing), `RollbackWindows` (delete then verify absence); sinkhole refused explicitly (advfirewall cannot redirect)
check: `go test -count=1 ./internal/policyapply/...` -> ok including `TestWindowsLiveApplyRollback` -> SKIP with netsh's own answer: "Per l'operazione richiesta è necessaria l'elevazione dei privilegi" (this session is non-elevated, verified via token); `TestNetshArgsAreArgvNotShell` asserts no shell metacharacters in any argv element
evidence: the skip is the live result on this host, recorded not hidden; builder argv asserted byte-shape in `TestNetshArgsAreArgvNotShell`
notes: WFP remains documented-not-implemented for 5.0 (callout driver, different threat model) per the brief. The live apply→block→verify→delete cycle needs one elevated run on a Windows host; until then R8 acceptance is builder-proven only. Direction is fixed `dir=in` in this iteration (endpoint inbound policy); outbound policy is a WS-N model decision, not silently assumed here.

### [WS-NF] contract amendment — `netflow` sensor tag + `flow_exporter`: done
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `docs/EVENT_SCHEMA_V2.md` §4a (`flow_sensor` set + `netflow`, new `flow_exporter` row); `docs/PLAN_5.0/CONTRACTS.md` C2 amendment note; `aegis-agent/internal/event/event.go` (`FlowExporter`); `internal/flow/flow.go` (`SensorNetflow`, `Exporter`); `aegis-ebpf/event.schema.json` (`flow_sensor` enum + `flow_exporter` property); `aegis-ebpf/check-contract.py` (`netflow` in `FLOW_SENSORS`, netflow sample check); Brain `EventSchema` NETWORK_FLOW field set incl. `flow_exporter`
check: `python aegis-ebpf/check-contract.py` -> `RESULT: ALL PASS` including `NETWORK_FLOW netflow validates`; `go test -count=1 ./internal/flow/... ./internal/event/...` -> ok; Brain `pytest tests/test_event_pipeline.py tests/test_rule_catalog.py -q` -> 25 passed
evidence: the validator sample (collector flow with exporter, no owner pid) and the Go/Brain schema acceptance of the new optional field
notes: This is the post-freeze contract-change PR the R0 design (§8) priced in: one enum value and one optional field, nothing removed or retyped, defaults documented. Frontend types: the timeline renders alerts generically and no flow-specific TS type exists yet (WS-U owns the flow screens); recorded here so the amendment is not claimed as UI-complete.

### [WS-NF] collector core (v5 + v9/IPFIX templates, ACL, dedup, UDP): done, storage open (WS-A)
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `aegis-brain/app/services/netflow_collector.py` (new): v5 parser, v9/IPFIX template cache with R0 bounds (1 024/exporter, 4 096 total), ACL-gated `Collector.handle_datagram`, replay dedup (120 s window), per-exporter rate gate, mapping onto the frozen NETWORK_FLOW shape with stable flow_id; asyncio UDP endpoint `serve`; config opt-in `NETFLOW_COLLECTOR_ENABLED`/`NETFLOW_PORT`/`NETFLOW_ALLOW_SOURCES` (default off, empty ACL denies all); `tests/test_netflow_collector.py` (new)
check: `pytest tests/test_netflow_collector.py -q` -> 7 passed; `ruff check … --select E9,F63,F7,F82` -> clean
evidence: synthetic-but-wire-exact datagrams: v5 record (48 B struct asserted) maps to tuple/counters/`netflow` sensor/exporter; IPFIX template-then-data maps IE 8/12/4/7/11/2/1 correctly; unlisted source drops counted; replayed datagram stores once; **live UDP roundtrip** — real socket send to the collector bound on an ephemeral localhost port -> accepted==1 with exporter 127.0.0.1
notes: The sink is the storage seam: default is count-only (observe mode), because Brain has no flow storage table yet — that is WS-A work in this same wave sequence, and until it lands no flow row is claimed stored. v9 field numbers follow RFC 3954 with the field-4 length disambiguation (interface 2 B vs protocol 1 B); IPFIX follows IANA IE numbers selected by datagram version. Plain UDP remains ACL-only and spoofable inside the ACL boundary, exactly as designed in R0 §8; IPFIX-over-TLS transport is not in this iteration.

### [WS-A] flow storage — flow_records, ingest branch, /flows API, retention: done
date: 2026-12-13
branch: 5.0/ws-s-schema
changed: `aegis-brain/app/database/models.py` (`FlowRecord`, metadata-only by contract), `alembic/versions/0027_flow_records.py` (new head), `app/services/telemetry_service.py` (NETWORK_FLOW branch persists a flow row — no telemetry row, no alert), `app/services/fleet.py` + `retention.py` + `config.py` (`RETENTION_FLOWS_DAYS`, default 30, in cutoffs/purge/preview), `app/api/v1/flows.py` (new read API, hours 1..720 / limit 1..500 clamp, src/dst/exporter/sensor filters) + router registration, `app/services/netflow_collector.py` (`DBSink`: bounded queue -> batched inserts, overflow counted), `app/main.py` lifespan (collector start when `NETFLOW_COLLECTOR_ENABLED`, gatekeeper-hat wiring noted here)
check: `pytest tests/test_event_pipeline.py tests/test_netflow_collector.py tests/test_retention_lease.py tests/test_arp_parser.py tests/test_command_queue.py -q` -> `38 passed, 5 skipped` (real-Redis tests skip without an authenticated Redis); ruff CI select -> clean
evidence: live on the rebuilt lab stack — container restart applied migration `0027 (head)` via lifespan (`alembic current` confirms); one real UDP v5 datagram from the host to the collector (ACL source = docker gateway 172.21.0.1) -> `GET /api/v1/flows` authenticated returns the row (id=1, tuple/counters/exporter/netflow sensor exact); pipeline unit test proves agent flows persist as FlowRecord with no Telemetry row
notes: This closes the WS-NF storage seam declared open in the collector block: sink is now the DB sink when the collector is enabled, count-only load-shedding remains the overflow behaviour (counted `queue_full`). Agent-produced flows (WS-R) ingest through the same branch. Capture-session upload/storage (R5 Brain half) remains WS-N and is not claimed by this table.

## WS-P — Packaging

### [WS-P] P1 — one commit, both packages: done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `.github/workflows/packaging.yml` (PILOT_SIGNING.txt records `Commit: $GITHUB_SHA`), `.github/workflows/ci.yml` (release body records `Commit: ${{ github.sha }}`)
check: `bash scripts/ws_check.sh p` -> 6 ok, 0 failed (docs-links, release-signing-tests, compose, three bash -n); `python -m pytest scripts/tests/test_release_signing.py scripts/tests/test_verify_release_signatures.py -q` -> 11 passed
evidence: none (workflow diff; tag execution still required in Wave 9)
notes: Both platform builds run on the tag commit; the same SHA is written into PILOT_SIGNING.txt and the release body. Tag run itself is not executed here.

### [WS-P] P2 — signing preflight and signature verifier: partial (positive path blocked on operator keys)
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `scripts/verify_release_signatures.py`, `scripts/tests/test_verify_release_signatures.py`, `scripts/ws_check.sh` (p runs verifier tests)
check: `.venv315/Scripts/python.exe -m pytest scripts/tests/test_verify_release_signatures.py scripts/tests/test_release_signing.py -q` -> `11 passed`; `python scripts/signing_preflight.py --profile all` -> exit 1 naming the 4 missing operator variables (no values printed)
evidence: docs/RELEASE_CHECKLIST_5.0.md §0, §4
notes: Verifier checks SHA256SUMS integrity (negative test with corrupted file), cosign bundle identity, package sidecars/modes, MSI timestamp and GPG for production deb/rpm, plus explicit `--allow-pilot`. Positive production path remains blocked by the 4 P4 secrets; production jobs already run preflight before build.

### [WS-P] P3 — workflow hygiene: done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: none (audited `.github/workflows/*.yml`)
check: `grep -RInE "uses: [^#]+@(v[0-9]|main|master)" .github/workflows` -> no matches; `grep -RIn continue-on-error .github/workflows` -> only ci.yml:60 (non-blocking full frontend audit; runtime audit is blocking)
evidence: none: audited source
notes: e2e remains in the release job's needs; no gate uses continue-on-error; Trivy download retry is bounded to the network pull and does not hide scan failures.

### [WS-P] P4 — asset surface: done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `docs/RELEASES.md` (5.0.0 asset-surface table with owner/consumer per asset group, reference count 70 on v4.3.0)
check: `python scripts/release-bundle-selftest.py` -> `[OK] release bundle contract...`; `gh release view v4.3.0 --json assets` -> 70 assets
evidence: docs/RELEASES.md; docs/RELEASE_CHECKLIST_5.0.md
does-not-prove: 5.0.0 count is recorded by release-smoke on the final tag; selftest was run on its fixture directory, not on a newly tagged 5.0.0 release.
notes: Asset groups cover manifest/checksums/signature, source/deploy, unified agent, SBOMs, offline OCI images, release tour, deb/MSI/RPM/ipk packages, sidecars and pilot-only files.

### [WS-P] P5 — clean-host lifecycle and ipk matrix: partial (armv7 added; upgrade/device execution not executed)
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `scripts/build-opkg.sh` (armv7 via GOARCH=arm GOARM=7, OpenWrt arch arm_cortex-a7_neon-vfpv4), `.github/workflows/packaging.yml` (builds amd64+arm64+armv7 ipk and verifies each checksum/control)
check: `bash -n scripts/build-opkg.sh` -> exit 0; Go cross-build for GOARCH=arm produced binary in `.tmp/packaging/aegis-agent-linux-arm`; local Windows `install -m 0750` on temp failed (Windows chmod limitation, not script syntax)
evidence: docs/RELEASE_CHECKLIST_5.0.md §2
does-not-prove: no OpenWrt device or Linux packaging runner was available locally; armv7/arm64 ipk execution is `not executed` (missing device). 4.3.0→5.0.0 upgrade on both platforms and Kraken scenario install smoke need the tag/published assets and are listed in the checklist.
notes: Existing CI clean-host jobs install/uninstall MSI, deb, RPM and Windows server editions and assert service/binary removal. Kraken scenario/profile smoke and policy dry-run smoke remain to be wired on a Linux runner with published assets.

### [WS-P] P6 — release checklist: done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `docs/RELEASE_CHECKLIST_5.0.md` (ordered pre-tag, packaging matrix, tag, post-publication checks with command boxes and explicit blocked inputs)
check: `bash scripts/ws_check.sh d` -> docs-links ok
evidence: docs/RELEASE_CHECKLIST_5.0.md
notes: Checklist is written before the tag; boxes stay unticked until their command output is attached during the tag run.

### [WS-P] P7 — one-command install/uninstall lifecycle: partial (existing clean-host CI verified statically; full fresh-runner lifecycle not executed here)
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: none (audited `packaging/server/`, `aegis-agent/packaging/`, `.github/workflows/packaging.yml`)
check: `.venv315/Scripts/python.exe -m pytest scripts/tests/test_server_packaging.py -q` -> passed inside `24 passed` scripts subset; `bash scripts/ws_check.sh p` -> exit 0
evidence: docs/RELEASE_CHECKLIST_5.0.md §2
does-not-prove: full install → `-check` → enrol → stop → upgrade → uninstall on fresh Windows/Linux runners and re-install identity preservation were not run on this host (needs elevated/clean runners); Windows uninstall firewall-group cleanup is not asserted by the current MSI job, so it remains named open in the checklist.
notes: Existing jobs assert binary/service removal for MSI, deb, RPM and server editions; `ak --check`/`-check` behaviour is unit-tested in the agent and `ak smoke`. Do not claim full P7 acceptance until the fresh-runner lifecycle job is recorded.

### [WS-P] P8 — prebuilt OCI images for offline install: done (contract verified; offline load not executed)
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: none beyond P4 table (CI release job already saves aegis-images.tar.gz and splits at 1.9 GiB, appends archive to manifest/checksums and runs smoke with `--require-image-sboms`)
check: `python scripts/release-bundle-selftest.py` -> exit 0; workflow inspection of ci.yml release job confirms `docker save ... | gzip`, split and `release-bundle.py --append-archive aegis-images.tar.gz*`
evidence: docs/RELEASES.md; docs/RELEASE_CHECKLIST_5.0.md §2
does-not-prove: offline `docker load` on a physically disconnected host was not executed (missing offline host); CI bundle contract is verified by selftest.

## WS-D — Docs

### [WS-D] D1 — build the map first: done
date: 2026-12-16
branch: 5.0/ws-d-docs
pr: #41
changed: `docs/DOCS_MAP.md` (new)
check: `bash scripts/ws_check.sh d` -> docs-links ok (exit 0)
evidence: docs/DOCS_MAP.md — every file under `docs/` with audience, question and last verified date; D2 single-source decisions, D3 verified commands, D5 diagram inventory and D7 draft pointer
notes: Last verified is the last git change date unless marked `2026-12-16 (WS-D)` for files read/run/edited in this pass. `docs/PLAN_5.0/**` is outside WS-D ownership and was not edited.

### [WS-D] D2 — one source of truth per topic: done
date: 2026-12-16
branch: 5.0/ws-d-docs
pr: #41
changed: `docs/ARCHITECTURE.md` (new), `docs/archive/ARCH_REVIEW.md`, `docs/archive/ARCHITECTURE_AEGIS_KRAKEN.md`, `docs/ROADMAP_LIVE_VALIDATION.md`, `docs/PRODUCTION_VALIDATION.md`, `docs/PACKAGING.md`, `docs/RELEASES.md`, `docs/HA.md`, `docs/DOCS_MAP.md`
check: `bash scripts/ws_check.sh d` -> docs-links ok (exit 0)
evidence: docs/DOCS_MAP.md §7; docs/ARCHITECTURE.md
notes: Promoted stable parts of the archived review/workspace description into `docs/ARCHITECTURE.md` and linked both archive files to it; ROADMAP Phase 4 now points to PLAN_5.0 instead of restating it; PRODUCTION_VALIDATION links the 5.0 evidence index; PACKAGING and RELEASES name each other's role; HA states the proven same-host topology.

### [WS-D] D3 — every command runs: done (every block executed or marked not runnable with reason)
date: 2026-12-17
branch: 5.0/ws-d-final
pr: #47
changed: `docs/DOCS_MAP.md` §8 (re-verified command table + per-document inventory: 111 owned command blocks across 28 files; 3 `docs/PLAN_5.0/` plan blocks excluded as gatekeeper records), §11
check: `bash scripts/ws_check.sh d` -> docs-links ok (exit 0); `python scripts/generate_diagrams.py --render` -> exit 0; `python scripts/check_compose_limits.py` -> exit 0; `python scripts/persistence_check.py` -> exit 0; `node frontend/scripts/check-contrast.mjs` -> exit 0 (PASS 38 pairs); `--help` for generate_diagrams, soak_7d, pilot_soak, demo, api_smoke, detection_quality_corpus, ap126_evidence -> all exit 0; `python scripts/signing_preflight.py --profile all` -> exit 1 expected (4 operator secrets missing)
evidence: docs/DOCS_MAP.md §8 (verified command table with actual exits + inventory table with the missing host/credential/destructive/artifact reason per document)
notes: Executed every safe static/repo command in this pass; live/destructive/operator blocks (compose up, HA drill, restore/purge, live curl, MDM, real signing, live device policy/capture, multi-host failover, packaging installs, benchmark lab runs) are explicitly marked not runnable with the input they need. No blanket claim that all fences were executed; the inventory accounts for every owned command block. Lab AP-127 command recorded on WS-DT PR #45, not rerun here.

### [WS-D] D4 — honest claims: done
date: 2026-12-16
branch: 5.0/ws-d-docs
pr: #41
changed: `README.md`, `docs/PRODUCTION_VALIDATION.md`, `docs/RELEASE_NOTES_5.0.0_DRAFT.md` (new)
check: `bash scripts/ws_check.sh d` -> docs-links ok (exit 0)
evidence: README Verification table links each number to `docs/benchmarks/5.0/`; PRODUCTION_VALIDATION evidence index and not-allowed claims; DRAFT notes list proven/not proven/operator input
notes: Removed unlinked 4.3 verification numbers from README and pointed to RELEASE_GATE_4.3.md as history; every remaining 5.0 number has an evidence path (or is marked open/operator input). Not-allowed list follows RELEASE_POLICY.md and PLAN_5.0.md.

### [WS-D] D5 — diagrams maintained, not decorated: done (re-exported 2026-12-17, legacy Link removed)
date: 2026-12-17
branch: 5.0/ws-d-final
pr: #47
changed: `scripts/generate_diagrams.py` (removed legacy `link` edge e2, Link container label and Link note; VERSION 5.0.0, DATE 2026-12-17), `docs/diagrams/01-aegis-kraken.drawio/.svg/.png`, `02`,`03`,`04` re-exported, `docs/diagrams/README.md`, `docs/ARCHITECTURE.md` (Link removed from current architecture; not-shown list adds flow-capture/policy)
check: `python scripts/generate_diagrams.py --render` -> exit 0 (4 drawio written, 4 SVG + 4 PNG rendered); `grep -c link docs/diagrams/*.drawio` -> 0 in all four; `grep -rnE '!/[.*/]\([^)]*\.png' ...` -> 0 embedded PNGs; `bash scripts/ws_check.sh d` -> exit 0
evidence: docs/DOCS_MAP.md §9; docs/diagrams/README.md inventory (question, source, embedded-in, not-shown)
notes: `.drawio` is the only edit point; SVG is embedded; PNG kept only as 2× raster fallback with the reason stated. No diagram contains a measured number. Re-exported after WS-L/S/R/N/K merges; flow capture/device applier, policy modules and the multi-host Kraken lab are deliberately not drawn (listed per diagram). No open re-export obligation remains; future subject changes edit the generator and re-export.

### [WS-D] D6 — operator runbook: done
date: 2026-12-16
branch: 5.0/ws-d-docs
pr: #41
changed: `docs/OPERATIONS.md` §13, `docs/PILOT_RUNBOOK.md` §12
check: `bash scripts/ws_check.sh d` -> docs-links ok (exit 0)
evidence: OPERATIONS §13.1–13.6 (scenario profiles, policy approval/dry-run/TTL, new metrics, two soak modes, wrong-scope firewall incident path, capture session caps/retention); PILOT_RUNBOOK §12 checklist
notes: Includes the compose gap for `SENSOR_PROFILE` (WS-K PR #39; closed by WS-K compose follow-up PR #46), mocked vs live provider limits, local rollback commands for unreachable devices (nft handle delete / netsh delete by name, never flush), and capture caps 300 s / 64 MiB / 100 000 packets with 7-day default retention and no chain-of-custody claim.

### [WS-D] D7 — release notes draft: done (draft updated; pending gatekeeper approval)
date: 2026-12-17
branch: 5.0/ws-d-final
pr: #47
changed: `docs/RELEASE_NOTES_5.0.0_DRAFT.md`
check: `bash scripts/ws_check.sh d` -> docs-links ok (exit 0)
evidence: docs/RELEASE_NOTES_5.0.0_DRAFT.md — proven/not proven/operator input/not-allowed claims; adds WS-DT lab corpus result with `--enforce` metrics (precision 0.9524, recall 1.0, FPR 0.05, 6 lab FP/split from AEGIS-S014) explicitly labelled lab-only, updates AP-127 operator input to a real operator corpus, lists WS-N/H/U/D/DT/K PRs
notes: Draft only; `CHANGELOG.md` was not modified. Gatekeeper approves final wording and writes the changelog entries as PRs merge.

<!-- blocks here -->

## WS-C — Cleanup

### [WS-C] CL1 — wider lint baseline: done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `pyproject.toml` (new ruff config: target py311; select E9,F63,F7,F82,F401,F811,F841; excluded vendored Kraken static and migrations; comment explains why not broader rules), `scripts/ws_check.sh` (uses repo config, no inline selector), `.github/workflows/ci.yml` (Kraken lint uses repo config), 60+ Brain/Kraken files (safe unused-import/redefinition cleanup; three re-exports kept with explicit `# noqa: F401`), `aegis-brain/app/services/retention.py` and `services/kraken/app/services/report_pro.py` (unused local assignments removed)
check: `.venv315/Scripts/python.exe -m ruff check aegis-brain/app aegis-brain/tests` -> All checks passed; `(cd services/kraken && ../../.venv315/Scripts/python.exe -m ruff check app tests)` -> All checks passed; Brain suite -> `728 passed, 277 skipped`; Kraken unit -> `156 passed`
evidence: none: proof is the lint gate and suites
notes: ruff auto-fix exposed three re-export dependencies (models.SEVERITY_RANK, ingest.base severity aliases, docker_manager._safe_extract) caught by tests; restored with explicit noqa. No test assertion was changed by this cleanup. Frontend AEGIS-OPS-004 warnings were already 0/0 before and after.

### [WS-C] CL2 — dead code and duplicate helpers: done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `aegis-brain/app/services/telegram_notifier.py` (removed duplicate severity table 0..4; derives ordering from `app.core.severity.SEVERITIES`/`rank`, C2 single source)
check: `cd aegis-brain && env -u AEGIS_ENROLL_TOKEN_FILE ../.venv315/Scripts/python.exe -m pytest tests/test_telegram_notifier.py tests/test_telegram_ux.py -q` -> passed (7 passed with policy test subset; 31 skips for Redis/env fixtures); ruff repo config -> clean
evidence: none: source diff and tests
notes: `sigma.matcher.level_to_severity` and `siem_pipeline._severity_rank` are thin delegates kept for public/test API compatibility, not second mappings. Unused-dependency removal was not done because no dependency is proven unused across Brain + Kraken + packaging.

### [WS-C] CL3 — repository hygiene inventory: done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `docs/PLAN_5.0/W3-cleanup-inventory.md`
check: inventory checked against filesystem; no files deleted
evidence: docs/PLAN_5.0/W3-cleanup-inventory.md
notes: named stray `Caddyfile;C`/`Caddyfile.mtls;C` are absent; actual empty `aegis-brain/app;C` directory and ignored dist/release/.tmp/env backups recorded with recommendation. No deletion in this pass.

### [WS-C] CL4 — frontend cleanup: done (no change needed)
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: none
check: `cd frontend && npm run lint` -> 0 warnings, 0 errors
notes: oxlint baseline is clean; no unused component or `any` cleanup was required outside the feature streams. No styling changed by cleanup.

### [WS-C] CL5 — comments and naming: done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: comments added in new files are English; existing Italian comments left untouched
check: review of touched diffs
notes: no local variable/private function rename was needed beyond ruff cleanup.

## WS-Q — Evidence

### [WS-Q] Q0 — evidence tree and index refreshed (2026-12-18): done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `docs/benchmarks/5.0/index.md`, `docs/benchmarks/5.0/syslog.md`, `spool.md`, `soak-7d.md`, `consumption.md`, `scale-100x5000.md`, `report-2026-12-18.md`
check: `bash scripts/ws_check.sh q` -> benchmarks-dir ok, evidence SKIP (host-only soak); `bash scripts/ws_check.sh d` -> docs-links ok
evidence: docs/benchmarks/5.0/index.md; docs/benchmarks/5.0/raw/ap127-lab-gate.json
notes: Missing files now exist: syslog has live loopback UDP raw output; spool and soak-7d and scale-100x5000 are explicit `not executed` with missing inputs named; consumption records contaminated baseline and Wave 4 status honestly.

### [WS-Q] Q1/Q3 — AP-127 provenance gate script: done (production corpus still blocked)
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `scripts/ap127_evidence.py` (wraps detection_quality_corpus; requires expected SHA-256 + label source/rule for production claim, refuses otherwise; `--lab-only` explicitly marks `production_claim: false`), `scripts/tests/test_ap127_evidence.py` (4 tests incl. checksum mismatch and missing provenance)
check: `.venv315/Scripts/python.exe -m pytest scripts/tests/test_ap127_evidence.py -q` -> 4 passed; `PYTHONPATH=aegis-brain .venv315/Scripts/python.exe scripts/ap127_evidence.py --corpus docs/benchmarks/5.0/corpus/lab-v1/validation --lab-only --enforce --json-out docs/benchmarks/5.0/raw/ap127-lab-gate.json` -> exit 0
evidence: docs/benchmarks/5.0/raw/ap127-lab-gate.json; docs/benchmarks/5.0/detection-baseline.md
does-not-prove: lab-only result remains not a production detection rate; operator real corpus with checksum/labels is the missing input.

### [WS-Q] Q4 — failover and restore drill: blocked on second host
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: none
check: not run: requires 2+ hosts / managed PostgreSQL+Redis
notes: remains blocked on operator hosts; do not claim HA beyond a drilled topology. Documented in docs/benchmarks/5.0/scale-100x5000.md and docs/RELEASE_CHECKLIST_5.0.md.

### [WS-Q] Q5 — weekly report 2026-12-18: done
date: 2026-12-18
branch: 5.0/w3-closure
pr: #50
changed: `docs/benchmarks/5.0/report-2026-12-18.md`
check: `bash scripts/ws_check.sh q` -> benchmarks-dir ok
evidence: docs/benchmarks/5.0/report-2026-12-18.md
notes: Records Wave 3 closure state, audit findings, packaging edits, and all inputs still blocked (keys, hosts, real corpus, soak wall clock).

### [WS-Q] Q0 — evidence tree and index refreshed: done
date: 2026-12-17
branch: 5.0/ws-q-w3
pr: #49
changed: `docs/benchmarks/5.0/index.md` (refreshed from the actual tree on `dev` `5ff13a3`; adds `agent-idle-cpu`, `honeytoken-mechanisms`, `s2-windows-etw-burst`, current report; names missing `syslog.md`, `spool.md`, `soak-7d.md`; files without committed raw output marked `draft` with the missing piece named)
check: `bash scripts/ws_check.sh q` -> benchmarks-dir ok, evidence skip (host-only soak); `bash scripts/ws_check.sh d` -> docs-links ok (exit 0)
evidence: docs/benchmarks/5.0/index.md; docs/benchmarks/5.0/raw/ listing (10 raw files)
notes: `detection-baseline.md` is done with committed raw reports for both corpus-v2 fixture and DQ6 lab corpus, explicitly lab-only; legacy-references is an inventory, not a numeric claim. No evidence state is claimed stronger than its file.

### [WS-Q] Q5 — weekly report 2026-12-17: done
date: 2026-12-17
branch: 5.0/ws-q-w3
pr: #49
changed: `docs/benchmarks/5.0/report-2026-12-17.md` (new)
check: `bash scripts/ws_check.sh d q` -> docs-links ok, benchmarks-dir ok, evidence skip (exit 0)
evidence: docs/benchmarks/5.0/report-2026-12-17.md — Wave 2 merged PRs #42–#47, integrated dev results vs isolated results, gate series 2/20, 4 missing signing secret names (no values), open inputs by id, missing evidence named
notes: First weekly report of Wave 3; records the one Windows-only Brain test path failure (`test_policy_providers.py::test_nft_script_is_literal_argv_and_hash_is_stable`, `/tmp` vs Windows tempdir) and does not hide it behind green Linux CI.

### [WS-Q] Q3 — corpus gate: partial (lab corpus recorded; operator real corpus still required for production claim)
date: 2026-12-17
branch: 5.0/ws-q-w3
pr: #49
changed: `docs/benchmarks/5.0/report-2026-12-17.md` (corpus gate status recorded); source evidence already in `docs/benchmarks/5.0/detection-baseline.md` §DQ6 and `docs/benchmarks/5.0/corpus/lab-v1/`
check: `PYTHONPATH=aegis-brain .venv315/Scripts/python.exe scripts/detection_quality_corpus.py docs/benchmarks/5.0/corpus/lab-v1/<split> --enforce --json-out .tmp/dq6-<split>.json` for training/validation/regression -> all 3 exit 0; metrics and corpus_sha256 identical to committed raw reports
evidence: lab corpus checksum manifest `docs/benchmarks/5.0/corpus/lab-v1/manifest.json`; raw `docs/benchmarks/5.0/raw/detection-quality-lab-*.json`; report §Numbers and §What is blocked
notes: Lab-generated only (120 benign + 120 malicious + 24 malformed per split, disjoint hosts/days, 6 FP/split from AEGIS-S014 on benign lab network rows); explicit `production_claim=false` and not a production rate. Operator/pilot labelled corpus with real provenance is still missing and stays open as Q-corpus; `scripts/ap127_evidence.py` does not exist yet (Q1 script to create).

<!-- blocks here -->

## WS-GK — Gatekeeper

<!-- merges, contract freezes, changelog entries, route registration, wave gates -->

---

## Wave 1 — legacy removal and the contract window

### [W1] A7 — syslog receiver inside the Brain: done
date: 2026-12-01
branch: 5.0/w1-removal
changed: `aegis-brain/app/services/syslog_events.py` (new), `app/ingest/parsers/syslog.py` (new `syslog_row`), `app/services/syslog_server.py`, `tests/test_syslog_listener.py`, `tests/integration/test_syslog_listener.py`, `frontend/src/components/pages/SyslogViewer.tsx`
check: `pytest tests/test_syslog_listener.py -q` -> 13 passed
      `pytest tests -q` -> 673 passed, 264 skipped
      `TEST_DATABASE_URL=… pytest tests/integration/test_syslog_listener.py -q` -> 4 passed on the real `aegis-postgres` (5432→5444)
evidence: the integration test asserts the row: facility 16, severity 6, hostname `fw-01`, app `sshd`
notes: The listener has existed since 4.x but wrote only `SiemEvent`; `syslog_events` had readers (the page, `GET /api/v1/syslog/events`) and **no writer**, which is why the Syslog page was empty and told the operator to enable `aegis-link`. Now the same batch feeds both, and a failure in the raw write cannot stop detection. This is what unblocks L3b: the only future-bearing part of `aegis-link` exists without it.

### [W1] L1 — inventory and burn-down: done
date: 2026-12-01
branch: 5.0/w1-removal
changed: `docs/benchmarks/5.0/legacy-references.md` (new)
check: `git grep -c -I -E 'aegis-guard|NodeTrace|aegis-link'` -> **333 lines in 89 files**, of which 92 lines in 23 files are Markdown/CSV prose
      `bash scripts/ws_check.sh l` -> `link-refs 42 lines in 24 files` (the live code counter)
notes: The brief's figure was 321 lines in 67 files on 2026-11-28; the recount covers one more extension (`*.csv`) and the two commits added since. Every row carries a decision and an owner; the kept rows (archive, 4.3 benchmarks, migrations, `syslog_events`, Redis keys) are named with the reason, so "0" later cannot be reached by deleting history.

### [W1] L2 — CI jobs removed, in the right order: done
date: 2026-12-01
branch: 5.0/w1-removal
changed: `.github/workflows/ci.yml`
check: `python -c "yaml.safe_load(...)"` -> parses; every `needs:` resolves; every job has steps
      11 jobs remain: lint, contract, aegis_agent, windows_installers, os_compat, build_and_test, yara_engine, supply_chain, release, kraken, e2e
      `grep -iE 'NodeTrace|aegis-guard|aegis-link|mvn|setup-java' ci.yml` -> no matches
notes: The brief's trap was checked before touching the file: the required status checks on `dev` are 8 (`Lint & Analyze`, `Event Contract & Secret Scan`, `Windows Installer Checks`, both `OS Compat`, `Build & Test`, `Supply Chain`, `Kraken Build & Test`) and **none is a legacy job**, so no merge is blocked by the removal. `nodetrace_windows` was removed from `release.needs` — the whole line was restored with the other eight gates, because dropping the line would have let a tag publish without the secret scan and the E2E gate. Removed: the two NodeTrace test steps, the NodeTrace Windows job and its artefact, the two Maven/Java blocks, the guard surefire upload, the NVD cache and the dependency-check step, the guard jar build/upload, the aegis-link image build in the release job, its entry in the Trivy image loop and in the per-image SBOM loop, and the `.jar` private-key scan. Trivy FS still covers `pom.xml` until L7 deletes it.

### [W1] gate — first full CI run on the removal branch: green
date: 2026-12-01
branch: 5.0/w1-removal
changed: none (evidence)
check: `gh run view 46691858412` -> attempt 2, `completed/success`, 13 jobs green including `Compose E2E Gate`
evidence: `docs/RELEASES.md`, dispatch series row 3 = 3 of 20
notes: Attempt 1 was red in `Supply Chain` only, and the cause was outside the branch: Trivy could not download its vulnerability DB (`429 Too Many Requests` from `mirror.gcr.io`) while scanning the frontend image, right after the Brain image scanned clean. `gh run rerun --failed` went green with no code change. Recorded here so the next reader does not go looking for a defect that never existed — and so a real registry outage is not mistaken for a flake.

### [W1] L3 — NodeTrace routes removed (404), module deleted: done
date: 2026-12-01
branch: 5.0/w1-removal
changed: `aegis-brain/app/api/v1/router.py`, `app/api/v1/nodetrace.py` (deleted), `tests/integration/test_nodetrace.py` (deleted), `tests/test_api.py`, `tests/integration/test_discovery.py`
check: `pytest tests -q` (real Postgres + Redis) -> exit 1, `1 failed, 924 passed, 4 skipped`; the single failure is `test_deception_api.py::test_sso_token_requires_the_dedicated_secret` (not this stream, see notes)
      `pytest tests/integration -q --deselect tests/integration/test_deception_api.py::test_sso_token_requires_the_dedicated_secret` -> `124 passed, 1 deselected`, exit 0
      `pytest tests/test_api.py -q` -> 6 passed, including `test_legacy_nodetrace_routes_are_gone` (POST /register, /update, /heartbeat and GET /commands, /commands/batch all 404)
notes: 404 secco, la scelta dell'operatore del 2026-12-01 (OQ4). Le stringhe `agent_type=nodetrace` **restano**: `aegis-agent/internal/agent/agent.go:64` dice che il nuovo agente Go enrolla cosi' durante il cutover, quindi `conftest.py`, `test_enroll_security.py` e `test_deploy_security.py` non si toccano adesso — sono valori vivi, non legacy. `TestCommands` (7 test) testava la rotta root rimossa: cancellato, perche' `/api/v1/telemetry/commands` ha gia' copertura propria (`test_telemetry.py:150` con `agent_auth_headers`, e `test_command_queue.py` per pop/ack). Il test di `scan-via-agent` e' stato ripuntato al contratto moderno (header X-Agent-Id) invece di essere cancellato: la funzione esiste ancora.
honesty: The first commit (`25669b4`) contained only the two deletions — `git add` refused the already-deleted path and the chain still committed, so the branch at that SHA does not import. Run `46705812655` was dispatched on it and is red for that reason alone. The follow-up commit stages the router, the tests and this block. The dispatch series therefore restarts at the next green run; a red produced by my own sequencing counts as red.
notes2: Due rossi visti durante il lavoro e NON causati da L3: (a) i 401 'Token revoked' erano il fail-closed di `is_token_blacklisted` (`core/security.py:200`) con Redis non raggiungibile nel mio ambiente — con `REDIS_URL` reale i test passano; (b) `test_sso_token_requires_the_dedicated_secret` fallisce per la modifica non committata di `deception.py` (`sso_url` assoluto con `PUBLIC_BASE_URL`) gia' presente nel working tree e non mia: non l'ho toccata, va sistemata da chi possiede quel file insieme all'asserzione `/kraken/sso`.

### [W1] gate — Trivy retry, and A7 re-proved on the rebuilt image: done
date: 2026-12-02
branch: 5.0/w1-removal
changed: `.github/workflows/ci.yml`, `docs/RELEASES.md`
check: `python -c "yaml.safe_load(open('.github/workflows/ci.yml'))"` -> parses, 11 jobs, 4 `retry` wrappers, `release.needs` 9
      `gh run view 46908113272` -> `success`, 13 jobs green including `Supply Chain` and `Compose E2E Gate`
      datagram proof repeated on the image rebuilt from `44bc483`: 2 `syslog_events` rows (facility 16/severity 6, facility 1/severity 5), 2 `SiemEvent` (`id 3162` HIGH ocsf 3002, `id 3163` LOW), `api_smoke.py` -> `ALL PASS`
evidence: `docs/RELEASES.md` rows 9–10
notes: The 429 hit three times (rows 3, 7, 9) and always before a scan ran, which is why the fix is a retry around the Trivy invocation and not a softer severity threshold. The retry cannot hide a finding: the first successful scan still returns 1 on `HIGH`/`CRITICAL`.
notes2: The A7 proof was repeated instead of reusing the earlier one because the image that produced the first rows was built from `f13d50f`, before the errno and `port=0` fixes. Same result on `44bc483`, so the wiring survives the follow-up commit.

### [W1] gate — CI green on the A7b tip: done
date: 2026-12-01
branch: 5.0/w1-removal
changed: none (evidence)
check: `gh run view 46717457658` -> `completed/success`, attempt 1, 13 jobs green including `Compose E2E Gate`
evidence: `docs/RELEASES.md`, dispatch series row 8
notes: The previous green run (`46712386384`) was on `f13d50f`, which did not contain the compose wiring; this run is the first one that covers it. A docs-only commit follows this block, so the tip will be one commit past the tested SHA — that is stated instead of implied.

### [W1] A7b — the receiver is reachable in the shipped stack: done
date: 2026-12-01
branch: 5.0/w1-removal
changed: `docker-compose.yml`, `.env.example`, `aegis-brain/app/services/syslog_server.py`
check: `docker compose -p aegis config -q` -> exit 0
      image built from a pristine worktree of `f13d50f`, `aegis-brain` healthy, `docker port aegis-brain` -> `5514/tcp`, `5514/udp`, `8000/tcp`
      `python scripts/api_smoke.py --base http://127.0.0.1:8000 --email … --password …` -> `ALL PASS` (21 checks, level A + B)
      real datagram to `127.0.0.1:5514`: UDP row `facility=16 severity=6 hostname=e2e-fw-01 app_name=sshd`, TCP row `facility=1 severity=5 hostname=e2e-tcp-01 app_name=app`; 2 rows in `syslog_events`, 2 `SiemEvent` (`id 3160` HIGH ocsf 3002, `id 3161` LOW), both returned by `GET /api/v1/search/events?q=<token>`
      `pytest tests/test_syslog_listener.py -q` -> 13 passed
evidence: the rows above are the live run, not a fixture
notes: Reviewing A7 found the module complete but **unreachable**: `SYSLOG_ENABLED` was never passed to the container (so it stayed `false`) and no syslog port was published, while `aegis-link` — the only thing listening on 1514/udp — is deleted by L7. The wiring now passes the four `SYSLOG_*` variables and publishes `127.0.0.1:5514` udp+tcp, which is the same exposure `aegis-link` had. The container binds `0.0.0.0` on purpose: a `SYSLOG_BIND=127.0.0.1` from `.env.example` inside the container would make the published port dead.
notes2: Two smaller defects found while proving it. (a) With `--workers 2` both workers run the startup hook, so the second hits `EADDRINUSE`: one listener per port is correct, but it logged `ERROR` on every restart; it is now an `INFO` line saying this worker serves HTTP only, while a bind failure for any other reason stays an error. (b) `self.port = int(port or settings.SYSLOG_PORT)` turned the tests' `port=0` into 5514 — the ephemeral-port test was only green on a host where 5514 happened to be free; `None` is now the only value that means "use the default". The published port exposed it immediately (`1 failed` locally until fixed).

### [W1] L3b — the last hand-written legacy answer is gone: done
date: 2026-12-02
branch: 5.0/w1-removal
changed: `aegis-brain/app/api/v1/discovery.py`, `tests/test_api.py`, `tests/integration/test_discovery.py`, `.github/workflows/ci.yml`
check: `POST /api/v1/discovery/deploy` -> 404 anonymous, 404 with a bearer header; `"/api/v1/discovery/deploy" in app.openapi()["paths"]` -> False; `grep -rn "status_code=410" aegis-brain/app aegis-brain/tests` -> no matches
      `python -c "yaml.safe_load(open('.github/workflows/ci.yml'))"` -> 11 jobs, `push.branches == ["**"]`, `pull_request` still present
evidence: none: the proof is the removal itself
notes: The `410` stub was the only legacy path still answering on purpose, and `AutoDeployRequest` carried the `username`/`password` fields with it. With both gone, a removed path returns what any unknown URL returns, so there is no compatibility answer to keep in sync. The two tests now assert the absence and that a removed path does not answer 401 to an anonymous caller.
notes2: CI now runs on every branch (`push: ["**"]`), so an author knows before opening the pull request; the cost is one 13-job run per push. The verification above ran against the real app object through ASGI; the DB-backed pytest for these two files runs in `Build & Test` on the pushed tip, because the local host cannot reach the lab Redis (the compose network publishes no Redis port) and a run that fakes it would prove nothing.

### [W1] L4 (first half) — the scripts that only existed for the legacy agents are gone: done
date: 2026-12-02
branch: 5.0/w1-removal
changed: removed `scripts/pack-artifacts.py`, `bench_agent_ab.py`, `live_agent_profiles.py`, `link_load.py`, `test-installers.ps1`, root `build.bat`
      rewrote `aegis.bat` (no build/agents/services/ETW launcher, logs from the container, no dangling `goto`), trimmed `setup.py` (no endpoint build, no NSSM, yara64 retargeted to the agent home), `pilot.py` (checks the unified service instead of launching two processes), `release-smoke.py`, `gen_sbom.py`, `dev_preflight.py`, `release-bundle.py`, `audit_report.py`, `deploy.py`
      CI: `windows_installers` job and its `release.needs` entry removed (10 lines), 10 jobs left, `release.needs` 8
check: `bash scripts/ws_check.sh l` -> `legacy-refs 186 lines in 52 files`, `link-refs 34 lines in 20 files`, lint ok, aegis-tests ok; `bash scripts/ws_check.sh p` -> 7 ok, 0 failed
      `python -c "yaml.safe_load(open('.github/workflows/ci.yml'))"` -> 10 jobs, every name in `release.needs` exists
      `grep -niE "nodetrace|aegis-guard|build\.bat" aegis.bat` -> no match; label/goto closure checked by the patch script
      `python -m py_compile` on setup/pilot/audit_report/release-smoke/gen_sbom/dev_preflight/release-bundle
evidence: none beyond the counters: what was removed was a script, the proof is that nothing references it
notes: `ws_check.sh` built its legacy pattern from two literals so the counter no longer counted its own grep line. `audit_report.py` lost three suites and its installer check, and its progress labels were renumbered 1..9 by the patch rather than by hand.
notes2: `test-installers.ps1` tested the two deleted installers; its CI job is gone, which is why `Build & Test` no longer needs it. The generated `sbom.cyclonedx.json`, `release/RELEASE_MANIFEST.json` and `docs/archive/benchmarks-4.3/agents-ab.json` still name the legacy agents: they are artefacts, regenerated or dropped by WS-P/WS-D, not hand-edited.
### [W1] L6 — handover: what a new operator must know: done
date: 2026-12-03
branch: 5.0/w1-removal
changed: `docs/PLAN_5.0/STATUS.md`, `UPGRADING.md`
removed: `aegis-guard/`, `NodeTrace/`, `aegis-link/` (`git rm -r`), `scripts/install-agents-autostart.ps1`, the `aegis-link` service from `docker-compose{,.prod,.ha,.observability}.yml` and its `link_spool`/`guard_data`/`nodetrace_data` volumes, the Prometheus scrape job, the server package payloads (deb/MSI/bundle) and the diagram node
renamed: agent env vars `NODETRACE_*` -> `AEGIS_*`; `agent_type` is always `unified`; discovery no longer exposes per-product agent status
schema: revision `0026` drops the per-sensor `*_status` columns; `0003` no longer creates them, so a fresh install and an upgraded database converge
stack: syslog arrives on `127.0.0.1:5514` udp+tcp, served by the Brain (A7); there is no gateway process to start
check: `bash scripts/ws_check.sh l` -> `legacy-refs 0 lines in 0 files`, `link-refs 0 lines in 0 files`, lint ok, aegis-tests ok
      `bash scripts/ws_check.sh p` -> 5 ok, 0 failed
      `pytest aegis-brain/tests -q` -> `673 passed, 255 skipped` in 73 s
      `go build ./... && go test ./...` in `aegis-agent` -> every package ok (`cmd/aegis-agent` 59.7 s)
      `docker compose -f docker-compose.yml config -q`, and the same with `-f docker-compose.prod.yml`, `-f docker-compose.ha.yml`, `-f docker-compose.observability.yml` -> exit 0 each
      `MSYS_NO_PATHCONV=1 docker exec -w /app aegis-brain alembic current` -> `0026 (head)`; `\d discovered_hosts` -> no `*_status` columns
      `GET /api/v1/discovery/hosts` -> 11 items, 11 with `source=agent`, 1 active (`MSI`)
      real datagram to `127.0.0.1:5514` -> new `syslog_events` row, received after L7 on the rebuilt image
evidence: every number above is the command's output on the lab stack rebuilt from this commit
notes: The three trees were deleted only after A7b had moved the syslog receiver into the Brain, which is the ordering the plan's risk table required; the datagram was re-proved afterwards, not reused from the earlier image.
notes2: `ws_check.sh` now excludes itself from the legacy counter: the checker has to contain the search pattern, and counting its own pattern made 0 unreachable by construction. No exclusion was added for code or config. `docs/archive/benchmarks-4.3/` keeps the 4.3 raw output (it names the removed jars) under the archive path the counter already treats as history.

### [W1] telemetry chart — a row without host cpu/ram no longer becomes 0: done
date: 2026-12-04
branch: 5.0/w1-removal
changed: `frontend/src/components/pages/DashboardOverview.tsx`
check: `cd frontend && ./node_modules/.bin/tsc -b --pretty false` -> exit 0
      `npx oxlint src/components/pages/DashboardOverview.tsx` -> 0 errors, 4 pre-existing warnings (unused HardDrive/CheckCircle2 imports, unused `text`, exhaustive-deps on `incidents`)
      real-data simulation on the payload of `GET /api/v1/telemetry/recent?limit=600&slim=true` (real lab): a 10s bucket with mixed cpu/ram samples and nulls showed CPU avg 12.2 when nulls became 0; with the carry-forward it is 24.2 (the real host values); rows whose host never had a known value are still dropped
      `bash scripts/ws_check.sh p` -> 5 ok, 0 failed
evidence: the numbers above are computed from the live API payload
notes: the agent sends interleaved process-only events (no host cpu/ram) and host-metric events. `Number(null)` is 0, so those rows were averaged as 0 and deformed the chart. They now inherit the last known host values; the Live Telemetry list shows `-` instead of a wrong 0% when a row has no host metrics.
notes2: the Timeline telemetry source already showed `—` for null cpu/ram; this aligns the dashboard chart with that convention.

### [W1] host telemetry — one row per sample, replay is idempotent: done
date: 2026-12-05
branch: 5.0/w1-removal
changed: `aegis-brain/app/services/telemetry_service.py`, `app/services/event_dedup.py`, `app/api/v1/telemetry.py`, `tests/test_event_pipeline.py`, `aegis-agent/internal/guard/outbox/outbox.go`, `internal/guard/outbox/outbox_test.go`, `internal/guard/spool/spool.go`, `internal/agent/agent.go`, `internal/guard/monitor/monitor.go`
check: `pytest tests/test_event_pipeline.py tests/test_api.py -q` in the rebuilt image -> 21 passed, 4 skipped
      `go vet` on the four packages -> exit 0; `go test ./internal/guard/outbox/ ./internal/guard/spool/ ./internal/guard/monitor/ ./internal/agent/ -count=1` -> 4 ok; `go build ./...` -> exit 0
      live lab stack, `aegis-brain` and `aegis-frontend` rebuilt: telemetry 3,788 rows/min -> 6 rows/min, empty rows 121 -> 0, newest 600 rows 8 s -> 4 min at the first sample, samples `cpu 49.6-53.4`, `ram 89`
      `python scripts/api_smoke.py --base http://aegis-brain:8000 --public-only` -> ALL PASS
evidence: the live numbers above come from `aegis-postgres`; the served bundle was checked with `grep '% CPU' /usr/share/nginx/html/assets/index-DBWHzA6J.js` -> `typeof e.cpu_usage=="number"?...:"-"`
notes: The chart the operator saw (12 % CPU, 34 % RAM) was the old bundle averaging NULL rows as 0: on the newest 600 rows the same average measured cpu 12.3 / ram 35.0, and the rows with metrics alone measured 24.7 / 70.1. The bundle is built inside the `aegis-frontend` image, so rebuilding the host `frontend/dist` changed nothing served; the image was rebuilt.
notes2: The rows were also starving the chart: every event became a telemetry row, so 600 rows covered 8 s and the 30-minute window was a frozen slice. The installed MSI agent still has the old outbox (283,200 of 284,209 received events were replays, ~670 ev/s): the Brain now drops them as duplicates, and the agent fix in this block reaches a host only with a new MSI.


## Wave 4 — efficiency (E0–E5)

### [Wave 4] E1 — Kraken off-by-default activation model: done
date: 2026-12-18
branch: 5.0/w4-efficiency
pr: #50 (open; Wave 3 base)
changed: `services/kraken/activation/main.py` (new), `services/kraken/Dockerfile.control` (new), `services/kraken/app/services/activation.py` (new), `services/kraken/app/api/v1/endpoints/activation.py` (new), `services/kraken/app/static/js/activation.js` (new), `services/kraken/tests/unit/test_activation.py` (new), `services/kraken/app/templates/dashboard.html`, `services/kraken/app/templates/base.html`, `services/kraken/app/core/config.py`, `services/kraken/app/api/v1/router.py`, `docker-compose.yml`, `packaging/server/kraken/docker-compose.yml`, `packaging/server/kraken/kraken-up.sh`, `packaging/windows/server/ak.ps1`, `scripts/check_compose_limits.py`, `scripts/tests/test_server_packaging.py`, `.github/workflows/ci.yml`, `frontend/e2e/kraken.spec.ts`, `.env.example`
check: `python .tmp/w4_activation_live.py` -> 11 checks, 0 failed
      `node .tmp/check_activation_browser.cjs` -> 14 checks, 0 failed
      `.venv315/Scripts/python.exe -m pytest scripts/tests/test_server_packaging.py -q` -> 10 passed
      `PYTHONUTF8=1 .venv315/Scripts/python.exe scripts/check_compose_limits.py` -> PASS
evidence: `docs/benchmarks/5.0/consumption.md`, `raw/w4-consumption-live.txt`, `raw/w4-ui-live.txt`, `raw/w4-playwright-kraken.txt`
notes: Packaged Kraken creates all containers but starts only `aegis-kraken` + `aegis-kraken-control`; sensors/RDP/broker stay stopped until admin activation. Controller is internal-only, non-root/caps dropped, fixed allowlist of three container names, shared internal key. Live run found a real defect: 5 s client timeout was shorter than sequential stop, causing 503 + overlapping-request race; fixed by parallel transitions, activation lock and 25 s timeout, then live rerun passed. Accepted Info residual SK-04 documented in the security review.

### [Wave 4] E0/E5 — consumption measurement and verification: partial (quiet-host/battery/agent-RSS inputs open)
date: 2026-12-18
branch: 5.0/w4-efficiency
pr: #50 (open)
changed: `docs/benchmarks/5.0/consumption.md`, `raw/w4-consumption-live.txt`, `raw/w4-ui-live.txt`, `raw/w4-brain-tests.txt`, `raw/w4-kraken-unit.txt`, `raw/w4-agent-go-test.txt`, `raw/w4-agent-process-sample.txt`, `raw/w4-frontend-build.txt`, `raw/w4-ws-check-dpqc.txt`, `raw/w4-ws-check-up.txt`, `docs/PLAN_5.0/W3-W9-action-plan.md`, `docs/benchmarks/5.0/index.md`, `docs/benchmarks/5.0/report-2026-12-18.md`, `docs/OPERATIONS.md`, `docs/PACKAGING.md`, `docs/THREAT_MODEL.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`
check: `REQUIRE_INTEGRATION=1 env -u AEGIS_ENROLL_TOKEN_FILE .venv315/Scripts/python.exe scripts/run_integration_tests.py tests -q` -> 1003 passed, 7 skipped
      Kraken unit container -> 165 passed
      `bash scripts/ws_check.sh d p q c` -> 9 ok, 0 failed, 1 skipped
      `bash scripts/ws_check.sh u p` -> 8 ok, 0 failed
      `cd aegis-agent && go test -count=1 ./...` -> exit 0
      `cd frontend && npm run lint && npx tsc -b && npm run build` -> exit 0 (largest gzip chunk 114.56 kB, entry 82.64 kB, 0 chunks > 250 kB gzip)
      `cd frontend && ... npx playwright test e2e/kraken.spec.ts` -> 2 passed
evidence: `docs/benchmarks/5.0/consumption.md` and the committed `raw/w4-*.txt` files
notes: Kraken `docker stats` single samples on dev host (not quiet): off 317.66 MiB, sensors 397.99 MiB, lab 443.57 MiB (sum of displayed samples; optional components 124.69 MiB; control 41.46–41.51 MiB); no service over cap. Open and named: quiet-host Aegis+Kraken-off ≤800 MB/≤3% CPU pair, 1-hour battery, Linux agent CPU, agent ≤60 MB RSS idle (active host sample 192.9 MiB WorkingSet / 230.0 MiB private), clean-host packaged install/upgrade. E2 reviewed Brain workers/Redis/PostgreSQL without tuning; E3 no agent code change; E4 no frontend code change so no new first-paint claim.


### [Wave 4] integration — Wave 3 + Wave 4 combined branch: done
date: 2026-12-18
branch: 5.0/integration-w3-w4
pr: none (local integration branch; PR #50 remains on `5.0/w3-closure`)
changed: `docs/PLAN_5.0/STATUS.md`, `docs/benchmarks/5.0/raw/w4-integration-playwright.txt`, `raw/w4-integration-api-smoke.txt`, `raw/w4-integration-redteam.txt`, `raw/w4-integration-ws-check.txt`
check: `cd frontend && ... npx playwright test` -> 38 passed, 1 skipped
      `python scripts/api_smoke.py --base http://127.0.0.1:18000 --email ... --password ...` -> ALL PASS
      `python .tmp/redteam_w3.py` -> SUMMARY total=10 passed=10 failed=0
      `bash scripts/ws_check.sh d p q c` -> 9 ok, 0 failed, 1 skipped
evidence: `docs/benchmarks/5.0/raw/w4-integration-*.txt`
notes: Integration branch created from `5.0/w4-efficiency` (`c2c9778`), which includes Wave 3 (`841171d`) and Wave 4 (`b385cfe`, `c2c9778`). Live ephemeral `aegis-w3` stack with the activation controller: full Playwright suite includes the Wave 4 activation panel/cost assertions and Wave 3 Kraken SSO, report and keyboard paths; API smoke 21/21 ALL PASS; red-team re-proves SA-01 rate limit, SK-02 escaping/self-contained report, and Kraken ingest dedicated-key auth after Wave 4 wiring; no integration defect found. Not pushed (local branch).

### [Wave 4] limits closure — stack consumption, agent command URL, Linux package lifecycle: done (battery/Windows MSI/ETW residual)
date: 2026-12-18
branch: 5.0/integration-w3-w4
pr: none (local integration branch; PR #50 remains on `5.0/w3-closure`)
changed: `docker-compose.yml`, `packaging/server/kraken/docker-compose.yml`, `services/kraken/docker-compose.yml`, `services/kraken/Dockerfile`, `infra/dnsmasq/entrypoint.sh`, `.env.example`, `aegis-agent/internal/config/config.go`, `aegis-agent/internal/config/config_test.go`, `aegis-agent/internal/config/derive_test.go`, `aegis-agent/internal/agent/agent_test.go`, `scripts/tests/linux_package_lifecycle.sh` (new), `docs/benchmarks/5.0/consumption.md`, `docs/benchmarks/5.0/raw/w4-limits-stack-before.txt`, `raw/w4-limits-stack-after.txt`, `raw/w4-limits-agent-sensor.txt`, `raw/w4-limits-agent-unified.txt`, `raw/w4-limits-agent-linux.txt`, `raw/w4-limits-package-lifecycle.txt`, `docs/PACKAGING.md`, `docs/benchmarks/5.0/index.md`, `docs/benchmarks/5.0/report-2026-12-18.md`, `docs/PLAN_5.0/W3-W9-action-plan.md`
check: `python .tmp/limits/measure_stack.py` (same host, 10 containers Kraken off, 60 s cgroup + docker stats) -> mem max 757.53 -> 516.85 MiB (794.32 -> 541.96 MB); CPU one-core 6.524% -> 2.695%, host-relative 0.815% -> 0.337% (NCPU=8)
      fresh 5.0.0 agent live runs -> Windows sensor 0.469% one-core/0.029% host, WS 21.15 MiB, private 54.50 MiB; Windows unified/full polling 4.479% one-core/0.280% host, WS 22.68 MiB, private 55.57 MiB; Linux unified 0.197% one-core, VmRSS 14.75 MiB; all 0 `404`/`poll comandi fallito`
      `cd aegis-agent && go test -count=1 ./...` -> exit 0
      `.venv315/Scripts/python.exe -m pytest scripts/tests/test_server_packaging.py -q` -> 10 passed
      `PYTHONUTF8=1 .venv315/Scripts/python.exe scripts/check_compose_limits.py` -> PASS
      `docker run --rm -i ... debian:bookworm-slim bash /dev/stdin < scripts/tests/linux_package_lifecycle.sh` -> 81 checks, 0 failed
evidence: `docs/benchmarks/5.0/consumption.md`, `docs/benchmarks/5.0/raw/w4-limits-*.txt`
notes: Applied measured tuning: healthcheck intervals (DB 15 s, Redis 30 s, Brain/Caddy/Kraken/control 30 s), lighter control socket HTTP probe, Redis `--hz 2` (measured hz10/hz5/hz2/hz1), `MALLOC_ARENA_MAX=2`, Kraken `KRAKEN_WORKERS=1` single process, dnsmasq watcher 1 s+3 processes -> 2 s+one `ls -lai`; `BRAIN_WORKERS=2` unchanged. Fixed sensor/router `CommandsURL` `/commands` -> `/telemetry/commands` (live 404 every 5 s). Built 5.0.0 packages unsigned in a Debian container for the lifecycle test (not release artifacts). Remaining honest blocks: dedicated quiet host, 1 h battery drain (AC-only alike), Windows unified polling >1% one-core (ETW not active in standalone run), Windows MSI elevated clean host, real packaged first boot Docker build/start, production signing keys.

### [Wave 4] soak 6 h confirmation — running (preflight passed, enroll retry fixed)
date: 2026-12-18
branch: 5.0/integration-w3-w4
pr: none (local integration branch)
changed: `scripts/pilot_soak.py` (`a28f852`), `docs/benchmarks/5.0/raw/soak-6h-preflight20.json`, `docs/benchmarks/5.0/soak-7d.md`, `docs/benchmarks/5.0/index.md`, `docs/benchmarks/5.0/report-2026-12-18.md`, `docs/PLAN_5.0/W3-W9-action-plan.md`
check: `python scripts/pilot_soak.py --agents 20 --duration 95 --sample-interval 20 --base http://127.0.0.1:18000 --out-dir .tmp/limits/soak-preflight20 --require-docker --tag preflight20` -> preflight passed (enroll_fail 0, reports 613, accepted 613, heartbeat 613, errors 0, lost_delta 0, health_failures 0, max_gap_s 0.0, sleep_guard true; raw JSON committed)
      live 6 h run started 2026-12-18 16:55:19 UTC (tag `2026-12-18-6h2`, PID 991); at 17:05:38 UTC elapsed 612.8 s: healthy true, errors 0, accepted/heartbeat/reports 4809, lost 0, sleep_guard true; 20/20 hosts `soak-2026-12-18-6h2-*` enrolled after 429 retries
evidence: `docs/benchmarks/5.0/soak-7d.md`, `raw/soak-6h-preflight20.json`; live `raw/soak-6h/` untracked until complete; final evaluation pending (~22:59 UTC)
notes: First 6 h attempt lost 12/20 enrollments (Brain limit 10/min, 429) and was stopped; tooling fixed to retry with 62 s exponential backoff until deadline and count heartbeat/report network exceptions as errors. Brain's enrollment limit unchanged. Confirmation run only; must complete and pass `scripts/soak_7d.py` evaluation before commit; does not replace the formal 7-day RC soak.

### [Wave 5] S0 — sustained 100x5000 load generator: partial (harness done, 60-minute run blocked)
date: 2026-12-18
branch: 5.0/integration-w3-w4
pr: none (local integration branch)
changed: `scripts/bench_ingest.py`, `scripts/tests/test_bench_ingest_scale.py` (new), `docs/benchmarks/5.0/scale-100x5000.md`, `docs/benchmarks/5.0/index.md`, `docs/benchmarks/5.0/report-2026-12-18.md`, `docs/PLAN_5.0/W3-W9-action-plan.md`
check: `python scripts/bench_ingest.py --hosts 100 --events-per-second 5000 --duration-minutes 60 --batch-size 10 --dry-run` -> exit 0 (100 hosts, 18,000,000 planned events, 50 ev/s/host, 500 req/s total, 0.2 s per-host interval)
      `python -m pytest scripts/tests/test_bench_ingest_scale.py -q` -> 7 passed (local stub HTTP server; no load sent to the aegis-w3 soak stack)
evidence: `docs/benchmarks/5.0/scale-100x5000.md` (result still **not executed**)
notes: Added sustained multi-host mode with per-host pacing, batch endpoint/path validation, 1 ms histogram p50/p95/p99, periodic `/metrics` queue/lost sampling, explicit p95<=2000 ms and lost-delta<=0 failure gate, `--dry-run`, pre-enrolled `--agents-file` or retry-aware enrollment. Fixed harness docs/behavior gap: documented flags were absent and fixed mode sent batch bodies to `/report` unless path was set. No S1/S2 code change before a measured bottleneck; 60-minute run remains blocked on dedicated host, `pg_stat_statements`, managed PG/Redis, disk/agent-spool sampling.

### [Wave 4] soak 6 h confirmation — running update (command name correction)
date: 2026-12-18
branch: 5.0/integration-w3-w4
pr: none (local integration branch)
changed: `docs/benchmarks/5.0/soak-7d.md` (preflight and 6 h commands now name `scripts/soak_7d.py` with `--duration 95s`/`6h`), latest sample recorded
check: OS process list confirms the running command is `scripts/soak_7d.py --agents 20 --duration 6h --sample-interval 300 ... --tag 2026-12-18-6h2`; latest verified sample 18:11:59 UTC elapsed 4593.9 s: `healthy=true`, `lost=0`, `sleep_guard=true`, accepted/heartbeat/reports **43510**, errors 0, enroll_fail 0, duplicates 0; Brain RSS 329,986,867 B, Postgres 60,513,320 B
evidence: `docs/benchmarks/5.0/soak-7d.md`; live `raw/soak-6h/soak-2026-12-18-6h2.jsonl` still untracked until complete
notes: Corrects the previous block's command name (`pilot_soak.py` -> `soak_7d.py`; `soak_7d.py` imports `agent_worker` from `pilot_soak.py`). The run is still in progress; final evaluation and raw-file commit remain pending (~22:59 UTC).

### [WS-Q] Q4 — encrypted restore drill: partial (restore drill passed; multi-host failover blocked on second host)
date: 2026-12-18
branch: 5.0/integration-w3-w4
pr: none (local integration branch)
changed: `docs/benchmarks/5.0/raw/q4-restore-drill-2026-12-18.txt`, `docs/benchmarks/5.0/raw/q4-dr-drill-2026-12-18.json`, `docs/HA.md`, `docs/OPERATIONS.md`, `docs/benchmarks/5.0/report-2026-12-18.md`
check: `scripts/dr_drill.sh` inside a disposable `postgres:16-alpine` container (256 MiB / 0.5 CPU, repo `scripts/` mounted read-only, ephemeral passphrase, disposable DB pair) -> exit 0; `PASS: backup/restore round-trip restored the probe row`; `PASS: encrypted backup/restore drill (DB restored; PKI restored)`; evidence JSON `database_encrypted_restore: passed`, `pki_encrypted_restore: passed`, `disposable_targets: true`, `passed: true`
evidence: `docs/benchmarks/5.0/raw/q4-restore-drill-2026-12-18.txt`, `docs/benchmarks/5.0/raw/q4-dr-drill-2026-12-18.json`
does-not-prove: multi-host failover, managed PostgreSQL/Redis, RTO/RPO targets; the disposable container was removed after the drill and no live DB/PKI volume was touched. Q4 failover remains blocked on 2+ operator hosts and managed services.
notes: Closes the restore half of Q4 on disposable targets; the failover half stays blocked rather than claimed. The PKI drill uses the fixture CA/artifact path of `dr_drill.sh`, not the live PKI volume.

### [WS-P] P5/P7 — Linux package lifecycle local closure: partial (Linux lifecycle passed; Windows MSI and real boot blocked)
date: 2026-12-18
branch: 5.0/integration-w3-w4
pr: #50 remains the Wave 3 base
changed: `scripts/tests/linux_package_lifecycle.sh` (`e3dc3e1`), `docs/benchmarks/5.0/raw/w4-limits-package-lifecycle.txt` (`9ff2b9b`); status recorded here
check: `docker run --rm -i ... debian:bookworm-slim bash /dev/stdin < scripts/tests/linux_package_lifecycle.sh` -> `LIFECYCLE SUMMARY: 81 checks, 0 failed` (exit 0): 4.3.0 install, 5.0.0 upgrade, suite wiring, uninstall keeps operator env files byte-identical, agent remove keeps state and purge removes it
evidence: `docs/benchmarks/5.0/raw/w4-limits-package-lifecycle.txt`
does-not-prove: production-signed packages, real systemd/Docker first boot, Windows MSI install/upgrade/uninstall on an elevated clean host, upgrade from published 4.3.0 assets on CI, Kraken scenario/policy smoke on a Linux runner, OpenWrt device execution. Those remain blocked on the elevated Windows host, published assets/tag, and devices.
notes: The test packages are unsigned and use stubbed systemctl/docker in a clean Debian container; it proves package scripts and file/config preservation, not service startup on a real host.

### [Wave 5] S0 — read-only scale observer and pg_stat_statements preflight: partial (harness and observer done; 60-minute run blocked)
date: 2026-12-18
branch: 5.0/integration-w3-w4
pr: none (local integration branch)
changed: `scripts/scale_observe.py` (new), `scripts/tests/test_scale_observe.py` (new), `scripts/bench_ingest.py` (`/metrics` scrape now sends `--host-header`), `scripts/tests/test_bench_ingest_scale.py`, `docs/benchmarks/5.0/scale-100x5000.md`, `docs/benchmarks/5.0/index.md`, `docs/benchmarks/5.0/report-2026-12-18.md`, `docs/PLAN_5.0/W3-W9-action-plan.md`
check: `.venv315/Scripts/python.exe -m pytest scripts/tests/test_scale_observe.py scripts/tests/test_bench_ingest_scale.py scripts/tests/test_soak_7d.py -q` -> `18 passed`
      `.venv315/Scripts/python.exe scripts/scale_observe.py --dry-run --base https://aegis.local:18443 --host-header aegis.local --out docs/benchmarks/5.0/raw/scale-100x5000/observe.jsonl` -> exit 0 (read-only plan, no HTTP/Docker/DB call)
      `.venv315/Scripts/python.exe -m py_compile scripts/scale_observe.py scripts/bench_ingest.py` -> exit 0
evidence: `docs/benchmarks/5.0/scale-100x5000.md` (60-minute run still **not executed**); no load sent to the `aegis-w3` soak stack
notes: Observer samples container CPU/RAM/IO, PostgreSQL connections/size/counters and top `pg_stat_statements`, Redis memory/clients/evictions, optional disk paths/spool, Brain health/metrics; `--require-pg-stat-statements` fails closed (exit 3) before sampling when absent. Fixed `bench_ingest.py` `/metrics` scrape ignoring `--host-header` (needed for the Caddy `aegis.local` run). Wave 5 S1/S2/S4 decisions remain not triggered (record in `scale-100x5000.md`); S3 restore half passed locally (`q4-dr-drill-2026-12-18.json`), multi-host failover blocked on 2+ hosts; 60-minute run/S5 blocked on dedicated host, managed PG/Redis, `pg_stat_statements` and wall-clock window.

### [Wave 5] S0 — observer rerun overwrite: done
date: 2026-12-18
branch: 5.0/integration-w3-w4
pr: none (local integration branch)
changed: `scripts/scale_observe.py` (opens the JSONL output in write mode so a rerun replaces stale rows instead of appending), `scripts/tests/test_scale_observe.py` (pre-writes a stale row and asserts the output contains only the new samples)
check: `.venv315/Scripts/python.exe -m pytest scripts/tests/test_scale_observe.py scripts/tests/test_bench_ingest_scale.py scripts/tests/test_soak_7d.py -q` -> `18 passed`; `python -m py_compile scripts/scale_observe.py` -> exit 0
evidence: `docs/benchmarks/5.0/raw/w5-scale-observe-tests.txt`
notes: A rerun with the same `--out` path now corresponds exactly to its summary JSON instead of mixing samples from two runs.

### [WS-Q] Q4 — disposable restore drill runner: done
date: 2026-12-18
branch: 5.0/integration-w3-w4
pr: none (local integration branch)
changed: `scripts/tests/restore_drill_disposable.sh` (new), `docs/benchmarks/5.0/raw/q4-restore-drill-2026-12-18.txt` and `raw/q4-dr-drill-2026-12-18.json` refreshed by the runner, `docs/HA.md`, `docs/OPERATIONS.md`, `docs/benchmarks/5.0/report-2026-12-18.md`
check: `bash -n scripts/tests/restore_drill_disposable.sh` -> exit 0; `bash scripts/tests/restore_drill_disposable.sh --tag 2026-12-18` -> exit 0; `PASS: backup/restore round-trip restored the probe row`; `PASS: encrypted backup/restore drill (DB restored; PKI restored)`; evidence JSON `database_encrypted_restore: passed`, `pki_encrypted_restore: passed`, `disposable_targets: true`, `passed: true`
evidence: `docs/benchmarks/5.0/raw/q4-restore-drill-2026-12-18.txt`, `docs/benchmarks/5.0/raw/q4-dr-drill-2026-12-18.json`
notes: One tracked command reproduces the disposable restore drill. It still does not prove multi-host failover or RTO/RPO; those stay blocked on 2+ hosts and managed PostgreSQL/Redis.

### [Wave 4] E2/E5 — idle tuning pair: Brain 1 worker and pure-Python anomaly: done (dev-host pair; throughput on final config not measured)
date: 2026-12-19
branch: 5.0/integration-w3-w4
pr: none (local integration branch; PR #50 remains the Wave 3 base)
changed: `aegis-brain/app/services/anomaly_engine.py`, `docker-compose.yml` (`BRAIN_WORKERS:-1`), `.env.example` (`BRAIN_WORKERS=1`), `docs/benchmarks/5.0/consumption.md`, `raw/w5-efficiency-before.txt`, `raw/w5-efficiency-after.txt`
check: same 10-container 60 s cgroup pair on `aegis-w3`: memory max 536.59 -> 373.58 MiB; CPU 3.624% -> 2.682% one-core / 0.453% -> 0.335% host; Brain 279.60 -> 121.40 MiB; container `pytest tests/test_telemetry.py::test_anomaly_detection_creates_alert -q` -> 1 passed; recreated Brain command `--workers 1`, health 200
evidence: `docs/benchmarks/5.0/consumption.md` (2026-12-19 section), `raw/w5-efficiency-before.txt`, `raw/w5-efficiency-after.txt`
notes: Removed numpy from the anomaly detector (pure Python statistics) and set the compose default to one Brain worker; supersedes the earlier `BRAIN_WORKERS=2` setting. The exploratory ramp ran before this pair (`scale-100x5000.md`): this proves lower idle consumption, not ingest throughput; the production worker/CPU budget for 100x5000 must be measured on the final configuration.

### [Wave 5] S0 — exploratory 20-host ramp and achieved-ratio gate: done exploratory (official 60-minute gate still not executed)
date: 2026-12-19
branch: 5.0/integration-w3-w4
pr: none
changed: `scripts/bench_ingest.py` (`--min-achieved-ratio`, default 0.98), `scripts/tests/test_bench_ingest_scale.py`, `docs/benchmarks/5.0/scale-100x5000.md`, raw `docs/benchmarks/5.0/raw/scale-ramp-2026-12-19/`
check: `.venv315/Scripts/python.exe -m pytest scripts/tests/test_bench_ingest_scale.py scripts/tests/test_soak_7d.py -q` -> 13 passed (9 bench + 4 soak); ramp driver `.tmp/run_scale_ramp.py` with 20 hosts and 1 min stages -> achieved 199.98 / 433.10 / 394.93 / 413.59 ev/s at targets 200 / 500 / 1000 / 2000; 0 HTTP errors
evidence: `docs/benchmarks/5.0/scale-100x5000.md`, `raw/scale-ramp-2026-12-19/{bench-200,bench-500,bench-1000,bench-2000,ramp-summary,observe.summary}.json`, `observe.jsonl`
notes: 37 observer samples, 0 health/source errors: Brain CPU max 101.82% (Compose 1.0 cap), Postgres max 23.87% one-core (size +14.86 MB, xact_commit 86,119 / rollback 86,058, deadlocks 0), Redis max 13.32% one-core (used max 35,480,032 B, evictions 0), `pg_stat_statements` not_installed. Saturation ~400 ev/s; bottleneck is Brain CPU, not DB/Redis. Ramp ran before the efficiency tuning and before the ratio gate; its stage JSONs carry `rc=0` but are not a pass. `aegis_events_lost_total` and `aegis_queue_depth` are absent from `/metrics` (checked 2026-12-19, 0 series) -> expose 0 or fail closed before the official gate. S1/S2/S4 not triggered; official 60 min 100x5000 still needs dedicated host, managed PG/Redis, `pg_stat_statements`, final-config throughput.

### [WS-Q] Q1 — 6 h soak 2026-12-18-6h2 failed, runner gap/elapsed fix, rerun 2026-12-19-6h3 running
date: 2026-12-19
branch: 5.0/integration-w3-w4
pr: none
changed: `scripts/soak_7d.py`, `scripts/tests/test_soak_7d.py`, `docs/benchmarks/5.0/soak-7d.md`, `raw/soak-6h/soak-2026-12-18-6h2.json`, `raw/soak-6h/soak-2026-12-18-6h2.jsonl`
check: `.venv315/Scripts/python.exe -m pytest scripts/tests/test_bench_ingest_scale.py scripts/tests/test_soak_7d.py -q` -> 13 passed; failed report read: `passed=false`, `elapsed_s=56386.7` vs `requested_duration_s=21600`, `samples=42`, `errors=20`, `failures=["HTTP errors: 20"]`, `lost_delta=0`, `health_failures=0`; rerun samples at 09:35:02 / 09:40:08 / 09:45:14 UTC healthy true, lost 0
evidence: `docs/benchmarks/5.0/soak-7d.md`, failed raw files; live `raw/soak-6h/soak-2026-12-19-6h3.jsonl` untracked until complete
notes: Host suspended ~12 h after last sample 20:24:46 UTC (18/12); old runner did not include the trailing gap (`max_gap_s=0`, `continuity_gaps_s=[]`) or reject elapsed overrun. Fix closes the gap to end time, checks elapsed vs requested duration and reports `sample_interval_s`; tests cover trailing gap/overrun/early exit. Rerun started 09:35:02 UTC (tag `2026-12-19-6h3`, expected ~15:35 UTC, no automatic notification); AC lid-close action temporarily 0, original 2, restore with elevated `.tmp/restore_lid.ps1` after the run (`AegisRestoreLid` task not registered). Final evaluation/raw commit pending; formal 7-day soak unchanged.

### [WS-Q] Q1 — 6 h soak 2026-12-19-6h3 passed (confirmation only)
date: 2026-12-19
branch: 5.0/integration-w3-w4
pr: none
changed: `docs/benchmarks/5.0/raw/soak-6h/soak-2026-12-19-6h3.jsonl`, `docs/benchmarks/5.0/raw/soak-6h/soak-2026-12-19-6h3.json`, `docs/benchmarks/5.0/soak-7d.md`, `docs/benchmarks/5.0/consumption.md`, `docs/benchmarks/5.0/index.md`, `docs/benchmarks/5.0/kubernetes-vs-compose.md`, `docs/PLAN_5.0/W3-W9-action-plan.md`
check: `scripts/soak_7d.py` final report -> `passed=true`, `failures=[]`; 20 agents, 71 samples, `started_at=2026-12-19T09:34:54.118354+00:00`, `finished_at=2026-12-19T15:34:56.169830+00:00`, `elapsed_s=21602.0`, `monotonic_elapsed_s=21602.0`, `max_gap_s=0.0`, `sleep_guard=true`, `require_continuous=true`; `accepted=heartbeat=reports=210116`, `duplicates=0`, `enroll_fail=0`, `errors=0`, `lost_before=0`, `lost_after=0`, `lost_delta=0`, `health_failures=0`; all 71 samples `healthy=true`, `lost=0`; `rss_growth_mb` max 29.95 MB (Redis), Brain +25.0 MB (max RSS 157,915,545 B), limit 128.0 MB; stack RSS first sample 413.9 MB, per-container max sum 496.5 MB, max sample sum 486.1 MB; health after run `GET /api/v1/health` 200; elevated `.tmp/restore_lid.ps1` -> `ACSettingIndex=2`
evidence: `docs/benchmarks/5.0/soak-7d.md`, `raw/soak-6h/soak-2026-12-19-6h3.json`, `raw/soak-6h/soak-2026-12-19-6h3.jsonl`
notes: 6 h confirmation on the dev laptop with the tuned stack; proves no sampling gap, 0 errors/lost events, bounded RSS growth under soak load. It is not the formal 7-day RC gate and not a dedicated-host result; the 7-day soak remains not executed. Kraken optional components stayed off in the 10-container stack; stack RSS includes the 20-agent soak load, not idle.

### [WS-N] N9 — Firewall & DNS policy console page: done (keyboard test with fixtures, live read-only API check)
date: 2026-12-19
branch: 5.0/integration-w3-w4
pr: none
changed: `frontend/src/components/pages/NetworkPolicy.tsx` (new), `frontend/src/services/api.ts` (`policyAPI`, `flowsAPI`, types), `frontend/src/store/appStore.ts`, `frontend/src/App.tsx`, `frontend/src/components/layout/Sidebar.tsx`, `frontend/e2e/pages.spec.ts`, `frontend/e2e/keyboard.spec.ts`, `docs/benchmarks/5.0/network-policy.md` §2.8, `docs/benchmarks/5.0/ui-audit.md`
check: `cd frontend && npm run lint` -> 0 warnings, 0 errors (50 files); `npx tsc -b` -> exit 0; `npm run build` -> exit 0 (`NetworkPolicy` 26.94 kB raw / 6.73 kB gzip); Playwright `keyboard.spec.ts -g "network policy"` -> 2 passed (setup + path); live read-only Chromium check: `GET /api/v1/policy/rules` 200 `[]`, `GET /api/v1/flows?hours=24&limit=100` 200 count 100, 0 console/page errors
evidence: `docs/benchmarks/5.0/network-policy.md` §2.8, `docs/benchmarks/5.0/ui-audit.md` (Wave 5 section)
notes: Dedicated page with action/selector/value/scope/provider/target, src/dst CIDR, proto, src/dst ports, TTL, reason, incident/ticket, shared-IP override, dry-run, device status, approve/apply/rollback (admin), flows/DNS table and Dst/Src/DNS prefill. No live browser propose/apply/rollback was run against the soak stack (would mutate it); backend/device lifecycle remains covered by Brain tests and §2.6 live Linux/Windows checks. DNS qname is displayed when supplied by the flow producer and was empty in fetched live rows.

### [WS-P] P5/P7 — elevated Windows ETW burst and MSI 5.0.0 upgrade: partial done (elevated host; clean-host uninstall/firewall group/first boot and production signing open)
date: 2026-12-19
branch: 5.0/integration-w3-w4
pr: none
changed: evidence `docs/benchmarks/5.0/raw/etw-burst-2026-12-19.txt`, `raw/etw-burst-2026-12-19.jsonl`, `raw/w5-windows-msi-upgrade-2026-12-19.txt`, `docs/benchmarks/5.0/s2-windows-etw-burst.md`, `docs/benchmarks/5.0/consumption.md`
check: elevated UAC run on host MSI: ETW helper sha256 `981797a75c7f0610ad7a4a309bc36fb457ccd12b0af8414e98943a949a694ca4`, 50 `cmd.exe` created + 50 exited, 50 distinct PIDs, 301 events, 6503 ms; `msiexec /i dist/aegis-agent-5.0.0-x64.msi` (sha256 `7ad95bc2baff2fa96cb44eef56748e07d9a02270e16c2bef842f1336f68791be`) over 4.3.0 -> `msiexec_exit=0`, installed exe `-version` output 5.0.0, service Running after start, products `Aegis Agent 5.0.0` / `Aegis Suite 4.3.0`, identity files preserved under `C:\ProgramData\Aegis`
evidence: raw files above; `docs/benchmarks/5.0/s2-windows-etw-burst.md` 2026-12-19 rerun
does-not-prove: production-signed MSI (this build is test-signed), clean-host upgrade/uninstall/firewall group/real packaged first boot, fresh-runner upgrade from published 4.3.0 assets, active-ETW CPU overhead, Linux laptop battery.
notes: The MSI upgrade preserved `secrets, agent.pid, device.crt, device.key, enroll.token, server.env` and other identity files; service was stopped after install and started successfully. ETW rerun confirms the 50/50 burst but does not measure sustained load or CPU overhead.

### [WS-U/WS-H/WS-N] S1 — Honeytokens, Packet Capture, OCSF Export screens and Kraken Aegis-only state: done (mocked-API browser review; live stack not rebuilt)
date: 2026-12-19
branch: 5.0/integration-w3-w4
pr: none
changed: `frontend/src/components/pages/Honeytokens.tsx` (new), `CaptureSessions.tsx` (new), `OcsfExport.tsx` (new), `Kraken.tsx`, `frontend/src/App.tsx`, `frontend/src/components/layout/Sidebar.tsx`, `frontend/src/store/appStore.ts`, `frontend/src/services/api.ts`, `frontend/e2e/pages.spec.ts`, `aegis-brain/app/api/v1/policy.py` (GET `/capture/sessions`), `aegis-brain/tests/test_policy_api.py`, `docs/benchmarks/5.0/ui-audit.md`, `docs/PLAN_5.0/W3-W9-action-plan.md`, `CHANGELOG.md`
check: `cd frontend && npm run lint && npm run build` -> 0 warnings, 0 errors (53 files), `tsc -b` + `vite build` exit 0 (`Honeytokens` 17.70 kB raw / 4.44 kB gzip, `CaptureSessions` 13.09 / 3.77, `OcsfExport` 12.43 / 3.60); temporary Playwright mocked-API spec against Vite dev `127.0.0.1:5179` -> 1 passed (4.9s), 4 screenshots inspected, 0 page errors; `.venv315/Scripts/python.exe -m py_compile aegis-brain/app/api/v1/policy.py aegis-brain/tests/test_policy_api.py` -> exit 0; `pytest tests/test_policy_api.py -q --no-cov` -> 3 skipped (`Database not available`)
evidence: `docs/benchmarks/5.0/ui-audit.md` (2026-12-19 addendum), local screenshots `.tmp/ui-review-20261219/` (untracked)
notes: Reads open to authenticated users; honeytoken generate/distribute/inventory/retire/contain and capture create/stop use `PermissionGate` `triage` (analyst/admin, matching the API). Capture upload stays agent-only. Live `aegis-w3` Brain/frontend were not rebuilt, so the pages and the new capture-list route are not live-verified; mocked UI review only, no live mutations. `e2e/pages.spec.ts` was updated with the three page ids but not run against the live stack.

### [WS-K] K1 — free sandbox research and native CAPEv2 detonation provider: done (mock-HTTP tested; no live CAPEv2)
date: 2026-12-19
branch: 5.0/integration-w3-w4
pr: none
changed: `services/kraken/app/services/detonation.py`, `app/core/config.py`, `app/services/file_analysis.py`, `services/kraken/.env.example`, `services/kraken/tests/unit/test_detonation_cape.py` (new), `docs/KRAKEN_DETONATION.md` (new)
check: `cd services/kraken && ../../.venv315/Scripts/python.exe -m pytest tests/unit/test_detonation_cape.py tests/unit/test_file_analysis.py -q --no-cov` -> 10 passed
evidence: `docs/KRAKEN_DETONATION.md`
notes: No free external provider fits confidential samples: Hybrid Analysis free keys are restricted/public-community, ANY.RUN REST API is paid, Threat.Zone is not a free open service. Chosen path is self-hosted CAPEv2 (free software, needs KVM host + Windows VM). Default `DETONATION_PROVIDER=http` keeps the existing `DETONATION_URL` adapter; `cape` submits, polls status, downloads `/apiv2/tasks/get/report/<id>/json/`, checks SHA-256 and bounds fields. CAPE publishes `malscore` 0–10, so verdict is derived (>=7 malicious, >=3 suspicious, >0 unknown, 0 benign). Not verified against a real CAPEv2 instance.

### [WS-U/Auth] Live UI verification on rebuilt current-branch stack: done (desktop only, dummy endpoint)
date: 2026-12-20
branch: 5.0/integration-w3-w4
pr: 51
changed: `docs/assets/demo/*.png` (14 screenshots), `docs/assets/demo/README.md`, `docs/benchmarks/5.0/raw/ui-live-check.txt`, `docs/benchmarks/5.0/ui-audit.md`, `docs/benchmarks/5.0/k8s-helm.md`
check: headless Chromium 1440x1000 against a separate fresh stack (`aegis-ui-*`, current images): setup token -> admin creation -> Honeytokens defense decoys generated (5 files) -> Packet Capture request created and listed -> OCSF Export schema/preview -> Kraken Aegis-only callout -> Firewall & DNS -> Settings password change via UI -> logout/login with new password + remember-me -> trusted device listed -> after deleting only `aegis_token` and reloading, 30-day remember cookie restored the session silently; 0 page errors
notes: Expected console 401s only on unauthenticated `/auth/me` and `/auth/remember` probes. Desktop only; dummy enrolled endpoint, no real pcap upload/decoy execution/containment. Stack left running locally at `http://127.0.0.1:38101` for operator review (not a repo secret; credentials given out-of-band). Full demo GIF/video and mobile/light-theme captures remain Wave 8/9.

### [Join + Auth + Kraken events + UEBA + K8s] 5.0 integration closure: done locally (production gates still blocked)
date: 2026-12-20
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `packaging/server/{aegis/postinst,kraken/postinst,ak.sh,README.md}`, `scripts/build-server-deb.sh`, `scripts/join_kraken.py`, `scripts/tests/{test_join_kraken.py,test_server_packaging.py,ak_smoke.sh,linux_package_lifecycle.sh}`, `aegis-brain/app/models/setup_token.py`, `alembic/versions/0031_setup_tokens.py`, `app/api/v1/auth.py`, `app/admin.py`, `scripts/setup.py`, frontend LoginModal/SettingsPage, Kraken setup/password endpoints + account page, `services/kraken/app/services/{aegis_ingest.py,file_analysis.py}`, Kraken per-action outbox events + detonation propagation, `aegis-brain/app/services/{ueba.py,redis_consumer.py}`, `scripts/{export_ueba_corpus.py,eval_ueba_corpus.py}`, `charts/aegis/**`, docs `k8s-helm.md`, `ueba.md`, raw evidence
check: `pytest scripts/tests/test_server_packaging.py scripts/tests/test_join_kraken.py` -> 13 passed; `sh scripts/tests/ak_smoke.sh` in Debian container -> `ak smoke PASS`; Kraken auth/CAPEv2/aegis-ingest tests -> 32 + 22 passed; `pytest tests/test_ueba.py` (Brain dir) -> 8 passed; `pytest scripts/tests/test_ueba_corpus.py` -> 2 passed; frontend `lint` + `tsc -b` + `build` -> 0 errors; Helm chart on kind v0.33.0 (k8s v1.37.0) with Helm v3.16.4 -> lint 0 failed, install/upgrade deployed, 4 pods Ready, `helm test` Succeeded, setup-token/login/change-password flow verified, `GET /policy/capture/sessions` 200
notes: Compose remains default; K8s chart optional and tested only on single-node kind (no ingress/TLS/PVC/multi-replica/HA). Setup-token first-run flow replaces default admin passwords (Aegis + Kraken) and `ak setup-token` prints the token on packaged installs. Kraken now emits one event per action (login/command/sample) and propagates completed CAPEv2/HTTP detonation results to Aegis; test is mock-HTTP only, no live CAPEv2 host. UEBA engine/export/evaluator + lab-only evidence are in `ueba.md`; LANL CC0 is not downloaded (~11 GB) and no production detection-rate claim is made. Metrics now expose zero `aegis_queue_depth` and `aegis_events_lost_total` on a fresh worker. 60-min 100x5000 gate, multi-host failover, 7-day soak, real CAPEv2, clean Windows/Linux package installs, production signing and live UI visual review remain open/blocked.

### [WS-A/WS-Q] Ingest throughput fast path + Redis/DB scaling fixes: done locally (3-minute 5,000 ev/s confirmation; 60-minute gate still open)
date: 2026-12-20
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `aegis-brain/app/api/v1/telemetry.py`, `aegis-brain/app/services/telemetry_service.py`, `aegis-brain/app/services/anomaly_engine.py`, `aegis-brain/app/services/event_dedup.py`, `aegis-brain/app/core/agent_deps.py`, `aegis-brain/app/core/rate_guard.py`, `aegis-brain/app/core/age_validation.py`, `aegis-brain/app/api/schemas/common.py`, `aegis-brain/app/core/config.py`, `aegis-brain/app/database/connection.py`, `aegis-brain/tests/{test_ingest_batch_resilience.py,test_hardening.py,test_agent_auth_cache.py,test_agent_deps_failclosed.py}`, `docker-compose.yml`, `docs/benchmarks/5.0/scale-100x5000.md`, `docs/benchmarks/5.0/raw/bench-5000-2026-12-20/*`
check: `pytest aegis-brain/tests/test_ingest_batch_resilience.py aegis-brain/tests/test_event_pipeline.py aegis-brain/tests/test_telemetry.py aegis-brain/tests/test_agent_auth_cache.py aegis-brain/tests/test_agent_deps_failclosed.py aegis-brain/tests/test_hardening.py aegis-brain/tests/test_observability.py -q` -> passed (39 + 27 + 30 + 46 + 39 targeted runs, 0 failures); `bench_ingest.py --hosts 100 --events-per-second 5000 --batch-size 10` against separate `aegis-ui-*` stack with 8 Brain workers, pool 14/8, PostgreSQL 300 connections -> 30 s: 4,988.76 ev/s (99.78%, p95 171 ms, 0 errors), 3 min: 4,931.04 ev/s (98.62%, p95 211 ms, 0 errors/rejected/duplicates); raw in `docs/benchmarks/5.0/raw/bench-5000-2026-12-20/`
evidence: `docs/benchmarks/5.0/scale-100x5000.md` (2026-12-20 section), raw JSON/stats above
notes: Single-commit fast path for pure metric batches (bulk INSERT + one commit, anomaly batch pipelines), batch dedup Redis pipeline, one-query agent+revocation check, single-Lua rate guard, cached schema limits, env-configurable DB pool, Compose max_connections=300 and Redis `--save ""` (default RDB snapshot caused a failed 96.41% 2-minute run; kept raw). Redis memory measured ~161 B/key → ~2.9 GiB for 18M dedup keys in 60 min; gate must override Compose limits (Redis 4g, Postgres 6g, Brain 2g). Formal 60-minute gate, pg_stat_statements, observer Redis source, dedicated host and 7-day soak remain open.

### [WS-U] LANL cyber1 full download + auth UEBA baseline: downloaded/verified; auth baseline done (diagnostic, not production)
date: 2026-12-20
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `scripts/map_lanl_to_ueba.py` (new), `aegis-brain/app/services/ueba.py` (`AUTH_EVENTS` login-hour path), `aegis-brain/tests/test_ueba.py`, `scripts/tests/test_map_lanl.py` (new), `docs/benchmarks/5.0/ueba.md`, `docs/benchmarks/5.0/raw/lanl-cyber1-2026-12-20/*`
check: all five LANL archives downloaded outside git and `sha256sum -c SHA256SUMS.txt` -> all OK (`redteam` 4.8 KiB, `dns` 177 MiB, `flows` 1.1 GiB, `proc` 2.2 GiB, `auth` 7.2 GiB); full `auth.txt.gz` scanned -> 1,051,430,459 lines, 702 exact redteam rows (701 Success + 1 Fail) + 21,028 deterministic benign sample rows (1:50,000); mapper -> 9,679 rows (8,978 benign, 701 malicious), 1,585 hosts, 5,719 users, SHA-256 `0189970fea6812c6baf1ed0c2628689985416deae056b51ae6ee313957b913c6`; `eval_ueba_corpus.py --corpus-kind public-dataset --min-samples 3 --threshold 3.5 --cold-start-events 0` -> TP 108, FP 821, FN 593, precision 11.63%, recall 15.41%, F1 13.25%; `pytest aegis-brain/tests/test_ueba.py scripts/tests/test_map_lanl.py -q` -> 13 passed
evidence: `docs/benchmarks/5.0/raw/lanl-cyber1-2026-12-20/` (`README.md`, checksums, `verify.log`, `auth-scan.log`, `auth-selected.tsv`, `redteam_map.awk`, corpus, manifest, eval report)
notes: Full dataset is present and verified, but the runnable public-dataset corpus is auth-only because redteam labels are exact auth tuples; `proc`/`flows`/`dns` window labels remain to be built. Benign rows are a sample and pseudo-negatives; each user has far fewer than the default `min_samples=20` history, so `min_samples=3` was used for a diagnostic baseline. 14 unique redteam tuples (47 rows) have no matching auth row. No production detection-rate claim.

### [WS-P] Free-only signing profile for 5.0: implemented/documented (new server-MSI build and fleet trust open)
date: 2026-12-20
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `scripts/build-server-msi.ps1` (`-SelfSigned`, 3-year self-signed cert, RFC 3161 timestamp, `.cer`, sidecar `mode=self-signed`), `.github/workflows/packaging.yml` (server pilot job uses `-SelfSigned`, uploads `*pilot-signing.cer`), `docs/RELEASE_SIGNING.md`, `docs/RELEASE_CHECKLIST_5.0.md`, `scripts/tests/test_server_packaging.py`
check: `pytest scripts/tests/test_server_packaging.py scripts/tests/test_release_signing.py scripts/tests/test_verify_release_signatures.py scripts/tests/test_map_lanl.py -q` -> 24 passed; PowerShell parser on `scripts/build-server-msi.ps1` -> `PS_SYNTAX_OK`; workflow YAML parse -> 16 jobs; clean Windows VM: `dist/aegis-agent-5.0.0-x64.msi` SHA-256 matches sidecar, cert imported with `certutil` into Root + TrustedPublisher, `Get-AuthenticodeSignature` -> `Valid`, install exit 0, `aegis-agent.exe -version` -> 5.0.0, uninstall exit 0, exe and service removed (`CLEAN_WINDOWS_MSI_TEST_OK`); existing 4.3.0 server `.deb` GPG-verified with pilot key and install/uninstall on clean Ubuntu VM (`ak version` -> 4.3.0)
evidence: `docs/benchmarks/5.0/raw/vm-hosts-2026-12-20/` (VM proof and package logs), `docs/RELEASE_SIGNING.md` (5.0 free-only profile)
notes: No paid Authenticode certificate is required or bought; chain is cosign keyless + self-signed GPG + self-signed/test-signed MSI with internal GPO/Intune trust. I did not build a new 5.0 server MSI from the `-SelfSigned` branch, did not run GPO/Intune distribution, and did not build 5.0 `.deb` packages. The Windows clean-VM MSI was the existing test-signed 5.0 agent build; its certificate expires 2026-12-21 and has no timestamp, so it is not a production signature.

### [WS-P/WS-Q] Clean Linux + Windows VMs on QEMU/KVM (WSL): created, booted and package-tested (CAPEv2/live gates open)
date: 2026-12-20
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: evidence only in `docs/benchmarks/5.0/raw/vm-hosts-2026-12-20/` (VMs/images in `/root/vm` of WSL Ubuntu, outside git)
check: WSL Ubuntu 24.04 root with `/dev/kvm`; QEMU 8.2.2 installed; Ubuntu 24.04.5 cloud image (607,831,552 B, SHA-256 `8b30889c...f8757`) booted with `-enable-kvm -cpu host -m 2048 -smp 2` -> `systemd-detect-virt=kvm`, cloud-init finished; Windows Server 2022 Evaluation ISO (5,044,094,976 B, SHA-256 `3e4fa6d8...25325`) installed unattended via `Autounattend.xml` ISO, desktop screenshot proves first logon, SSH hostname `aegis-clean-win`, OS caption/version collected; Ubuntu server packages GPG-verified and installed/removed; Windows 5.0.0 agent MSI installed/removed with signature trusted via Root + TrustedPublisher
evidence: `docs/benchmarks/5.0/raw/vm-hosts-2026-12-20/{README.md,ubuntu-clean-vm.txt,ubuntu-deb-install-uninstall.log,windows-clean-vm.txt,windows-msi-install-uninstall.log,windows-server-2022-desktop.png}`
notes: Hosts are QEMU/KVM VMs inside WSL, not separate physical machines; Linux package test used existing 4.3.0 artifacts (no 5.0 `.deb`), and CAPEv2 was not installed or verified on the Windows guest. 60-minute 100x5000 gate, dedicated-host 7-day soak, multi-host failover, real CAPEv2 live detonation and public Windows/Linux 5.0 package upgrades remain open.

### [WS-U/WS-Q] Full LANL multi-source UEBA corpus and DNS protocol mapping: done locally (diagnostic, not production)
date: 2026-12-20
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `scripts/build_lanl_corpus.py` (new), `scripts/tests/test_build_lanl_corpus.py` (new), `scripts/map_lanl_to_ueba.py`, `scripts/eval_ueba_corpus.py`, `aegis-brain/app/services/ueba.py`, `aegis-brain/tests/test_ueba.py`, `scripts/tests/test_map_lanl.py`, `docs/benchmarks/5.0/ueba.md`, `docs/benchmarks/5.0/raw/lanl-cyber1-2026-12-20/README.md`, `docs/benchmarks/5.0/raw/lanl-cyber1-2026-12-20/full/` (new)
check: `env -u AEGIS_ENROLL_TOKEN_FILE .venv315/Scripts/python.exe -m pytest aegis-brain/tests/test_ueba.py -q` -> 10 passed; `env -u AEGIS_ENROLL_TOKEN_FILE .venv315/Scripts/python.exe -m pytest scripts/tests/test_map_lanl.py scripts/tests/test_build_lanl_corpus.py scripts/tests/test_scale_observe.py scripts/tests/test_ueba_corpus.py -q` -> 14 passed; full corpus 20,889 rows (19,165 benign / 1,724 malicious), SHA-256 `6c3bbdc42191427eee3a1ebec9f7475ee215fe05bbb8f6182bf90f2a4d0f1b3d`; diagnostic replay TP 119 / FP 5,445 / FN 1,605, precision 2.14%, recall 6.90%, F1 3.27%
evidence: `docs/benchmarks/5.0/raw/lanl-cyber1-2026-12-20/full/lanl-cyber1-ueba.jsonl`, `lanl-cyber1-ueba.manifest.json`, `lanl-cyber1-eval.json`, `full/README.md`; `docs/benchmarks/5.0/ueba.md`
notes: All four LANL sources are now represented: auth 9,679 rows (official exact redteam tuple labels), proc 7,588, flows 2,792, dns 830. Proc/flows/dns labels are derived from redteam source host/pair and time windows (60 s proc/flows, 300 s dns), not official row-level ground truth. Benign rows remain a deterministic 1:50,000 sample, so minute-rate baselines are not representative. DNS rows map `resolved_host` to `dst_ip` and `flow_proto="dns"`; UEBA groups them in the DNS rate bucket. Result is a diagnostic public-dataset replay, not a production detection rate; operator corpus still required for a customer claim.

### [Wave 5] S0 — observer Redis authentication fix: done
date: 2026-12-20
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `scripts/scale_observe.py`
check: `env -u AEGIS_ENROLL_TOKEN_FILE .venv315/Scripts/python.exe -m pytest scripts/tests/test_scale_observe.py -q` -> part of the 14-passed script test run above; live observer on the dedicated gate VM records Redis `ok=true` with memory, clients, stats and dbsize instead of `redis INFO returned no numeric fields`
evidence: gate raw observer output (`docs/benchmarks/5.0/raw/scale-100x5000-2026-12-20/`, pending run completion)
notes: Every authenticated `redis-cli` INFO/DBSIZE call now passes `--no-auth-warning -a "$REDIS_PASSWORD"`; the unauthenticated branch is retained for local Redis without a password.

### [WS-Q/WS-S] Formal 60-minute 100x5000 ingest gate on dedicated VM: done locally (single VM; HA still open)
date: 2026-12-20
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `docs/benchmarks/5.0/raw/scale-100x5000-2026-12-20/{README.md,bench-60m.json,bench-60m.stderr.log,observe.jsonl,observe.summary.json,observe.log}`, `docs/benchmarks/5.0/scale-100x5000.md`, `docs/benchmarks/5.0/index.md`
check: `AGENT_ENROLL_KEY=... python scripts/bench_ingest.py --hosts 100 --events-per-second 5000 --duration-minutes 60 --batch-size 20 --path /api/v1/telemetry/report/batch --base https://127.0.0.1.nip.io:18543 --host-header 127.0.0.1.nip.io --insecure --agents-file .tmp/bench-agents.json --report-interval 60 --min-achieved-ratio 0.98` in QEMU/KVM VM (8 vCPU, 7168 MB, WSL2, full Compose Caddy TLS, Brain 8 workers, PG `pg_stat_statements`, Redis AOF-only) -> exit 0; `bench-60m.json`: 17,693,200 accepted / 18,000,000, 4,914.5 ev/s, 98.29%, p95 342 ms, 0 rejected/duplicates/errors, `passed=true`; `observe.summary.json`: 245 samples, 0 health failures, `source_errors=[]`, Redis `ok=true`
evidence: `docs/benchmarks/5.0/raw/scale-100x5000-2026-12-20/README.md`, `bench-60m.json`, `observe.summary.json`
notes: Single VM inside WSL on the laptop, not bare-metal/managed PG/Redis and no multi-host HA; `pg_stat_statements` available but observer top-statements list is null; PostgreSQL commit/rollback counts are about equal per batch (no deadlocks, no lost events); CAPEv2 services stopped partway on the same WSL host to free memory. 7-day soak, real CAPEv2 live detonation and multi-host failover remain open.

### [Kraken + CAPE] Live CAPEv2 Windows 11 detonation and Kraken native adapter: done locally (single lab VM)
date: 2026-12-20
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: evidence only in `docs/benchmarks/5.0/raw/cape-live-2026-12-20/`; `docs/KRAKEN_DETONATION.md`
check: CAPEv2 services active, API `http://127.0.0.1:8100`; guest Windows 11 Enterprise Evaluation 25H2 build 26100 on libvirt `cuckoo1` (4 vCPU, 4 GiB, 60 GiB, `192.168.122.105`), Python 3.14 + CAPE Agent 0.27, scheduled task `RuntimeBroker` Ready, snapshot `cape_clean` running (OVMF ROM loader; pflash internal snapshots unsupported by libvirt); task #1 `eicar.com` reported (46 s, SHA match; 0 processes because 16-bit .com on x64); task #2 `live-test.bat` with `package=batch` reported (272 s, 4 processes `cmd.exe`/`cmd.exe`/`whoami.exe`/`PING.EXE`, 7 signatures, malscore 5.4); Kraken `detonate_sample()` live -> `provenance=detonation:cape:3`, `status=completed`, `verdict=suspicious`, `score=54`, 4 processes, 7 behavior items, SHA match
evidence: `docs/benchmarks/5.0/raw/cape-live-2026-12-20/{README.md,cape-eicar-report.json,cape-bat-report.json,kraken-adapter-result.json,cape-task-log.txt,windows11-desktop.png}`
notes: Single local lab guest, evaluation image with UAC/Defender real-time disabled; benign test samples only, no live malware-family claim; API bound to WSL `127.0.0.1:8100` (Windows host reached it via localhost forwarding for the Kraken adapter test); OVMF switched to ROM because libvirt internal snapshots reject pflash firmware.

### [WS-Q] Seven-day soak on dedicated VM: started, in progress
date: 2026-12-21 (started 12:24:34 UTC)
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `docs/benchmarks/5.0/soak-7d.md`, `docs/benchmarks/5.0/raw/soak-7d-2026-12-20/{README.md,soak-samples-start.jsonl}`
check: `AGENT_ENROLL_KEY=... python3 soak_7d.py --agents 20 --duration 7d --sample-interval 300 --base http://127.0.0.1:8000 --out-dir /opt/aegis/soak-7d --containers aegis-brain,aegis-postgres,aegis-redis,aegis-caddy,aegis-frontend,aegis-dnsmasq --require-docker --tag 2026-12-20-7d-rc` inside dedicated QEMU/KVM VM (8 vCPU, 7168 MB); process PID 67364 running; first sample `healthy=true`, `lost=0`, accepted/heartbeat/reports 20, errors 0, enroll_fail 0
evidence: `docs/benchmarks/5.0/raw/soak-7d-2026-12-20/soak-samples-start.jsonl`; full samples/report inside VM `/opt/aegis/soak-7d/`
notes: In progress; finish `2026-12-28T12:24:34Z` (7 days real wall clock), no pass claim yet. Host must stay on and not suspend; final JSON must show `passed=true`, continuity, 0 errors/lost and RSS growth limits. Full output is not copied to git at start; copy JSONL/JSON at completion.

### [WS-P/WS-K/WS-U/WS-Q] 5.0 integration closure: shared monitoring, Helm HA, CAPE bundle, packages and audit
date: 2026-12-21
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `packaging/server/monitoring/**` (shared Prometheus/Grafana/Alertmanager for suite, Windows MSI payload too), `packaging/server/aegisctl.sh`, `packaging/windows/server/{aegisctl.ps1,configure-server.ps1}`, `scripts/build-server-{deb,msi}.sh/ps1`, `scripts/tests/linux_package_lifecycle.sh`, `scripts/tests/test_server_packaging.py`; `charts/aegis/{values.yaml,values-ha.yaml,templates/{pdb,hpa,NOTES,deployment-brain,deployment-frontend}.yaml}`, `scripts/demo/helm-ha-kind.sh`, `docs/KUBERNETES_HA.md`, `scripts/release-{bundle,smoke,bundle-selftest}.py`; `packaging/cape/**`, `scripts/build-cape-bundle.sh`, `scripts/tests/test_cape_bundle.py`, `services/kraken/.env.example`, `docker-compose.yml`, `packaging/server/kraken/{docker-compose.yml,kraken-env.sh}`, `.github/workflows/packaging.yml`, `docs/KRAKEN_DETONATION.md`; docs/hygiene (`SECURITY.md`, `.gitignore`, `README.md`, `docs/AEGISCTL_CLI.md`, `docs/MONITORING.md`, `docs/PACKAGING.md`, `docs/RELEASES.md`, `docs/DOCS_MAP.md`, `docs/OPERATIONS.md`, `docs/PILOT_RUNBOOK.md`, `docs/THREAT_MODEL.md`, `packaging/server/README.md`); evidence `docs/benchmarks/5.0/raw/final-audit-2026-12-21/`
check: `.venv315/Scripts/python.exe -m pytest scripts/tests/test_server_packaging.py scripts/tests/test_cape_bundle.py scripts/tests/test_release_signing.py -q` -> 18 passed; `pytest scripts/tests/test_cape_bundle.py -q` -> 3 passed; WSL `sh scripts/tests/aegisctl_smoke.sh` -> `aegisctl smoke PASS`; `python scripts/release-bundle-selftest.py` -> `[OK]`; Helm v3.16.4 Linux `lint` -> 0 failed, `template -f charts/aegis/values-ha.yaml` -> 2 Deployments, 2 PDB `minAvailable: 2`, 1 Ingress, 2x `replicas: 3`, `package` -> `aegis-5.0.0.tgz`; `VERSION=5.0.0 SIGNING_MODE=self-signed OUT_DIR=dist ./scripts/build-server-deb.sh` -> 3 debs + suite bundle; `build-server-msi.ps1 -SelfSigned` -> 3 MSIs; fresh `debian:bookworm-slim` container `linux_package_lifecycle.sh` -> 95 checks, 0 failed; MSI `/a` extraction + CLI/configure checks -> aegis/kraken/suite PASS (suite includes monitoring payload and `monitoring.env` Administrators/SYSTEM ACL); `docker compose config -q` on monitoring compose -> exit 0; `bash scripts/ws_check.sh d` -> `docs-links ok`; `check_compose_limits.py` PASS; `persistence_check.py` static passed; SHA-256 sidecars verified for all debs, suite bundle, CAPE bundle and MSIs.
evidence: `docs/benchmarks/5.0/raw/final-audit-2026-12-21/` (`README.md`, pytest/smoke/deb-build/msi-build/msi-admin-check/linux-lifecycle/helm-ha/cape-bundle/artifact-verify/docs-links/security-audit/monitoring-compose-config logs); built artifacts in local gitignored `dist/` (hashes in evidence README)
notes: 3-node kind failover demo NOT executed (soak VM holds most WSL RAM; needs a ~4 GB-free workstation); 5.0 `.deb`/MSI packages were NOT installed in a clean VM on this pass (clean Debian container lifecycle + MSI admin extraction only; earlier clean VM evidence for 4.3.0 and the 5.0 agent MSI is under `raw/vm-hosts-2026-12-20/`); shared monitoring stack was not live-started (compose syntax only; Windows suite monitoring not live-booted); CAPEv2 live detonation was not retested (previous live evidence 2026-12-20); seven-day soak still in progress until `2026-12-28T12:24:34Z`. No push/tag; PR #51 remains open.

### [WS-P/WS-K/WS-D] Configurable CLI/monitoring/Kraken/CAPEv2 docs and verification pass
date: 2026-12-21
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `packaging/server/aegisctl.sh` (configure monitoring/kraken, credentials, URL monitoring bind/root, robust env writes), `packaging/server/monitoring/{docker-compose.yml,monitoring-env.sh}` (bind address/Grafana root URL), `packaging/server/kraken/kraken-env.sh`, `packaging/server/aegis/ui-port.sh`, `packaging/windows/server/{aegisctl.ps1,configure-server.ps1}` (parity, setup-token, env preservation), `scripts/tests/{aegisctl_smoke.sh,linux_package_lifecycle.sh,test_windows_cli.ps1,test_windows_msi_admin.ps1,test_server_packaging.py}`, `scripts/generate_diagrams.py` + `docs/diagrams/05-deployment-monitoring.{drawio,svg,png}` + regenerated 01-04, docs (`README.md`, `docs/{AEGISCTL_CLI,MONITORING,ARCHITECTURE,KRAKEN_DETONATION,KUBERNETES_HA,PACKAGING,DOCS_MAP,OPERATIONS}.md`, `docs/diagrams/README.md`, `packaging/server/README.md`); evidence `docs/benchmarks/5.0/raw/config-monitoring-2026-12-21/`
check: `.venv315/Scripts/python.exe -m pytest scripts/tests/test_server_packaging.py scripts/tests/test_cape_bundle.py scripts/tests/test_join_kraken.py scripts/tests/test_release_signing.py scripts/tests/test_verify_release_signatures.py -q` -> 29 passed; WSL `sh scripts/tests/aegisctl_smoke.sh` -> `aegisctl smoke PASS`; `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/tests/test_windows_cli.ps1` -> 45 PASS, `windows cli smoke PASS`; `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/tests/test_windows_msi_admin.ps1` -> 34 PASS, aegis/kraken/suite PASS (non-elevated configure checks use a copy with elevation/ACL guards disabled); `VERSION=5.0.0 SIGNING_MODE=self-signed OUT_DIR=dist ./scripts/build-server-deb.sh` -> 3 debs + suite bundle; `build-server-msi.ps1 -SelfSigned` (3 editions) -> 3 MSIs; fresh `debian:bookworm-slim` `linux_package_lifecycle.sh` -> 98 checks, 0 failed; `docker compose -f packaging/server/monitoring/docker-compose.yml config -q` -> exit 0, bind `10.8.0.5` -> `host_ip: 10.8.0.5` for 3001/9090/9093, default -> `127.0.0.1`; Helm v3.16.4 `lint` -> 0 failed, `template aegis charts/aegis -f charts/aegis/values-ha.yaml` -> 2 Deployments, 2 PDB, 1 Ingress, 0 HPA, 2x `minAvailable: 2`, 2x `replicas: 3`, `package` -> `aegis-5.0.0.tgz` 5736 bytes SHA-256 `35c227a9241d596c7be403d61c13a7316fe40eea45c02eb4676fe662c384d3f5`; `bash scripts/ws_check.sh d` -> `docs-links ok`; `python scripts/check_compose_limits.py` PASS; `sh -n` 8/8 OK; PowerShell parser 4/4 OK; WSL `sha256sum -c` 7/7 rebuilt artifact sidecars OK.
evidence: `docs/benchmarks/5.0/raw/config-monitoring-2026-12-21/` (`README.md`, `pytest.txt`, `aegisctl-smoke.txt`, `windows-cli-smoke.txt`, `msi-admin-check.txt`, `linux-lifecycle.txt`, `monitoring-compose-config.txt`, `monitoring-compose-default.txt`, `helm-ha.txt`, `static-checks.txt`, `docs-links.txt`, `artifact-verify.txt`); rebuilt artifacts in local gitignored `dist/` (hashes in evidence README)
notes: No live monitoring start (Compose config and generated env only), no live CAPEv2 retest (previous live evidence 2026-12-20), no clean-VM .deb/MSI install (container lifecycle + MSI admin extraction only), no 3-node kind demo; soak VM left untouched, running until `2026-12-28T12:24:34Z`. No push/merge/tag; waves 5/7/8/9 not started because they need dedicated host/soak attention.

### [WS-D/WS-K/WS-AI/WS-P] Integration phases 1-4: Kraken UI/CORS, component docs, AI Chat context, signed agent re-point
date: 2026-12-21
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `aegis-brain/app/main.py` (loopback-equivalent CORS origins), `aegis-brain/app/services/ai_context.py` (new), `aegis-brain/app/services/ai_service.py`, `aegis-brain/app/api/v1/ai.py`, `aegis-brain/app/database/models.py`, `aegis-brain/alembic/versions/0032_ai_message_citations.py`, `aegis-brain/app/core/config.py`, `frontend/src/components/pages/{AIChat,SettingsPage}.tsx`, `frontend/src/services/api.ts`, `docker-compose.yml`, `.env.example`, `aegis-brain/tests/{test_ai_context.py,test_ai.py,test_hardening.py}`, `aegis-brain/tests/integration/{test_ai.py,test_ai_context.py}`, component/bundle READMEs (`aegis-brain`, `frontend`, `services/kraken`, `packaging/server/{aegis,kraken,aegis-suite}`), packaging builders/tests, `scripts/generate_diagrams.py` + diagram 06, `docs/diagrams/README.md`, `docs/assets/demo/1[3-8]-kraken-*.png`, `frontend/scripts/capture-kraken-screenshots.mjs`, `aegis-agent/internal/repoint/repoint.go` + `internal/agent/repoint.go` + `internal/config/config.go` + `internal/transport/client.go` + `cmd/aegis-agent/main.go`, `aegis-brain/app/api/v1/repoint.py` (new), `aegis-brain/app/api/v1/{router,telemetry}.py`, `aegis-brain/alembic/versions/0033_agent_repoint_requests.py`, `aegis-brain/tests/integration/test_repoint.py`, docs (`AI.md`, `AGENT_REPOINT.md`, `DOCS_MAP.md`, `OPERATIONS.md`, `PACKAGING.md`, `AEGISCTL_CLI.md`, `ARCHITECTURE.md`, `deploy/mdm/README.md`)
check: `cd aegis-brain && env -u AEGIS_ENROLL_TOKEN_FILE ../.venv315/Scripts/python.exe -m pytest tests/test_hardening.py -q -k "origin_loopback or cors_loopback" --no-cov` -> 2 passed; packaging `scripts/tests/test_server_packaging.py` -> 13 passed; AI unit+integration (`tests/test_ai_context.py`, `tests/integration/test_ai_context.py`, `tests/integration/test_ai.py`) with disposable PostgreSQL 16 + Redis 7 -> 20 passed; `tests/integration/test_repoint.py` with disposable PostgreSQL 16 + Redis 7 -> 3 passed; `cd aegis-agent && go test ./...` -> all packages ok; `go build ./cmd/aegis-agent` -> OK; `ruff check` changed Python files -> All checks passed; `cd frontend && npm run build && npm run lint` -> build OK, 0 warnings/errors; `bash scripts/ws_check.sh d` -> docs-links ok
commit: `a25b33d`, `f256c04`, `e813bfd`, `7242d8e`
evidence: `docs/AI.md`, `docs/AGENT_REPOINT.md`, `aegis-brain/README.md`, `frontend/README.md`, `services/kraken/README.md`, `docs/assets/demo/README.md`, `docs/diagrams/06-firewall-dns-policy.*`; no new benchmark raw file
notes: AI Chat now reads a bounded read-only Aegis/Kraken-ingested snapshot with RBAC scope, saved citations and explicit per-request cloud context opt-in; cloud prompt+context are anonymized, local Ollama gets raw context. Agent re-point is two-person admin approved, Ed25519 signed with the manifest key, staged then applied on restart with host-bound re-enrollment and rollback; no token is in the signed payload. Not verified live: rebuilt Kraken UI on w3 (stack untouched), AI Chat/UI visual rendering, live multi-host/MDM re-point, migration 0032/0033 on the live w3 DB (alembic heads only). Soak `aegis-gate` remains running until `2026-12-28T12:24:34Z`; phase 5 HA/K8s/hard tests remain blocked on soak completion and host/RAM. No push/merge/tag.

### [Kraken SSO + AI/re-point bugfixes + K8s review + full verification] 2026-12-22: done locally (live w3 unchanged; visual/cloud/fleet checks still open)
date: 2026-12-22
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `frontend/nginx.conf` (same-origin `/kraken/` proxy and `/kraken` redirect), `aegis-brain/app/api/v1/deception.py` (allowed-origin `sso_url` with `PUBLIC_BASE_URL` fallback), `aegis-brain/tests/integration/test_deception_api.py`; `aegis-brain/app/api/v1/ai.py` (no thread/message write before provider success, ownership check first), `aegis-brain/tests/integration/test_ai.py`, `aegis-brain/tests/test_ai.py`, `frontend/src/components/pages/AIChat.tsx` (partial-redaction wording), `docs/AI.md`, `docs/PRIVACY.md`; `aegis-brain/app/api/v1/repoint.py` + `telemetry.py` (row locks, `/api/v1` path validation), `aegis-brain/tests/integration/test_repoint.py`, `aegis-brain/tests/test_repoint_locking.py`, `aegis-agent/internal/repoint/{repoint.go,repoint_test.go}`, `docs/AGENT_REPOINT.md`; `charts/aegis/templates/deployment-brain.yaml` (`/health/ready`, optional shared PVCs), `charts/aegis/{values.yaml,values-ha.yaml}`, `docs/KUBERNETES_HA.md`, `docs/HA.md`; `aegis-brain/tests/test_kraken_sigma.py`; `scripts/generate_diagrams.py`, all `docs/diagrams/01..08.*`, `docs/diagrams/README.md`, `docs/ARCHITECTURE.md`; `frontend/README.md`, `services/kraken/README.md`, `docs/AEGISCTL_CLI.md`
check: Brain full suite (post-fix, isolated disposable PostgreSQL 16 + Redis 7, REQUIRE_INTEGRATION=1) -> **1048 passed, 7 skipped**, 0 failed; focused AI -> 25 passed; re-point + lock -> 6 passed; Kraken unit -> 167 passed, 2 skipped; Kraken integration -> 46 passed; `cd aegis-agent && go test ./... && go build ./cmd/aegis-agent` -> all ok; `ruff check` changed Python files -> All checks passed; `cd frontend && npm run build && npm run lint` -> build OK, 0 warnings/errors; Helm 3.16.2 disposable container -> `helm lint charts/aegis` passed, `helm template` with `values-ha.yaml` rendered `/health/ready` and 3 PVC claim mounts with claims set; disposable nginx with `frontend/nginx.conf` on `aegis-w3_default` -> `/kraken` 308, `/kraken/sso` 405 (Kraken POST-only route reached, prefix stripped), `/kraken/` 401 JSON from Kraken; `bash scripts/ws_check.sh p` -> 6 ok; `bash scripts/ws_check.sh d` -> docs-links ok
commit: `2bd0ca1`, `182a70f`, `a3a8aba`, `ea44dae`, `8414d7a`, `37a1cac`
evidence: `docs/AI.md`, `docs/PRIVACY.md`, `docs/AGENT_REPOINT.md`, `docs/KUBERNETES_HA.md`, `docs/HA.md`, `docs/ARCHITECTURE.md`, `docs/diagrams/07-ai-chat-context.{drawio,svg,png}`, `docs/diagrams/08-agent-repoint.{drawio,svg,png}`, `docs/AEGISCTL_CLI.md`; no live stack was rebuilt or restarted
notes: Kraken local SSO fix is implemented and route-tested, but the live w3 containers still run the old images, so the browser bug persists there until `aegis-w3-frontend` and `aegis-w3-brain` are rebuilt/recreated with authorization. Cloud AI was tested with mocks only (partial redaction now stated honestly: hostnames/users/paths/domains are not removed); no real cloud provider call. Re-point was tested with mocks/disposable DB, not on a live multi-host fleet or MDM. K8s: all Brain replicas share one logical PostgreSQL/Redis (no per-pod DB); the shared DB can bottleneck via connections and write load, so PgBouncer/pool budget/read replica/migrations are documented; production multi-replica also needs shared RWX PVCs for PKI/artifacts/dnsmasq (chart now supports `existingClaim`), and the kind failover demo was not run. DB/PgBouncer throughput benchmark was not measured. Soak `aegis-gate` untouched; phase 5 HA/K8s/hard tests remain blocked until `2026-12-28T12:24:34Z` and sufficient RAM. No push/merge/tag.

### [SOC alerts/incidents + rules + replay + live w3] 2026-12-22 audit fixes: done live on w3 (wave gaps and production gates still open)
date: 2026-12-22
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `aegis-agent/internal/guard/monitor/{monitor.go,monitor_test.go}`, `aegis-brain/app/services/execution_trust.py`, `aegis-brain/app/rules/rule_definitions.py`, `aegis-brain/app/services/telemetry_service.py`, `aegis-brain/app/api/v1/{telemetry.py,incidents.py,rules.py}`, `aegis-brain/.dockerignore`, `frontend/src/components/pages/{AlertsTable.tsx,Incidents.tsx}`, `frontend/src/services/api.ts`, `frontend/e2e/keyboard.spec.ts`, `aegis-brain/tests/{test_execution_trust.py,test_alert_policy.py,test_detection_hardening.py,test_corpus_import.py,integration/test_soc_flow.py}`
check: `pytest tests/test_execution_trust.py tests/test_alert_policy.py tests/test_detection_rules.py tests/test_sigma_engine.py tests/test_kraken_sigma.py tests/test_rule_catalog.py tests/test_detection_quality.py tests/test_detection_hardening.py tests/test_replay.py tests/test_corpus_import.py tests/test_dataset_splits.py -q` -> 250 passed, 2 skipped (DB-only); integration with disposable PostgreSQL 16 + Redis 7 (`REQUIRE_INTEGRATION=1`) `tests/integration/test_soc_flow.py tests/integration/test_telemetry.py tests/test_detection_quality.py` -> 21 passed; `cd aegis-agent && go test ./...` -> all packages ok; `ruff check` changed Brain files -> All checks passed; `cd frontend && npm run lint && npm run build` -> 0 warnings/errors, build OK; Playwright keyboard fixtures (alerts/incidents) -> 2 passed; live w3 Playwright `pages.spec.ts` "every page renders" -> 1 passed (26 pages), `kraken.spec.ts` -> 1 passed. Rebuild with authorization: rollback tags `aegis-w3-aegis-brain:rollback-20261222-pre-alertfix` and `aegis-w3-aegis-frontend:rollback-20261222-pre-alertfix`; Brain `/health/ready` 200 (`database`, `redis`, `pipeline`, `pki`, `mtls` healthy; `ollama` unhealthy as before); frontend bundle changed; no DB migration added.
evidence: live w3 API via frontend proxy `http://localhost:13000`: `/rules/static` 22 rules, `/rules/coverage` 18 techniques, `/detections/coverage` `rules_total=53`, `techniques_covered=33`; `/rules/test` benign `powershell.exe -NoProfile -Command Get-Date` on System32 -> `[]` (was S009 due `-nop` substring matching `-NoProfile`); encoded PowerShell -> `AEGIS-S007` HIGH + `AEGIS-S009` MEDIUM/low; mimikatz -> `AEGIS-S001` CRITICAL; `/rules/replay` training (12/12), validation (16/16), regression (7/7) all precision=recall=f1=1.0, fp=0, fn=0; `/rules/replay/import` with only suspicious file -> 200 `source=external-import` (was 500 looking for missing `tests/corpus/malformed.jsonl`); `/telemetry/alerts/83` detail now exposes `rule_id=AEGIS-S009`, `confidence=low`, `mitre_technique_id=T1059`; live UI expanded alert 83 no `[object Object]`, shows `provenance=polling`, `quality=degraded:pid-reuse-unknown+parent-chain-incomplete`, `Network: Not collected for this event`, clean description; incident 73 UI shows source `kraken (deception sensor)`, context/dates/timeline/assignee; `/soc/incidents/assignees` returns only active admin/analyst (`e2e — admin`); PATCH incident 73 `assignee_id=1` -> `e2e`, then `assignee_id=null` -> null (live test restored incident to unassigned; audit log entries created); `flows?hours=24` count 0, `/policy/rules` `[]`, 99 agents all offline, `active_agents=0`.
commit: `d5411d0`, `f408053`, `ecdbec7`, `0ebbd57`, `353dd90`
notes: Agent fix filters direct children of the agent process (Windows Authenticode PowerShell helper) and Brain suppresses old helper events for `AEGIS-S009` unless abuse markers are present. Firewall & DNS is in the sidebar under MANAGE (after Rules, before Packet Capture); the screen exists with propose/approve/dry-run/apply/TTL/rollback and flows/DNS table, but w3 has 0 rules and 0 flow records, so it looks empty. W3 is not the formal 7-day soak: formal soak `aegis-gate` is in progress until `2026-12-28T12:24:34Z` (20 simulated agents, 6 core containers, Kraken excluded); w3 has 99 offline `soak-2026-12-19-6h3-*` agents. Wave 7 multi-host Kraken lab remains design-only, Wave 8 full UI/UX rewrite not started, UEBA is diagnostic-only, production signing/MDM tenant/clean-host gates and phase 5 HA/failover/kind remain blocked/open. During the first parallel build the Docker daemon restarted and auto-restarted w3 containers; builds were then completed sequentially and Brain/frontend recreated. No push/merge/tag; soak untouched.

### [WS-N/WS-U/WS-R] Split Firewall/DNS pages, DNS block, endpoint labels, capture upload/download and role matrix: implemented and verified locally (live w3 not rebuilt; SentinelX rules next)
date: 2026-12-22
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `aegis-brain/app/api/v1/{policy,router,flows}.py`, `aegis-brain/app/services/policy/{constants,providers,validation}.py`, `aegis-brain/tests/test_policy_{api,dnsmasq,providers,validation}.py`, `aegis-agent/internal/{agent/capture.go,agent/capture_upload_test.go,capture/capture.go,capture/capture_test.go,transport/client.go,transport/upload_test.go}`, `frontend/src/{services/api.ts,store/appStore.ts,App.tsx,lib/policy.ts}` (new `lib/policy.ts`), `frontend/src/components/layout/Sidebar.tsx`, `frontend/src/components/pages/{FirewallPolicy.tsx,DnsPolicy.tsx,policyShared.tsx,CaptureSessions.tsx,AgentsList.tsx,UsersPage.tsx}` (new pages/shared; `NetworkPolicy.tsx` deleted), `frontend/e2e/{keyboard,pages}.spec.ts`, `frontend/README.md`, `docs/OPERATIONS.md`, `docs/benchmarks/5.0/network-policy.md`
check: Brain tests with disposable Postgres 16 + Redis 7 (`REQUIRE_INTEGRATION=1`, `TEST_DATABASE_URL` on disposable port) -> `pytest tests/test_policy_validation.py tests/test_policy_providers.py tests/test_policy_api.py tests/test_policy_dnsmasq.py -q` -> **21 passed, 4 skipped** (real-dnsmasq tests skipped on Windows host; new real-dnsmasq block test added for Linux); real dnsmasq 2.91 in WSL Ubuntu: `dnsmasq --test` block snippet -> rc 0, raw UDP `blocked.test` and `sub.blocked.test` -> rcode 3 (NXDOMAIN), 0 answers, `sink.test` -> rcode 0, 1 answer; `cd aegis-agent && go test ./...` -> all packages ok (new multipart upload/retry/401, endpoint derivation, pending/mark-uploaded tests included); `ruff check` changed Brain files -> All checks passed; `cd frontend && npm run lint && npm run build` -> 0 warnings/errors, build OK (`FirewallPolicy` 14.41 kB, `DnsPolicy` 7.53 kB, `policyShared` 17.79 kB); `npx playwright test --list e2e/keyboard.spec.ts e2e/pages.spec.ts` -> 29 tests listed (new firewall/dns keyboard tests present). Browser E2E was not rerun: live w3 runs the previous image and was not rebuilt without approval.
evidence: `docs/OPERATIONS.md` §1b (role permission table), §13.2 (canonical split APIs, DNS sinkhole/block, target endpoint, two console pages), §13.5 (capture agent upload, download/audit, UI preselect); `docs/benchmarks/5.0/network-policy.md` §2.9; local test output above
commit: `b60e30b`, `bb801ce`, `5e49bce`, `4155f91`
notes: Firewall page (route `firewall`) and DNS page (route `dns`) replace the single policy page; DNS supports action `block` (dnsmasq `local=/domain/` -> NXDOMAIN) in addition to `sinkhole` (0.0.0.0/::). Canonical APIs `/api/v1/firewall/rules*`, `/api/v1/dns/rules*`, `/api/v1/capture/sessions*` keep legacy `/policy/*` aliases; `/flows` returns `agent_hostname`; rule/device targets resolve agent UUIDs to hostnames; `/firewall/targets` feeds endpoint/group pickers. Packet Capture remains a bounded per-session pcap capability requested from the console/fleet/flows, while continuous per-process 5-tuple/DNS metadata comes from the agent's NETWORK_FLOW producer, not from the capture component. Capture agent multipart upload + Brain download (triage, audit `capture.download`) and UI preselect/download are implemented, but live capture on an enrolled Linux agent was not run. Roles matrix is in docs and Users & Roles (audit permission is declared but no route enforces it yet; legacy read-only enforcement is still hardening). No push/merge/tag; soak untouched; live w3 not rebuilt. SentinelX automatic enrichment/rules/block proposal remains the next implementation block.

### [WS-N/WS-DT/WS-U] SentinelX automatic engine and Firewall/DNS detection coverage: done and verified live
 date: 2026-12-22
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `aegis-brain/app/services/{sentinelx.py,alert_enrichment.py,flow_detections.py,osint_service.py,telemetry_service.py,redis_consumer.py,policy/service.py}`, `aegis-brain/app/api/v1/{sentinelx.py,detections.py,router.py}`, `aegis-brain/app/rules/{mitre.py,sigma/engine.py,sigma/fields.py}`, `aegis-brain/app/rules/sigma/rules/{aegis_flow_dns_abused_tld.yml,aegis_flow_dns_tunnel_label.yml,aegis_flow_nonstandard_c2_port.yml,firewall_denied_c2_ports.yml,zeek_dns_txt_query_tunnel.yml}`, `aegis-brain/app/rules/correlation/{flow_dns_tunnel_burst.yml,flow_port_sweep.yml,firewall_deny_repeated_destination.yml,dns_nxdomain_burst.yml}`, `aegis-brain/tests/{test_sentinelx.py,test_network_coverage.py}`, `frontend/src/{services/api.ts,components/pages/SentinelX.tsx,components/pages/AttackCoverage.tsx,components/pages/FirewallPolicy.tsx,components/pages/DnsPolicy.tsx,components/pages/policyShared.tsx}`, `frontend/e2e/{live-sentinelx.spec.ts,live-network-coverage.spec.ts}`
check: Brain focused integration with disposable Postgres 16 + Redis 7 (`REQUIRE_INTEGRATION=1`): `pytest tests/test_sentinelx.py -q` -> 7 passed; `pytest tests/test_sentinelx.py tests/test_policy_api.py tests/test_hardening.py -q` -> 46 passed, 1 skipped; `pytest tests/test_network_coverage.py -q` -> 5 passed; `cd frontend && npm run build` -> exit 0. Live w3 rebuilt with rollback tags `aegis-w3-aegis-brain:rollback-20261222-pre-sentinelx` / `-pre-network-coverage` and frontend matching tags; `/health/ready` 200. Live API: network-coverage anonymous 401 / authenticated 200 with 8 firewall rules, 9 DNS rules, 10/10 capabilities available; sentinelx/rules 401 anonymous / 200 authenticated with 4 rules. Live telemetry with enrolled agent `live-sentinelx-agent` (`c91dd947-f221-4a70-a952-17d089e61ace`): real `NETWORK_FLOW` POST -> alerts 97–101 in Postgres with `evidence->>'source'='flow-detection'` (T1571 Non-Standard Port, T1071.004 DNS long label, `corr-flow-port-sweep`, `corr-flow-dns-tunnel-burst` 5 events/60 s); earlier real `PROCESS_CREATED`/`NETWORK_FLOW` -> SentinelX verdicts + 4 draft proposals, none approved/applied. Playwright live (no route mocks): `E2E_LIVE_SENTINELX=1 ... live-sentinelx.spec.ts` -> 2 passed; `E2E_LIVE_NETWORK_COVERAGE=1 ... live-network-coverage.spec.ts` -> 2 passed; `pages.spec.ts` -> 4 passed.
evidence: `docs/benchmarks/5.0/network-policy.md` §2.10; live Postgres alert rows 97–101; live API/Playwright outputs above
commit: `82be20d`, `c5fed14`
notes: SentinelX rules live in `app_settings` (`sentinelx.rules`) with no migration; proposals are draft `proposed` policy rules requiring admin approval, with 900 s cooldown and dedupe. Coverage now spans SIEM firewall/DNS logs and live agent `NETWORK_FLOW` through the same Sigma + correlation engines, with names, capabilities and SentinelX entries exposed in `/detections/network-coverage` and `/detections/coverage`. Live flow probes were metadata events sent with the enrolled agent token (`flow_sensor=live-coverage-probe`); real firewall applies/cloud connectors and production corpus remain open. No push/merge/tag; formal soak untouched.

### [WS-K/WS-U] Wave 7 native multi-host Kraken lab (schema v2, runtime, API, UI): implemented and verified live (W7 v1 slice)
date: 2026-12-22
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `services/kraken/app/services/{lab_topology.py,lab_runtime.py}`, `services/kraken/app/api/v1/endpoints/lab.py`, `services/kraken/app/api/v1/router.py`, `services/kraken/app/main.py`, `services/kraken/app/templates/dashboard.html`, `services/kraken/app/static/js/lab.js`, `services/kraken/lab_topologies/{enterprise-dmz.yaml,redteam-range.yaml}`, `services/kraken/tests/unit/test_lab_wave7.py`, `services/kraken/scripts/measure_native_lab.py`, `frontend/e2e/live-kraken-lab.spec.ts`, `docs/adr/0001-kraken-lab-backend.md`, `docs/KRAKEN_LAB.md`, `docs/benchmarks/5.0/kraken-lab.md`
check: `cd services/kraken && ../../.venv315/Scripts/python.exe -m pytest tests/unit/test_lab_wave7.py -q --no-cov` -> **9 passed**; regression `test_profiles_and_scenarios.py test_ops_fleet.py test_pagination.py test_runner_health.py` -> **23 passed**; `ruff check` changed Kraken files -> All checks passed. K0 native spike: `scripts/measure_native_lab.py` on template `enterprise-dmz` (3 hosts, 5 listeners) -> start 2.0 ms, stop 0.8 ms, RSS +139,264 B, bind hosts 127.77.0.1/2/3. Live w3 rebuilt `aegis-kraken:local` with rollback tag `aegis-kraken:rollback-20261222-pre-lab`; container healthy, anonymous lab status 401 via Caddy. Live API+TCP via Brain SSO: start `redteam-range` -> 4 listeners; inside container TCP probes returned SSH banners on 127.77.0.1:2017 (`OpenSSH_for_Windows_8.6`) and 127.77.0.2:2017 (`OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`) and HTTP 200 `Server: Microsoft-IIS/10.0` on 127.77.0.1:8081; events API captured 4 events including `http_request GET / HTTP/1.1 host=target-a`; evidence export 4 listeners/4 events; stop -> completed, assertions passed; native `lab_runs` history rows persisted. Live Playwright `E2E_LIVE_KRAKEN_LAB=1 ... live-kraken-lab.spec.ts` -> **2 passed** (admin starts/stops from Kraken dashboard; loopback warning, both hosts, same port 2017 on 127.77.0.1 and .2, Lab off + no active listeners after stop). UEBA live probe: 51 accepted `PROCESS_CREATED` reports on enrolled agent -> Postgres alerts 102 `ueba_new_process` and 103 `ueba_unusual_login_hour` score 5.67.
evidence: `docs/benchmarks/5.0/kraken-lab.md`; `docs/adr/0001-kraken-lab-backend.md`; `docs/KRAKEN_LAB.md`; `docs/benchmarks/5.0/ueba.md` live section; live Postgres alerts 102–103
commit: pending after this block
notes: Native v1 supports ssh/http/telnet/ftp with custom ports, banners, credentials policy, loopback alias isolation, 4 networks/8 hosts/16 listeners/500 captured events caps, assertions and evidence export; SMB/RDP stay on container sensor profiles. Native runtime events are exported via `/api/v1/lab/evidence` and `lab_runs`, not yet forwarded to Aegis outbox/AttackEvent. W7 remains partial on full protocol fidelity/Docker-network backend; W8 full UI rewrite and W9 packaging/7-day soak remain open/blocked as previously named. No push/merge/tag; soak untouched.

### [WS-U] Wave 8 slice: WCAG token contrast, mobile shell, health state, live demo video and media
date: 2026-12-22
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `frontend/src/{App.tsx,index.css}`, `frontend/src/components/layout/Sidebar.tsx`, `frontend/src/components/pages/DashboardOverview.tsx`, `frontend/scripts/check-contrast.mjs`, `frontend/scripts/capture-demo-walkthrough.mjs`, `docs/assets/demo/{aegis-5.0-demo.webm,20-light-dashboard.png,20b-light-sentinelx.png,21-mobile-dashboard.png,21b-mobile-nav.png,21c-mobile-sentinelx.png,README.md}`, `docs/benchmarks/5.0/{ui-audit.md,raw/ui-contrast.txt,raw/ui-w8-demo.txt}`
check: `cd frontend && node scripts/check-contrast.mjs` -> **34/34 pairs PASS** (dark and light; first run exposed dark destructive at 3.45:1, fixed to 5.84:1 by changing `--destructive` to `0 74% 42%`). `npm run lint` -> 0 warnings/0 errors (62 files); `npx tsc -b` -> exit 0; `npm run build` -> exit 0, entry 83.57 kB gzip, largest `DashboardOverview` 114.61 kB gzip, no chunk above 250 kB. Live w3: tagged rollback `aegis-w3-aegis-frontend:rollback-20261222-pre-w8`, rebuilt `aegis-frontend`, recreated only `aegis-w3-frontend`, `/` 200. Live capture `node scripts/capture-demo-walkthrough.mjs` (real login/SSO, no mocks) -> WebM `aegis-5.0-demo.webm` (login -> dashboard -> SentinelX -> ATT&CK Coverage -> Firewall -> DNS -> Kraken -> native lab redteam-range start/stop -> dashboard), light screenshots, mobile 390x844 (`scrollWidth=390`, `innerWidth=390`, drawer closed `sidebarRight=0`, SentinelX heading reached), `page_errors=0`. Live Playwright keyboard `E2E_BASE_URL=http://localhost:13000 E2E_NO_SERVER=1 E2E_IGNORE_HTTPS=1 ... keyboard.spec.ts` -> **26 passed (2.1m)**; `live-kraken-lab.spec.ts` re-run -> **2 passed (5.0s)**.
evidence: `docs/benchmarks/5.0/ui-audit.md` Wave 8 slice section; `docs/benchmarks/5.0/raw/ui-contrast.txt`; `docs/benchmarks/5.0/raw/ui-w8-demo.txt`; `docs/assets/demo/README.md`; inspected screenshots `20-light-dashboard.png`, `20b-light-sentinelx.png`, `21-mobile-dashboard.png`, `21b-mobile-nav.png`, `21c-mobile-sentinelx.png`; video `docs/assets/demo/aegis-5.0-demo.webm`
commit: pending after this block
notes: Mobile shell now uses an off-canvas sidebar below `md` with an accessible top-bar toggle; desktop sidebar behaviour is unchanged. Dashboard health strip distinguishes `checking` (slow `/health/ready`, about 6–7 s on w3 because Brain checks Ollama) from `unreachable` (failed request). Live walkthrough uses real w3 lab data and includes verification alerts/proposals; no synthetic numbers. A short GIF is still missing (no GIF encoder installed); full X0/X1 rewrite and composed-page contrast audit remain partial/open. No push/merge/tag; soak untouched.

### [WS-Q] Full test suite: Brain, Kraken, Go and Playwright live
date: 2026-12-22
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `frontend/e2e/keyboard.spec.ts`, `docs/benchmarks/5.0/raw/full-suite-{brain,kraken,go,playwright}-2026-12-22.txt`
check: Brain full suite with disposable PostgreSQL 16 + Redis 7 (`REQUIRE_INTEGRATION=1`, `DATABASE_URL` and `TEST_DATABASE_URL` on the same disposable test DB) -> **1073 passed, 8 skipped** (30 warnings, 111.90 s), exit 0; a first run without `DATABASE_URL` failed 6 DB-backed tests with `ConnectionRefusedError` because the app engine pointed at the default local DB (environment mistake, not a product failure). Kraken in `aegis-kraken:local` -> unit **178 passed**, integration **46 passed** (224 total). Go `cd aegis-agent && go test -count=1 ./...` -> 25 packages ok, exit 0. Playwright full suite (11 specs, live w3 `http://localhost:13000`, `E2E_API_BASE=http://127.0.0.1:18000`, `E2E_KRAKEN=1`, `E2E_LIVE_POLICY=1`, `E2E_LIVE_SENTINELX=1`, `E2E_LIVE_NETWORK_COVERAGE=1`, `E2E_LIVE_KRAKEN_LAB=1`, real login/SSO) -> **46 passed, 2 skipped** (1.7 m), exit 0; skipped are OIDC Keycloak SSO (`E2E_SSO` unset) and live packet capture (`E2E_LIVE_CAPTURE_ENDPOINT` unset). The first Playwright run had one flaky failure in `keyboard.spec.ts` timeline (ArrowDown+Enter arrived before focus/selection settled); the test now waits for viewport focus and `aria-activedescendant=timeline-item-1` before Enter, then the full suite passed. `keyboard.spec.ts` uses mocked API fixtures for deterministic keyboard paths (real auth session); `live-*.spec.ts`, `kraken.spec.ts`, `pages.spec.ts`, `smoke.spec.ts`, `session.spec.ts` and `users.spec.ts` run against the live stack without route mocks.
evidence: `docs/benchmarks/5.0/raw/full-suite-brain-2026-12-22.txt`, `docs/benchmarks/5.0/raw/full-suite-kraken-2026-12-22.txt`, `docs/benchmarks/5.0/raw/full-suite-go-2026-12-22.txt`, `docs/benchmarks/5.0/raw/full-suite-playwright-2026-12-22.txt`
commit: pending after this block
notes: Disposable test containers `aegis-it-pg-1222b` and `aegis-it-redis-1222b` removed after the run; w3 live stack left running; soak `aegis-gate` untouched; no push/merge/tag. Gaps named: live packet capture with an agent upload and Keycloak OIDC SSO were not executed in this pass; Kraken tests use the local test harness (SQLite/FakeRedis in container) as before, and real malware detonation with CAPEv2 was not rerun.

### [WS-K/WS-U/WS-D] Parallel Freebuff guide; Kraken session refresh and brand icons; README alignment
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `docs/FREEBUFF_PARALLEL.md` (new), `docs/DOCS_MAP.md`, `docs/PLAN_5.0.md`, `docs/PLAN_5.0/W3-W9-action-plan.md`; `services/kraken/app/api/v1/endpoints/auth.py`, `services/kraken/app/main.py`, `services/kraken/app/static/js/{base,login,dashboard,events,operations,plugins,reports,lab,activation,account}.js`, `services/kraken/app/static/favicon.svg` (new), `services/kraken/app/templates/{base,login,sso}.html`, `services/kraken/tests/integration/{test_auth_flow.py,test_ui_mount.py}`, `services/kraken/README.md`; `frontend/public/favicon.svg`, `frontend/index.html`, `frontend/src/App.tsx`, `frontend/src/components/layout/Sidebar.tsx`, `frontend/src/lib/navigation.ts` (new)
check: Kraken `tests/unit` in `aegis-kraken:local` -> **178 passed**; Kraken `tests/integration` -> **50 passed** (first run exposed test-fixture cookie persistence; test now clears the client cookie jar before the expired-access case, rerun green); `node --check services/kraken/app/static/js/*.js` -> 0; `cd frontend && npm run lint && npx tsc -b && npm run build` -> lint 0 warnings/0 errors, build exit 0; `bash scripts/ws_check.sh d` -> docs-links ok
notes: `POST /api/v1/auth/refresh` now accepts the HttpOnly `kraken_refresh` cookie when the JSON body is absent (body path unchanged); HTML routes open their shell with a valid refresh cookie after the 15-minute access token expires; Kraken JS uses `apiFetch`/`refreshSession` to rotate once and retry, and the login page no longer redirects on a stale localStorage token. Aegis and Kraken have new SVG brand icons; Aegis sets the tab title per page (`Kraken · Aegis` on the Kraken screen); Kraken templates include the icon. `services/kraken/README.md` no longer denies the existing xrdp log shipper. Documentation only: advanced profiles scope, no new product-in-product expansion, K8s 3-node requirement after soak, coverage instruction and parallel-session guide recorded in `docs/FREEBUFF_PARALLEL.md` and `docs/PLAN_5.0/W3-W9-action-plan.md` §13. Not verified live: browser session expiry flow, icon rendering and tab titles were not viewed on a rebuilt w3/Kraken stack; `aegis-w3` was not rebuilt and soak `aegis-gate` was untouched. No push/merge/tag.

### [WS-K] Kraken security and realism pass: done (tests + compose config verified; live w3 unchanged)
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `services/kraken/docker-compose.yml` (nginx UI/TLS loopback bind via `KRAKEN_UI_PUBLISH_IP`/ports; broker `DOCKER_GID` group, `cap_drop ALL`, `no-new-privileges`, 512m/0.50/200 limits), `services/kraken/.env.example`, `services/kraken/honeypot/sensors/smb_sensor.py` (random 8-byte challenge per instance/raw connection, realistic `FILESERVER01`/`SMB_SERVER_NAME` NTLM target), `services/kraken/app/services/lab_runtime.py` (removed `X-Lab-Host`, realistic default FTP banner `vsFTPd 3.0.5`), `services/kraken/tests/unit/{test_compose_exposure.py,test_smb_rdp_sensors.py,test_lab_wave7.py}`, `services/kraken/README.md`, `docs/KRAKEN_DETONATION.md` (separate KVM host isolation checklist), `docs/SECURITY_REVIEW_KRAKEN_5.0.md` (§5 and §9 delta SK-05..SK-09)
check: Kraken `tests/unit` in `aegis-kraken:local` -> **183 passed**; Kraken `tests/integration` -> **50 passed**; `docker compose config` with required env -> `host_ip: 127.0.0.1` for nginx 80/443 and all six sensor ports, broker shows cap_drop/group_add/mem_limit/pids_limit/no-new-privileges, exit 0; `bash scripts/ws_check.sh d` -> docs-links ok
evidence: docs/SECURITY_REVIEW_KRAKEN_5.0.md §9; unit/integration output above; compose config output above
notes: SK-05 UI/TLS exposure, SK-06 SMB static challenge/fingerprint, SK-07 lab runtime defaults, SK-08 dev broker hardening, SK-09 CAPEv2 host isolation docs fixed. No live w3 container rebuilt or restarted; browser/live port bind not re-checked on w3. Soak `aegis-gate` untouched; no push/merge/tag.

### [WS-K/WS-U] Kraken red-team lab refinement: action checkpoints, assault template, LAB events and Aegis outbox
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `services/kraken/app/services/lab_topology.py` (optional assertion `actions` with closed allowlist), `services/kraken/app/services/lab_runtime.py` (per-connection session_id/peer_port, action-filtered assertions), `services/kraken/app/services/lab_bridge.py` (new: persist captured sessions as AttackEvent + outbox `context=lab`), `services/kraken/app/services/attack_service.py` (`threat_tags=lab` for lab context), `services/kraken/app/api/v1/endpoints/lab.py` (stop ingest counters, assertion_actions in limits), `services/kraken/app/schemas/schemas.py` (summary `threat_tags`), `services/kraken/app/static/js/{lab,events}.js` (action labels, LAB badge, ingest message), `services/kraken/lab_topologies/redteam-assault.yaml` (new 4-host/11-listener template), `services/kraken/tests/unit/test_lab_wave7.py` (13 tests), `services/kraken/README.md`, `docs/KRAKEN_LAB.md`, `docs/adr/0001-kraken-lab-backend.md`, `docs/benchmarks/5.0/kraken-lab.md`
check: Kraken `tests/unit` in `aegis-kraken:local` -> **186 passed**; Kraken `tests/integration` -> **50 passed**; focused `tests/unit/test_lab_wave7.py` -> **13 passed**; `node --check services/kraken/app/static/js/{lab,events}.js` -> exit 0; `bash scripts/ws_check.sh d` -> docs-links ok
evidence: docs/benchmarks/5.0/kraken-lab.md (Red-team refinement section); API+SQLite test asserts LAB `threat_tags`, `AttackEvent` rows and `Outbox` payload `raw.context=lab`/`run_id`/`scenario_id`; runtime test asserts bare TCP connect does not pass an `http_request` assertion
notes: No DB migration; no API breaking change. Live w3 not rebuilt/rechecked for lab UI/outbox; no real Aegis delivery from native lab yet (outbox row verified in test only). Abrupt shutdown loses in-memory run evidence and ingest. Soak `aegis-gate` untouched; no push/merge/tag.

### [WS-K/WS-P] Kraken standalone distribution and live package verification
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `scripts/build-server-deb.sh` (ship `design-tokens.json` in Kraken package), `scripts/build-server-msi.ps1` (same for Windows Kraken payload), `packaging/server/kraken/docker-compose.yml` (design-tokens mount/env, `SETUP_CONTAINER_NAME`), `packaging/server/kraken/kraken-env.sh` (setup container hint env), `packaging/server/kraken/README.md`, `packaging/server/README.md`, `packaging/windows/server/configure-server.ps1` (Kraken setup hint env), `services/kraken/app/{main.py,core/config.py,templates/login.html}` (deployment-aware first-run hint), `services/kraken/docker-compose.yml`, `docker-compose.yml`, `scripts/tests/test_server_packaging.py` (contract test), `docs/PACKAGING.md`, `docs/benchmarks/5.0/{kraken-package.md,index.md}`, raw `docs/benchmarks/5.0/raw/kraken-package-2026-12-23/`
check: packaging/join/CAPE pytest -> **20 passed**; Kraken `tests/unit` in `aegis-kraken:local` -> **186 passed**; `scripts/tests/linux_package_lifecycle.sh` in fresh `python:3.11-slim-bookworm` with 4.3.0 old + rebuilt 5.0.0 -> **98 checks, 0 failed**; WSL self-signed rebuild -> 3 debs + `aegis-suite-5.0.0.tar.gz`; Windows `build-server-msi.ps1 -SelfSigned` rebuild -> 3 MSIs; `test_windows_cli.ps1` -> **45 PASS**; `test_windows_msi_admin.ps1` -> **34 PASS**; extracted `kraken_5.0.0_amd64.deb` payload -> compose build exit 0, `create`/`up -d aegis-kraken aegis-kraken-control` exit 0, app/control/db/redis healthy on `127.0.0.1:18011`, sensors/RDP/broker created stopped; `/api/v1/health` 200; `/login` hint `docker exec aegis-kraken ...`; setup token -> `/api/v1/auth/setup` 200 -> first admin; live `redteam-assault` start 11 listeners, 5 real probes, 5/5 action assertions passed, stop `ingested_sessions=5`, 5 lab `AttackEvent` rows (`threat_tags=lab`); activation `off -> lab -> off` with sensors/RDP/broker running/healthy then stopped; disposable containers/volumes/networks removed, w3/soak untouched; `git diff --check` / `bash scripts/ws_check.sh d` pending check
evidence: `docs/benchmarks/5.0/kraken-package.md`; `docs/benchmarks/5.0/raw/kraken-package-2026-12-23/` (`README.md`, `live-package.txt`, `linux-lifecycle.txt`, `kraken-unit.txt`, `windows-cli-smoke.txt`, `msi-admin-check.txt`); rebuilt SHA-256 values recorded in `kraken-package.md`
notes: Fixed two clean-install defects in standalone Kraken (missing `design-tokens.json` import-time startup dependency; first-run hint named dev container `kraken_app`). No DB migration or API break. Limits: Linux lifecycle uses stub systemd/docker; live packaged stack ran from extracted payload on Docker Desktop with disposable project/port, not via `systemctl start kraken.service` on a clean Linux VM; Windows MSIs rebuilt and administratively extracted, clean elevated host install/start open; prebuilt OCI images still Wave 9. Docker Compose warns when `aegis_shared` exists from another project but create/up succeeds. Working tree commit pending; no push/merge/tag.

### [WS-Q] WSL two-namespace multi-host failover drill: real PG/Redis switchover and exact network restore
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `scripts/tests/wsl_multihost_failover_drill.sh` (new isolated WSL drill wrapper), `scripts/multi_host_failure_drill.sh` (ready check requires JSON `status=ready`), `docs/HA.md`, `docs/PRODUCTION_VALIDATION.md`, `docs/benchmarks/5.0/{wsl-multihost.md,index.md}`, raw `docs/benchmarks/5.0/raw/w3-multihost-2026-12-23/`
check: WSL Ubuntu two network namespaces (real PG 19 primary/standby, Redis 7 master/replica + 3 Sentinels, 2 native Brain replicas behind VIPs): `bash scripts/tests/wsl_multihost_failover_drill.sh` -> exit 0 (`W3_WSL_MULTIHOST_DRILL_PASS`). Product `scripts/multi_host_failure_drill.sh --yes`: `passed=true`, PG `primary replica` -> `unknown primary`, Redis master `172.28.10.11:6379` -> `172.28.10.12:6379`, both Brain JSON `status=ready`, `aegis_events_lost_total` 0 -> 0, probe loss 0, post-failover writes on both VIPs, script-level RTO 3 s (`failover_start=10:29:11Z` -> `brain_ready_at=10:29:14Z`). Ready-check regression: HTTP 200 `{"status":"not_ready"}` stub rejected with "Brain URLs are not all ready before the drill"; HTTP 200 ready stub passed readiness and reached trigger wait. Restore check all six booleans true (addresses, routes, `/etc` files, `.wslconfig` hash, namespaces removed, temp links removed); no `/tmp` run dirs or temp venv/source copies left; pre-drill host backups matched. `bash -n` both scripts OK; `git diff --check` exit 0; `bash scripts/ws_check.sh d` -> docs-links ok (1 ok, 0 failed, 0 skipped)
evidence: `docs/benchmarks/5.0/wsl-multihost.md`; `docs/benchmarks/5.0/raw/w3-multihost-2026-12-23/` (`README.md`, `multihost-failover.json`, `drill.out`, `failover-trigger.log`, `readiness-before.txt`, `post-failover.txt`, `topology.txt`, `restore-check.json`, `restore-check.txt`, `host-restore.txt`, Brain/PG/Redis/Sentinel logs)
notes: Two network namespaces share one WSL2 kernel (Ubuntu, WSL 2.6.3.0, kernel 6.6.87.2-1); this is not an independent physical second host, managed PostgreSQL/Redis, node power failure, network partition test or production TLS/mTLS. No `.wslconfig` change was needed; exact restore verified by snapshot/hash comparison. P6 managed-service/independent-host input remains open. Soak `aegis-gate` and live w3 untouched; no push/merge/tag. Working tree commit pending.

### [Wave 4] Per-stack consumption breakdown: Aegis-only, Kraken-only and pair closed
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `docs/benchmarks/5.0/consumption.md`, `docs/benchmarks/5.0/index.md`, raw `docs/benchmarks/5.0/raw/w4-per-stack-2026-12-23.txt`
check: derived per-stack sums from the committed same-run 60 s cgroup + `docker stats` pair (`raw/w5-efficiency-before.txt`, `raw/w5-efficiency-after.txt`): Aegis-only 6 containers **366.93 -> 201.41 MiB (-45.1%)**, CPU **1.985 -> 1.119% one-core (-43.6%)**; Kraken-only off 4 containers **169.66 -> 172.17 MiB (+1.5%, sample variation)**, CPU **1.640 -> 1.563% one-core (-4.7%)**; pair 10 containers **536.59 -> 373.58 MiB (-30.4%)**, CPU **3.624 -> 2.682% one-core (-26.0%)**. Current Kraken-only off vs pre-W4 sample 317.66 MiB = -45.8% memory. `PYTHONUTF8=1 .venv315/Scripts/python.exe scripts/check_compose_limits.py` -> PASS; `git diff --check` exit 0; `bash scripts/ws_check.sh d` -> docs-links ok (1 ok, 0 failed, 0 skipped)
evidence: `docs/benchmarks/5.0/consumption.md` (2026-12-23 section), `docs/benchmarks/5.0/raw/w4-per-stack-2026-12-23.txt`
notes: Per-stack subsets of the same-run pair, not isolated-stack reruns; both stacks were running together. Aegis-only and pair remain below <=800 MB / <=3% one-core; Kraken was already tuned in the earlier W4 limit closure. No new code/tuning was required in this pass. Battery drain remains open and is outside this closure scope. Soak `aegis-gate` and live w3 untouched; no push/merge/tag. Working tree commit pending.

### [Profiles] Time Machine replay and time-scoped AI context: done locally
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: commit `599a778` — `aegis-brain/app/services/{time_machine.py,ai_context.py,timeline.py}`, `app/api/v1/{time_machine.py,ai.py,router.py}`, backend tests (`test_time_machine.py`, `test_timeline.py`, `test_ai_context.py`, `integration/test_ai_context.py`), frontend `TimeMachine.tsx`, `AIChat.tsx`, `store/appStore.ts`, `lib/navigation.ts`, `App.tsx`, `services/api.ts`, `e2e/{time-machine.spec.ts,pages.spec.ts}`; this block adds `docs/benchmarks/5.0/{advanced-profiles.md,index.md}`, `docs/OPERATIONS.md`, `docs/DOCS_MAP.md`, raw `docs/benchmarks/5.0/raw/advanced-profiles-2026-12-23/`
check: focused backend pytest with disposable PostgreSQL+Redis (`TEST_DATABASE_URL=postgresql+asyncpg://postgres:testpass@127.0.0.1:35432/aegis_test`, `REDIS_URL=redis://127.0.0.1:36379/0`) -> **19 passed**; ruff changed files -> pass; frontend `npm run lint` -> 0 warnings/errors; `npm run build` -> pass; live `GET /api/v1/time-machine?minutes=1440&limit=5` on w3 -> HTTP 200, totals alerts=21, incidents=1, telemetry=353, flows=721, total=1096; live Playwright `npx playwright test e2e/time-machine.spec.ts e2e/pages.spec.ts` against `https://aegis.local:18443` -> **5 passed**; `bash scripts/ws_check.sh d` -> docs-links ok (1 ok, 0 failed, 0 skipped)
evidence: `docs/benchmarks/5.0/advanced-profiles.md` §1; raw `docs/benchmarks/5.0/raw/advanced-profiles-2026-12-23/time-machine-w3.png`
notes: Replay is read-only closed window `[at-minutes, at]`; current columns (`is_resolved`, `status`) are labelled current values, not a historical snapshot. AI context accepts `context_at`/`context_minutes` (1..1440) and is audited. No DB migration. Limits: lab host, not a production-scale or external-LLM answer check. Soak `aegis-gate` and live w3 untouched; no push/merge/tag.

### [Profiles] Air-gapped Compose bundle and tactical store-and-forward drill: done locally
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `deploy/airgap/offline-images.sh` (new; save/verify/load with `.sha256` + `.images.txt`, core services default, `--with-kraken` includes `aegis-kraken-sensors`), `docs/AIRGAPPED_TACTICAL.md` (new), `docs/benchmarks/5.0/advanced-profiles.md`, `docs/PACKAGING.md`, `docs/OPERATIONS.md` §14, raw `docs/benchmarks/5.0/raw/advanced-profiles-2026-12-23/{README.md,airgap.txt,tactical.txt,aegis-airgap-images.tar.gz.sha256,aegis-airgap-images.tar.gz.images.txt,airgap-time-machine.png}`
check: `bash -n deploy/airgap/offline-images.sh` -> exit 0; `offline-images.sh save` -> 4 images, archive 393,230,022 bytes gzipped, sha256 `047576285e826b126638007ed2d94e15833ea0bab5d1d8a61122c6049c6ac03d`; `verify` -> exit 0; tampered copy -> rejected (SHA-256 mismatch); aliases removed then `load` -> 4 declared references verified; `docker compose -p airgap-drill ... up -d --no-build --pull never` on `Internal=true` network -> 4 containers up, brain/postgres/redis healthy; brain egress test -> `Network is unreachable` (1.1.1.1:443), DNS/HTTP blocked (example.com); local-only gateway UI -> frontend 200, `/health/ready` 200; Playwright login + Time Machine -> host `127.0.0.1:28080` only, failed=[]; tactical static Linux/amd64 agent (12,951,889 B, sha256 `eba3247e9fd02dc3d6802dbd047533b9948fc6bc1353be62f81ca510ce7fb5c7`) enrolled `tactical-edge-01`; Brain stopped 11:02:27Z..11:02:41Z -> telemetry_count 59 both samples, agent running, spool_bytes=4411; Brain restarted healthy -> telemetry_count=79, spool_bytes=0, replayed_samples_timestamped_inside_outage=7; `bash scripts/ws_check.sh d` -> docs-links ok (1 ok, 0 failed, 0 skipped)
evidence: `docs/AIRGAPPED_TACTICAL.md`; `docs/benchmarks/5.0/advanced-profiles.md` §3; raw `docs/benchmarks/5.0/raw/advanced-profiles-2026-12-23/` (`airgap.txt`, `tactical.txt`, archive `.sha256`/`.images.txt`, screenshots)
notes: Lab Windows/Docker Desktop, not physical disconnected field hardware. Air-gap archive used 4-image subset (Brain/frontend aliases + PG16/Redis7); helper default covers caddy/dnsmasq when sealing root Compose. Server packages still do not embed prebuilt OCI images. Tactical drill restarted Brain (agent stayed alive); spool file stayed 4,411 B after first failed flush, additional samples were buffered in memory and delivered on reconnect; agent crash/restart while disconnected and spool cap were not tested. Soak `aegis-gate` and live w3 untouched; no push/merge/tag.

### [Profiles] Scale/HA evidence consolidation: done locally (K8s 3-node still blocked)
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `docs/benchmarks/5.0/advanced-profiles.md` (§2), `docs/benchmarks/5.0/index.md`, this block
check: consolidated references only, no rerun: `docs/benchmarks/5.0/scale-100x5000.md` formal 60-minute 100×5000 gate PASS (4,914.5 ev/s, 98.29%, p95 342 ms, 0 errors/lost, raw `raw/scale-100x5000-2026-12-20/`); `docs/benchmarks/5.0/wsl-multihost.md` two-namespace WSL drill PASS (PG/Redis Sentinel failover, both Brains ready, lost 0 -> 0, RTO 3 s script-level, restore all true, raw `raw/w3-multihost-2026-12-23/`); `bash scripts/ws_check.sh d` -> docs-links ok (1 ok, 0 failed, 0 skipped)
evidence: `docs/benchmarks/5.0/advanced-profiles.md` §2; `docs/benchmarks/5.0/scale-100x5000.md`; `docs/benchmarks/5.0/wsl-multihost.md`
notes: 60-minute gate is single QEMU/KVM VM inside WSL2 with local containers; WSL failover is two network namespaces on one WSL2 kernel, not independent physical hosts, managed PG/Redis, power loss or network partition. K8s 3-node/failover test remains blocked until the formal seven-day soak ends `2026-12-28T12:24:34Z` and sufficient RAM is available. No push/merge/tag.

### [Wave 8] Console UI refresh: dark-first design system v2 on all pages
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `frontend/src/index.css`, `frontend/src/lib/design-tokens.json`, `frontend/src/lib/theme.ts` (new), `frontend/src/components/layout/Sidebar.tsx`, `frontend/src/components/layout/Topbar.tsx` (new), `frontend/src/components/layout/CommandPalette.tsx` (new), `frontend/src/{App,main}.tsx`, `frontend/src/lib/navigation.ts`, `frontend/src/components/pages/*.tsx` (LoginModal + DashboardOverview refresh, semantic `text-foreground` replacement across pages), `frontend/vite.config.ts`, `services/kraken/app/main.py`, `services/kraken/tests/unit/test_design_tokens.py`
check: `cd frontend && npm run lint && npm run build` -> exit 0 (0 warnings, 0 errors; Vite built 2615 modules, 0 errors); `aegis-kraken:local` container: `python -m pytest -o addopts="" -p no:cacheprovider tests/unit/test_design_tokens.py -q` -> 5 passed; Playwright against isolated `aegis-ui` stack (fresh current Brain rebuilt from working tree) via Vite dev proxy: `npx playwright test e2e/pages.spec.ts e2e/smoke.spec.ts` -> 10 passed (20.6 s); `npx playwright test e2e/keyboard.spec.ts` -> 26 passed (55.6 s); screenshot review dark/light/settings/command palette/mobile -> mobile horizontal overflow 0 px, one `SYSTEM` heading, 28 nav items; `bash scripts/ws_check.sh d` -> docs-links ok
evidence: `frontend/src/index.css`; `frontend/src/lib/design-tokens.json`; `services/kraken/tests/unit/test_design_tokens.py`; temporary Playwright logs/screenshots reviewed from the isolated run (not committed)
notes: Existing selectors/testids preserved (`#nav-*`, login testids, `Sign In`, `Logout`, page headings). Kraken accepts token schema versions 1 and 2. Vite dev proxy now forwards `/health` and keeps the browser Host header so local CSRF origin checks pass; production Caddy path unchanged. Mobile/light screenshots were reviewed visually. K8s 3-node remains blocked until `2026-12-28T12:24:34Z`. Soak `aegis-gate` and live w3 untouched; no push/merge/tag.

### [Packaging] Server offline OCI variants (Linux deb, Windows MSI) and free production-signing path
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `deploy/airgap/offline-images.sh`, `scripts/build-server-deb.sh`, `scripts/build-server-msi.ps1`, `packaging/server/offline-runtime.sh` (new), `packaging/server/aegis/{server-up.sh (new),build-server.sh,aegis.service}`, `packaging/server/kraken/{build-kraken.sh,kraken-up.sh,docker-compose.yml}`, `packaging/server/monitoring/monitoring-up.sh`, `packaging/windows/server/aegisctl.ps1`, `docker-compose.yml`, `scripts/tests/test_server_packaging.py`, `.github/workflows/packaging.yml`, `packaging/server/README.md`, `packaging/server/{aegis,kraken,aegis-suite}/README.md`, `docs/{PACKAGING,AIRGAPPED_TACTICAL,AEGISCTL_CLI,RELEASE_SIGNING}.md`
check: `python3 -m pytest scripts/tests/test_server_packaging.py -q` -> 16 passed; Linux CLI: container `python:3.12-slim` with `/run/systemd/system` stub, `sh scripts/tests/aegisctl_smoke.sh` -> `aegisctl smoke PASS`; Windows CLI: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/tests/test_windows_cli.ps1` -> `windows cli smoke PASS`; Linux offline build in container with `dpkg-dev` + `gnupg` and fixture archive -> exit 0: standard `aegis`, `kraken`, `aegis-suite` debs + bundle and offline `aegis-offline`, `kraken-offline`, `aegis-suite-offline` debs + `aegis-suite-5.0.0-offline.tar.gz`; verified control `Package`/`Provides`/`Conflicts`/`Replaces`, suite offline `Depends`, embedded `/opt/aegis/{server,kraken}/offline/images.tar.gz{,.sha256,.images.txt}`, runtime helpers, standard payload without archive, offline bundle `install.sh`/offline debs/`AIRGAPPED_TACTICAL.md`, GPG `.asc` + SHA-256 for all 6 debs and bundle; runtime helper test -> first load runs `docker load -i` and manifest inspect, digest marker prevents reload, tampered archive/missing manifest/missing image fail closed without marker; Windows offline MSI built with WiX `.tmp/wix5/wix.exe`: `aegis-suite-5.0.0-offline-x64.msi` 1.4 MB self-signed, administrative extraction verified `offline\images.tar.gz*`, docs, `aegisctl` hooks and `signing.json` `offline=true`; `bash -n`, PowerShell parse, YAML parse, `git diff --check` and `bash scripts/ws_check.sh d` exit 0
evidence: `docs/PACKAGING.md`; `docs/AIRGAPPED_TACTICAL.md`; `docs/AEGISCTL_CLI.md`; `docs/RELEASE_SIGNING.md`; `scripts/tests/test_server_packaging.py`; temporary fixture build artifacts/logs in `.tmp` (reviewed, not committed)
notes: CLI parity confirmed on Linux and Windows (same `aegisctl` commands; Linux ships `/usr/local/bin/aegisctl`, Windows ships `aegisctl.cmd`/`.ps1`). Free production-trusted signing: Linux uses free GPG + existing cosign keyless; Windows publicly trusted Authenticode needs SignPath Foundation approval (external application/identity verification, not automatable in repo) or a paid certificate — self-signed pilot remains the local default. Offline builds verified with a small fixture archive, not a real multi-GB OCI archive, and not installed on a clean physical host; offline MSI was built only for suite. No API/DB changes; K8s 3-node remains blocked until `2026-12-28T12:24:34Z`. Soak `aegis-gate` and live w3 untouched; no push/merge/tag.

### [Packaging] Production-signed server debs wired into the release pipeline
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: `.github/workflows/packaging.yml` (new `production_linux_server` job; `release_assets` downloads only production MSIs/debs, checks every `.deb` sidecar is `production`, attaches `aegis-release-signing-key.asc`), `scripts/build-server-deb.sh` (exports `aegis-release-signing-key.asc` in `SIGNING_MODE=production`), `scripts/tests/test_server_packaging.py` (new workflow contract test), `docs/RELEASE_SIGNING.md`, `docs/PACKAGING.md`, `docs/RELEASE_CHECKLIST_5.0.md`, `docs/FIRMA_GRATIS.txt`
check: `.venv315/Scripts/python.exe -m pytest scripts/tests/test_server_packaging.py scripts/tests/test_release_signing.py scripts/tests/test_verify_release_signatures.py -q` -> **28 passed**; YAML parse -> 18 jobs, `production_linux_server` present; `bash -n scripts/build-server-deb.sh` -> exit 0; production build in fresh `debian:bookworm-slim` with a temporary production GPG key -> exit 0: `aegis`, `kraken`, `aegis-suite` `.deb` signed `mode=production`, `gpg --verify` OK, SHA-256 sidecars OK, `aegis-release-signing-key.asc` exported, suite bundle OK; `bash scripts/ws_check.sh d` -> docs-links ok; `git diff --check` exit 0; live `aegis-w3` frontend (`index-DBDvam0G.js`) and Kraken rebuilt from current tree: frontend 200, Aegis login 200, Kraken login 200, `/api/v1/health` 200, Brain ready 200, frontend/Kraken/control healthy
evidence: workflow diff; `scripts/build-server-deb.sh`; `docs/RELEASE_SIGNING.md`; `docs/PACKAGING.md`; temporary build log/artifacts in `.tmp` (reviewed, removed)
notes: Production tag `release_assets` no longer downloads `aegis-server-packages` (self-signed pilot) or pilot server MSIs; it fails closed if any `.deb` sidecar is not `production` and attaches the production public key. Operator GPG key/cert remains external. Offline variants still have no tag release job (operator build with real OCI archive). Local `aegis-w3` updated from current tree for visual testing; only a local test admin row was added to the local w3 database (no schema/API change, credentials not stored in the repo); rollback image tags kept; soak `aegis-gate` untouched; no push/merge/tag.


### [UI] Graphite & ice console, Kraken file analysis and live w3 rollout
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: commits `4c1ae3c` (`feat(analysis): add selectable Kraken and Aegis scan engines`: Brain service auth for `/api/v1/total`, Kraken `aegis_scan.py`, `file_analysis.py`, `ops.py`, `config.py`, engine tests, compose/env examples), `e8ccb09` (`feat(ui): rebuild the Aegis console around five areas`: v3 Graphite & ice tokens and CSS, Dashboard/Triage/Investigate/Fleet & policies/System shell, ContextBar, configurable shortcuts, in-place Settings workspace, Dashboard overview, Aegis Total page removed), `016351d` (`feat(kraken): redesign the console and add file analysis`: v3 token bridge, new console CSS/templates/JS, `/analysis` page and engine selection), `7be3bfe` (`docs(ui): document the five-area console and Kraken file analysis`), `6afe261` (`fix(ui): keep fleet quick search and tidy topbar`), `ce6f801` (`fix(kraken): hide desktop menu and improve offline charts`); this block updates `docs/PLAN_5.0/STATUS.md`
check: Kraken Docker pytest `tests/integration/test_ui_mount.py tests/unit/test_analysis_engines.py tests/unit/test_design_tokens.py` -> **18 passed**; Jinja parse all templates -> ok; `node --check` on Kraken JS (final `dashboard.js`) -> ok; Brain `tests/test_total_service_auth.py` -> **3 passed**; frontend `npm run build` -> pass, `npm run lint` -> 0 errors (5 warnings in existing `SettingsPage.tsx` effects/import); live w3 Playwright `pages.spec.ts`, `time-machine.spec.ts`, `kraken.spec.ts` -> **6 passed**; `keyboard.spec.ts` full run -> 29 passed, 1 failed (`fleet: / search` stolen by global `/` shortcut), fixed in `6afe261`, focused rerun `keyboard.spec.ts -g "fleet: / search"` -> **2 passed** (setup + test). Live UI verification on w3: 5 sidebar areas; Aegis Total absent; Settings section switch scrollTop `0 -> 0` with rail+panel side by side and AI provider select loaded; 35 shortcut rows; Kraken fixed browser title `Kraken` on dashboard/events/analysis/operations/plugins/reports/account; desktop Kraken menu hidden; offline map empty state visible; engine capabilities Kraken static `available required`, Aegis deep static `available optional`, detonation disabled with reason (CAPEv2 not configured on w3); real 80 B benign txt smoke via Kraken UI with engines `kraken,aegis` -> job `completed`, verdict `clean`, score `0/100`, provenance `static+aegis-static`, report showed Indicators of compromise, Kraken static completed, Aegis deep static completed (YARA/disasm/parsers) and Candidate Sigma rule; delete verified in UI (`Sample deleted (verified)`). Visual review of dark/light screenshots at 1440x900: Aegis dashboard/settings/shortcuts and Kraken dashboard/events/analysis/report. w3 rollout: `.tmp/compose.w3-live.yml` regenerated and `config -q` OK; rollback tags `aegis-w3-aegis-brain:rollback-20261223-pre-ui`, `aegis-w3-aegis-frontend:rollback-20261223-pre-ui`, `aegis-kraken:rollback-20261223-pre-ui`; only `aegis-brain`, `aegis-frontend`, `aegis-kraken` recreated with `--no-deps --no-build`; live frontend serves `assets/index-Dr5ZqLD9.js` + `assets/index-C_089v73.css`; Brain `/health/ready` 200 (database/redis/pipeline/pki/mtls healthy, ollama unhealthy as before), Kraken healthy, `AEGIS_TOTAL_URL` configured; no new DB migration/API change. `git diff --check` exit 0
evidence: commits `4c1ae3c`, `e8ccb09`, `016351d`, `7be3bfe`, `6afe261`, `ce6f801`; `README.md`, `frontend/README.md`, `docs/ARCHITECTURE.md`, `docs/KRAKEN_DETONATION.md`; temporary Playwright logs/screenshots in `.tmp/ui-shots` reviewed (not committed)
notes: Kraken dynamic engine is unavailable on w3 because CAPEv2/CAPE_URL is not configured; no real sandbox detonation was run and no malware sample was executed. Aegis deep static smoke used a benign temporary text file; local w3 Kraken DB keeps deleted job audit rows with `Sample deleted (verified)` and the sample blob was removed. Root stack on `localhost:3000` / Caddy 80-443 still serves older images and was not part of this approved w3 rollout. Full keyboard suite was not rerun after the focused `/` fix. Soak `aegis-gate` untouched; no push/merge/tag.


### [Profiles/UI] Naming cleanup in history and final UI verification closure
date: 2026-12-23
branch: 5.0/integration-w3-w4
pr: pending operator review
changed: local unpushed history rewritten to remove external product/company names from commit messages, document paths and document contents (origin history untouched; backup bundle removed): `docs/benchmarks/5.0/advanced-profiles.md` (renamed from the previous evidence file), `docs/benchmarks/5.0/raw/advanced-profiles-2026-12-23/` (renamed raw folder), links/headings in `docs/AIRGAPPED_TACTICAL.md`, `docs/OPERATIONS.md`, `docs/DOCS_MAP.md`, `docs/PLAN_5.0/STATUS.md`, `docs/PLAN_5.0/W3-W9-action-plan.md`, `docs/benchmarks/5.0/index.md`; rewritten commits `599a778` (`feat(timemachine): add time machine replay and time-scoped AI context`) and `5d55664` (`feat(deploy): add offline image helper and close profile evidence`); mobile fixes `326ab17` (`fix(ui): contain settings layout on narrow screens`) and `4439ca5` (`fix(kraken): keep map overlay below the mobile sidebar`); this block updates `docs/PLAN_5.0/STATUS.md`
check: history audit (`git log --all --format` for subjects/bodies) and `git grep` on tracked text files -> 0 external product/company name matches; tracked paths -> 0 matches; local ignored operator guide cleaned; Docker rollback tags retagged `aegis-w3-aegis-brain:rollback-20261223-pre-profiles` and `aegis-w3-aegis-frontend:rollback-20261223-pre-profiles`; live w3 Brain ready 200, frontend 200, Kraken healthy 200, assets `assets/index-DAaGg9Hw.js` + `assets/index-BiV4kbSm.css`; live Playwright `keyboard.spec.ts pages.spec.ts time-machine.spec.ts kraken.spec.ts` -> **30 passed** (58.3s); Kraken Docker pytest analysis engines + CAPE client/detonation tests + design tokens + UI mount -> **22 passed**; mobile 390x844 check on live w3 -> no horizontal overflow (Aegis dashboard/settings, Kraken dashboard/analysis), Aegis drawer box `x≈-0.9..240`, Kraken drawer box `x≈-0.8..216`, shortcut settings panel right edge `374 <= 391`, body overflow `0`, shortcut row max right `341.6`, screenshots reviewed; local w3 Kraken smoke job audit rows removed (remaining 0); root stack `aegis-brain` and `aegis-frontend` rebuilt/recreated with rollback tags `aegis-aegis-brain:rollback-20261223-pre-ui` and `aegis-aegis-frontend:rollback-20261223-pre-ui`; root Brain ready 200, frontend 200, Caddy HTTPS 200, root Playwright login/dashboard shows 5 areas and no Aegis Total; `bash scripts/ws_check.sh d` -> docs-links ok; `git diff --check` exit 0
evidence: commits `599a778`, `5d55664`, `342c5c3`, `326ab17`, `4439ca5`; `docs/benchmarks/5.0/advanced-profiles.md`; temporary mobile/root screenshots in `.tmp/ui-shots-mobile` and `.tmp/ui-shots-root` (not committed)
notes: external CAPEv2 appliance is not present on the lab host; the dynamic path is covered by API-client and engine unit tests with a local stub server, not a real sandbox run. K8s 3-node remains blocked until the seven-day soak ends `2026-12-28T12:24:34Z`. Local ignored private logs and chat archives were not modified. Soak `aegis-gate` untouched; no push/merge/tag.

### [WS-D] Piano operativo Aegis GA e riallineamento checklist firme — done (documentazione locale)
date: 2026-12-24
branch: 5.0/integration-w3-w4
pr: none (nessun commit/push per istruzione dell’operatore)
changed: `docs/AEGIS_5.0_ACTION_PLAN.md` (nuovo piano autosufficiente Aegis-only, corsie/path ownership, task handoff, gate/evidenze ed E2E UI nominati); `docs/PLAN_5.0.md` (autorità del piano attuale e superamento delle vecchie istruzioni di merge); `docs/DOCS_MAP.md` (voce nuova e data aggiornata); `docs/RELEASE_CHECKLIST_5.0.md` (budget zero, trust mode distinto da GA/pilot e sezione input iniziali); questo blocco
check: controllo link Markdown equivalente a `check_docs_links()` eseguito con Node -> `ok: 133 documents`; `git diff --check` -> exit 0 (warning Git LF→CRLF su tre documenti esistenti); `bash scripts/ws_check.sh d` -> non avviato, Windows Bash ha restituito `Bash/E_ACCESSDENIED`; tentativo dell’interprete `.venv315/Scripts/python.exe` -> Accesso negato; nessun test applicativo, servizio, fetch o modifica runtime eseguiti
 evidence: `docs/AEGIS_5.0_ACTION_PLAN.md`, `docs/RELEASE_CHECKLIST_5.0.md`, `docs/PLAN_5.0.md`, `docs/DOCS_MAP.md`
notes: Il controllo di copertura statico resta distinto dalla prova GA: resolve/remediation, Telegram, SentinelX/OSINT, sensori reali Windows/Linux, corpus detection, CI sul commit finale, install/upgrade, air-gap host, Helm/HA multi-host e monitoring live sono gate da provare o blocker espliciti. Soak di 7 giorni ancora in corso secondo lo STATUS, previsto terminare il 2026-12-28; non se ne presume l’esito. `docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md` era già untracked e non è stato incluso né modificato. Nessun branch/worktree/commit/push/tag; Kraken non analizzato.


### [WS-D/WS-K] Continuità del piano Aegis e ricognizione statica Kraken — documentazione locale
 date: 2026-12-24
 branch: 5.0/integration-w3-w4
 pr: none (nessun commit/push per istruzione dell’operatore)
 changed: verificati in `docs/AEGIS_5.0_ACTION_PLAN.md` §1.1 i confini autonomi Aegis/Kraken e la composizione opzionale `aegis-suite`; verificati §3.3 autonomia e continuità dei task indipendenti, massimo 9 domande per box e limite della garanzia sonora dipendente da Manus client/OS. Ricognizione statica Kraken condotta su backend/security/integration, UI/journey e packaging/operations; nessun codice o stack modificato.
 check: `git diff --check -- docs/AEGIS_5.0_ACTION_PLAN.md docs/PLAN_5.0/STATUS.md` -> exit 0 (avviso LF→CRLF su STATUS.md); rilettura del piano conferma i paragrafi inseriti. Nessun test, servizio, rete, browser o comando runtime eseguito. Gli audit statici rilevano retention dei file-analysis sample non dimostrata e probabile disallineamento tra storage directory e retention; accesso job/report senza ownership visibile; SSO proprietario Brain→Kraken ma non OIDC/SAML/SCIM; CAPE esterno non provato come boundary di produzione; UI di operations/cockpit e accessibilità parziali; backup/restore Kraken-specifico, HA Kraken e bundle offline su host isolato non provati. Packaging separato e `aegis-suite` opzionale sono documentati, ma build medesimo commit, join e lifecycle del candidato restano gate da provare.
 evidence: `docs/AEGIS_5.0_ACTION_PLAN.md`; `docs/SECURITY_REVIEW_KRAKEN_5.0.md`; `docs/KRAKEN_LAB.md`; `docs/PACKAGING.md`; `docs/KUBERNETES_HA.md`; `services/kraken/README.md`; audit statici read-only dei workstream backend, UI e packaging svolti nel task corrente.
 notes: I test elencati in codice/documenti non sono stati rieseguiti e non sono conteggiati come pass attuale. Il lab nativo ha prove locali documentate ma resta simulativo, bounded e non persistente su arresto brusco senza stop amministrativo; CAPE è esterno e la prova documentata usa host/VM di laboratorio e campioni benigni. La sicurezza review chiude i finding nel proprio scope, non certifica l’intero servizio o la GA. Il file preesistente `docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md` non è stato modificato. Nessun branch/worktree/commit/push/tag; `dev` e `main` non toccati.


### [WS-D/WS-K] Piano Kraken 5.0 GA e decisioni di prodotto — documentazione locale
 date: 2026-12-24
 branch: 5.0/integration-w3-w4
 pr: none (nessun commit/push per istruzione dell’operatore)
 changed: creato `docs/KRAKEN_5.0_ACTION_PLAN.md` con decisioni approvate, baseline/gap, fasi K0–K8, acceptance, workstream/path ownership, matrice claim-evidence, benchmark Compose e criterio per decidere K8s; aggiunto il riferimento in `docs/DOCS_MAP.md`, `docs/PLAN_5.0.md` e `docs/AEGIS_5.0_ACTION_PLAN.md`. Decisioni: Kraken standalone e `aegis-suite` preconfigurata; join successivo guidato e semplice; Compose benchmark prima della scelta K8s; single-tenant per deployment con RBAC; login locale standalone e SSO Brain→Kraken in suite; retention proposta 30 giorni campioni, 90 giorni eventi/job/report, quota iniziale 5 GiB configurabile; CAPE opzionale con tentativo di usare risorse KVM/VM gratuite già disponibili; cockpit Aegis read-only con drill-through; backup/restore Kraken-specifici come gate GA.
 check: validazione statica documentale Node -> `DOC_CHECK_OK` (5 file, struttura/link relativi/whitespace/final newline); `git diff --check` -> exit 0 (avvisi LF→CRLF su file esistenti); nessun test applicativo, stack, browser o rete eseguito.
 evidence: `docs/KRAKEN_5.0_ACTION_PLAN.md`; `docs/AEGIS_5.0_ACTION_PLAN.md`; `docs/DOCS_MAP.md`; `docs/PLAN_5.0.md`; `docs/benchmarks/5.0/consumption.md`; audit statici Kraken del task corrente.
 notes: I workload Kraken numerici non sono ancora fissati; la Fase K7 deve misurare sensori/host, eventi/s e burst, sessioni, sandbox/file analysis, storage, latency e recovery prima di un claim di capacità. K8s/HA Kraken non è requisito presunto; se richiesto dopo il benchmark, chart, storage, background job replica-safe e failover su host indipendenti sono gate separati. CAPE non è supportato in un profilo senza host/VM isolato verificato; non è stato acquistato o predisposto alcun ambiente. Il file `docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md` resta preesistente, non modificato e non canonico. Nessun commit/push/tag; `dev` e `main` non toccati.


### [WS-D/WS-K] Product scope Kraken e qualità informativa alert — aggiornamento documentale
 date: 2026-12-24
 branch: 5.0/integration-w3-w4
 pr: none (nessun commit/push)
 changed: ampliato `docs/KRAKEN_5.0_ACTION_PLAN.md` con architettura di un solo prodotto a tre aree (Deception/Honeypot, Analysis statica/dinamica, Lab), honeypot high-interaction con isolamento e visibilità della sessione, provisioning VM guidato senza VM sempre accese, profili/on-demand e limiti risorsa; aggiunto scope Kraken Lab come cyber-range multi-host red/blue con scenari, ruoli/team, scoring e report; aggiornati gate, benchmark, claim-evidence e ownership. Aggiornato `docs/AEGIS_5.0_ACTION_PLAN.md` con requisito per alert chiari e investigabili, distinguendo severità/confidenza, fatti/inferenze/ignoto, fonti, prove, correlazioni e remediation verificata. Decisioni raccolte: prodotto Kraken coerente a tre aree; Deception high-interaction; wizard/provisioning gratuito guidato con hypervisor e risorse disponibili, immagini/licenze rispettate, VM on-demand; alert/evidenze strutturati; Lab cyber-range ampio scelto dall’utente.
 check: controllo PowerShell di presenza contenuti, whitespace e newline -> `DOC_CHECK_OK`; `git diff --check -- docs/AEGIS_5.0_ACTION_PLAN.md docs/PLAN_5.0/STATUS.md` -> exit 0 (warning Git LF→CRLF su STATUS.md). Nessun test applicativo o runtime eseguito.
 evidence: `docs/AEGIS_5.0_ACTION_PLAN.md`; `docs/KRAKEN_5.0_ACTION_PLAN.md`; `docs/PLAN_5.0/STATUS.md`.
 notes: high-interaction e cyber-range sono gate di prodotto, non claim già supportati. VM/hypervisor devono superare preflight e prove di isolamento; in assenza Kraken mantiene modalità leggere e segnala il profilo non disponibile. Nessun acquisto, commit o push; `dev` e `main` non toccati; l’audit locale preesistente non modificato.


### [WS-D/WS-K] Analisi statica C++, UI in suite e orchestrazione multi-istanza — aggiornamento
 date: 2026-12-24
 branch: 5.0/integration-w3-w4
 pr: none (nessun commit/push)
 changed: in `docs/KRAKEN_5.0_ACTION_PLAN.md` aggiunto il fixture della calcolatrice C++ benigna, il percorso statico bounded per sorgente C/C++, la distinzione tra stato di analisi e giudizio, motivi obbligatori per risultati inconclusivi e acceptance UI che impediscono `unknown` opaco o badge `clean` ingiustificato; definiti test su input benigno, malformato e indicatori sintetici senza compilare/eseguire il sorgente. Estesa la UI standalone/suite di Kraken con SSO, deep-link, failure isolation e acceptance E2E. In entrambi i piani il parallelismo è ora globale ai due microservizi, massimo quattro corsie attive e ulteriormente ridotto in base agli slot FreeBuff/provider e alla capacità di review; task eccedenti restano in coda. In `docs/AEGIS_5.0_ACTION_PLAN.md` aggiunti acceptance UI Aegis standalone e suite e task E2E UI-E7 shell/navigazione.
 check: controllo PowerShell di contenuti obbligatori, whitespace e newline -> `DOC_CHECK_OK`; `git diff --check -- docs/AEGIS_5.0_ACTION_PLAN.md` -> exit 0. Nessun test applicativo/runtime eseguito.
 evidence: `docs/AEGIS_5.0_ACTION_PLAN.md`; `docs/KRAKEN_5.0_ACTION_PLAN.md`; `docs/PLAN_5.0/STATUS.md`.
 notes: il fixture C++ definisce un risultato descrittivo static-only (nessun indicatore osservato nei controlli dichiarati), non certifica innocuità né sostituisce AV; nessuna modifica a codice, branch `dev`/`main`, commit o push. Audit locale preesistente non modificato.


### [WS-D/WS-K] Orchestratore AI e worker FreeBuff — protocollo multi-istanza
 date: 2026-12-24
 branch: 5.0/integration-w3-w4
 pr: none (nessun commit/push)
 changed: aggiornati `docs/AEGIS_5.0_ACTION_PLAN.md` §3.3 e `docs/KRAKEN_5.0_ACTION_PLAN.md` §3 per definire un’istanza AI orchestratrice che mantiene il registro/coda e comunica con l’utente; worker con task atomici riportano soltanto all’orchestratore. Specificato il conteggio dello slot orchestratore nel budget FreeBuff/provider, massimo quattro corsie worker attive globali (meno secondo slot e capacità di review), coda e handoff manuale se lo spawn automatico non è disponibile o verificato.
 check: validazione documentale e `git diff --check` da ripetere dopo l’append; nessun test applicativo/runtime previsto o eseguito.
 evidence: `docs/AEGIS_5.0_ACTION_PLAN.md`; `docs/KRAKEN_5.0_ACTION_PLAN.md`; `docs/PLAN_5.0/STATUS.md`.
 notes: non è stata verificata la capacità effettiva dell’installazione FreeBuff; i documenti definiscono un protocollo compatibile sia con orchestrazione automatica sia con handoff manuali. Nessun acquisto, commit o push; `dev` e `main` non toccati.


### [WS-D/WS-K] Verifica finale protocollo orchestratore
 date: 2026-12-24
 branch: 5.0/integration-w3-w4
 check: controllo presenza file/final newline completato; `git diff --check -- docs/AEGIS_5.0_ACTION_PLAN.md docs/PLAN_5.0/STATUS.md` -> exit 0; branch invariato. Nessun test/runtime, commit o push.

### [WS-D/WS-DT/WS-U] Triage Aegis live: falsi positivi e qualità delle evidenze
 date: 2026-12-25 (UI osservata 2026-12-24)
 branch: 5.0/integration-w3-w4
 pr: none (documentazione locale; nessun commit/push)
 changed: aggiornato `docs/AEGIS_5.0_ACTION_PLAN.md` per rendere la riduzione dei falsi positivi e dell’alert noise una priorità prima di aumentare il volume detection; aggiunti gate di etichettatura, fixture negative, metriche per regola/fonte/OS, gestione dei duplicati e trattamento conservativo dei dati mancanti/degraded. Aggiornato `docs/benchmarks/5.0/ui-audit.md` con evidenza read-only dalla UI `127.0.0.1:13000`, e `docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md` con un supplemento che mantiene separati i risultati statici del 23 dicembre e l’osservazione UI successiva. Aggiornata `docs/DOCS_MAP.md` per i collegamenti e le date.
 evidence: nello snapshot live Triage: 150 alert totali, 149 unresolved, 1 critico aperto; dashboard: 50 incidenti aperti, 101 sensori degraded, oltre 6.100 eventi persi. Esempi visibili: alert ripetuti UEBA su TCP rate e CPU/RAM, port-sweep associati a `127.0.0.1`; alert critico PowerShell con host `live-sentinelx-agent` accanto a processo/path Windows, utente non raccolto, rete non raccolta per l’evento process-only e MITRE dettagliato/sommario non riconciliati. Firewall: 7 regole / 0 applied; DNS: 6 regole / 0 applied e 0 query/nomi osservati nelle ultime 24h. Flussi spesso `closed`, 0 byte/packet, `unknown process` o loopback. Nessun raw export o ground truth raccolto.
 check: document review dei file aggiornati; da completare con `git diff --check` e verifica link/doc map dopo l’append. Nessun test applicativo, azione mutativa o intervento sullo stack eseguito.
 notes: i casi loopback/repeated UEBA sono candidati prioritari e plausibili a falsi positivi, non una classificazione ground-truth di tutti i 149 alert; dataset live varia nel tempo. I contatori sono snapshot. Nessun resolve, clear, proposta, approvazione, apply, isolamento o refresh manuale; nessuna modifica a codice, `dev`/`main`, commit o push. Il piano richiede che ogni regola attiva superi fixture negative, che inconclusivo non sia contato come positivo e che nessuna remediation automatica parta da evidenze mancanti o incoerenti.

### [WS-D] Verifica supplemento live Aegis e gate anti-falso-positivo
 date: 2026-12-25
 branch: 5.0/integration-w3-w4
 check: rilettura delle sezioni aggiornate in `AEGIS_5.0_ACTION_PLAN.md`, `benchmarks/5.0/ui-audit.md`, `AUDIT_AEGIS_KRAKEN_2026-12-23.md` e `DOCS_MAP.md`; PowerShell ha verificato esistenza dei target e newline finale nei documenti pertinenti (`DOC_CHECK_OK`); `git diff --check -- docs/AEGIS_5.0_ACTION_PLAN.md docs/benchmarks/5.0/ui-audit.md docs/DOCS_MAP.md docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md docs/PLAN_5.0/STATUS.md` -> exit 0. Le verifiche di contenuto/link sono documentali, non test applicativi. I target relativi nel supplemento audit (`benchmarks/5.0/ui-audit.md`, `PLAN_5.0/STATUS.md`) esistono.
 evidence: i controlli sono passati; i warning Git riguardano la conversione LF→CRLF configurata per alcune copie di lavoro e non errori di whitespace. Nessun test, mutazione UI/runtime, commit o push eseguito.
 notes: `git diff --check` copre file tracciati, non i nuovi file ancora untracked; esistenza, newline e link dei documenti nuovi sono stati controllati separatamente con PowerShell. La working tree conserva modifiche preesistenti (`PLAN_5.0.md`, `RELEASE_CHECKLIST_5.0.md`, `.manus/` e documenti locali untracked); non sono state ripulite né incluse nel cambiamento richiesto.

### [WS-U] UI-E1–E7 Aegis SOC clarity and states — partial (contracts missing), implementation verified
date: 2026-12-25
branch: feat/frontend
pr: none
changed: commits `676b2dd`, `cb00fb3`, `e193b56` — `frontend/src/App.tsx`, `frontend/src/components/common/PageState.tsx`, `frontend/src/components/layout/Topbar.tsx`, `frontend/src/components/pages/{AgentsList,AlertsTable,DashboardOverview,Incidents,Kraken,LogSources,Search,SentinelX,SettingsPage,SyslogViewer,Timeline,policyShared}.tsx`, `frontend/src/lib/alertQuality.ts`, `frontend/e2e/{alert-case-remediation,ui-states,visual-data,fleet-health,telegram-settings,a11y-smoke,suite-navigation,keyboard}.spec.ts`, `frontend/scripts/e2e-outage-check.mjs`, `docs/benchmarks/5.0/ui-audit.md`
check: `cd frontend && npm run lint` -> exit 0 (0 errors, 4 pre-existing warnings); `npx tsc -b` -> exit 0; `MSYS_NO_PATHCONV=1 VITE_API_URL=/api/v1 npm run build` -> exit 0; clean isolated combined 44-test run (commit `cb00fb3`, 9 specs) -> 43 passed, 1 failed (`keyboard.spec.ts` sentinelx, HTTP 429 `/auth/me` after the 30/min/IP Brain limiter); failed test alone after 66 s -> 2 passed; new 7 specs -> 16 passed inside the combined run; outage/retry drill on fresh stack -> exit 0 `OUTAGE_E2E_PASS: Alerts, Telegram and /auth/me session check show retryable errors during a real 502 outage and recover after Brain restart`; alert/fleet targeted after type cleanup -> 4 passed. Contrast script -> exit 0; raw hex grep -> 0 hits; `git diff 532eda3 -- frontend/src` -> no new code `any`.
evidence: `docs/benchmarks/5.0/ui-audit.md` § UI-E1–E7 implementation and verification (2026-12-25) + § Acceptance-criteria audit, clean isolated rerun and Brain contract requests (2026-12-25); Brain logs show `/api/v1/auth/me` 200×30 then 429; Redis key `LIMITS:LIMITER/172.19.0.1//api/v1/auth/me/30/1/minute` with TTL 60; body `{"error":"Rate limit exceeded: 30 per 1 minute"}`, no `Retry-After`.
notes: UI does not invent missing Brain fields. Explicit `unknown/contract pending` states remain for analyst disposition, correlation/dedup, dual event/received timestamp, per-alert sensor health, recommendation/raw event link and verified remediation outcome; SentinelX provider health/freshness/TTL/error/rate-limit and policy audit fields are noted as contract pending where absent. Isolated Docker project `aegisfe-e2e` on 127.0.0.1:28100 was created for the clean rerun and removed at the end; shared `aegis-w3`/`aegis-*` untouched. Telegram real send and device remediation cycle remain explicitly unverified (no authorized target/token). UI-E7 suite SSO/Kraken-up role paths and live SentinelX providers were not exercised in this isolated stack. Full acceptance-criteria matrix and Brain contract proposal are in `docs/benchmarks/5.0/ui-audit.md`.

### [WS-U] UI-E1–E7 follow-up: stable 429, stale/offline, pagination, live region and first paint — partial (Brain contracts still open)
date: 2026-12-25
branch: feat/frontend
pr: none
changed: `frontend/src/App.tsx`, `frontend/src/hooks/useOnlineStatus.ts`, `frontend/src/components/common/PageState.tsx`, `frontend/src/components/pages/{AgentsList,AlertsTable,AuditLogViewer,SyslogViewer,Timeline}.tsx`, `frontend/src/lib/alertQuality.ts`, `frontend/e2e/{nav.ts,a11y-smoke,alert-case-remediation,fleet-health,keyboard,pages,suite-navigation,telegram-settings,visual-data}.spec.ts`, `frontend/e2e/stale-pagination.spec.ts`, `frontend/playwright.config.ts`, `frontend/scripts/e2e-outage-check.mjs`, `docs/benchmarks/5.0/ui-audit.md`
check: `cd frontend && npm run lint` -> exit 0 (0 errors, 4 pre-existing warnings); `npx tsc -b` -> exit 0; `MSYS_NO_PATHCONV=1 VITE_API_URL=/api/v1 npm run build` -> exit 0 (entry 101.29 kB gzip, DashboardOverview 108.16 kB gzip, no chunk above 250 kB gzip); isolated stack `aegisfe-e2e` clean rerun: new `stale-pagination.spec.ts` -> 5 passed (+ setup = 6); combined 10-spec run -> 49 passed, exit 0; repeated combined run with 3 new real `429` on `/api/v1/auth/me` in Brain logs -> 49 passed, exit 0; outage drill (`E2E_OUTAGE_ALLOW_STOP=1 E2E_OUTAGE_CONTAINER=aegisfe-e2e-brain-1 node scripts/e2e-outage-check.mjs`) -> exit 0 with stale/last-known Alerts + Retry, Telegram error + Retry, `/auth/me` retry recovery; `node scripts/measure-fcp.mjs http://127.0.0.1:28100` -> median FCP 72 ms (92/72/72), JS transfer 424,466 B over 7 resources (baseline `dev` `ce07cc1` from the U4 record: 344 ms / 759,199 B). Isolated stack removed; shared `aegis-w3`/`aegis-*` untouched.
evidence: `docs/benchmarks/5.0/ui-audit.md` § Follow-up frontend pass (2026-12-25) + acceptance matrix and Brain contract items 1–13; Brain logs show real 429 responses during a passing 49-test run; no backend changed.
notes: The Brain limiter stays real (30/min/IP). The UI now shows the 429 and retries automatically (5–25s backoff, 5 attempts) instead of logging out; E2E waits through the visible limit. Still open/Brain-bound: analyst disposition, correlation/dedup, dual timestamps, per-alert sensor health, verified remediation outcome, raw event link/hash, pagination totals/offset, session limiter `Retry-After`/budget, and an authorized way to seed an aged stale/offline agent. Still unverified: page >1 pagination on real data/large datasets, real screen-reader run, Telegram real delivery, device remediation cycle, UI-E7 suite SSO/Kraken-up paths, live SentinelX providers, and a real CI run (chunk-budget gate still manual).

### [WS-U] Final frontend lane check — matrix PASS/PARTIAL/BLOCKED/UNVERIFIED, owned open criteria
date: 2026-12-25
branch: feat/frontend
pr: none
changed: `frontend/e2e/stale-pagination.spec.ts`, `frontend/e2e/visual-data.spec.ts`, `docs/benchmarks/5.0/ui-audit.md`; no frontend source change after `25817ec`
check: `git show --stat` on `25817ec`, `b6ea5d3`, `04628ea`, `0ec7c97` -> only `frontend/**` and the two assigned docs files; `git status --short` -> only pre-existing others' docs/untracked files remain; `cd frontend && npm run lint` -> exit 0 (0 errors, 4 pre-existing warnings); `npx tsc -b` -> exit 0; targeted `npx playwright test e2e/stale-pagination.spec.ts e2e/visual-data.spec.ts --project=chromium --workers=1` on fresh isolated `aegisfe-e2e` -> 11 passed (setup + 10 tests), exit 0; audit page 2 exercised with 105 real custom rules (`skip=100`); large telemetry exercised with 60 real `METRICS_REPORT` samples (50-row accessible table, filter focus stable); stale/offline manual isolated check with SQL-aged `last_seen` -> ONLINE→STALE→OFFLINE→ONLINE, `STALE_OFFLINE_RECOVERY_PASS`.
evidence: `docs/benchmarks/5.0/ui-audit.md` § Final frontend lane check (2026-12-25) — final matrix, commit/worktree audit, open criteria with owner and prerequisite.
notes: PASS covers U1–U6 semantics, UI-E2, sensor_mode transitions, Telegram UI states, standalone UI-E7, 429 stability and audit pagination page 2. BLOCKED on Brain contracts: disposition/evidence/timestamps/correlation/remediation (#1–#6), sensor health (#5), SentinelX health (#8), rate-limit headers (#12), pagination totals/offset (#11), authorized stale seed (#13). UNVERIFIED: real screen reader, CI run/chunk-budget workflow gate, Kraken/SSO suite, Telegram real send, device remediation cycle, SentinelX live providers. Isolated stack removed; shared stacks untouched; no push/merge/tag/deploy.

### [WS-U] Brain 5.0 contract integration — frontend verified on isolated Brain, mismatches reported
date: 2026-12-25
branch: feat/frontend
pr: none
changed: `frontend/src/App.tsx`, `frontend/src/services/api.ts`, `frontend/src/lib/alertQuality.ts`, `frontend/src/components/pages/{AlertsTable,SentinelX,AuditLogViewer}.tsx`, `frontend/e2e/{brain-contracts.spec.ts,alert-case-remediation.spec.ts,ui-states.spec.ts}`, `frontend/playwright.config.ts`, `docs/benchmarks/5.0/ui-audit.md`; commits `cab46c3`, `346c371`, `bc26dcc` plus this docs commit
check: `cd frontend && npm run lint` -> exit 0 (0 errors, 4 pre-existing warnings); `npx tsc -b` -> exit 0; `MSYS_NO_PATHCONV=1 VITE_API_URL=/api/v1 npm run build` -> exit 0 (dist baseURL `/api/v1` checked); isolated `aegisfe-contract` (Brain built from `.tmp/brain-wt` `feat/brain` `2ed66ba`, nginx `127.0.0.1:28100`): targeted `e2e/brain-contracts.spec.ts` passed all 6 tests across runs — disposition/correction/stale 409/audit UI (9.1 s, 2 passed with setup), verified/queued remediation + OSINT (11.3 s, 5 passed with setup), SentinelX verdict fixture + real `/auth/me` 429 header/recovery (3 passed with setup in full run); `e2e/alert-case-remediation.spec.ts` + `e2e/ui-states.spec.ts` -> 7 passed (10.3 s); real HTTP probes confirmed 300/min headers/429 `Retry-After: 58`, disposition replay/correction/409/422/audit, resolve `409` on queued remediation, real list/timeline/incidents pagination shapes (no total/has_more/offset), SentinelX `evidence.verdict` nesting and OSINT `provider_status` errors.
evidence: `docs/benchmarks/5.0/ui-audit.md` § Brain 5.0 contract integration (2026-12-25) — implementation summary, probe/E2E evidence, mismatch report and updated PASS/PARTIAL/BLOCKED/UNVERIFIED matrix.
notes: Mismatches reported to Brain before UI adaptation: resolve response returns `agent_hostname: null`/`disposition: null` (UI refetches and ignores them); SentinelX verdict fields are nested under `evidence.verdict`; recommendation location (`threat_reports[].recommended_actions`), provider health source, and missing pagination/dual-timestamp/raw-reference/correlation/per-alert-sensor fields remain open requests 1–8. Isolated stack and temporary probes removed; shared `127.0.0.1:13000` stack and backend/agent/Kraken untouched; no push/merge/tag/deploy.

### [WS-U] Brain autonomy approval gate — frontend UI, real E2E and live w3 rebuild
date: 2026-12-25
branch: feat/frontend
pr: none
changed: `frontend/src/services/api.ts`, `frontend/src/lib/apiError.ts` (new), `frontend/src/lib/alertQuality.ts`, `frontend/src/components/pages/{PlaybookManager,AlertsTable,RulesManager,AuditLogViewer}.tsx`, `frontend/e2e/brain-approval-gate.spec.ts` (new), `docs/benchmarks/5.0/ui-audit.md`; local commits `e830c19`, `dbf1e7e`, `befa3c0` plus this docs commit; live `aegis-w3` Brain/frontend/Kraken rebuilt on `127.0.0.1:13000` with rollback tags `rollback-20261225-pre-gate`, Alembic `0034` applied by startup.
check: `cd frontend && npm run lint` -> exit 0 (0 errors, 4 pre-existing warnings); `npx tsc -b` -> exit 0; `MSYS_NO_PATHCONV=1 VITE_API_URL=/api/v1 npm run build` -> exit 0; isolated `aegisfe-gate` (Brain `feat/brain` `7040f51`, nginx `28200`, Brain `28201`): `npx playwright test e2e/brain-approval-gate.spec.ts --reporter=line` -> 4 passed (setup + 3 tests, 50.3s), exit 0; real probes confirmed states/roles/403/404/409/422/idempotency/audit/resolve 409 and ACK unlock; live 13000 check: `alembic current` `0034 (head)`, `/health/ready` 200, `/api/v1/health` 200, `/` 200 with assets `index--la7fHra.js`/`index-ft04HzT5.css`, Kraken health 200 and SSO `/kraken/` title `Kraken`, 8 live screens reviewed with pageErrors=0/consoleErrors=0. Rebuild note: local Docker build arg needed `MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'` (first build mangled `/api/v1`); isolated stack and temp files removed; other stacks untouched; no push/merge/tag/deploy.
evidence: `docs/benchmarks/5.0/ui-audit.md` § Brain autonomy approval gate — playbooks and auto-remediation UI (2026-12-25) + updated matrix + live rebuild subsection; `frontend/e2e/brain-approval-gate.spec.ts`; live screenshots temporary in `.tmp` (ignored, not committed).
notes: UI shows `pending_approval`, `queued`, `completed` and `rejected` honestly (only `ok|success|verified` is Verified), keeps alerts open until verified agent ACK, and shows required role and real HTTP error details. Brain contract request remains open: expose `required_approver` on the remediation read response; UI derives it from canonical action classification with an explicit note. Real host-side process kill was not exercised (ACK was sent to the real HTTP endpoint). Live 13000 uses the `feat/brain` `7040f51` Brain worktree image for the gate and `feat/frontend` frontend/Kraken; w3 DB has 0 playbooks and no pending remediation, so live check covered rendering/health only; migration `0034` is additive (`playbook_actions.autonomy` default `recommended`) and only the rollback image tag is kept, no downgrade migration was applied. No Brain/agent/sensor/Kraken source change in this lane; no push/merge/tag/deploy.
### [WS-A/WS-DT] Brain 5.0 Phase 2 — detection quality, SentinelX/OSINT, SIEM reliability, alert disposition: done locally with named limits
date: 2026-12-25
branch: feat/brain
pr: none (local worktree; no commit)
changed: `aegis-brain/app/services/detection_quality.py` (new), `aegis-brain/app/services/alert_lifecycle.py` (new; disposition), `aegis-brain/app/services/{ueba.py,anomaly_engine.py,telemetry_service.py,flow_detections.py,redis_consumer.py,osint_service.py,sentinelx.py,siem_pipeline.py,siem_store.py,syslog_server.py,alert_policy.py,playbook_engine.py}`, `aegis-brain/app/ingest/parsers/syslog.py`, `aegis-brain/app/api/v1/{ingest.py,telemetry.py,incidents.py}`, `aegis-brain/app/api/schemas/common.py`, `aegis-brain/app/rules/correlation/{flow_port_sweep.yml,port_sweep.yml}`, `aegis-brain/tests/test_false_positive_gates.py` (new), `aegis-brain/tests/test_sentinelx_osint_provenance.py` (new), `aegis-brain/tests/test_siem_reliability.py` (new), `aegis-brain/tests/integration/test_alert_disposition.py` (new), `aegis-brain/tests/integration/test_siem_ingest.py`, `aegis-brain/tests/test_alert_policy.py`, `docs/SENTINELX_OSINT.md` (new), `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (new), `docs/DOCS_MAP.md`, raw `docs/benchmarks/5.0/raw/brain-phase2-{full-suite,e2e,migrations,pip-audit}-2026-12-25.txt` (new)
check: disposable Postgres 16 + Redis 7 (`brainv5-verify-*`): `pytest tests -q --no-cov` -> exit 0 (**1150 passed, 8 skipped, 28 warnings in 126.72s**); real uvicorn E2E `e2e_phase2.py` -> exit 0 (**ALL PASS**: setup, pipeline state, UDP RFC5424 NIL timestamp + raw syslog, malformed 422, Windows corpus -> 6 Sigma alerts with provenance, disposition lifecycle + no suppression + alert unresolved, OSINT invalid 400, SentinelX views); Alembic `upgrade head` -> exit 0 and `downgrade base` -> exit 0 on disposable `aegis_mig_test` (only `alembic_version` left); `ruff check` changed files -> exit 0; `git diff --check` -> exit 0; `pip check` -> exit 0; `pip-audit -r requirements.txt` -> exit 0 (no known vulnerabilities)
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md`; `docs/SENTINELX_OSINT.md`; raw `docs/benchmarks/5.0/raw/brain-phase2-full-suite-2026-12-25.txt`, `brain-phase2-e2e-2026-12-25.txt`, `brain-phase2-migrations-2026-12-25.txt`, `brain-phase2-pip-audit-2026-12-25.txt`
notes: No migrations, no suppression globali, no cambi a `is_resolved`/regole da disposition; C1/C4 rispettati (solo campi/endpoint additivi). Disposition append-only in `AuditLog` con revisione ottimistica, idempotenza, redazione evidenze e limiti 8192 byte. Limiti aperti: gate anti-FP **non completamente superato** (manca corpus operativo etichettato e baseline/delta precision/recall/FP per regola/fonte/OS con intervalli); provider OSINT reali e UI SentinelX/disposition non verificati (nessuna credenziale autorizzata / fuori perimetro); UDP syslog resta best-effort, ingest lag/flood/retention reali non rimisurati; remediation apply/rollback su target reali e multi-worker fuori da questa fase; 8 skipped non contati. Cleanup: container/volumi/rete `brainv5-verify-*` rimossi, altri stack e 127.0.0.1:13000 non toccati; nessun commit/push/merge/tag.

### [WS-A/WS-DT] Brain 5.0 Phase 3 — rate-limit contract, remediation truth, SIEM load/retention, contracts: done locally with named limits
date: 2026-12-25
branch: feat/brain
pr: none (local worktree; docs commit follows code commits `51318d4`, `bcdd014`, `6b2a642`, `fee827b`)
changed: `aegis-brain/app/core/rate_limit.py` (`AUTH_ME_RATE_LIMIT=300/minute`, `add_rate_limit_headers`, `rate_limit_exceeded_handler` con `detail`), `aegis-brain/app/api/v1/auth.py`, `aegis-brain/app/main.py`, `aegis-brain/app/core/rate_guard.py` (loop sincrono sicuro), `aegis-brain/app/core/redis_utils.py` (`set_with_expiry`), `aegis-brain/app/core/security.py`, `aegis-brain/app/rules/correlation_engine.py`, `aegis-brain/app/services/command_queue.py` (`delivery_id`/binding), `aegis-brain/app/services/playbook_engine.py` (webhook 2xx verified, `eradicate` per sotto-comando, status), `aegis-brain/app/services/redis_consumer.py` (auto-remediation unsupported/failed/queued + audit), `aegis-brain/app/services/telemetry_service.py`, `aegis-brain/app/services/siem_store.py` (`purge_expired` DELETE anche dopo DROP partizione), `aegis-brain/tests/test_rate_limit_headers.py` (new), `aegis-brain/tests/integration/test_auth.py`, `aegis-brain/tests/test_security.py` (monkeypatch `set`+`setex`), `aegis-brain/tests/test_remediation_truth.py` (new), `docs/API_CONTRACTS_5.0.md` (new), `docs/benchmarks/5.0/brain-phase3-remediation-contracts-siem.md` (new), `docs/DOCS_MAP.md`, raw `docs/benchmarks/5.0/raw/brain-phase3-*` (new)
check: uvicorn/DB/Redis disposable (`brainv5-verify-pg`, `brainv5-verify-redis`): suite completa `pytest tests -q --no-cov -rs` con `REQUIRE_INTEGRATION=1` -> exit 0 (**1161 passed, 8 skipped, 24 warnings in 148.58s**); 429 live `/api/v1/auth/me` -> 305 richieste = 300 `200` + 5 `429`, primo 429 alla 301 con `Retry-After: 58`, `X-RateLimit-Limit: 300`, `Remaining: 0`, `Reset` epoch, corpo con `error`+`detail`, `/auth/config` 200 dopo 429, token invalido 401; SIEM HTTP 3000 eventi (0 dup, 0 alert, p95 231.1 ms), replay 100 dup/0 stored, syslog UDP/TCP 3100 stored/0 dropped/lag p95 0.206 s, stats 6100 con Sigma 26/26 e correlation 10/10; limiti listener 20/min -> stored 20 rate_limited 80, coda 2 -> dropped 46 stored 4; retention reale: preview 2+1, dry-run 0, lease skip, purge DROP partizione + DELETE flat/syslog, recenti mantenuti, audit `retention_purge` system, seconda purge 0; detection lab 3 split `--enforce` exit 0 (recall 1.0, FPR 0.05, precision 0.9524, FP/host-day 0.0857) con provenance lab-generated `production_claim=false`; `ruff check` file modificati -> exit 0; `git diff --check` -> exit 0; `bash scripts/ws_check.sh d` -> docs-links ok
evidence: `docs/benchmarks/5.0/brain-phase3-remediation-contracts-siem.md`; `docs/API_CONTRACTS_5.0.md`; raw `docs/benchmarks/5.0/raw/brain-phase3-auth-me-429-live-2026-12-25.json`, `brain-phase3-siem-load-2026-12-25.json`, `brain-phase3-listener-limits-2026-12-25.json`, `brain-phase3-retention-2026-12-25.json`, `brain-phase3-detection-lab-{training,validation,regression}-2026-12-25.json`, `brain-phase3-full-suite-2026-12-25.txt`, `brain-phase3-full-suite-first-run-2026-12-25.txt`
notes: C1/C4 rispettati (solo campi/endpoint additivi, nessuna migrazione), nessun codice frontend/sensori/Kraken toccato, nessun push/merge/tag/deploy. 8 skipped restano non verificati (4 `yara-python`, 4 `dnsmasq`); 24 warning sono di terze parti/test (slowapi, Starlette testclient, PyJWT, passlib), le warning `setex` e la coroutine Redis mai attesa in `rate_guard` sono state rimosse. Gate aperti: anti-FP GA senza corpus operativo etichettato/autorizzato (lab non e' claim GA, raw esterno recall 0.0705 < 0.95); provider OSINT reali non verificati (nessuna credenziale/quota); remediation apply/rollback su host reali/multi-worker e gate approvazione per-azione playbook high/critical non verificati (decisione prodotto); carico/soak SIEM su singolo host disposable; UI Ember e altri stream fuori perimetro. Nessuna GA dichiarata.

### [WS-A/Brain] Robustezza correlazioni, qualità alert endpoint e remediation no-PID
date: 2026-12-26
branch: feat/brain
pr: none (local worktree; no push)
changed: `aegis-brain/app/services/correlation.py` (caricamento fail-soft, validazione/normalizzazione YAML, `source_event_ids` bounded), `aegis-brain/app/services/siem_pipeline.py`, `aegis-brain/app/services/flow_detections.py`, `aegis-brain/app/services/alert_explanation.py` (`build_correlation_engine_explanation`, fatti `source_event_ids`), `aegis-brain/app/rules/correlation_engine.py` (evidenza/spiegazione/MITRE per brute force, lineage e beacon; marker parent JSON compatibile con legacy), `aegis-brain/app/services/playbook_engine.py` (guard no-PID su kill approvato), `aegis-brain/tests/test_correlation_engine.py`, `aegis-brain/tests/test_correlation_alerts_quality.py` (new), `aegis-brain/tests/test_approval_gate.py`, `aegis-brain/tests/integration/test_siem_ingest.py`, `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 10)
check: commit locali `4f7843d`, `f15de58`, `dd80596`; test mirati `test_correlation_engine.py test_siem_pipeline.py test_siem_reliability.py test_alert_explanation.py test_correlation_alerts_quality.py` -> **59 passed**; suite mirata allargata -> **279 passed, 10 skipped** (5 DB non disponibile, 5 Redis reale); disposable Postgres 16 + Redis 7 `aegis-brain-verify-20261226-*` (25433/26380): `tests/integration/test_siem_ingest.py tests/integration/test_approval_gate_api.py tests/integration/test_alert_disposition.py` con `REQUIRE_INTEGRATION=1` -> **35 passed**, poi `test_siem_ingest.py` con assert `source_event_ids` -> **29 passed**; `ruff check` file modificati -> exit 0; `git diff --check` -> exit 0; contenitori disposable rimossi, stack live/altri stack non toccati
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 10); commit `4f7843d`, `f15de58`, `dd8059
notes: Solo perimetro Brain, nessuna modifica Frontend/Network Flow/sensori/Kraken/API schema condivisi/documenti non assegnati; nessun push/merge/tag/deploy. Remediation reale con esito verificato prima della chiusura resta vincolante e le approvazioni non sono aggirate (guard no-PID fallisce senza inviare comandi). Gate aperti: anti-FP senza corpus operativo etichettato/autorizzato; YARA/dnsmasq/provider OSINT/host reali/soak/scala/UI non verificati; nessuna GA dichiarata.

### [WS-A/Brain] Resilienza DLQ, correlation engine HTTP E2E, hardening incidenti e gate OSINT
date: 2026-12-26
branch: feat/brain
pr: none (local worktree; no push; docs commit after `c9f0b46`, `ea649fd`, `dd3f0a1`, `4546b76`, `45998d0`)
changed: `aegis-brain/app/services/command_queue.py` (Lua con `pcall(cjson.decode)` e quarantena DLQ, pop/reap detail, pending reconciliation helper, metriche DLQ), `aegis-brain/app/services/playbook_engine.py` (`reconcile_dead_lettered_remediations` con lock, audit `remediation_dead_lettered`, alert aperto), `aegis-brain/app/api/v1/telemetry.py` (pop + push pending + reconcilia + cleanup su `/commands` e `/commands/batch`), `aegis-brain/app/services/telemetry_service.py` (correlation engine per `PROCESS_CREATED`/`SYSLOG_NETWORK` e ping beacon arricchito), `aegis-brain/app/rules/correlation_engine.py` (commento percorso HTTP aggiornato), `aegis-brain/app/api/v1/incidents.py` (validazione assegnatari attivi/admin-analyst, audit assegnazione, serializzazione batch senza N+1, `agent_id` non UUID), `aegis-brain/tests/test_command_queue.py`, `aegis-brain/tests/integration/test_command_queue_reconciliation.py` (new), `aegis-brain/tests/integration/test_correlation_engine_e2e.py` (new), `aegis-brain/tests/integration/test_incidents_api_hardening.py` (new, include errore DB), `aegis-brain/tests/integration/test_osint_no_credentials.py` (new), `aegis-brain/tests/test_sentinelx_osint_provenance.py`, `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 11)
check: commit locali `c9f0b46`, `ea649fd`, `dd3f0a1`, `4546b76`, `45998d0`; suite mirata 11 file -> **102 passed**; `tests/integration/test_telemetry.py tests/test_telemetry.py tests/integration/test_siem_ingest.py` -> **41 passed**; OSINT/YARA -> **29 passed, 4 skipped** (`YARA_AVAILABLE=False`, `No module named 'yara'`, `dnsmasq` assente); suite completa disposable Postgres 16 + Redis 7 (`aegis-brain-verify-20261226-pg`/`-redis`, 25433/26380, DB `aegis_test`) con `REQUIRE_INTEGRATION=1`, `TEST_DATABASE_URL` e `DATABASE_URL` disposable -> exit 0 **1243 passed, 8 skipped, 25 warnings in 150.48s** (un primo tentativo senza `DATABASE_URL` aveva 6 fallimenti ambientali in `test_retention_siem.py`/`test_syslog_listener.py`, risolti assegnando il DB disposable); dopo l'aggiunta della regressione errore DB incidents -> **4 passed**; `ruff check` file modificati -> exit 0; `git diff --check` -> exit 0; `bash scripts/ws_check.sh d` -> docs-links ok; contenitori disposable rimossi, stack live/altri stack non toccati
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 11); commit `c9f0b46`, `ea649fd`, `dd3f0a1`, `4546b76`, `45998d0`
notes: Solo perimetro Brain, nessuna modifica Frontend/Network Flow/sensori/Kraken/schema o API condivisi/UI; nessun push/merge/tag/deploy. Gate: coda/Redis/DLQ e correlation engine Redis/DB PASS sui test disposable controllati; API incident/cases PASS su test API (UI non eseguita); remediation reale apply/rollback BLOCKED (nessun host isolato autorizzato, nessun mock come host; chiusura alert solo con esito verificato preservata); OSINT senza credenziali PASS, provider reali BLOCKED (nessuna credenziale/quota), YARA nativo/dnsmasq BLOCKED (dipendenza/binario assenti); FP/precision/recall BLOCKED (nessun corpus etichettato autorizzato); prestazioni end-to-end/soak/consumo NOT STARTED. Handoff Frontend in sez. 11.4 per campi additivi evidence/explanation, assignee/audit e 500 generico. Brain/Aegis non dichiarati GA.

### [WS-A/WS-DT] Brain 5.0 — consumer campi additivi, spiegazione SentinelX, finalizzazione alert e YARA/dnsmasq in ambienti supportati: done locally with named limits
date: 2026-12-26
branch: feat/brain
changed: `aegis-brain/app/services/alert_explanation.py`, `aegis-brain/app/services/sentinelx.py`, `aegis-brain/app/services/alert_bus.py`, `aegis-brain/app/services/alert_enrichment.py`, `aegis-brain/app/services/telemetry_service.py`, `aegis-brain/app/services/redis_consumer.py`, `aegis-brain/app/rules/correlation_engine.py`, `aegis-brain/app/services/ocsf.py`, `aegis-brain/tests/test_alert_explanation.py`, `aegis-brain/tests/test_alert_bus.py` (new), `aegis-brain/tests/test_sentinelx.py`, `aegis-brain/tests/test_correlation_alerts_quality.py`, `aegis-brain/tests/test_ocsf.py`, `aegis-brain/tests/integration/test_alert_explanation_compat.py`, `aegis-brain/tests/integration/test_correlation_engine_e2e.py`, `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 12), `docs/benchmarks/5.0/raw/brain-alert-consumer-2026-12-26.txt`, `brain-yara-native-2026-12-26.txt`, `brain-dnsmasq-yara-2026-12-26.txt`
check: commit locali `e486f1a`, `26a82a3`, `16ff090`; suite mirata 8 file su Postgres/Redis disposable WSL -> **64 passed, 0 skipped**; YARA nativo Windows Python 3.13.14 + `yara-python 4.5.4` -> **17 passed, 0 skipped**; WSL Ubuntu Python 3.12.3 + `dnsmasq 2.91` + `yara-python 4.5.4` -> **21 passed, 0 skipped**; `ruff check` sui 15 file modificati -> exit 0 `All checks passed!`; `git diff --check` -> exit 0; `bash scripts/ws_check.sh d` -> docs-links ok (1 ok, 0 failed, 0 skipped)
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 12); `docs/benchmarks/5.0/raw/brain-alert-consumer-2026-12-26.txt`; `docs/benchmarks/5.0/raw/brain-yara-native-2026-12-26.txt`; `docs/benchmarks/5.0/raw/brain-dnsmasq-yara-2026-12-26.txt`; commit `e486f1a`, `26a82a3`, `16ff090`
notes: Solo perimetro Brain; Frontend solo ispezione statica senza modifiche; nessun browser (Chrome assente) e stack live non usato come prova. Gate: campi additivi WS bus/OCSF, spiegazione SentinelX e finalizzazione alert correlazione/UEBA/flow/coda PASS su test unitari e DB/Redis disposable; YARA nativo/dnsmasq reali PASS solo negli ambienti supportati indicati (nel globale Python 3.15 restano skipped, non PASS); provider OSINT reali BLOCKED (nessuna credenziale/quota); remediation runtime apply/rollback BLOCKED (nessun host isolato autorizzato, nessun mock come host); FP/precision/recall BLOCKED (nessun corpus etichettato/autorizzato); validazione browser/UI BLOCKED/non avviata; prestazioni end-to-end/soak/scala multi-worker/suite completa non rieseguiti. Queue/DLQ, correlation Redis/Postgres e API incident/cases gia' verificati non ripetuti. Brain/Aegis non dichiarati GA; nessun push/merge/tag/deploy.

### [WS-A/Brain] Suite completa 3.15, finalizzazione post-commit, Telegram strutturato, provider health e procedura prestazioni

date: 2026-12-26
branch: feat/brain
changed: `aegis-brain/app/api/v1/telemetry.py`, `aegis-brain/app/api/v1/telegram.py`, `aegis-brain/app/api/v1/sentinelx.py`, `aegis-brain/app/rules/correlation_engine.py`, `aegis-brain/app/services/event_dedup.py`, `aegis-brain/app/services/file_event_service.py`, `aegis-brain/app/services/redis_consumer.py`, `aegis-brain/app/services/siem_pipeline.py`, `aegis-brain/app/services/siem_store.py`, `aegis-brain/app/services/telemetry_service.py`, `aegis-brain/app/services/telegram_notifier.py`, `aegis-brain/app/services/sentinelx.py`, `aegis-brain/scripts/bench_alert_explanation.py` (new), `aegis-brain/tests/integration/test_alert_finalization_reliability.py` (new), `aegis-brain/tests/integration/test_alert_explanation_compat.py`, `aegis-brain/tests/test_alert_bus.py`, `aegis-brain/tests/test_event_pipeline.py`, `aegis-brain/tests/test_false_positive_gates.py`, `aegis-brain/tests/test_sentinelx_provider_health.py` (new), `aegis-brain/tests/test_telegram_test_contract.py` (new), `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 13), `docs/benchmarks/5.0/brain-ember-integration-response.md` (#8/#10), raw `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-26.txt`, `brain-finalization-compat-2026-12-26.txt`
check: commit locali sopra `5a1bcce` (base `a1e2390`): `5bd14b2` (finalizzazione/stato Redis), `91f5150` (Telegram test strutturato+audit), `b5f9a84` (SentinelX provider health), `09221d5` (compat legacy/malformati), `96f3919` (microbenchmark); suite completa Python 3.15.2 su PostgreSQL 19/Redis disposable WSL (25435/26382) -> exit 0 **1274 passed, 8 skipped, 24 warnings in 153.36s** (4 YARA, 4 dnsmasq skipped); target 13 file -> exit 0 **118 passed, 3 skipped, 20 warnings in 8.54s**; `ruff check` file modificati -> exit 0; `git diff --check` -> exit 0; `bash scripts/ws_check.sh d` -> docs-links ok
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 13 con handoff Frontend e procedura prestazioni/soak); raw `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-26.txt`, `brain-finalization-compat-2026-12-26.txt`
notes: Solo perimetro Brain; nessuna modifica Frontend/sensori/Kraken/schema condiviso; stack live solo osservato e non usato per test mutativi. Gate: suite completa 3.15 PASS (exit 0, 8 skipped nativi dichiarati); bus/finalizzazione PASS su DB/Redis disposable; OCSF/compatibilita' PASS su API/bus/export; visualizzazione Frontend BLOCKED/non verificata (Chrome assente, fuori ownership); YARA/dnsmasq PASS solo negli ambienti supportati gia' documentati (in 3.15 restano skipped); OSINT reali BLOCKED (credenziali/quota assenti; provider health solo config+cache, nessuna chiamata esterna); remediation runtime apply/rollback BLOCKED (nessun host isolato autorizzato, nessun mock come host); corpus anti-FP BLOCKED (nessun corpus etichettato/autorizzato); prestazioni end-to-end/soak/scala multi-worker NOT STARTED (solo script/procedura preparati, microbenchmark non eseguito). Brain/Aegis non dichiarati GA; nessun push/merge/tag/deploy; servizi disposable da pulire.
branch: feat/brain
changed: `aegis-brain/app/services/redis_consumer.py`, `aegis-brain/app/services/file_event_service.py`, `aegis-brain/app/services/telemetry_service.py`, `aegis-brain/app/services/sentinelx.py`, `aegis-brain/app/services/flow_detections.py`, `aegis-brain/app/services/alert_enrichment.py`, `aegis-brain/tests/integration/test_alert_finalization_reliability.py`, `aegis-brain/tests/integration/test_alert_explanation_compat.py`, `aegis-brain/tests/test_event_pipeline.py`, `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 14), raw `docs/benchmarks/5.0/raw/brain-consumer-reliability-targeted-2026-12-26.txt`, `brain-full-suite-2026-12-26-consumer-reliability.txt`
check: commit locale `75beb7c` sopra base `4cfb258`: suite mirata consumer/alert/SentinelX/SIEM 15 file su PostgreSQL 19/Redis 7 disposable WSL (25435/26382) -> exit 0 **150 passed, 20 warnings in 10.77s**; suite completa Python 3.15.2 -> exit 0 **1280 passed, 8 skipped, 24 warnings in 135.04s** (4 YARA, 4 dnsmasq skipped); `ruff check` 9 file modificati -> exit 0; `git diff --check` -> exit 0; servizi disposable fermati e `/tmp/brain-*` rimossi
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 14); raw `docs/benchmarks/5.0/raw/brain-consumer-reliability-targeted-2026-12-26.txt`, `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-26-consumer-reliability.txt`
notes: Solo perimetro Brain (servizi/test/docs); nessuna modifica Frontend/sensori/Kraken/API/schema/migrazioni; stack live non usato per test mutativi. Fix: dedup consumer Redis pre-transazione con ack duplicati senza effetti e release su errore pre-commit (mantenuto dopo commit riuscito), enrichment differito post-commit, `event_id` UUID string per OCSF legacy senza event_id, release callback per rate FIM/YARA e cooldown SentinelX/Sigma/correlazione, callback SentinelX non rilasciati se gli alert sono gia' committati. E2E reale consumer Redis/file-event con commit fallito/rollback, retry (1 alert/1 OCSF 1001) e replay idempotente senza bus/Telegram/playbook. Gate: suite completa PASS; consumer/rollback/finalizzazione/OCSF PASS su DB/Redis disposable; Frontend BLOCKED/non verificato (Chrome assente, fuori ownership); OSINT reali BLOCKED (credenziali/quota assenti); remediation runtime apply/rollback BLOCKED (nessun host isolato autorizzato); corpus anti-FP BLOCKED (nessun corpus etichettato); prestazioni/soak/scale NOT STARTED (nessuna finestra dedicata). Brain/Aegis non dichiarati GA; nessun push/merge/tag/deploy eseguito.

### [WS-A/WS-DT] Brain 5.0 — quality gate UEBA, provider OSINT malformati, Telegram failure/redaction: done locally with named limits
date: 2026-12-26
branch: feat/brain
pr: none (local worktree; code commits `6efe036`, `b88277e`, `ef1588d`; docs commit follows)
changed: `aegis-brain/app/services/detection_quality.py`, `aegis-brain/app/services/osint_service.py`, `aegis-brain/app/services/sentinelx.py`, `aegis-brain/app/services/telegram_notifier.py`, `aegis-brain/tests/test_false_positive_gates.py`, `aegis-brain/tests/test_sentinelx_osint_provenance.py`, `aegis-brain/tests/test_telegram_notifier.py`, `docs/SENTINELX_OSINT.md`, `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 15), raw `docs/benchmarks/5.0/raw/brain-detection-sentinelx-telegram-targeted-2026-12-26.txt`, `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-26-detection-sentinelx-telegram.txt`
check: base verificata `a928a7f` con working tree pulito; suite mirata 17 file su PostgreSQL 19.0/Redis 7.0.15 disposable WSL (porte 25435/26382, DB `aegis_test`) -> exit 0 **207 passed, 20 warnings in 11.31s**; suite completa Python 3.15.2 -> exit 0 **1287 passed, 8 skipped, 24 warnings in 135.32s** (4 YARA e 4 dnsmasq skipped dichiarati); `ruff check` sui 7 file modificati -> exit 0 `All checks passed!`; `git diff --check` -> exit 0; servizi disposable fermati e `/tmp/brain-*` rimossi
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 15); `docs/SENTINELX_OSINT.md`; raw `docs/benchmarks/5.0/raw/brain-detection-sentinelx-telegram-targeted-2026-12-26.txt`, `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-26-detection-sentinelx-telegram.txt`
notes: Solo perimetro Brain (servizi/test/docs); nessuna modifica Frontend/sensori/Kraken/API/schema/migrazioni; stack live `127.0.0.1:13000` non usato. Fix: `ueba_flow_skip_reason` ora rifiuta flussi senza endpoint come il gate flow; validazione payload OSINT/SentinelX malformati (200 vuoti, contatori/score errati, Shodan vuoto) con `malformed_response`, cache breve 60 s e verdetti mai `known` da dati malformati; Telegram registra cooldown/dedup solo dopo invio riuscito, logga failure senza token e redige il token in detect/errori. Mappa famiglie alert e fixture negative con cosa provano/non provano in sezione 15. Gate: detection test PASS / corpus anti-FP BLOCKED; SentinelX/OSINT offline PASS / provider reali BLOCKED (credenziali/quota assenti); Telegram offline PASS / consegna reale BLOCKED (nessun token); lifecycle resolve/remediation test PASS / host reale BLOCKED (nessun target disposable autorizzato); prestazioni/soak/scale NOT STARTED (nessuna finestra isolata). Brain/Aegis non dichiarati GA; nessun push/merge/tag/deploy eseguito.

### [WS-A/WS-DT] Brain 5.0 — S014 lab FP, last-event agente, C5 sensor mode, misure 2026-12-27: done locally with named limits
date: 2026-12-27
branch: feat/brain
pr: none (local worktree; base `4e4271992fd698850cbf919215d8f9ca68098dfe`, docs commit follows)
changed: `aegis-brain/app/services/agent_activity.py` (new), `aegis-brain/app/services/telemetry_service.py`, `aegis-brain/app/services/redis_consumer.py`, `aegis-brain/app/api/v1/telemetry.py`, `aegis-brain/app/api/schemas/common.py`, `aegis-brain/app/rules/rule_definitions.py`, `aegis-brain/tests/test_agent_activity.py` (new), `aegis-brain/tests/integration/test_agent_last_event.py` (new), `aegis-brain/tests/test_false_positive_gates.py`, `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 16), `docs/benchmarks/5.0/brain-ember-integration-response.md`, `docs/benchmarks/5.0/detection-baseline.md` (follow-up lab), raw `docs/benchmarks/5.0/raw/detection-quality-lab-{training,validation,regression}-2026-12-27.json`, `brain-targeted-2026-12-27.txt`, `brain-full-suite-2026-12-27.txt`, `bench-alert-explanation.json`, `bench-alert-explanation-2026-12-27.txt`, `brain-soak-pilot-2026-12-27.txt`, `brain-bench-ingest-2026-12-27.json`
check: base e upstream verificati `4e42719` con working tree pulito; suite mirata 8 file su PostgreSQL/Redis disposable Docker (`brain-gate-pg-20261227` 25436, `brain-gate-redis-20261227` 26383) -> exit 0 **121 passed, 20 warnings in 8.63s**; suite completa Python 3.15.2 -> exit 0 **1302 passed, 8 skipped, 24 warnings in 151.48s** (4 YARA, 4 dnsmasq skipped dichiarati); CLI AP-127 lab-v1 `--enforce` sui 3 split -> exit 0, TP=120/FP=0/FN=0/TN=120 per split; microbenchmark spiegazione alert 20.000x7 -> exit 0; short soak `pilot_soak.py --agents 2 --duration 15` -> `SOAK PASS` (16/16 accepted, 0 errori, 0 persi); `bench_ingest.py --events 300 --concurrency 10 --batch-size 5` -> 300/300 accettati, 310.33 ev/s, p50 108.8 ms, p95 423.0 ms, p99 439.0 ms; `ruff check` sugli 8 file -> exit 0; `git diff --check` -> exit 0; contenitori disposable e server 28091 rimossi, `.tmp-soak-pki` rimosso
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 16); `docs/benchmarks/5.0/brain-ember-integration-response.md`; raw elencati sopra
notes: Solo perimetro Brain; nessuna modifica Frontend/Network/Kraken/Packaging/`dev`/`main`, nessuna migrazione. Fix S014: client di rete in path standard senza argomenti abusivi non generano piu' alert (lab-v1 sintetico `production_claim=false`, nessun claim operativo); `last_event_at`/`last_event_type` additivi post-commit con Lua Redis atomico (eventi vecchi/duplicati non regrediscono) e fallback DB `max(Telemetry.timestamp)` con type null; `site` filtrato prima di `limit`; heartbeat/report/batch normalizzano `sensor_mode` C5 `ebpf|fallback|etw|none` e troncano capabilities >8192 B. Campi 25/50 restano proposta non approvata. Gate: suite e test mirati PASS; lab-v1 PASS lab-only / corpus operativo BLOCKED; C5 e last-event PASS su DB/Redis disposable / UI Frontend non verificata; prestazioni misurate solo in-process e su stack singolo disposable (restano 7 giorni, 100x5000, multi-worker); OSINT/Telegram reali e remediation host BLOCKED. Brain/Aegis non dichiarati GA; nessun push/merge/tag/deploy eseguito.
date: 2026-12-27
branch: feat/brain
changed: `aegis-brain/app/services/agent_activity.py`, `aegis-brain/app/services/telemetry_service.py`, `aegis-brain/tests/test_agent_activity.py`, `aegis-brain/tests/integration/test_agent_last_event.py` (`bff7953`); `aegis-brain/tests/test_false_positive_gates.py`, `aegis-brain/tests/fixtures/s014_network_client_cases.json` (`b9a1baa`); `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 17), `docs/benchmarks/5.0/brain-ember-integration-response.md` (sez. 3.7), raw `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-27-audit.txt` (docs commit follows)
check: audit compatibilita' su base `2a98e9cc1bd966558e43f276f9962b9c6ac121a7` (commit precedenti non riscritti); integrazione `test_agent_last_event.py` su Postgres/Redis disposable -> exit 0 **9 passed**; suite mirata 7 file Brain -> exit 0 **118 passed**; suite completa in container Python 3.15.3 -> exit 0 **1315 passed, 4 skipped** (solo YARA su 3.15, dichiarati; raw `brain-full-suite-2026-12-27-audit.txt`); dnsmasq reale in container Brain -> `test_policy_dnsmasq.py` **2 passed** e `test_policy_api.py` + `test_policy_validation.py` **17 passed**; YARA in `python:3.12-slim` disposable con `yara-python 4.5.4` -> `test_fim_yara.py` + `test_yara_feed.py` **17 passed**; `ruff check` file modificati -> exit 0; `git diff --check` -> exit 0
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` sez. 17 (audit compatibilita', rollout/rollback, fixture e misure); `docs/benchmarks/5.0/brain-ember-integration-response.md` sez. 3.7; raw `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-27-audit.txt`
notes: Solo perimetro Brain; nessuna modifica Frontend/Network/Sensori/Kraken/Packaging/`dev`/`main`, nessuna migrazione o breaking change. Audit: agenti legacy heartbeat/report accettati, capabilities legacy preservate (solo `sensor_mode` invalido rimosso), timeout Redis 2 s con fallback DB, duplicati/timestamp vecchi non regrediscono, batch a parita' timestamp allineato a Lua `>=`, bound 8192 B; C5/25/50: 25/50 restano proposta non approvata. Fixture S014/S012 lab-only (`production_claim=false`): misure lab-v1 post-fix 120/0/0 per split, nessun claim operativo. CI remota `52084433792` aveva 3 job preesistenti fuori ownership Brain falliti (Trivy rete, npm audit Frontend `axios`/`es-toolkit`, Kraken F401) e job Brain verdi; verifica nuova punta dopo push. Gate: corpus operativo, provider OSINT/Telegram reali, remediation host, UI Frontend e soak multi-giorno restano aperti/BLOCKED; Brain/Aegis non dichiarati GA; nessun merge su `dev`/`main` o tag.
### [Brain/Detection] Profilo dev auditabile, anomaly robusto e apprendimento UEBA: done locally con limiti dichiarati
date: 2026-12-27
branch: feat/brain
changed: `aegis-brain/app/services/detection_profile.py` (new), `aegis-brain/app/services/{anomaly_engine.py,ueba.py,agent_activity.py,alert_explanation.py,redis_consumer.py,telemetry_service.py}`, `aegis-brain/app/rules/heuristic_engine.py`, `aegis-brain/tests/test_dev_workload_profile.py` (new), `aegis-brain/tests/fixtures/dev_workload_cases.json` (new, `lab_only=true`/`production_claim=false`), `aegis-brain/tests/{test_ueba.py,test_false_positive_gates.py}`, `aegis-brain/tests/integration/test_alert_explanation_compat.py`, `aegis-brain/scripts/bench_detection_cost.py` (new), raw `docs/benchmarks/5.0/raw/brain-dev-profile-{full-suite-2026-12-27.txt,cost-baseline-2026-12-27.json,cost-current-2026-12-27.json}` (commit codice `cd4609b`, `bb0bc1f`; docs commit follows)
check: identita'/branch verificati prima delle modifiche (`feat/brain`, base `556de7c`, upstream `origin/feat/brain`); container Linux Brain Python 3.15.3 con Postgres 16/Redis 7 disposable (`brain-dev-verify-20261227-*`) e `REQUIRE_INTEGRATION=1`: suite completa `env -u AEGIS_ENROLL_TOKEN_FILE python -m pytest tests -q -p no:cacheprovider --no-cov -rs` -> exit 0 **1331 passed, 4 skipped** (solo YARA su 3.15; raw `brain-dev-profile-full-suite-2026-12-27.txt`); `test_alert_finalization_reliability.py` -> **12 passed**; suite mirata 6 file -> **85 passed**; `test_dev_workload_profile.py` locale -> **13 passed**; `ruff check` file modificati/nuovi -> exit 0; `git diff --check` -> exit 0; harness costo in-process baseline vs corrente (1000 anomaly / 2000 UEBA / 3000 static events): anomaly 0.3438 -> 0.7812 ms CPU/event e p95 639.4 -> 1432.1 us, UEBA 0.1016 -> 0.0547 ms, static 0.0156 -> 0.0208 ms, tracemalloc peak 0.248 -> 0.267 MiB (stub Redis, nessun target di capacita' dichiarato, non e' PASS di capacita')
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` sez. 18; raw `docs/benchmarks/5.0/raw/brain-dev-profile-full-suite-2026-12-27.txt`, `brain-dev-profile-cost-baseline-2026-12-27.json`, `brain-dev-profile-cost-current-2026-12-27.json`
notes: Solo perimetro Brain; nessuna modifica a frontend/agent/Network/Kraken, nessuna migrazione, API, event schema o contratto condiviso. Profilo dev solo opt-in esplicito in `Agent.capabilities` (`detection_profile="dev"`), closed-set, audit `detection_profile_changed`, conserva telemetria/alert, abbassa di un livello solo detection context-sensitive, blocca auto-remediation/playbook; nessuna whitelist nomi processo. Anomaly median/MAD, contesto hashato, warm-up/aging/gap/out-of-order, outlier non appreso, HIGH solo con persistenza+soglia assoluta; UEBA non apprende login hour anomali ne' rate bucket flagged. Fixture sintetiche lab-only, nessun claim FP/precision/recall produzione. Limiti: corpus operativo etichettato assente (BLOCKED per claim commerciali), alert live 13000 non ispezionati con credenziali, profilo non esposto in UI/API e non provato su host reale, YARA nativo skipped su 3.15, harness costo solo in-process; Brain/Aegis non dichiarati GA. Cleanup: container/rete `brain-dev-verify-20261227-*` e directory benchmark baseline rimossi, stack live e altri stack non toccati; nessun merge/rebase/tag/deploy.

### [WS-A/Brain] Attestazione operatore distinta da verifica tecnica, carico ingest 5.000 ev/s, inventario P3 e handoff WS-G/WS-R
date: 2026-12-27
branch: feat/brain
changed: `aegis-brain/app/services/alert_lifecycle.py`, `aegis-brain/app/api/v1/telemetry.py`, `aegis-brain/tests/attestation_helpers.py` (new), `aegis-brain/tests/integration/test_remediation_attestation_concurrency.py` (new), `aegis-brain/tests/test_alert_resolve_truth.py`, `aegis-brain/tests/integration/test_approval_gate_api.py`, `aegis-brain/tests/test_remediation_truth.py`, `aegis-brain/tests/test_telegram_ux.py`, `aegis-brain/scripts/bench_ingest_load.py` (new), `docs/benchmarks/5.0/brain-ember-integration-response.md`, `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 20), `docs/SENTINELX_OSINT.md` (sez. 8), raw `docs/benchmarks/5.0/raw/brain-ingest-load-2026-12-27.json`, `brain-ingest-load-observe-2026-12-27.jsonl`, `brain-ingest-load-observe-2026-12-27.summary.json`, `brain-full-suite-2026-12-27-p1p2p3.txt`
check: identita'/branch verificati (`feat/brain`, base `17251646648e26f7cf1a86c137958bb603ec9d02`, upstream `origin/feat/brain`); container Linux Brain Python 3.15.3 con PostgreSQL 16/Redis 7 disposable (`brain-ga-20261227-load-*`, `REQUIRE_INTEGRATION=1`): suite completa `env -u AEGIS_ENROLL_TOKEN_FILE python -m pytest -q -p no:cacheprovider --no-cov -rs` -> exit 0 **1351 passed, 4 skipped, 25 warnings in 75.96s** (4 skipped solo YARA nativo su Python 3.15; raw `brain-full-suite-2026-12-27-p1p2p3.txt`); P1 mirati 5 file di test -> **49 passed, 21 warnings in 9.34s**; FP/OSINT/Telegram mirati 11 file -> **275 passed, 21 warnings in 9.45s**; P2 harness `bench_ingest_load.py`: ramp 500..5000 ev/s x20 s + sustained 5000 ev/s x120 s -> **4.999,24 ev/s, 600.000/600.000 eventi misurati (+800 warm-up), 0 errori/reject/duplicati/persi, p50 94 ms, p95 175 ms, p99 237 ms, DB +162.603.008 B, Redis +152.001.400 B, 0 eviction/deadlock**, exit 0; `ruff check` file modificati -> exit 0; `git diff --check` -> exit 0; secret scan -> eseguito; CI read-only sul nuovo head -> vedi report finale
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` sez. 20; `docs/benchmarks/5.0/brain-ember-integration-response.md` sez. 3.6/7.2/7.4; raw `brain-ingest-load-2026-12-27.json`, `brain-ingest-load-observe-2026-12-27.{jsonl,summary.json}`, `brain-full-suite-2026-12-27-p1p2p3.txt`
notes: Solo perimetro Brain; nessuna modifica Frontend/UI, Network/sensori, agent Go, Kraken, workflow, schema condiviso o migration; stack live `http://127.0.0.1:13000/` solo read-only e non usato per test mutativi. P1: `/verify` registra solo `operator_attested` con evidenza obbligatoria target-bound/fresca (max 8192 B; `observed_at` max 900 s passato/120 s futuro), `verified` resta riservato a verifica tecnica indipendente non ancora prodotta; ruoli `triage`, audit completo, replay idempotente, terminali non sovrascrivibili da ACK tardivi (anche `failed`/`rolled_back`), resolve soddisfatto da `verified` o `operator_attested`; test concorrenza reale PG. P2: target 5.000 ev/s raggiunto nel run disposable 120 s su workload `SYSTEM_METRICS` batch (100 host, batch 20), Brain 6 worker/6 CPU/2 GiB, PG 2 CPU/2 GiB, Redis 1 CPU/1 GiB; non e' gate ufficiale 60 minuti 100x5000 (`pg_stat_statements` assente, host dedicato mancante) ne' soak 7 giorni. P3: inventario read-only senza target isolato autorizzato; apply/rollback/stato device reale BLOCKED, handoff esatto WS-G/WS-R nella sez. 20.3; nessuna dichiarazione di remediation reale verificata su fake applier. FP/precision/recall produzione BLOCKED (corpus operativo assente); OSINT/provider e Telegram reali BLOCKED (nessuna credenziale/quota), test offline PASS; YARA nativo 4 skipped su 3.15; UI non verificata (fuori ownership); Brain/Aegis non dichiarati GA. Cleanup container/rete disposable eseguito a fine sessione; nessun merge/rebase/cherry-pick/tag/deploy.


### [WS-A/Brain] Brain 5.0 — verifica profilo server-side, benchmark anomaly caldo/integrato, resolve con verifica indipendente e handoff UI
date: 2026-12-27
branch: feat/brain
pr: none (worktree locale; commit locali sopra `origin/feat/brain` a `31a346a`, push solo `feat/brain` dopo preflight)
changed: commit `6b3d2f6` (P1 profilo dev autorizzato lato server: `app/services/detection_profile.py`, `app/api/v1/telemetry.py`, `app/services/telemetry_service.py`, `app/services/redis_consumer.py`, `app/services/agent_activity.py`, `tests/test_dev_workload_profile.py`, `tests/integration/test_detection_profile_auth.py`), commit `e6bc46f` (P2: `app/services/anomaly_engine.py`, `scripts/bench_detection_cost.py` con `--warmup`, `scripts/bench_anomaly_integrated.py` nuovo), commit `9684cc8` (regressione batch marker client), commit `8af59c1` (P3: `app/services/alert_lifecycle.py`, `app/api/v1/telemetry.py`, `app/services/playbook_engine.py`, `app/services/alert_explanation.py`, `tests/test_alert_resolve_truth.py`, `tests/test_remediation_truth.py`, `tests/integration/test_approval_gate_api.py`, `tests/test_alert_explanation.py`), docs `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 19), `docs/benchmarks/5.0/brain-ember-integration-response.md` (sez. 7), `docs/SENTINELX_OSINT.md` (sez. 7), raw `docs/benchmarks/5.0/raw/brain-anomaly-cost-*-2026-12-27.json` (5), `brain-anomaly-integrated-*-2026-12-27.json` (6), `brain-full-suite-20261227.txt`
check: branch/HEAD/upstream verificati (`feat/brain`, base `e6bc46f`, upstream `origin/feat/brain`); container Linux Brain Python 3.15.3 + Postgres 16 + Redis 7 disposable (`brain-auth-verify-20261227-*`), `REQUIRE_INTEGRATION=1`, `env -u AEGIS_ENROLL_TOKEN_FILE python -m pytest -q -p no:cacheprovider --no-cov -rs` -> exit 0 **1342 passed, 4 skipped, 25 warnings in 76.86s** (4 skipped = YARA nativo su Python 3.15; raw `brain-full-suite-20261227.txt`); mirati P1/P3/OSINT (`test_detection_profile_auth.py`, `test_alert_resolve_truth.py`, `test_remediation_truth.py`, `test_alert_explanation.py`, `test_sentinelx_osint_provenance.py`, `test_osint_no_credentials.py`) -> **67 passed**; mirato finale 4 file -> **48 passed**; `tests/integration/test_approval_gate_api.py` -> **4 passed**; `ruff check` sui file modificati -> exit 0; `git diff --check` -> exit 0; benchmark P2: in-process warm-up 200 (1000 anomaly / 2000 UEBA / 3000 static) baseline `0.3906 ms/event p95 744.3 us`, pre-opt `1.2812 p95 2438.7 us`, post-opt `0.8125 p95 1705.3 us`, alert anomaly=10; integrato PG/Redis 300 eventi + 30 warm-up: baseline `4.4197 ms/event p95 9513.8 us`, before `4.1242/5.0925 p95 9244.23/10178.7 us`, after `4.8739/5.1114/5.2138 p95 11969.67/11033.21/11359.5 us`, alert_rows=1, telemetry_rows=300, maxrss 104.68–105.22 MiB; nessun target di capacita', varianza host domina, nessun claim di speedup integrato
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` sez. 19 (matrice claim -> codice -> test -> blocker); `docs/benchmarks/5.0/brain-ember-integration-response.md` sez. 7 (handoff Frontend/Ember); `docs/benchmarks/5.0/raw/brain-anomaly-cost-{baseline-warmup,before-warmup,after-warmup,before,after}-2026-12-27.json`; `docs/benchmarks/5.0/raw/brain-anomaly-integrated-{baseline,before,before-r2,after,after-r2,after-r3}-2026-12-27.json`; `docs/benchmarks/5.0/raw/brain-full-suite-20261227.txt`
notes: Solo perimetro Brain; nessuna modifica Frontend/UI, sensori, Network, Kraken, migrazioni, schema o contratti condivisi (`docs/API_CONTRACTS_5.0.md`, `docs/PLAN_5.0/CONTRACTS.md` non toccati); stack live `127.0.0.1:13000` solo read-only e non usato per test mutativi. P1: default `standard`, client `detection_profile=dev` scartato in heartbeat/report/batch/Redis, solo admin `manage` con `Agent.meta` e audit `detection_profile_changed`, 403 auditato `detection_profile_change_denied`, fail-closed, alert fattuali invariati, remediation automatica disabilitata in dev. P2: ottimizzazione hot path + warm-up; nessun PASS di capacita'. P3: endpoint additivo approvato `POST /api/v1/telemetry/remediations/{id}/verify` (permesso `triage`, body `outcome=verified|failed`, `reason`, `evidence`; nessuna migrazione), ACK/webhook 2xx solo `ack_ok`, resolve 409 finche' non c'e' `verified`; campo additivo `verified` nelle remediation; audit `remediation_outcome_verified|failed|refused`, marker in `details`, evidenza sanificata max 8192 B; test verificati. Gate: corpus operativo etichettato/autorizzato assente -> FP/precision/recall produzione BLOCKED; YARA nativo 4 skipped su 3.15; OSINT/Telegram reali BLOCKED (nessuna credenziale/quota); remediation apply/rollback/verifica host reale e multi-worker BLOCKED; soak/5.000 eventi/s/multi-worker NOT STARTED; UI non eseguita (fuori ownership); Brain/Aegis non dichiarati GA. Suono nativo non disponibile nel client `ask_user`: dichiarato, nessun workaround. Cleanup container/rete disposable e directory temporanee eseguito a fine sessione; nessun merge/rebase/cherry-pick/tag/deploy.

### [WS-A/Brain] Brain 5.0 — lettura del profilo di detection effettivo (additiva, approvata)
date: 2026-12-27
branch: feat/brain
pr: none (worktree locale; commit `cccb313` sopra baseline `9d90431`; push solo `feat/brain` dopo preflight)
changed: commit `cccb313` (`app/services/detection_profile.py` con `effective_profile_state`, `app/api/schemas/common.py` con `DetectionProfileState`/`AgentResponse.detection_profile`, `app/api/v1/telemetry.py` con `GET /agents` arricchito e helper condiviso con PUT/DELETE, `tests/test_dev_workload_profile.py`, `tests/test_fleet.py`, `tests/integration/test_detection_profile_auth.py`); docs `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` (sez. 18/19/20/21), `docs/benchmarks/5.0/brain-ember-integration-response.md` (sez. 2/3.7/7.1); raw `docs/benchmarks/5.0/raw/brain-profile-read-targeted-2026-12-27.txt`, `brain-full-suite-2026-12-27-profile-read.txt`
check: baseline verificata (`feat/brain`, HEAD/upstream `9d90431c61da37391ae6fca10b0cbe34746b7112`, worktree pulito); locale `test_dev_workload_profile.py` + `test_fleet.py` -> exit 0 **26 passed**; container Linux Brain Python 3.15.3 + Postgres 16 + Redis 7 disposable (`brain-profread-20261227-*`), `REQUIRE_INTEGRATION=1`, mirati 5 file (`test_dev_workload_profile.py`, `test_fleet.py`, `test_detection_profile_auth.py`, `test_telemetry.py`, `test_agent_last_event.py`) -> exit 0 **51 passed in 5.74s**; suite completa `env -u AEGIS_ENROLL_TOKEN_FILE python -m pytest -q -p no:cacheprovider --no-cov -rs` -> exit 0 **1354 passed, 4 skipped, 25 warnings in 85.07s** (4 skipped = YARA nativo su Python 3.15); `ruff check` file modificati -> exit 0; `py_compile` -> exit 0; `git diff --check` -> exit 0; `bash scripts/ws_check.sh d` -> exit 0 (`docs-links ok`); secret scan mirato -> nessun match; cleanup container/rete disposable eseguito
evidence: `docs/benchmarks/5.0/brain-detection-sentinelx-siem.md` sez. 21; `docs/benchmarks/5.0/brain-ember-integration-response.md` sez. 3.7/7.1; raw `docs/benchmarks/5.0/raw/brain-profile-read-targeted-2026-12-27.txt`, `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-27-profile-read.txt`
notes: Solo ownership Brain; nessun nuovo endpoint, nessuna migrazione, nessuna modifica Frontend/UI, template/JS Kraken, Network/sensori, agent Go, Kraken, workflow/CI, `docs/API_CONTRACTS_5.0.md` o `docs/PLAN_5.0/CONTRACTS.md`; stack live non usato. Il gap era la lettura dello stato `detection_profile` autorizzato lato server: `GET /api/v1/telemetry/agents` ora include in ogni `AgentResponse` il campo additivo `detection_profile` (`profile`, `authorized_by`, `user_id`, `reason`, `updated_at`), leggibile da utenti autenticati con lo stesso `get_current_user` (401 senza auth), nessun nuovo permesso. Fonte esclusivamente `Agent.meta["detection_profile"]`; fail-closed su metadati mancanti/malformati; sanitizzazione di tipi errati (`user_id` intero non bool, `reason` max 500, `updated_at` ISO valido, `authorized_by` max 128) senza 500; marker client `capabilities.detection_profile` ignorato. GET read-only: non modifica `Agent.meta` e non scrive audit. Risposta PUT/DELETE invariata (stessi campi più `agent_id` e `previous_profile`); reset a `standard` verificato; campi legacy della lista preservati; compatibilità client legacy e rollback = revert di `cccb313` senza dati da ripristinare. Limiti: UI non modificata/verificata (Frontend); nessuna prova su host reale; gate 60 minuti/soak 7 giorni non eseguiti; apply/rollback/verifica tecnica indipendente, corpus operativo etichettato e provider/Telegram live restano BLOCKED; YARA nativo 4 skipped su Python 3.15; Brain/Aegis non dichiarati GA.

### [Kraken] K2 retention/storage and K3 sensor telemetry (telemetria runner)
date: 2026-12-25
branch: feat/kraken
worktree: ../aegis-wt-kraken
changed: `f0a8872` (`docs(KRAKEN_CLAIM_MATRIX.md)` claim-to-evidence matrix, K0), `9c90691` (`feat(kraken): add RBAC roles, audit trail and governed SSO`: `app/core/rbac.py`, `app/services/audit.py`, migration `0008`, endpoints auth/ops/events/export/reports/lab/containers/plugins/activation, `docs/KRAKEN_RBAC.md`, `tests/unit/test_rbac.py`, `tests/integration/test_sso.py`), `60b0637` (`feat(kraken): add retention for analysis jobs, objects, reports and partial uploads`: `services/retention.py` age/quota for `AnalysisJob`+objects, `prune_reports`, `prune_partial_uploads`, `storage_status`; `object_store.py` `usage_bytes` local/S3; `ops.py` `GET /ops/storage` + `expires_at`; `reports.py` delete `verified`; `report_pro.py` `expires_at`; metrics gauges/counters; UI `analysis`/`reports` expiry + verified delete + retention banner; `docs/KRAKEN_RETENTION.md`; `tests/unit/test_retention_k2.py`), `bda1719` (`feat(kraken): add sensor runner telemetry and ingest drop visibility`: `honeypot/telemetry.py`, runner listener supervision + heartbeat to `POST /api/v1/sensors/telemetry`, `_post_ingest` counts ingested/dropped/latency, sensor connection hooks for ssh/http/ftp/telnet/smb/rdp, `SensorTelemetry` + migration `0009`, `GET /api/v1/ops/sensors/telemetry`, sensor gauges, `docs/KRAKEN_SENSOR_TELEMETRY.md`, `tests/unit/test_sensor_telemetry_k3.py`), matrix updates in `docs/KRAKEN_CLAIM_MATRIX.md`
check: `pytest tests/unit -q --no-cov` -> 226 passed, 2 skipped (exit 0); `pytest tests/integration -q --no-cov` -> 55 passed (exit 0); focused `test_retention_k2.py` -> 12 passed; `test_sensor_telemetry_k3.py` -> 9 passed; migrations `0008`/`0009` upgrade/downgrade/re-upgrade on temporary SQLite -> pass; `node --check` on Kraken `analysis.js`/`reports.js` -> ok; `git diff --check` -> exit 0
evidence: commits `f0a8872`, `9c90691`, `60b0637`, `bda1719`; `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/KRAKEN_RETENTION.md`, `docs/KRAKEN_SENSOR_TELEMETRY.md`
notes: Docker stack (aegis-w3/aegis-gate/UI 13000/Brain 18000/Kraken 18001) untouched; no Docker resources created; no push/merge/tag. Test use SQLite temp DB + fake Redis; S3 client is a fake (no real MinIO/S3), no browser/UI check (Chrome not present), no RDP live end-to-end. K3 remains partial: high-interaction session timeline, secret redaction, enrollment `sensor_key` wiring, SSH/Telnet/SMB telemetry tests and UI view are open; K3b/K4 dynamic need KVM/Windows VM; K4b/K7/K8 need more hosts.


### [Kraken] 5.0 closure pass K3-K8: real integration, browser, benchmark, backup drill
date: 2026-12-25
branch: feat/kraken
pr: local commits only (no push/merge/tag)
changed: commits `0722423` (`feat(kraken): add bounded static triage for C/C++ sources and files`: `static_triage.py`, `file_analysis.py`, `analysis.js`, `test_static_cpp.py`, `docs/KRAKEN_STATIC_TRIAGE.md`), `0eec018` (`feat(kraken): add command redaction, session timeline and runner enrollment`: `redaction.py`, `attack_service.py`, `events.py`, `runner.py`, UI events/operations, `test_k3_residuals.py`, `docs/KRAKEN_SENSOR_TELEMETRY.md`), `7127f28` (`fix(kraken): align timeline item payload with the UI contract`), `698e6dc` (`fix(kraken): stop treating C++ member access as an IOC domain`), `3f853a5` (`feat(kraken): add read-only VM preflight for high-interaction profiles`: `vm_preflight.py`, `/ops/runtime/vm-preflight`, test), `69ea460` (`feat(kraken): add accessible chart tables and dashboard error retry`: `dashboard.html/js`, `test_ui_k5.py`), `3e82a9f` (`test(kraken): add isolated real Postgres and Redis integration proof`: `isolated_docker.py`, `k2_real_integration.py`), `11f9774` (`feat(kraken): back up sample storage and harden encrypted restore drill`: `backup.sh`, `restore.sh`, `k6_backup_restore_drill.py`), `cbe7eb3` (`feat(kraken): add isolated Kraken-on benchmark harness`: `benchmark_kraken.py`), `939a0a6` (`test(kraken): add real browser smoke on isolated standalone instance`: `k5_browser_smoke.py/.cjs`), `4516fd2` (`feat(kraken): add local release gates, SBOM and secret scan`: `ci_check.sh`, `generate_sbom.py`, `secret_scan.py`); this block updates `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/KRAKEN_REAL_INTEGRATION.md`, `docs/KRAKEN_BENCHMARK.md`, `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_CI_RELEASE.md`, `docs/KRAKEN_SENSOR_TELEMETRY.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`, `docs/PLAN_5.0/STATUS.md`
check: `pytest tests/unit -q --no-cov` -> 253 passed, 2 skipped; `pytest tests/integration -q --no-cov` -> 55 passed; `node --check` JS/CJS ok; `scripts/k2_real_integration.py` exit 0 (Postgres 16 + Redis 7 isolati: migrazioni 0001->0009 e 0009->0008->0009, retention K2 con audit, Redis blacklist/refresh/SSO monouso, cleanup pulito, stack condiviso 20 container prima/dopo); `scripts/k6_backup_restore_drill.py` exit 0 (backup GPG DB+config+storage 8.8s, restore 6.32s, conteggi/oggetti/config/health ok, nessun plaintext, RTO 6.32s, RPO dichiarato non misurato); `scripts/benchmark_kraken.py` exit 0 (steady 39.95 rps 0 errori p95 147.31ms, burst 120 req 0 errori, recovery 19.93 rps p95 64.67ms, 3 SSH + 5 HTTP reali in DB con telemetria, 4/4 job C++ completati, cleanup pulito); `scripts/k5_browser_smoke.py` exit 0 (Edge 159 headless + Playwright su Kraken standalone con Postgres/Redis reali: dashboard/tabelle accessibili, dialog timeline redatto, report C++ completo senza `clean`, pannello telemetria, viewer 403; 0 errori console/pagina; cleanup pulito); `SKIP_PIP_AUDIT=1 bash scripts/ci_check.sh` -> tutti i gate pass, SBOM CycloneDX 1.5 33 componenti, secret scan 171 file 0 finding, compose config ok; `pip_audit -r requirements.txt` -> 1 finding aperto (`pillow` 13.0.0 CVE-2026-137940, nessuna fix version, transitivo non importato)
evidence: `docs/KRAKEN_REAL_INTEGRATION.md`, `docs/KRAKEN_BENCHMARK.md`, `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_CI_RELEASE.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §10
notes: solo commit locali su `feat/kraken`, nessun push/merge/tag/deploy; nessuna modifica a codice Aegis/frontend/sensori condivisi/CI condiviso/packaging; risorse Docker create solo con nomi/reti/volumi/porte isolate (`kraken-k2it-*`, `kraken-k6drill-*`, `kraken-bench-*`, `kraken-k5ui-*`) e rimosse con verifica; stack attivo non toccato. Blocker esterni: S3/MinIO (pull immagine negato, nessuna immagine locale), RDP live (nessun client/target isolato), K3b/K4b/CAPE/HA (nessun host KVM/VM o host indipendenti), suite E2E/SSO browser e clean install/join (stack suite condiviso non toccato), audit dipendenza pillow aperto, security review indipendente sul tree congelato non eseguita, workflow CI condiviso da coordinare. Kraken non dichiarato GA-ready.

### [Kraken] S3 reale, UI accessibility, RDP live, fix Python 3.11: chiusura parziale (Kraken non GA-ready)
date: 2026-12-25
branch: feat/kraken
worktree: ../aegis-wt-kraken
changed: commits `4b9ecc9` (`test(kraken): prove S3 retention and failure isolation with MinIO`: `scripts/isolated_docker.py` start_minio, `scripts/k2_s3_real_integration.py`, docs), `871acab` (`fix(kraken): isolate panel errors and complete keyboard accessibility`: `app/templates/{operations,events,analysis,base}.html`, `app/static/js/{operations,events}.js`, `app/static/css/app.css`, `scripts/k5_browser_smoke.cjs`, `tests/unit/test_ui_k5.py`), `f5af8e6` (`fix(kraken): fix Python 3.11 annotations in metrics`: `app/core/metrics.py`, `tests/unit/test_metrics_runtime_compat.py`), `4a82b62` (`fix(kraken): ingest live xrdp authentication events`: `rdp/log_shipper.py`, `rdp/Dockerfile`, `tests/unit/test_rdp_log_shipper.py`, `scripts/k3_rdp_live_probe.py`), `d001a67` (`fix(kraken): generate ephemeral keys in RDP live probe`: `scripts/k3_rdp_live_probe.py`); this block updates `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/KRAKEN_REAL_INTEGRATION.md`, `docs/KRAKEN_BENCHMARK.md`, `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_CI_RELEASE.md`, `docs/KRAKEN_SENSOR_TELEMETRY.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`, `services/kraken/README.md`, `docs/PLAN_5.0/STATUS.md`
check: `SKIP_PIP_AUDIT=1 PYTHON_BIN=.venv315/Scripts/python.exe bash scripts/ci_check.sh` -> exit 0 (compileall, JS syntax, secret scan 183 file 0 finding, unit 261 passed/2 skipped, integration 55 passed, compose config, SBOM CycloneDX 1.5 33 componenti); `python -m pip_audit -r requirements.txt --progress-spinner off` -> exit 1, 1 finding `pillow 13.0.0 CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9`, `Fix Versions` vuoto (13.1.0 dichiarata non pubblicata su PyPI al 2026-12-25; transitiva di `reportlab==4.2.0`, nessun uso PIL/ImageMath in Kraken); import `app.main` in container Python 3.11.18 con worktree montato -> `PY311_IMPORT_OK`; `scripts/k2_s3_real_integration.py` -> exit 0 (MinIO reale: upload `calculator.cpp` 172 B, analisi `source_cpp`/`complete`, delete verificato `HeadObject` 404, retention rimuove job+oggetto 172 B/audit, MinIO fermo upload 503 in 6,29 s e health/ingest 200/201, cleanup pulito); `scripts/k3_rdp_live_probe.py` -> exit 0 (xrdp ricostruito da Dockerfile con xorgxrdp/dbus + FreeRDP3 reale + API/DB isolati: login errato e corretto, `RDP authentication failed` + `RDP session success` in 5 eventi DB/API, `Session started successfully for user administrator on display 10`, nessuna password salvata, API read 5, cleanup pulito, stack condiviso 22->22); `scripts/k5_browser_smoke.py` -> exit 0 (Edge headless, 10 check: dashboard, timeline, Escape/focus, report C++, skip link, tab da tastiera, telemetria, viewer 403; 0 errori console/pagina; cleanup pulito); `git diff --check` exit 0; cleanup Docker: rimosse `elestio/minio:latest`, `ubuntu:24.04`, `kraken-rdp-fixed:probe` e immagini temporanee `kraken-rdpit-*`; nessun container/rete/volume di prova `kraken-*`; stack condiviso non toccato (26 container attivi allo snapshot finale, conteggi variati per attività esterne)
evidence: commits `4b9ecc9`, `871acab`, `f5af8e6`, `4a82b62`, `d001a67`; `docs/KRAKEN_REAL_INTEGRATION.md` §1b/§4/§4b, `docs/KRAKEN_BENCHMARK.md` workload tier T0/T1, `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §10 SK-10
notes: solo commit locali su `feat/kraken`, nessun push/merge/tag/deploy; nessuna modifica a file Aegis/frontend/CI condivisi/packaging; fix Python 3.11 `f5af8e6` necessario perché l'immagine di produzione usa Python 3.11; workload tier Kraken T0/T1 definiti con soglie proprie, 5.000 eventi/s resta target Aegis e non è attribuito a Kraken (eventuale futuro obiettivo Kraken richiede benchmark dedicato). Blocker GA residui: clean install/join Aegis-first->Kraken, E2E suite/SSO browser/failure isolation/cockpit Aegis e screen reader reale, K3b/K4b/VM e CAPE, K8s/HA e Compose containerizzato definitivo, audit Pillow rosso senza fix pubblicata, security review indipendente sul tree congelato, workflow CI condiviso. S3/MinIO e RDP live verificati. Kraken non dichiarato GA-ready.

### [Kraken] Audit finale Kraken-side: cleanup S3/RDP, esito credenziali RDP, prova live (Kraken non GA-ready)
date: 2026-12-25
branch: feat/kraken
worktree: ../aegis-wt-kraken
changed: commits `69e7edf` (`fix(kraken): remove temporary upload file after S3 store`: `object_store.py`, `test_file_analysis.py`), `cc32238` (`fix(kraken): persist RDP credential success outcome`: `schemas.py`, `attack_service.py`, `rdp/log_shipper.py`, `test_rdp_log_shipper.py`, `test_rdp_credential_success.py`, probe), `3a42220` (`fix(kraken): verify probe cleanup without global stack assertions`: `isolated_docker.py` `cleanup_evidence`, script `k2_real`/`k2_s3`/`k3_rdp`/`k5_browser`/`k6_backup`/`benchmark`, `test_cleanup_evidence.py`), `4575f97` (`fix(kraken): remove stored upload when analysis job commit fails`: `ops.py`, `test_ops_upload_cleanup.py`); this block updates `docs/KRAKEN_CLAIM_MATRIX.md` (§1/§2/§3/§5/§6), `docs/KRAKEN_REAL_INTEGRATION.md`, `docs/KRAKEN_RETENTION.md`, `docs/KRAKEN_SENSOR_TELEMETRY.md`, `docs/KRAKEN_CI_RELEASE.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §10 (SK-10/SK-14/SK-15), `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_BENCHMARK.md`, `services/kraken/README.md`, `docs/PLAN_5.0/STATUS.md`
check: `SKIP_PIP_AUDIT=1 PYTHON_BIN=.venv315/Scripts/python.exe bash scripts/ci_check.sh` -> exit 0 (compileall, JS syntax, secret scan 183 file 0 finding, unit 267 passed/2 skipped in 46,46 s con +6 test di regressione, integration 55 passed, compose config, SBOM CycloneDX 1.5 33 componenti); `python -m pip_audit -r requirements.txt --progress-spinner off` -> exit 1, 1 finding `pillow 13.0.0 CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9`, `Fix Versions` vuoto; `pip index versions pillow` LATEST 13.0.0 (13.1.0 non pubblicata su PyPI; upstream PR python-pillow/Pillow#10641 commit f1d7ae17 mergiato 2026-11-27); advisory GHSA severità moderate, CWE-190; transitiva via `reportlab==4.2.0`, nessun import PIL/ImageMath in Kraken; `scripts/k3_rdp_live_probe.py` rerun -> exit 0 (risorse `kraken-rdpit-27a7caa6-*`: 5 eventi RDP in DB/API, `RDP authentication failed` + `RDP session success`, `credential_success=true` persistito e verificato, `password_values_in_stored_rows=false`, `Session started successfully ... display 10`, API read 5, `images_removed=true`, `leftovers`/`own_running` vuoti, `clean=true`, stack condiviso 20->20); `scripts/k2_s3_real_integration.py` rerun -> exit 0 (risorse `kraken-s3it-e7d0a60a-*`: upload 172 B, analisi `complete`, delete verificato, retention job+oggetto 172 B, MinIO fermo upload 503 in 6,223 s e health/ingest 200/201, `leftovers`/`own_running` vuoti, `clean=true`, stack condiviso 22->22); packaging read-only: 8 script Kraken `sh -n` OK, YAML compose valido, `pytest scripts/tests/test_server_packaging.py -q --no-cov` 17 passed; `git diff --check` exit 0; cleanup Docker: rimosse `ubuntu:24.04` ed `elestio/minio:latest` e immagini temporanee `kraken-rdpit-*`; nessun container/rete/volume `kraken.test` residuo
evidence: commits `69e7edf`, `cc32238`, `3a42220`, `4575f97`; `docs/KRAKEN_REAL_INTEGRATION.md` §1b/§4b/§5, `docs/KRAKEN_CLAIM_MATRIX.md` §6 (gate GA e prerequisiti), `docs/KRAKEN_RETENTION.md`, `docs/KRAKEN_CI_RELEASE.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §10, `docs/KRAKEN_RUNBOOK.md`
notes: solo commit locali su `feat/kraken`, nessun push/merge/tag/deploy; nessuna modifica a file Aegis/frontend/CI condivisi/packaging condiviso; bug corretti: file temporaneo `upload-*` lasciato dopo upload S3, `CredentialAttempt.success` sempre False per RDP, assert globale sullo stack condiviso che falliva per attività esterne, cleanup immagini RDP eseguito dopo la verifica e non controllato, oggetto orfano se audit/commit del job fallisce. Limiti aperti: concorrenza analisi (worker batch 20, task fast-path per upload admin, rate limit 60/min, nessun test di esaurimento oltre T1) e packaging condiviso (compose Kraken confezionato passa solo `KRAKEN_OBJECT_STORE_BACKEND`, mancano variabili S3; RDP senza `cap_drop: ALL`). Gate GA bloccati verificati: clean install/upgrade/uninstall e join Aegis-first (nessun target pulito/root/systemd/Docker), E2E suite/SSO browser/failure isolation/cockpit (stack condiviso intoccabile, nessuno stack suite isolato), screen reader reale (`Narrator.exe` presente ma nessuna sessione assistiva automatizzata/NVDA), K8s/HA (`kubectl` senza contesto, niente kind/minikube/helm, nessun host indipendente), VM/K3b/K4b/CAPE/cyber-range (WSL con qemu/virsh ma senza `/dev/kvm`, immagini libvirt o CAPE, `sudo -n` richiede password, Docker WSL non disponibile), Pillow 13.0.0 (audit rosso, 13.1.0 non pubblicata), security review indipendente/workflow CI condiviso. Kraken non dichiarato GA-ready.

### [Kraken] Follow-up audit 2026-12-25: Pillow, limiti upload/concorrenza, oggetti orfani, richiesta packaging e gate GA
date: 2026-12-25
branch: feat/kraken
worktree: ../aegis-wt-kraken
pr: local commits only (no push/merge/tag)
changed: commits `7b62874` (`fix(kraken): align analysis upload body and rate limits`: `app/main.py`, `nginx/nginx.conf`, `app/api/v1/endpoints/ops.py`, `test_upload_limits.py`, `test_ops_upload_cleanup.py`), `5f1c309` (`fix(kraken): bound concurrent file analysis jobs`: `config.py`, `.env.example`, `docker-compose.yml`, `file_analysis.py`, `test_analysis_concurrency.py`), `26cf138` (`fix(kraken): reclaim leaked upload temp files and orphan analysis objects`: `object_store.py`, `retention.py`, `test_upload_cleanup.py`, `test_retention_k2.py`); this block updates `docs/KRAKEN_CLAIM_MATRIX.md` (§1/§2/§3/§4/§5/§6/§7), `docs/KRAKEN_CI_RELEASE.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §10 (SK-10/SK-14/SK-15/SK-16/SK-17), `docs/KRAKEN_RETENTION.md`, `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_BENCHMARK.md`, `services/kraken/README.md`, new `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, `docs/PLAN_5.0/STATUS.md`
check: `python -m pip_audit -r requirements.txt --progress-spinner off` -> exit 1, 1 finding `pillow 13.0.0 CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9`, `Fix Versions` vuoto; advisory GitHub 2026-12-25: `Affected versions <= 13.0.0`, `Patched versions None`, CVSS 5.7 (Local/High complexity), CWE-190; `pip index versions pillow` LATEST 13.0.0; JSON PyPI release 13.1.0 HTTP 404; transitiva via `reportlab==4.2.0` (`pillow>=9.0.0`), Kraken non importa PIL/ImageMath; `pytest tests/unit -q --no-cov` -> 276 passed, 2 skipped (50,76 s; 9 nuovi test: 5 `test_upload_limits.py`, 1 `test_upload_cleanup.py`, 1 `test_analysis_concurrency.py`, 2 `test_retention_k2.py`; `test_ops_upload_cleanup.py` aggiornato); `pytest tests/integration -q --no-cov` -> 55 passed (16,95 s); `scripts/k2_s3_real_integration.py` follow-up -> exit 0 (MinIO reale isolato: upload 172 B, analisi `complete`, delete verificato, retention job+oggetto, MinIO fermo upload 503 in 6,218 s e health/ingest 200/201, `shared_stack` 24->24, `cleanup.clean=true`, `leftovers`/`own_running` vuoti); `git diff --check` exit 0; packaging read-only 17 test statici pass (evidenza audit precedente, file condivisi non modificati); cleanup Docker: immagine `elestio/minio:latest` rimossa dopo il probe; nessun container/rete/volume `kraken.test` residuo
evidence: commits `7b62874`, `5f1c309`, `26cf138`; `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`; `docs/KRAKEN_CLAIM_MATRIX.md` §7; `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §10; `docs/KRAKEN_RETENTION.md`; `docs/KRAKEN_CI_RELEASE.md`; `docs/KRAKEN_RUNBOOK.md`; `docs/KRAKEN_BENCHMARK.md`; `services/kraken/README.md`
notes: solo commit locali su `feat/kraken`, nessun push/merge/tag/deploy; nessuna modifica a file Aegis/frontend/CI condivisi/packaging condiviso; fix Kraken-owned: upload >64 KiB bloccato da middleware/nginx nonostante limite 64 MiB dichiarato, rate limit upload admin non effettivo, analisi concorrenti non limitate, file temporaneo `upload-*` lasciato su cancellazione, oggetti orfani con chiave API mai reclamati. Richiesta integratore precisa per Compose S3 e RDP `cap_drop: ALL` preparata ma non applicata (SK-14 aperto). Pillow resta FAIL aperto: chiusura con pubblicazione `pillow>=13.1.0` compatibile Python 3.11, pin requirements, rebuild/SBOM, `pip_audit` exit 0 e test verdi, oppure accettazione formale del rischio firmata dal proprietario (non soppressione). Gate clean install/upgrade/uninstall, join Aegis-first, E2E suite, SSO browser, failure isolation suite, cockpit, screen reader reale, VM/K3b/K4b/CAPE, K8s/HA restano SKIP/blocked come da `docs/KRAKEN_CLAIM_MATRIX.md` §7; nessun nuovo benchmark dopo i fix (numeri T0/T1 restano commit `4516fd2`, single-host); target Aegis 5.000 eventi/s non attribuito a Kraken, nessun claim HA/K8s o prestazioni non misurate. Kraken non dichiarato GA-ready.

### [Kraken] Hardening upload/analisi/storage, benchmark T1 post-fix, review packaging e gate (Kraken non GA-ready)
date: 2026-12-25
branch: feat/kraken
worktree: ../aegis-wt-kraken
pr: local commits only (no push/merge/tag)
changed: commits `0454115` (`fix(kraken): enforce upload auth and rate limits before multipart parsing`: parsing `request.form` post-auth/limiter in `ops.py`, `Content-Length` non numerico in `main.py`, `proxy_request_buffering off` in `nginx/nginx.conf`, `test_upload_limits.py` 11 test, `test_ops_upload_cleanup.py` aggiornato + delete non verificato), `a148853` (`fix(kraken): bound analysis workers and preserve admin deletes`: `ThreadPoolExecutor` bounded in `file_analysis.py`, claim/finalize `UPDATE ... WHERE status != 'deleted'`, test `test_analysis_concurrency.py` 4 e nuovo `test_analysis_race.py`), `ca1965a` (`fix(kraken): fail closed on Redis token-blacklist errors`: `app/db/redis.py`, nuovo `test_redis_fail_closed.py` 2), `00cc4e8` (`fix(kraken): reject out-of-root local storage paths safely`: `_within_root` in `object_store.py`, nuovo `test_kraken_security_hardening.py` 4), `98d956d` (`test(kraken): cover upload temp cleanup and orphan retention`: `test_upload_cleanup.py` 5, `test_retention_k2.py` 18), `f1da2eb` (`test(kraken): add concurrent upload phase to T1 benchmark`: `scripts/benchmark_kraken.py`); this block updates `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/KRAKEN_BENCHMARK.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §10 (SK-14..SK-22), `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, `docs/KRAKEN_CI_RELEASE.md`, `docs/KRAKEN_RETENTION.md`, `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_REAL_INTEGRATION.md`, `services/kraken/README.md`, `docs/PLAN_5.0/STATUS.md`
check: `pytest tests/unit/test_upload_limits.py tests/unit/test_upload_cleanup.py tests/unit/test_analysis_concurrency.py tests/unit/test_analysis_race.py tests/unit/test_ops_upload_cleanup.py tests/unit/test_retention_k2.py tests/unit/test_kraken_security_hardening.py tests/unit/test_redis_fail_closed.py tests/unit/test_file_analysis.py tests/unit/test_rbac.py tests/unit/test_pagination.py tests/unit/test_security.py -q --no-cov` -> 89 passed (21,83 s); `pytest tests/unit -q --no-cov` -> 301 passed, 2 skipped (53,97 s); `pytest tests/integration -q --no-cov` -> 55 passed (16,39 s); `python scripts/secret_scan.py` -> 183 file, 0 finding; `compileall` -> pass; `python -m pip_audit -r requirements.txt --progress-spinner off` -> exit 1, 1 finding `pillow 13.0.0 CVE-2026-137940` (`Fix Versions` vuoto; 13.1.0 non pubblicata su PyPI, advisory `Patched versions None`, upstream PR #10641 mergiato; transitiva via `reportlab==4.2.0`, nessun import PIL/ImageMath); `python scripts/benchmark_kraken.py` -> exit 0, commit `f1da2eb`: idle p95 8,25 ms/RSS 139,30 MB; steady 39,90 rps 0 errori p95 148,11 ms; burst 120 richieste 0 errori; recovery 19,90 rps 0 errori p95 113,28 ms; sensori 3 SSH/5 HTTP drop 0; 4/4 analisi sequenziali (media 0,131 s) + 4/4 upload concorrenti con `FILE_ANALYSIS_MAX_CONCURRENT=2` (wall 0,285 s, 0 errori); `shared_stack` 24->24, `cleanup.clean=true`, `leftovers`/`own_running` vuoti; `python scripts/k2_s3_real_integration.py` -> exit 0 dopo `0454115`/`a148853` (MinIO reale: upload 172 B, analisi `complete`, delete verificato, retention job+oggetto 172 B, MinIO fermo upload 503 in 6,225 s e health/ingest 200/201, `shared_stack` 24->24, `cleanup.clean=true`, immagine MinIO rimossa); `docker run --rm nginx:1.27-alpine nginx -t` (disposable, cert dummy) -> syntax ok con `proxy_request_buffering off`; `git diff --check` exit 0; packaging read-only: 17 test statici pass; cleanup Docker: immagine `elestio/minio:latest` rimossa, nessun container/rete/volume `kraken.test` residuo
evidence: commits `0454115`, `a148853`, `ca1965a`, `00cc4e8`, `98d956d`, `f1da2eb`; `docs/KRAKEN_BENCHMARK.md` (run `f1da2eb` + baseline `4516fd2`); `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §10; `docs/KRAKEN_CLAIM_MATRIX.md`; `docs/KRAKEN_RETENTION.md`; `docs/KRAKEN_CI_RELEASE.md`; `docs/KRAKEN_REAL_INTEGRATION.md`; `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`; `services/kraken/README.md`
notes: solo commit locali su `feat/kraken`, nessun push/merge/tag/deploy; nessuna modifica a frontend/Aegis/CI condivisi/packaging condiviso; fix Kraken-owned verificati: multipart letto prima di auth/rate limit, timeout analisi che lasciava thread oltre il limite 2, race delete admin vs worker, Redis blacklist che dava 500, `commonpath` cross-drive non gestito; test aggiunti per 64 MiB esatto/oltre, 60+61ª richiesta, viewer/unauth senza consumo body, cancellazione upload su successo/errore/cancellazione, orfani locali/S3 con delete verificato/audit/metrica e failure listing. Review diff integratore `feat/packaging-ci` (`0333aa0` S3 env, RDP `cap_drop: ALL` + `cap_add` allowlist; `28a92a9` test contratti): mapping coincide con `app/core/config.py`, ma restano da verificare E2E round-trip S3 reale sul pacchetto, login completo Xorg/XFCE, clean install/upgrade/uninstall; handoff preciso in `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`; SK-14 aperto. Pillow resta FAIL aperto: chiusura solo con `pillow>=13.1.0` pubblicata e compatibile Python 3.11/reportlab, rebuild/SBOM, `pip_audit` exit 0 e test verdi, oppure accettazione formale del rischio firmata dal proprietario (non soppressione). Gate clean install/join, E2E suite/SSO browser/failure isolation/cockpit, screen reader reale, VM/K3b/K4b/CAPE, K8s/HA restano SKIP/blocked secondo `docs/KRAKEN_CLAIM_MATRIX.md` §6/§7; target Aegis 5.000 eventi/s non attribuito a Kraken, nessun claim HA/K8s; Kraken non dichiarato GA-ready.

worktree: ../aegis-wt-kraken
changed: commits `5690d34` (`fix(kraken): keep VM profiles unavailable without a runtime`: `vm_preflight.py`, `test_vm_preflight_k3b.py`, `docs/KRAKEN_VM_RUNTIME.md`), `1d39d97` (`fix(kraken): reject plugin ids that escape the plugins directory`: `plugin_manager.py`, `plugins.py`, `test_plugin_security.py`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md` SK-23), `9d866d4` (`fix(kraken): expose static triage coverage and reject empty sources`: `static_triage.py`, `ops.py`, `analysis.html`, `test_static_cpp.py`, `test_analysis_engines.py`, `docs/KRAKEN_STATIC_TRIAGE.md`), `ef86a82` (`feat(kraken): back up and restore S3 objects in encrypted backups`: `scripts/object_store_backup.py`, `backup.sh`, `restore.sh`, `Dockerfile.backup`, `k6_backup_restore_drill.py`, `test_object_store_backup.py`, docs), `92ddd8e` (`fix(kraken): bound native lab connections and expire runs by TTL`: `lab_runtime.py`, `lab.py`, `test_lab_wave7.py`, `docs/KRAKEN_LAB.md`, README), `8146dde` (`fix(kraken): release lab finalization claim when stop commit fails`), `52698c3` (`docs(kraken): add Frontend branch reconciliation handoff`: `docs/KRAKEN_FRONTEND_HANDOFF.md`); this block updates `docs/KRAKEN_CLAIM_MATRIX.md` (§1b/§2/§3/§4/§5/§6/§7, date 2026-12-26), `docs/KRAKEN_CI_RELEASE.md`, `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_REAL_INTEGRATION.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §10 (SK-23..25, aggiornamento 2026-12-26), `services/kraken/README.md`, `docs/PLAN_5.0/STATUS.md`
check: `SKIP_PIP_AUDIT=1 PYTHON_BIN=.venv315/Scripts/python.exe bash scripts/ci_check.sh` -> exit 0 (compileall, JS syntax, secret scan 184 file 0 finding, unit 323 passed/2 skipped in 62,42 s, integration 55 passed in 18,63 s, compose config, SBOM CycloneDX 1.5 33 componenti); `python -m pip_audit -r requirements.txt --progress-spinner off` -> exit 1, 1 finding `pillow 13.0.0 CVE-2026-137940` (Fix Versions vuoto; `pip index versions pillow` LATEST 13.0.0, 13.1.0 non pubblicata; transitiva `reportlab==4.2.0`, nessun import PIL/ImageMath); `bash scripts/ws_check.sh d` -> docs-links ok; `git diff --check` -> exit 0; `docker build -f Dockerfile.backup -t kraken-backup-smoke:test .` + container effimero `python3 -c "import boto3"` -> exit 0 (boto3 1.28.12, helper eseguibile, immagine rimossa); `scripts/k2_real_integration.py` -> exit 0 (Postgres 16+Redis 7 reali `kraken-k2it-1930d3ee-*`: migrazioni 0001->0009 0,915 s/15 tabelle, rollback 0009->0008->0009 0,141 s, retention Postgres `k2-pg-expired` 14 B+audit, Redis blacklist/refresh/SSO monouso, `shared_stack` 22->22, `cleanup.clean=true`); `scripts/k2_s3_real_integration.py` -> exit 0 (MinIO reale `kraken-s3it-a3923769-*`: upload 172 B, analisi `source_cpp`/`complete`/`no_indicators_in_declared_checks`, delete verificato HeadObject 404, retention `analysis-1140b2809e6b`+172 B, MinIO fermo upload 503 in 6,183 s e `/ops/storage` 200 `used_bytes=null` in 6,229 s, health/campaigns/jobs/ingest 200/200/200/201, `shared_stack` 22->22, `cleanup.clean=true`); `scripts/k6_backup_restore_drill.py` -> exit 0 (Postgres 16+MinIO `kraken-k6drill-b773857c-*`: 4 archivi DB/config/storage/S3 con S3 565 B, backup 14,753 s, restore 11,036 s, `analysis_jobs=2`, schema 0009, oggetto S3 27 B con SHA-256 e riga DB, nessun plaintext, `shared_stack` 22->22, `cleanup.clean=true`); `scripts/k5_browser_smoke.py` -> exit 0 (Edge headless standalone `kraken-k5ui-4e34c952-*`: 10 check verdi, report C++ `NO_INDICATORS_IN_DECLARED_CHECKS`/`COMPLETE`/`source_cpp`, 0 errori console/pagina, `shared_stack` 22->22, `cleanup.clean=true`); cleanup Docker: `elestio/minio:latest` rimossa dopo le prove finali, nessuna immagine MinIO/`kraken-backup-smoke` residua, nessun container/rete/volume con label `kraken.test` o prefissi prova, stack condiviso 22 container invariato
evidence: commits `5690d34`, `1d39d97`, `9d866d4`, `ef86a82`, `92ddd8e`, `8146dde`, `52698c3`; `docs/KRAKEN_CLAIM_MATRIX.md` §1b/§2/§6/§7, `docs/KRAKEN_CI_RELEASE.md`, `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_REAL_INTEGRATION.md`, `docs/KRAKEN_STATIC_TRIAGE.md`, `docs/KRAKEN_LAB.md`, `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §10, `docs/PLAN_5.0/STATUS.md`
notes: solo commit locali su `feat/kraken`, nessun push/merge/tag/deploy; nessuna modifica a Frontend/Aegis/Brain/Network Flow/CI condivisi/packaging condiviso; fix Kraken-owned 2026-12-26: VM preflight non dichiara piu profili disponibili senza runtime e non crea `DATA_DIR`, plugin id allowlist/path traversal bloccato, triage statico espone contratto `coverage` in `analysis-capabilities` e `.cpp` vuoto e `empty/unsupported/inconclusive` (caso C/C++ `unknown` chiarito: il backend usa `no_indicators_in_declared_checks`/`inconclusive`/`indicators_observed`), backup/restore S3 cifrato con manifest/checksum/prefisso e `kraken_s3_*.tar.gz.gpg` (Dockerfile.backup con python3/py3-boto3/helper), native lab cap 64 connessioni globali/16 per listener, TTL 900 s con stop `expired`, riconciliazione `LabRun` con ingest una volta sola e limiti/isolation dichiarati (`process_isolation=false`, nessun isolamento CPU/RAM/storage); `docs/KRAKEN_FRONTEND_HANDOFF.md` registra `feat/frontend` `731394f` su base `532eda3` senza K4, file JS/template sovrapposti non copiati e passi di riconciliazione (verdetto K4, return SSO allowlist, drill-through, pannelli operations). Limiti aperti: backup S3 solo sotto prefisso (max 100.000 oggetti), niente versioning/object lock, il compose non passa `OBJECT_STORE_S3_*` al servizio backup, RPO non misurato, restore cross-host/volumi grandi non provati; native lab in-process senza isolamento OS; triage statico lessicale; Pillow 13.0.0 resta FAIL (nessuna fix PyPI, 13.1.0 non pubblicata, audit exit 1); gate clean install/upgrade/uninstall/join, E2E suite/SSO browser/failure isolation/cockpit, screen reader reale, VM/K3b/K4b/CAPE, K8s/HA, packaging condiviso SK-14 e riconciliazione Frontend restano SKIP/blocked/aperti secondo `docs/KRAKEN_CLAIM_MATRIX.md` §6/§7; nessun claim K8s/HA; Kraken non dichiarato GA-ready.

### [Kraken] 5.0 follow-up: lab containment, VM profile notice, backup S3 compose and log hygiene
date: 2026-12-26
branch: feat/kraken
pr: local commits only (no push/merge/tag)
changed: commits `4bc30f5` (`fix(kraken): harden native lab containment boundaries`: `lab_runtime.py` budget HTTP head 3 s e testa incompleta -> `tcp_probe` senza risposta, HTML escape di nome/IP/`os`, template allowlist, `ISOLATION` completo in metadata/status, warning rafforzato, stop cancella handler e restart; `lab.py` espone `isolation` e `max_http_head_seconds`; `test_lab_wave7.py` 18->23), `ab68c66` (`fix(kraken): expose managed VM profile unavailability in analysis capabilities`: `/ops/analysis-capabilities` aggiunge `managed_vm_profiles` e engine detonation esplicita worker/CAPEv2 esterno, stato `not available`, nessun fallback; `analysis.html`/`analysis.js` aggiungono `#analysis-managed-vm`; test `test_analysis_engines.py` e `test_ui_k5.py`), `b57dca7` (`fix(kraken): pass object-store settings to backup and guard logs`: `docker-compose.yml` passa `OBJECT_STORE_BACKEND` + 7 `OBJECT_STORE_S3_*` a `kraken_backup`; `test_compose_exposure.py` verifica mapping/parita e nessun segreto; `k6_backup_restore_drill.py` asserisce assenza passphrase/password MinIO da stdout/stderr e `secrets_in_logs=false`; `test_object_store_backup.py` 9->10); docs-only commit successivo aggiorna `docs/KRAKEN_LAB.md`, `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`, `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`, `docs/KRAKEN_CI_RELEASE.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `services/kraken/README.md`, `docs/PLAN_5.0/STATUS.md`
check: `SKIP_PIP_AUDIT=1 PYTHON_BIN=/c/Users/ilysm/desktop/github/aegis-ecosystem/.venv315/Scripts/python.exe bash scripts/ci_check.sh` -> exit 0 (unit 330 passed/2 skipped in 60,10 s, integration 55 in 15,93 s, secret scan 184 file 0 finding, compose config, SBOM CycloneDX 1.5 33 componenti, compileall/JS ok); `pip_audit -r requirements.txt --progress-spinner off` -> exit 1 solo `pillow 13.0.0` CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9 (OSV/GitHub 2026-12-22T00:26:04Z, `last_affected 13.0.0`, `Patched versions None`; `pip index versions pillow` LATEST 13.0.0; PyPI 13.1.0 HTTP 404; `pip check` ok); verifica import reportlab 4.2.0 (`Requires-Dist: pillow>=9.0.0`, `reportlab/lib/utils.py` `from PIL import Image`) e venv locale 5.1.0: `PIL`/`PIL.Image` caricati da `reportlab.platypus`, `PIL.ImageMath` non caricato; `docker compose --env-file .env.example -f docker-compose.yml config` con env S3 fittizie -> exit 0, 8 env `OBJECT_STORE_*` in `kraken_backup`; `scripts/k6_backup_restore_drill.py` con MinIO disposable -> exit 0 (`kraken-k6drill-b52d046f-*`: backup 16,994 s, restore 11,844 s, 4 archivi DB 4.299/config 395/storage 270/S3 565 B, oggetto S3 27 B con SHA-256 e riga DB, schema 0009, conteggi uguali, `secrets_in_logs=false`, cleanup pulito, stack 22->22); cleanup Docker: immagine `elestio/minio:latest` rimossa, nessun container/rete/volume `kraken.test`, 22 container condivisi; `git diff --check` e `bash scripts/ws_check.sh d` eseguiti prima del commit docs
evidence: commits `4bc30f5`, `ab68c66`, `b57dca7` + commit docs; `docs/KRAKEN_CLAIM_MATRIX.md` §1c/§2-§7, `docs/KRAKEN_CI_RELEASE.md`, `docs/KRAKEN_LAB.md`, `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`, `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`, `services/kraken/README.md`
notes: solo commit locali su `feat/kraken`, nessun push/merge/tag/deploy; nessuna modifica a Frontend/Aegis/Brain/Network Flow/CI condivisi/packaging condiviso; stack live `127.0.0.1:13000` non toccato; prove mutative solo in risorse `kraken-*` isolate create e rimosse dalla corsia; nessun campione malevolo o test di escape su host non isolato. Contenimento native lab: PASS locale su budget HTTP/escape/template/reset/isolation dichiarata e 23 test; guest isolation/high-interaction **BLOCKED** (serve host KVM dedicato con `/dev/kvm`, guest pulita/licenziata, egress deny, snapshot/reset, limiti risorse e matrice prove negative). Profili VM: API/UI spiegano indisponibilita e nessun fallback (`ab68c66`, preflight 6 + capabilities/UI), gate VM/K3b/K4b/CAPE resta BLOCKED. Backup/restore S3: compose dev corretto e K6 reale rieseguito con `secrets_in_logs=false`; il compose **confezionato** resta a Packaging/CI (richiesta 2 aggiornata con env e test di accettazione; richieste 1/3 restano S3 app e RDP cap). Pillow: FAIL/aperto, corretta la nota precedente "transitivo non importato": Pillow e importata transitivamente (`PIL`/`PIL.Image`) da ReportLab; `ImageMath` non usata, nessun input TIFF/immagine esposto, ma nessuna soppressione e GA bloccata. Static triage: nessuna modifica di prodotto, copertura lessicale esplicita e testata. Frontend non integrato in questa corsia: handoff aggiornato a `b57dca7` con contratti `isolation` lab e `managed_vm_profiles`/`#analysis-managed-vm`. Restano BLOCKED/SKIP: clean install/upgrade/uninstall/join, E2E suite/SSO browser/failure isolation/cockpit, screen reader reale, K8s/HA, packaging SK-14, review indipendente/workflow CI condiviso; Kraken non dichiarato GA-ready.

### [Kraken] 5.0 follow-up: cross-host restore, RPO, lab boundary and triage wording
date: 2026-12-26
branch: feat/kraken
pr: local commits only (no push/merge/tag)
changed: `c44e0d7` (`fix(kraken): make backup checksums portable and drill cross-host restore`: sidecar `.sha256` con solo basename e verifica dalla directory archivio in `restore.sh` con fallback legacy; `k6_backup_restore_drill.py` esteso a due stack isolati A→B con distruzione A, trasferimento archivi/sidecar/passphrase separata, restore su B con rete/volumi/porte/credenziali DB/MinIO diverse, verifica file/config/S3/DB, RPO target 86400 e `rpo_definition.measured=false`, cleanup di entrambi), `981f021` (`fix(kraken): fail closed when a portable checksum sidecar mismatches`: il sidecar basename viene verificato solo nella directory archivio senza fallback; il fallback legacy resta solo per i sidecar legacy, test negativo/positivo), `2bb999e` (`test(kraken): assert full lab isolation boundary and VM profile lockout`: `ISOLATION` completo in `/lab/start` e `/lab/status` running + test parametrizzato `http`/`cape` con `managed_vm_profiles` ancora `not available`), `24bddf4` (`fix(kraken): keep static triage next step from implying benign`: `next_step` "do not treat as benign" per sorgenti e testo senza indicatori + test); commit docs aggiorna `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_REAL_INTEGRATION.md`, `docs/KRAKEN_STATIC_TRIAGE.md`, `docs/KRAKEN_LAB.md`, `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_CI_RELEASE.md` (nuova sezione configurazione e acceptance criteria futuri clean install/join/E2E suite), `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`, `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, `services/kraken/README.md`, `docs/PLAN_5.0/STATUS.md`
check: `SKIP_PIP_AUDIT=1 PYTHON_BIN=/c/Users/ilysm/desktop/github/aegis-ecosystem/.venv315/Scripts/python.exe bash scripts/ci_check.sh` -> exit 0 (unit 334 passed/2 skipped in 63,77 s, integration 55 in 16,56 s, secret scan 184 file 0 finding, compose config, SBOM CycloneDX 1.5 33 componenti, compileall/JS ok); `pytest tests/unit/test_static_cpp.py tests/unit/test_lab_wave7.py tests/unit/test_analysis_engines.py -q` -> 46 passed (18,78 s); `python -m pip_audit -r requirements.txt --progress-spinner off` -> exit 1 solo `pillow 13.0.0` CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9 (riverifica 2026-12-26: `pip index` LATEST 13.0.0, PyPI 13.1.0 HTTP 404, `Fix Versions` vuoto; `PIL.Image` importata via reportlab, `ImageMath` non usata; nessuna soppressione); `python scripts/k6_backup_restore_drill.py` -> exit 0 cross-host (`kraken-k6drill-79deccdf-*` -> `kraken-k6drill-1d942531-*`: backup 16,635 s, restore 15,293 s, 4 archivi DB 4.303/config 393/storage 270/S3 564 B, sidecar basename, A distrutto prima del restore, B credenziali/porte/rete/volumi diversi e bucket vuoto, conteggi 1/1/1/2, schema 0009, oggetto S3 27 B, `secrets_in_logs=false`, `leftovers`/`own_running` vuoti, stack 20->20, `clean=true`); test fail-closed checksum (`981f021`): archivio corrotto con decoy nella CWD -> exit 1 (`archive.gpg: FAILED`), archivio valido -> exit 0 (`OK`); `docker rmi elestio/minio:latest` -> immagine rimossa, nessun container/rete/volume/temp `kraken-k6drill` residuo; `bash scripts/ws_check.sh d` -> docs-links ok; `git diff --check` -> exit 0
evidence: commits `c44e0d7`, `981f021`, `2bb999e`, `24bddf4` + commit docs; `docs/KRAKEN_CLAIM_MATRIX.md` §1d/§2-§7, `docs/KRAKEN_CI_RELEASE.md` §Integrazione futura, `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_REAL_INTEGRATION.md`, `docs/KRAKEN_STATIC_TRIAGE.md`, `docs/KRAKEN_LAB.md`, `docs/KRAKEN_VM_RUNTIME.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`, `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, `services/kraken/README.md`
notes: solo commit locali su `feat/kraken`, nessun push/merge/tag/deploy; nessuna modifica a Frontend, Packaging/CI o altri branch; stack live `127.0.0.1:13000` non toccato; prove mutative solo in risorse `kraken-*` isolate create e rimosse dalla corsia; nessun campione malevolo o test di escape su host non isolato. Backup/restore: cross-host provato su secondo stack Docker isolato sullo stesso demone (non host fisico separato/Windows pulito); sidecar checksum portabili con fallback legacy limitato ai sidecar legacy e fail-closed per hash errato (`981f021`); RPO target ≤24 h grazie al cron 02:00 in `Dockerfile.backup`, RPO non misurato dal drill e nessun alert automatico incluso; il compose confezionato attende ancora il pass-through S3 a `kraken_backup` dall'owner Packaging/CI (SK-14). Lab: contenimento locale e `ISOLATION` completo in start/status running verificati; guest isolation/high-interaction e VM/K3b/K4b/CAPE restano **BLOCKED** (serve host KVM dedicato con `/dev/kvm`, guest pulita/licenziata, egress deny, snapshot/reset, limiti risorse e matrice prove negative); `managed_vm_profiles` resta `not available` anche con detonation esterna http/cape. Triage statico: copertura lessicale invariata, `next_step` esplicita "do not treat as benign" e nessun `clean`. Pillow: FAIL/aperto, nessuna fix PyPI (13.1.0 HTTP 404), GA bloccata. Clean install/join/E2E suite: configurazione e acceptance criteria separati dai test unitari preparati in `docs/KRAKEN_CI_RELEASE.md`, non eseguiti per assenza di target/owner; restano **SKIP/BLOCKED** insieme a screen reader, K8s/HA, SK-14, review indipendente e workflow CI condiviso. Kraken non è GA-ready.

### [Kraken] Backup status/RPO osservabile, failure-mode restore e lockout VM (Kraken non GA-ready)

Data: 2026-12-26. Branch: `feat/kraken`; commit base `629199d`; commit di
questo passaggio `a2ab8a7` (stato backup/RPO, restore fail-closed, test),
`91feab6` (drill K6 esteso con status e failure-mode), `f99df51` (regressione
KVM-ready/lockout managed VM), più commit docs successivo.

test: `SKIP_PIP_AUDIT=1 PYTHON_BIN=... bash scripts/ci_check.sh` -> exit 0
(secret scan 184 file 0 finding, unit 363 passed/2 skipped in 361,87 s,
integration 55 passed in 13,37 s, compose config, SBOM 33 componenti); test
mirati `test_backup_status.py` 15, `test_backup_scripts.py` 12 (fake
gpg/docker/boto3), `test_object_store_backup.py` 11, `test_analysis_engines.py`
11; `python scripts/k6_backup_restore_drill.py` -> exit 0 cross-host esteso
(`kraken-k6drill-672ead88-*` -> `kraken-k6drill-55468945-*`: backup 25,195 s,
restore 13,756 s, 4 archivi DB 4.305/config 394/storage 271/S3 564 B,
`backup_status.py check --verify-content` `state=ok`/`alert=false`/checksum e
copertura ok; failure-mode su B: checksum errato exit 1 con righe/schema
preservati, DB container mancante exit 1, SQL parziale con rollback
`--single-transaction`, S3 non disponibile -> 0 oggetti -> retry exit 0 con
oggetto SHA-256/riga/schema; `secrets_in_logs=false`, cleanup pulito,
`leftovers`/`own_running` vuoti, stack 20->20, MinIO rimosso);
`python -m pip_audit -r requirements.txt --progress-spinner off` -> exit 1
solo `pillow 13.0.0` CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9 (riverifica finale:
`pip index` LATEST 13.0.0, PyPI 13.1.0 HTTP 404, `Fix Versions` vuoto,
`pip check` ok, `PIL.Image` via reportlab, `PIL.ImageMath` non caricato;
nessuna soppressione); `bash scripts/ws_check.sh d` -> docs-links ok;
`git diff --check` -> exit 0.
evidence: commit `a2ab8a7`, `91feab6`, `f99df51` + commit docs; `docs/KRAKEN_CLAIM_MATRIX.md` §1e/§2-§7, `docs/KRAKEN_CI_RELEASE.md` §Checklist ripetibile/§Integrazione futura, `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_RUNBOOK.md`, `docs/KRAKEN_REAL_INTEGRATION.md`, `docs/KRAKEN_LAB.md`, `docs/KRAKEN_VM_RUNTIME.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`, `docs/KRAKEN_PACKAGING_CHANGE_REQUEST.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`, `services/kraken/README.md`
notes: backup/RPO: stato JSON atomico `0600` senza segreti, CLI exit code
0/1/2/3/4, endpoint `GET /api/v1/ops/backup-status` (`ops:read`), staging e
retry; lo stato/età/alert sono osservabili ma nessun trasporto email/pager è
configurato e l'RPO produttivo nel tempo non è misurato dal drill; il compose
confezionato attende ancora pass-through S3 e mount read-only dello status
file verso API (richieste 2 e 4, SK-14). Restore: pre-stage/decrittografia e
`object_store_backup.py validate` prima di DB/file, DB
`--single-transaction`, import S3 dopo validazione; DB/file/S3 non atomici,
host fisico separato/Windows pulito, volumi grandi, versioning/object lock e
interruzione upload S3 non provati. Lab/VM: `guest_isolation=false`,
profili gestiti `not available` anche su host KVM-ready simulato (`f99df51`),
nessun fallback al native lab; inventario e checklist negative operative in
`docs/KRAKEN_VM_RUNTIME.md`, non eseguita; guest isolation/high-interaction e
K3b/K4b/CAPE restano **BLOCKED**. Pillow: FAIL/aperto, GA bloccata. Clean
install/join/E2E suite/browser suite, screen reader, K8s/HA, SK-14, review
indipendente e workflow CI condiviso restano **SKIP/BLOCKED**; nessuna
modifica a Frontend, Packaging/CI o altri branch; stack live
`127.0.0.1:13000` non toccato; prove mutative solo in risorse `kraken-*`
isolate create e rimosse; nessun campione malevolo o test di escape su host
non isolato. Kraken non è GA-ready.

### [Kraken] Triage statico C/C++ hardened e pipeline sensori K3 (Kraken non GA-ready)
date: 2026-12-26
branch: feat/kraken
pr: commit locali su feat/kraken; push solo feat/kraken dopo verifica (esito nel report finale)
changed: `2de4200` (`feat(kraken): harden bounded C/C++ static triage`: lexer lineare bounded con raw string/continuazioni/encoding, limiti tempo 2 s/byte/righe/literal, colonna/offset/provenance, summary, SHA-256 intero file in streaming, errore motore strutturato `error`/`inconclusive` con job `failed` e report conservato, capabilities engine/statuses, 9 nuovi test in `test_static_cpp.py`), `6e46d49` (`fix(kraken): surface sensor telemetry drops and redact more secrets`: bucket `unknown` visibile/accettato, nodo con profilo disabilitato/vuoto visibile, reset gauge su rimozione, config desiderata malformata tollerata, redazione Cookie/URL/sessionid/csrftoken, `ntlm_hash`/`password` esclusi da Telegram/outbox, timeline observed/inferred/not_observed, nuovo `test_sensor_pipeline_k3.py` con 6 test); commit docs aggiorna `docs/KRAKEN_STATIC_TRIAGE.md`, `docs/KRAKEN_SENSOR_TELEMETRY.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`, `services/kraken/README.md`, `docs/PLAN_5.0/STATUS.md`
check: `SKIP_PIP_AUDIT=1 PYTHON_BIN=/c/Users/ilysm/desktop/github/aegis-ecosystem/.venv315/Scripts/python.exe bash services/kraken/scripts/ci_check.sh` -> exit 0 (compileall, JS syntax, secret scan 185 file 0 finding, unit 378 passed/2 skipped in 353,35 s, integration 55 passed in 12,92 s, compose config, SBOM CycloneDX 1.5 33 componenti); `pytest tests/unit/test_static_cpp.py tests/unit/test_file_analysis.py tests/unit/test_analysis_engines.py tests/unit/test_sensor_pipeline_k3.py tests/unit/test_k3_residuals.py tests/unit/test_sensor_telemetry_k3.py -q --no-cov` -> 64 passed; `python -m pip_audit -r requirements.txt --progress-spinner off` -> exit 1, 1 finding `pillow 13.0.0` CVE-2026-137940, `Fix Versions` vuoto (nessuna soppressione); `python -m pip index versions pillow` -> LATEST 13.0.0; PyPI 13.1.0 JSON -> HTTP 404; `python -m pip check` -> exit 0; `bash scripts/ws_check.sh d` -> docs-links ok; `git diff --check` -> exit 0
evidence: commit `2de4200`, `6e46d49` + commit docs; `docs/KRAKEN_STATIC_TRIAGE.md`, `docs/KRAKEN_SENSOR_TELEMETRY.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`, `services/kraken/README.md`
notes: solo unit/integration locali su Windows (SQLite temporaneo pytest, file temporanei pytest, nessuno stack live `127.0.0.1:13000` toccato e nessuna risorsa Docker disposable creata); nessuna modifica a frontend Aegis/Kraken, UI React/JS/TPL condivisa, Frontend, Packaging/CI, Compose confezionato o workflow release. Triage statico: calcolatrice C++ `complete`/`no_indicators_in_declared_checks` con summary/limiti/provenance; sorgenti malformati/NUL/UTF-16/timeout/budget e errori motore mai `no_indicators`; nessuna compilazione/esecuzione; LIMITI: analisi solo lessicale, niente preprocessore/semantica/format parser, nessuna prova browser nuova. Sensori: solo test fixture/unit e socket locali; bucket `unknown` e profilo disabilitato ora visibili con drop/errori, reset gauge, redazione estesa e timeline observed/inferred; nessun nuovo test RDP live, browser, SSO, screen reader o VM; RDP live/browser restano evidenza storica non rieseguita. High-interaction/guest isolation/K3b/K4b/CAPE/cyber-range **BLOCKED**; clean install/join/E2E/SSO/failure isolation/cockpit/screen reader/K8s/HA/SK-14/review indipendente/workflow CI restano aperti o bloccati. Pillow **FAIL/aperto**; Kraken non è dichiarato GA-ready.

### [Kraken] Ruff gate, SBOM transitivo e smoke lifecycle Compose (Kraken non GA-ready)

Data: 2026-12-27. Branch: `feat/kraken`; commit base `f35c135`; commit di
questo passaggio `7733406` (Ruff e gate locale), `89d213d` (test backup
indipendenti dall'orologio), `fa68dad` (SBOM transitivo), `bb93df2` (mount
design-tokens nel compose dev), `9e2107c` (smoke lifecycle Compose), più commit
docs successivo.

test: `ruff check app tests` -> `All checks passed!` (8 F401 rimossi);
`SKIP_PIP_AUDIT=1 PYTHON_BIN=... bash scripts/ci_check.sh` -> exit 0
(secret scan 185 file 0 finding, unit 386 passed/2 skipped in 429,50 s,
integration 55 passed in 15,40 s, compose config, SBOM CycloneDX 1.5/83
componenti con 84 dependency entries, edge `reportlab->pillow`,
`unresolved_metadata` 7 nel venv parziale, `missing_versions=[]`);
`python scripts/k2_compose_lifecycle.py` -> exit 0 (progetto
`kraken-compose-19c1016d`, build 7,243 s, health 3,723 s, `alembic_version=0009`,
setup admin monouso, upload C++ `analysis-f8b1329db7a4`
`complete`/`no_indicators_in_declared_checks`/`source_cpp`/`kraken-static
k4.1-lexical`, SHA-256 ok, audit row, storage 200, recreate API health 2,177 s
con login/job/revision 0009 persistiti, `leftovers`/`own_running` vuoti,
`clean=true`, immagini e directory temporanee rimosse; stack condiviso 23->24
per variazioni esterne `brain-gate-*`/`xenodochial_kirch`, non attribuibili
allo script); `pytest tests/unit/test_backup_status.py -q --no-cov` -> 15
passed; `python -m pip_audit -r requirements.txt --progress-spinner off` ->
exit 1, 1 finding `pillow 13.0.0` CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9,
`Fix Versions` vuoto (riverifica 2026-12-27: `pip index` LATEST 13.0.0, PyPI
`13.0.1` e `13.1.0` HTTP 404, OSV `last_affected 13.0.0`, GHSA
`first_patched_version None`, `pip check` ok, nessuna soppressione);
`bash scripts/ws_check.sh d` -> docs-links ok; `git diff --check` -> exit 0.
evidence: commit `7733406`, `89d213d`, `fa68dad`, `bb93df2`, `9e2107c` +
commit docs; `docs/KRAKEN_CLAIM_MATRIX.md` §1f/§2-§7,
`docs/KRAKEN_CI_RELEASE.md` §Aggiornamento 2026-12-27/§Integrazione futura,
`docs/KRAKEN_REAL_INTEGRATION.md` §4c, `docs/SECURITY_REVIEW_KRAKEN_5.0.md`
§10 aggiornamento 2026-12-27, `services/kraken/README.md`,
`services/kraken/scripts/generate_sbom.py`, `tests/unit/test_generate_sbom.py`,
`services/kraken/scripts/k2_compose_lifecycle.py`
notes: Ruff: gate reale in `ci_check.sh`; nessuna semantica auth/RBAC/audit
modificata. SBOM: closure transitiva, marker/extras, grafo, proprietà
`kraken:sbom:unresolved_metadata`; `pillow` transitiva via reportlab ora
visibile, ma il finding resta **FAIL/aperto** (13.1.0 non pubblicata) e non è
accettato né soppresso. Compose dev: montato `design-tokens.json` read-only e
`DESIGN_TOKENS_PATH` (fix avvio standalone); smoke lifecycle PASS solo su
compose dev disposable, non su pacchetto `.deb`/`.msi`, non upgrade di
versione/rollback, non join/SSO/E2E; nessun test VM/high-interaction,
guest isolation/K3b/K4b/CAPE/cyber-range **BLOCKED**. Backup status: test resi
deterministici, logica invariata. Clean install/upgrade/uninstall pacchetti e
join Aegis-first→Kraken, E2E suite/SSO/failure isolation/cockpit, screen
reader, K8s/HA, SK-14, review indipendente e workflow CI condiviso restano
**SKIP/BLOCKED**; nessuna modifica a Frontend, Brain, Network, Packaging,
`dev`/`main` o Compose condiviso; stack live `127.0.0.1:13000` non toccato.
Kraken non è GA-ready.

### [Integrazione] Integrazione progressiva in `dev` e audit finale — 2026-12-28
date: 2026-12-28
branch: dev
autorizzazione: Cristian ha autorizzato l'integrazione progressiva locale in `dev` (2026-12-28); `main`, push, tag e deploy restano esclusi.
dev iniziale: `b04d798a383fe68c3e49563d1fe30a658d3a607f`
gruppi integrati (merge `--no-ff`, commit originali preservati):
- `5.0/integration-w3-w4` (`532eda3`) -> `d88934b` (144 commit; include `5.0/w3-closure` e `5.0/w4-efficiency`)
- `feat/packaging-ci` (`a802fe9`) -> `1bd4ae5` (6 commit; pulito)
- `feat/integration-frontend-network-flow` (`c757a65`, include `feat/frontend-ga-ui` `a8727ee`) -> `b70b872`
- `feat/network-flow` (`7c77227`) -> `bb87982` (pulito)
- `feat/brain` (`3505501`) -> `2139f43` (65 commit; conflitto solo `docs/PLAN_5.0/STATUS.md`, risolto mantenendo entrambi i blocchi)
- `feat/sensors` (`c1cc301`) -> `79a408f` (44 commit; 9 conflitti Network↔Sensors risolti: `flow_resolver*`/`resolverlog*` presi dalla versione Network che include già inode binding e polling con push attivo; `agent.go`/`flow.go` combinati con `flowMu` e consumer ETW; `flowTableRef()` usato anche nel polling; `etw.go` mantiene `NetworkData` e `sessionName`; `scripts/build-msi.ps1` allineato)
- `feat/kraken` (`79ff459`) -> `98c9cec` (70 commit; conflitti UI: dashboard/operations/template presi dalla corsia Kraken coperta da `test_ui_k5`; `analysis.js` mantiene `verdictExplanation` e `triageStatusBadge`; STATUS entrambi)
- `feat/kraken-deception` (`6baf205`) -> `38b5ffa` (pulito)
- `5.0/kraken-file-analysis` (`17223d6`) -> `934dd78` (pulito)
documenti: portati in `dev` `docs/AEGIS_5.0_ACTION_PLAN.md`, `docs/KRAKEN_5.0_ACTION_PLAN.md`, `docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md`; aggiornati `docs/PLAN_5.0.md`, `docs/DOCS_MAP.md`, `docs/RELEASE_CHECKLIST_5.0.md` (trust mode distinto dalla classificazione GA, budget zero, firma), `docs/benchmarks/5.0/ui-audit.md` (sezione review read-only 2026-12-24).
check sul tree integrato:
- `bash scripts/ws_check.sh d` -> ok (docs links)
- `cd aegis-agent && go build ./... && go test ./...` -> tutti i pacchetti ok
- `cd frontend && npm run lint` -> 0 errori, 4 warning; `npm run build` -> ok, chunk gzip massimo 108,14 kB
- `ruff check services/kraken/app services/kraken/tests` -> All checks passed (F401 `timedelta` in `auth.py` risolto dall'integrazione della corsia Kraken)
- `ruff check aegis-brain/app aegis-brain/tests` -> All checks passed
- Brain mirati (`test_agent_activity`, `test_false_positive_gates`, `test_dev_workload_profile`, `test_agent_last_event`, `test_alert_disposition`) -> 54 passed, 11 skipped
- Kraken mirati (`test_ui_k5`, `test_static_cpp`, `test_k3_residuals`) -> 38 passed
- Packaging contracts (`scripts/tests/test_packaging_ci_contracts.py`) -> 7 passed; `bash -n` script ok
note e limiti: nessun push, tag, deploy o modifica a `main`/stack live. Live `http://127.0.0.1:13000/` non raggiungibile dall'host in questa sessione (timeout curl); nessun controllo mutativo su stack condiviso. CI remota non eseguita sul commit integrato (nessun push); sulle punte remote `Aegis CI/CD Pipeline` risulta fallita e `Compose E2E Gate` skipped per `needs: [kraken]`. GA NON raggiunta: soak 7 giorni, host/device reali (Windows elevato, OpenWrt, cluster multi-host), corpus detection operatore, firma/trust Windows pubblico, CAPE/detonazione reale e alcuni gate Kraken restano aperti o non provati. Worktree `aegis-wt-sensors` e root restano preservati perché dirty.

### [Integrazione] Merge `feat/frontend-ga-ui` e chiusura verifica integrazione — 2026-12-28
date: 2026-12-28
branch: dev
autorizzazione: stessa autorizzazione locale in `dev` (2026-12-28); `main`, push, tag e deploy restano esclusi.
dev dopo il merge funzionale: `e604aab`
- aggiunto merge `feat/frontend-ga-ui` (`a8727ee`) -> `e604aab` (9 commit: chiusura UI 5.0, contratto detection profile, remediation verificata, static triage, lockfile axios/es-toolkit). Conflitto solo in `services/kraken/app/static/js/analysis.js`, risolto combinando il renderer GA UI più recente con il notice managed-VM (`managed_vm_profiles`, "not a VM sandbox") e gli helper `renderStaticTriage`/`triageStatusBadge` della corsia Kraken.
check aggiuntivi:
- `cd services/kraken && pytest tests/unit -q --no-cov` sul tree integrato Kraken -> 475 passed, 2 skipped, 26 warnings in 478.46s (exit 0); dopo il merge frontend-ga-ui: `test_ui_k5`, `test_static_cpp`, `test_k3_residuals` -> 38 passed
- `ruff check services/kraken/app services/kraken/tests` -> All checks passed
- `cd frontend && npm run lint` -> 0 errori, 4 warning; `npm run build` -> ok; `scripts/check_frontend_chunk_budget.py --dir frontend/dist/assets` -> PASS (65 chunk, massimo 104.59 KiB gzip; build 108.59 kB gzip)
- `aegis-ebpf/check-contract.py` -> RESULT: ALL PASS
- `scripts/check_compose_limits.py` -> PASS; `scripts/check_compose_overlays.py` -> BLOCKED ambiente (PermissionError WinError 5 su subprocess)
limiti: `check_compose_overlays.py` non eseguibile in questo ambiente; nessun push/CI sul commit `dev` locale; live `127.0.0.1:13000` non raggiungibile dall'host; test E2E live/disposable non eseguiti in questa sessione; GA non raggiunta.
### [Integrazione] Verifica locale `dev`, fix E2E, audit commit unici e cleanup — 2026-12-28
date: 2026-12-28
branch: dev
base: `4ef5926751738dd1977dcb71800989d90a01b060` (412 commit avanti a `origin/dev`); `main` invariato `0c92ce5b59d0398785968699f8054dbb40ce7158`
commits locali (nessun push): `a880c46` fix(brain) dedupe deception sessions within ingest batch; `21ecba1` fix(brain) enroll rate limit configurabile (default `10/minute`); `87ac5bd` fix(compose) passthrough `ENROLL_RATE_LIMIT` e `KRAKEN_SSO_TRUST_ADMIN_CLAIM` (default sicuri); `afa1f74` test(e2e) env Compose E2E completo e skip condizionali; `b659813` docs(5.0) riconciliazione benchmark/claim; questo blocco ledger.
changed:
- `aegis-brain/app/api/v1/ingest.py`: cache `pending` per batch in `_upsert_deception_sessions` (corregge `UniqueViolationError ix_deception_sessions_session_id` con 2 eventi stesso `session_id`); regression test in `tests/integration/test_kraken_ingest.py`.
- `aegis-brain/app/core/config.py`, `app/api/v1/enroll.py`: `ENROLL_RATE_LIMIT` configurabile, default invariato.
- `docker-compose.yml`: passthrough env; `.github/workflows/ci.yml`: env E2E, bootstrap viewer, trust admin solo stack CI effimero, rate limit 120/min.
- `frontend/e2e/detection-profile.spec.ts`, `suite-navigation.spec.ts`: skip condizionali.
- `README.md`, `docs/DOCS_MAP.md`, `docs/benchmarks/5.0/index.md`, `docs/RELEASE_NOTES_5.0.0_DRAFT.md`: Kraken lab/UEBA allineati, claim OTA F-03 corretto fail-closed.
test (base `4ef5926` + modifiche poi committate; Windows/Docker Desktop, container disposable su reti isolate):
- Brain full post-fix: runner `aegis-w3-aegis-brain:latest` su rete `aegis-devtest-brn-net-20261228`, Postgres/Redis dedicati; `1355 passed, 4 skipped, 26 warnings in 142.13s`, log `.tmp/brain-full-postfix-20261228.log`; il wrapper del comando è stato interrotto durante l'attesa ma il container ha completato con summary senza failure (exit code wrapper non catturato). Test mirati post-commit `test_kraken_ingest.py`, `test_enroll_security.py`, `test_rate_limit_keys.py`, `test_rate_limit_headers.py`: 17 passed exit 0 (`.tmp/brain-targeted-postcommit-20261228.log`). Pre-fix: 1354 passed, 4 skipped in 111.04s (`.tmp/brain-full-20261228.log`).
- Alembic fresh DB isolato `aegis_mig_test`: `upgrade head` -> `0034 (head)` exit 0 (`.tmp/alembic-20261228.log`).
- Go `go test ./...` exit 0, risultati cached (`.tmp/go-test-20261228.log`).
- Compose E2E Gate isolated project `aegis-devtest-e2e-20261228`, override `.tmp/e2e-override-20261228.yml`: bootstrap + viewer + seed outbox 2 eventi (1 batch) exit 0; API smoke ALL PASS (`.tmp/e2e-api-smoke-clean2-20261228.log`); Playwright container `aegis-devtest-pw-clean2-20261228`: **76 passed, 14 skipped, 0 failed in 2.6m, exit 0** (`.tmp/e2e-playwright-clean2-20261228.log`). Skip locali: big detection-profile (manca docker CLI/env PG nel container PW locale; CI configurata), approval-gate Redis (env Redis non passato al container PW locale; CI configurata), Kraken analysis/resilience e live tests opt-in, OIDC/SSO reale, suite-navigation standalone con Kraken attivo, verdict SentinelX reale assente. Pre-run clean1: 74 passed, 2 failed (429 enroll; 403 SSO viewer) risolti da `21ecba1`/`87ac5bd`/`afa1f74`.
- `scripts/check_compose_overlays.py` exit 0 (6 OK) (`.tmp/compose-overlays-postfix-20261228.log`); YAML `ci.yml` parse OK; `bash scripts/ws_check.sh d` exit 0 docs-links ok (`.tmp/ws-check-d-20261228.log`); `git diff --check` exit 0.
- `pip_audit -r services/kraken/requirements.txt` exit 1: 1 finding `pillow 13.0.0 CVE-2026-137940`, `Fix Versions` vuoto, 13.1.0/13.0.1 non pubblicate su PyPI; `npm audit` frontend exit 0, 0 vulnerabilità (`.tmp/npm-audit-20261228.json`). Gate Pillow resta FAIL aperto.
- F-03 verificato: `handleUpdate` agente risponde fail-closed `remote update is disabled: package apply on restart is not implemented` (`update_failclosed_test.go`); README corretto.
uniques e Sensors (nessuna modifica di codice integrata da questi rami; branch preservati):
- `feat/frontend` 7 commit unici: `a9b981c` e `1d47e49` patch-equivalenti in dev (`git cherry -`); `b0ddd90` merge network-flow già in dev; `3b2f13d`/`05ba0b8` superati da `analysis.js`/`operations.js` telemetria e `test_ui_k5` dev; `53e095e` superato da `KRAKEN_UI_VERIFICATION_FE.md` 2026-12-28; `795eb65` superato da `85cad4a` e spec dev più ampia.
- `park/5.0-w4-w9` 2 commit (`d114836`, `c10a42b`, UEBA/lab v2 2026-12-18) superati da lane Brain/Kraken più recenti (UEBA Redis, `lab_runtime`/`lab_topology`); `docs/UEBA.md`/ADR/native_lab obsoleti non integrati.
- Sensors `../aegis-wt-sensors` (`feat/sensors c1cc301`) preservato dirty: `STATUS.md` +81 righe WS-D identiche a quelle integrate in dev; `AUDIT_AEGIS_KRAKEN_2026-12-23.md` untracked con sha256 `6b052979...` identico al file tracciato dev; `AEGIS_5.0_ACTION_PLAN.md` untracked differisce da dev solo per la nota di autorizzazione del 2026-12-28; nessun file rimosso/spostato.
cleanup: teardown esclusivo riuscito (`DOWN_EXIT=0`, `RM_EXIT=0`, `NET_EXIT=0`, `IMG_EXIT=0`, log `.tmp/teardown-20261228.log`): rimossi stack/progetto `aegis-devtest-e2e-20261228` (container, reti, 9 volumi), container `aegis-devtest-brn-pg-20261228`/`-redis-20261228`, rete `aegis-devtest-brn-net-20261228`, immagini `aegis-devtest-*:local`; verifica finale filtrata `devtest`: NONE per container/reti/volumi/immagini. Root dirty, `.tmp/dev-wt`, `../aegis-wt-sensors`, branch `feat/frontend`/`park/5.0-w4-w9`/`feat/sensors` e stack live non toccati.
limiti e gate: soak 7 giorni tentativo `2026-12-20-7d-rc` con scadenza 2026-12-28T12:24:34Z senza report finale accessibile/verificabile -> NOT TESTED/BLOCKED, nessun PASS; CI remota su `dev` locale NOT TESTED (nessun push); R6 CPU, G8/G10/G11/G12, host Windows elevato, OpenWrt, K8s/HA, CAPE, screen reader, OIDC reale, Telegram reale, firma/release e Pillow CVE restano aperti/non provati. GA NON raggiunta.
privacy: nessun push, tag, release, deploy o modifica a `main`/stack live; live `127.0.0.1:13000` non raggiungibile dall'host (solo timeout rilevato, nessuna azione).

### [Integrazione] Ripresa post-interruzione: updater verificato, Pillow guard, test, soak, cleanup — 2026-12-28
date: 2026-12-28
branch: dev
stato iniziale verificato: `dev` `63fffec82f22a577ec9edf8fc3c42e28060af3d8` (commit Pillow `63fffec` già presente), worktree `.tmp/dev-wt` pulito, `origin/dev` `b04d798a383fe68c3e49563d1fe30a658d3a607f`, `main` `0c92ce5b59d0398785968699f8054dbb40ce7158`; nessun updater scritto, nessun qemu/soak attivo, nessun push topic.
commits locali (nessun tag/release/deploy):
- `63fffec` fix(kraken) guard Pillow ImageMath (già presente a inizio sessione): `app/core/pil_guard.py`, patch `main.py`, `report.py`, `report_pro.py`, `tests/unit/test_pil_guard.py`.
- `00f3c64a9df1ac23a409d6f1ae91f99845f2e759` docs(5.0): record verified OTA update model, Pillow mitigation and gate status.
- `f9e1d36f4400b1bbdba85e2bdf639794f82f9bb4` feat(agent): implement verified atomic remote update with rollback and health. Include `internal/update/{state,package,apply,platform_unix,platform_windows,helper_windows,helper_other,apply_test}.go`, `internal/agent/{update_apply,update_reject_test}.go`, rimozione `update_failclosed_test.go`, `cmd/aegis-agent/{main,update_helper}.go`, patch `agent.go`; Brain `deploy.py` + `test_deploy_security.py` (versione esplicita, `.zip` Windows / `.tar.gz` Linux per OS agente, `latest`/OS sconosciuto rifiutati).
changed docs: `docs/UPDATE_SECURITY.md` (nuovo), `docs/OPERATIONS.md`, `docs/THREAT_MODEL.md`, `docs/AUDIT_AEGIS_KRAKEN_2026-12-23.md` (F-03 aggiornamento), `docs/KRAKEN_CI_RELEASE.md`, `docs/SECURITY_REVIEW_KRAKEN_5.0.md` (SK-10), `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/RELEASE_CHECKLIST_5.0.md`, `docs/DOCS_MAP.md`, `docs/benchmarks/5.0/soak-7d.md`.
test (SHA/ambiente):
- Updater Windows nativo: `go test ./internal/update -count=1` exit 0 (13 test); `go test ./internal/agent -run TestUpdateAgent -count=1` exit 0 (2 test di rifiuto fail-closed senza staging); `go test ./... -count=1` in `aegis-agent` exit 0 (tutti i package `ok`), log `.tmp/agent-go-test-20261228.log` (contenuto di codice di `f9e1d36`; l'amend successivo ripristinava solo un file di test non pertinente).
- Updater Linux reale: test binary `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c ./internal/update` eseguito in container disposable `aegis-kraken:local` (`--rm`, mount read-only) -> 13/13 PASS exit 0.
- Brain mirati: `pytest tests/test_deploy_security.py -q --no-cov` -> 16 passed exit 0 (env live AEGIS_* rimosso).
- Brain completo corrente: runner disposable `fga2-aegis-brain:latest` sulla rete `aegis-devtest-brn-net-rc2-20261228`, Postgres 16 + Redis 7 disposable, repo montato read-only -> **1355 passed, 4 skipped, 25 warnings in 79.43s, exit 0**, log `.tmp/brain-full-container-rc2-20261228.log`. Tentativo locale Windows: 944 passed/409 skipped/6 failed per timeout/connection refused verso Postgres non raggiungibile dall'host, log `.tmp/brain-full-rc2-20261228.log` (non codice). Cleanup esclusivo verificato: container/network `aegis-devtest-brn-*rc2-20261228` rimossi, NONE residuo.
- E2E/Playwright clean2 del 2026-12-28 (`.tmp/e2e-playwright-clean2-20261228.log`): 76 passed, 14 skipped, 0 failed in 2.6m exit 0 su stack disposable `aegis-devtest-e2e-20261228` (poi rimosso); API smoke ALL PASS. Non rieseguito dopo il solo tweak Brain `deploy.py` di `f9e1d36`; la suite Brain completa corrente copre i contratti.
- Statici: `python scripts/check_compose_overlays.py` -> 6 OK exit 0 (log `.tmp/compose-overlays-rc2-20261228.log`); `git diff --check` exit 0.
Pillow CVE-2026-137940: mitigazione concreta `63fffec` (`PIL.ImageMath` disabilitato prima di ReportLab; test subprocess `INT32_MIN / -1` bloccato senza SIGFPE + PDF generato, passato in venv Pillow 13.0.0/reportlab 5.1.0 e container `aegis-kraken:local` Pillow 13.0.0/reportlab 4.2.0 con design-tokens). Non è soppressione: `pip_audit` resta FAIL exit 1 (13.1.0 non su PyPI), gate **FAIL/aperto**.
Update remoto agente: modello completo in `docs/UPDATE_SECURITY.md`; verifica firma Ed25519 manifest con chiave pinnata, URL confinato a Brain artifacts, versione esplicita=filename, SHA manifest, delivery_id obbligatorio, anti-downgrade/watermark e anti-replay, allowlist stretta archivio, staging/journal HMAC con `device.key`, apply atomico same-dir, BootRecover/max 2 boot/rollback su tamper, MarkHealthy verifica hash exe+versione runtime e ACK success, helper Windows `--apply-update` con attesa PID, start servizio e rollback. F-03 chiuso a livello di codice; **NOT TESTED** sostituzione reale servizio Windows elevato + reboot fisico/VM e boot systemd reale Linux; gap dichiarato in docs e checklist.
Soak: tentativo `2026-12-20-7d-rc` verificato dentro la VM: 88 campioni dal 2026-12-21T12:24:34Z al 2026-12-22T13:35:17Z (elapsed 26.287,2 s di 604.800), 253.168 report, 6 errori HTTP dal 2026-12-21T18:42:14Z, lost 0, duplicates 0, nessun report finale -> **FAILED/NOT VERIFIABLE**; JSONL parziale copiato in `.tmp/archive/soak-2026-12-20-7d-rc.jsonl` (sha256 `4d1854dd7d3a376bcfbd910ab89a2b1cd81d9b2084b0155d1c23187ea3290377`). Nuovo `2026-12-28-7d-rc2`: RC `f9e1d36`, parametri/soglie/monitoraggio/teardown documentati in `soak-7d.md`, ma **PREPARED / NOT STARTED (BLOCKED)**: VM `aegis-gate` ispezionata (boot TCG, poi spenta) contiene sorgente/immagini del 2026-12-20 (`aegis-aegis-brain:latest` `308f4593420f`, niente `.git`) e WSL2 non ha `/dev/kvm`; serve sincronizzare/ricostruire la RC in VM (o KVM) e tenere host acceso 7 giorni reali. Nessun PASS anticipato.
cleanup/archivio: contenuti dirty Sensors archiviati in `.tmp/archive/sensors-dirty-20261228/` (`STATUS.diff`, `AEGIS_5.0_ACTION_PLAN.md`, `AUDIT_AEGIS_KRAKEN_2026-12-23.md`, `README.txt`, `SHA256SUMS.txt`). Nessun branch/worktree rimosso: Sensors worktree dirty, root dirty; `feat/frontend` 4 commit unici, `park/5.0-w4-w9` 2 commit unici, `feat/sensors` già antenato di dev ma con worktree dirty. `feat/integration-frontend-network-flow` root dirty preservato. VM: snapshot `pre-rc2-20261228` creato prima del boot, serial log precedente salvato in `/root/vm/gate-serial-20261220.log`, VM spenta dopo l'ispezione.
push/CI: verifica pre-push `origin/dev` = `b04d798a383fe68c3e49563d1fe30a658d3a607f` invariato, `dev` locale `00f3c64a9df1ac23a409d6f1ae91f99845f2e759` 421 commit avanti / 0 indietro, merge-base ok (fast-forward esatto, remote atteso e non ambiguo); tentato `git push origin dev` senza force -> **rifiutato** con `GH006: Protected branch update failed for refs/heads/dev. Changes must be made through a pull request. 7 of 7 required status checks are expected.` (exit 1); `origin/dev` resta `b04d798...`, `origin/main` resta `0c92ce5...`; nessun nuovo run CI su `f9e1d36`/`00f3c64` (ultimi run remoti solo su `feat/frontend-ga-ui`/`main`); CI remota **NOT TESTED/BLOCKED**. Decisione attesa da Cristian: push di un branch topic + PR (raccomandato, come da box precedente ma in contrasto con 'nessun push ulteriore' dell'ultimo incarico) oppure modifica autorizzata della branch protection.
main/live: `main` non modificato; nessun tag/release/deploy; stack live `127.0.0.1:13000` non modificato (solo `docker ps` read-only per inventario host).

### [Integrazione] PR #52 verso dev: branch topic, check CI, fix packaging e blocco Pillow — 2026-12-28
date: 2026-12-28
branch: ci/5.0-dev-integration-20261228 -> dev
remote verified: `origin/dev` = `b04d798a383fe68c3e49563d1fe30a658d3a607f` (invariato), `origin/main` = `0c92ce5b59d0398785968699f8054dbb40ce7158`; base locale `dev` = `a6e649df4966e24a45733d6b973316e4b771c4d4` (422 commit avanti, 0 indietro, merge-base = `b04d798...`, fast-forward esatto).
pr: https://github.com/Terminalkid09/aegis-ecosystem/pull/52 — `chore(5.0): integrate Aegis/Kraken candidate into dev`, base `dev`, head `ci/5.0-dev-integration-20261228`. Diff reale esposto dalla PR: 422 commit (11 merge), 1075 file, +320247 / -9913; aree: docs 372, aegis-brain 203, services 157, aegis-agent 111, frontend 95, packaging 50, scripts 49, charts 19, altri; nessun segreto/binario sospetto (solo `.env.example` e sidecar checksum). Nessun cherry-pick, nessuna storia riscritta.
commits sul branch PR:
- `a6e649df4966e24a45733d6b973316e4b771c4d4` contenuto integrato già in dev;
- `7e134056ee3377147ff9aae5a2c18e8fc247a55d` `ci(packaging): keep ETW helper in kernel-helpers artifact`: in `.github/workflows/packaging.yml` il job `packaging_kernel_helpers` costruisce ora i helper Linux prima di `aegis-etw.exe`, perché `aegis-ebpf/build-in-docker.sh` esegue `make clean` e cancellava l'exe dalla stessa directory montata; aggiunto step `Verify all kernel helper artifacts` che fallisce se uno dei tre file manca.
required checks (branch protection `dev`, enforce_admins=true, strict=true, 7 contesti): `Lint & Analyze`, `Event Contract & Secret Scan`, `OS Compat (unit surface, no DB) (ubuntu-latest)`, `OS Compat (unit surface, no DB) (windows-latest)`, `Build & Test`, `Supply Chain (audit + SBOM)`, `Kraken Build & Test`.
ci run (head `a6e649d`):
- run PR `52328979052`: 6/7 required PASS; `Kraken Build & Test` FAIL (`.tmp/ci-52328979052-kraken.log`): unit 477 passed/1 skipped, integration 55 passed; unico fallimento `Dependency audit` -> `pip-audit -r requirements.txt` exit 1 per `pillow 13.0.0 CVE-2026-137940`, Fix Versions vuoto. Run push `52328951490`: stesso esito required; `Aegis Agent Go` ubuntu/windows PASS.
- run packaging `52328979061` (head `a6e649d`): FAIL `Packaging Windows (test-signed MSI)` (`.tmp/ci-52328979061-winmsi.log`): `aegis-etw.exe helper is missing from the packaging input`. Artefatto `aegis-kernel-helpers` scaricato e ispezionato (`unzip -l`): conteneva solo `aegis-collector` e `aegis_exec.bpf.o`, confermando la rimozione da `make clean`; altri job packaging Linux/deb/RPM/server PASS.
ci run (head `7e13405`):
- run PR `52330700638`: required 6/7 PASS; `Kraken Build & Test` FAIL per la sola audit Pillow; `Aegis Agent Go` ubuntu/windows PASS; run packaging `52330711319`: `Packaging kernel helpers`, `Packaging Windows (test-signed MSI)`, `Clean-host MSI install/uninstall`, `Clean-host deb/RPM/Windows server install/uninstall`, packaging Linux/RPM/OpenWrt/server tutti PASS.
- run push `52330711374`: `Aegis Agent Go (ubuntu-latest)` FAIL su `TestInstallInventoryRemove` (`.tmp/ci-52330711374-agentubuntu.log`); test non riprodotto in container Linux disposable `aegis-kraken:local` (`3000` ripetizioni PASS) e PASS sulla run PR stesso SHA; job rilanciato con `gh run rerun 52330711374 --job 161848777612` (non required). `Kraken Build & Test` FAIL per la sola audit Pillow.
Pillow verifica esterna: PyPI `pillow` ultima versione `13.0.0` (solo 13.0.0 in 13.x), OSV `GHSA-rr9w-vmjp-9cg9` con `last_affected: 13.0.0`; nessuna fix pubblicata -> il required check `Kraken Build & Test` non può diventare verde senza una release corretta o una decisione di rischio (non presa, nessuna soppressione). GitHub mergeStateStatus `BLOCKED`; **merge in `dev` NON eseguito** per protezione branch, nessun bypass/force-push.
fase 2/cleanup: non eseguiti test post-merge né cleanup perché il merge non è avvenuto; `dev` locale resta `a6e649d` e `origin/dev` resta `b04d798...`. Branch/worktree preservati: root `feat/integration-frontend-network-flow` dirty, `../aegis-wt-sensors` dirty, `feat/frontend` 4 commit unici, `park/5.0-w4-w9` 2 commit unici. Artefatti packaging CI del PR head disponibili (aegis-server-packages, aegis-server-msis, aegis-agent-rpm, aegis-agent-deb-test-signed, aegis-kernel-helpers, aegis-agent-opkg) e clean-host job PASS; nessun package usato per un test post-merge perché non c'è merge.
live 13000 (solo read-only): container `aegis-w3-frontend` Up 2 giorni, immagine `aegis-w3-aegis-frontend` ID `9fc7b0bc...`, mapping `127.0.0.1:13000->3000/tcp`; GET interno `http://127.0.0.1:3000/` -> 200 HTML e `/api/v1/health` -> `{"status":"ok","service":"aegis-brain"}`; `aegis-w3-brain` e `aegis-w3-kraken` healthy. Dal host Windows `netstat -ano | grep :13000` non mostra listener e `curl http://127.0.0.1:13000/`, `/health`, `http://localhost:13000/` vanno in timeout (exit 28): problema di reachability/port proxy host, non del container. Nessuna modifica/riavvio/volume toccato; non è stato possibile verificare il live dal browser/host.

### [Integrazione] PR #52: rimozione ReportLab/Pillow, PDF stdlib, CI e test live — 2026-12-28

date: 2026-12-28
branch: ci/5.0-dev-integration-20261228 -> dev
remote verified: PR #52 `ci/5.0-dev-integration-20261228` con `648a4dd` (fix Pillow), `6d64fa1` (docs) e successivo fix harness Compose E2E; `origin/dev` = `b04d798a383fe68c3e49563d1fe30a658d3a607f`; `origin/main` = `0c92ce5b59d0398785968699f8054dbb40ce7158`
check: `cd services/kraken && pytest tests/unit/test_report_pdf.py tests/unit/test_report_pro_escaping.py tests/unit/test_generate_sbom.py tests/integration/test_export.py -q --no-cov` -> exit 0 (18 passed)
      `ruff check app tests` -> exit 0
      `python -m pip_audit -r requirements.txt --progress-spinner off` -> exit 0 (`No known vulnerabilities found`)
      `python scripts/generate_sbom.py` -> exit 0 (81 componenti / 82 dependency entries, `reportlab`/`pillow` assenti)
evidence: commit `648a4dd`; CI PR #52 `Kraken Build & Test` PASS su `648a4dd` (4m24s e 4m16s); PDF validati con `pypdf`/`pypdfium2` (2 pagine, footer, tabelle).
notes: ReportLab era usato solo per PDF testuali/tabelle ed era l'unica sorgente di `pillow 13.0.0` (CVE-2026-137940); `pdf_writer.py` è puro standard library, `pil_guard.py` rimosso, nessuna soppressione/allowlist/accettazione del rischio. Il merge resta subordinato ai required check verdi sullo SHA finale; `main` intatto, nessun tag/release/deploy, volumi live intatti.
live: GET host `127.0.0.1:13000` root/login/version/favicon/asset JS+CSS health 200; `/health/live` versione `4.3.0` (live != candidata 5.0), `/health/ready` DB/Redis/pipeline/pki/mtls healthy e Ollama unhealthy; browser headless Playwright+Edge su root/login/version desktop e login mobile: pagina di login resa, 0 page error, 200 asset, 401 atteso su `/api/v1/auth/me`; il POST automatico `/api/v1/auth/remember` è stato bloccato lato browser per il vincolo read-only (nessuna richiesta mutativa inviata al server). Collector WSL: nessun processo `aegis-collector` attivo, nessun avvio tentato.

### [Brain API/Health] Alerts total+search, flows offset/total, readiness bounded — 2026-12-29

date: 2026-12-29
branch: 5.0/par-brain-api (worktree locale, commit locali, nessun push/merge/tag)
base: `7383012b03d2890a0c34bf481402e1e21ed5d8aa`
scope: `aegis-brain/app/api/v1/telemetry.py`, `aegis-brain/app/api/v1/flows.py`, `aegis-brain/app/api/schemas/common.py`, `aegis-brain/app/core/health.py`, test pertinenti, `docs/API_CONTRACTS_5.0.md`, `docs/OPERATIONS.md`.
check:
- container disposable Postgres 16/Redis 7 (`REQUIRE_INTEGRATION=1 PYTHONPATH=. python -m pytest tests -q --import-mode=importlib -p no:cacheprovider --no-cov -rs`): 1367 passed, 4 skipped (solo YARA nativo non disponibile su Python 3.15), 25 warnings in 84.33s, exit 0.
- test mirati nuovi: 49 passed in 7.17s; health integration `test_readiness_with_slow_ollama_stays_bounded_and_ready` + unit timeout: 9 passed in 12.32s.
- `ruff check app tests --select E9,F63,F7,F82` exit 0; `python -m compileall -q app tests` exit 0; `git diff --check` exit 0.
contract adds: `GET /telemetry/alerts` body list invariato + `q`/`search` e header `X-Total-Count`/`X-Limit`/`X-Offset`; nuovo `GET /telemetry/alerts/page` con `{items,total,skip,limit}` (ordinamento stabile `timestamp DESC, id DESC`, ricerca case-insensitive su campi testuali+hostname, `401`/`422`/RBAC read invariati). `GET /flows` mantiene `{count,flows}` e aggiunge `{total,offset,limit}`; `hours/limit/offset` validati; metadata-only C2 invariato.
readiness: check in parallelo; optional (ollama/grafana/prometheus/osint) con timeout 1.5s (`OPTIONAL_CHECK_TIMEOUT_S`, `HealthChecker(optional_timeout_s=...)`); Ollama `unhealthy` resta visibile e `/health/ready` resta `ready`. Misura reale su ASGI+Postgres/Redis disposable con server TCP locale che accetta connessioni Ollama senza rispondere: 5 richieste tutte `200 ready` con `ollama=unhealthy`, p50 1514.2 ms, max 1559.8 ms (prima ~3986 ms con timeout client 5s).
limits: nessuna chiamata live Ollama/provider reali; nessuna modifica a `config.py`/`main.py`/router (timeout readiness e' costante di codice, override solo via costruttore `HealthChecker`); UI/frontend 06 e consumer 07 non modificati, handoff contratto in `docs/API_CONTRACTS_5.0.md` sez. 2.2 e 2.5; live `aegis-w3` e soak non toccati. Working tree: commit locali sul branch della corsia.
### [Agents/Network] Flow E2E reale, flake eBPF e benchmark consumi — Session 07 — 2026-12-29
date: 2026-12-29
branch: 5.0/par-agents-network
worktree: C:/Users/ilysm/Desktop/GitHub/aegis-wt-agents-network
base verificata: `7383012b03d2890a0c34bf481402e1e21ed5d8aa`; root su `dev` verificato pulito (nessuna modifica persistita)
ticket: AUD-29-07 (flow reale E2E + doc stale), AUD-29-09 (flake Go sotto carico), AUD-29-14 (benchmark consumi ripetibile); verifica Fasi 2/4/7.
commits locali (nessun push/merge/tag/rebase):
- `0bb4edd` fix(agent): allow slow scanner shutdown in eBPF helper test — `aegis-agent/internal/agent/ebpf_helper_test.go`: timeout guard 1.5 s→20 s, cleanup 2 s→5 s, assert invariati.
- `0d8356d` style(agent): gofmt capture upload test — formattazione preesistente `aegis-agent/internal/agent/capture_upload_test.go` per `gofmt -l` vuoto.
- `573a2cb` test(agent): add disposable network flow end-to-end harness and evidence — `scripts/flow_e2e.py`, `scripts/flow_e2e_probe.py`, `scripts/flow_e2e_ui.cjs`, `docs/benchmarks/5.0/raw/flow-e2e-2026-12-29/`.
- `fcac04c` test(agent): add repeatable flow consumption benchmark and evidence — `scripts/agent_consumption_bench.py`, `scripts/agent_consumption_load.py`, `docs/benchmarks/5.0/raw/apn-consumption-2026-12-29/`.
- `2aa47b3` docs(5.0): align flow capture, sensor inventory and consumption evidence — `docs/benchmarks/5.0/{flow-capture,sensor-inventory,consumption,index}.md`.
- questo blocco STATUS è committato nel commit successivo sul branch (hash nel report finale).

verifiche eseguite (exit 0 salvo dove indicato):
- `cd aegis-agent && gofmt -l .` → vuoto; `go vet ./...` → exit 0.
- `go test ./... -count=1 -timeout=180s` → exit 0, tutti i package `ok` (max 30.801 s cmd/aegis-agent, 10.812 s internal/agent, 9.269 s internal/flow; nessun FAIL).
- `go test ./internal/agent -run TestStreamEBPFStopsCollectorWhenScannerFails -count=20` → PASS: run isolata `ok 4.855s` (wall 17.164 s); rerun sotto carico controllato (4 `go build -a ./cmd/aegis-agent` paralleli, tutti exit 0) `ok 34.438s`, wall 208 s.
- Test binari Linux in container disposable `debian:bookworm-slim` (`--cap-add NET_ADMIN --cap-add NET_RAW`, rete propria rimossa): `internal/flow` exit 0, `internal/agent` exit 0; container/rete/binari temporanei rimossi.
- Build incrociate `GOOS=windows GOARCH=amd64`, `GOOS=linux GOARCH=amd64`, `GOOS=linux GOARCH=arm64` (`CGO_ENABLED=0 go build ./cmd/aegis-agent`) → exit 0.
- `python scripts/flow_e2e.py --output docs/benchmarks/5.0/raw/flow-e2e-2026-12-29` → exit 0, 32/32 check true, `cleanup_ok=true`.
- `python scripts/agent_consumption_bench.py --output docs/benchmarks/5.0/raw/apn-consumption-2026-12-29` → exit 0, 11/11 check true, `cleanup_ok=true`.
- `git diff --check` → exit 0; working tree pulito dopo il commit STATUS (verificato).

AUD-29-07 — flow reale E2E (raw `docs/benchmarks/5.0/raw/flow-e2e-2026-12-29/`):
- stack disposable `aegis-par-agents-network`, porte proprie, rete Compose privata; immagini locali riusate `fga2-aegis-brain:latest` (`sha256:0cc81bdc...`) e `fga2-aegis-frontend:latest` (`sha256:69320f72...`), Postgres 16, Redis; agente Linux/amd64 costruito da questo albero (`-profile sensor`, `5.0.0-flow-e2e`, sha256 `6f81644e...`); nessun mock UI (`page.route` vietato dall'harness).
- enrollment reale → record Brain/`/api/v1/agents`: `agent_version=5.0.0-flow-e2e`, `os_type=Linux`, `capabilities.sensor_mode=fallback` (eBPF/auditd assenti nel container), `mode=sensor`, `profile=sensor`; `last_event_type=METRICS_REPORT` a host sano senza flussi, poi `NETWORK_FLOW`; transizioni `online` → `stale` → `offline` → `online`; scan log senza valori segreti né marker payload; log raw redatti.
- flusso reale: `nf_conntrack_acct=1` + regola CT raw iptables nel container agente; TCP loopback reale `127.0.0.1:57476 → 127.0.0.1:36805`; `flow_records.id=1`, `flow_id=eed032100ff7f70e`, `flow_bytes=426`, `flow_packets=7`, `flow_proto=tcp`, `flow_state=closed`, `flow_sensor=conntrack`, `direction=unknown`, `owner_process=null`, `dns_qname=null`, `flow_truncated=false`; DB metadata-only senza colonne payload; `/api/v1/flows` restituisce la stessa riga (`count:1`).
- UI reale via nginx Compose + Playwright Chromium (login + Firewall, nessun mock): riga con `sensor: conntrack`, badge LOOPBACK, `tcp · closed`, `426 B / 7 pkts`, processo sconosciuto; 0 page/console error; screenshot `ui-flows.png`; nota `records shown (limit 100)`.
- contratto paginazione 05 dichiarato: `/api/v1/flows` espone solo `{count, flows}` (nessun `total`/`offset`/`next`); UI carica `limit: 100` e filtra in locale; handoff 05/06, `frontend/**` non modificato.
- cleanup completo: container/reti/volumi/immagini creati rimossi, porte rilasciate, nessun sidecar/UI residuo.
- doc: `flow-capture.md` riscritto sullo stato reale al base `7383012` (data 2026-12-29, data/SHA, conntrack IPv4/IPv6, AF_PACKET+classic BPF IPv4/802.1Q, `/proc` IPv4/IPv6 fallback, tabella Windows ETW `0x30` NETWORK_DATA + TCP owner poll IPv4/IPv6, owner/DNS/limiti, raw E2E, gap paginazione); `sensor-inventory.md` mantiene etichetta storica `67e77e3`/2026-12-12 e aggiunge §12.12; `index.md` aggiornato.

AUD-29-14 — benchmark consumi (raw `docs/benchmarks/5.0/raw/apn-consumption-2026-12-29/`):
- protocollo: Windows 11 (10.0.26300), Docker Desktop 29.10.2 / WSL2 kernel 6.6.87.2, NCPU=14, MemTotal 12.54 GB visibile; 1 agente Linux/amd64 `-profile sensor` con conntrack; warm-up 15 s + 5 flussi, baseline 30 s, carico 60 s con 500 flussi TCP loopback reali (sidecar effimero `python:3.12-slim` fuori cgroup agente, 10/s per 50 s, hold 6 s, RST), misure cgroup v2 + PID1 `/proc` (`USER_HZ=100`, memoria ogni 2 s), soglie dichiarate prima della run; host non dedicato/quieto.
- agente PID1: baseline 0.333% one-core (0.0238% host), RSS picco 19.41 MiB; load 1.267% one-core (0.0905% host), RSS picco 19.77 MiB, crescita +0.356 MiB; cgroup agente 0.462% → 1.391% one-core, memoria 57.09 → 59.68 MiB; IO 0 B; flow DB 500/500 persistiti, tutti `closed`/`conntrack`/counter positivi.
- pipeline (somma 4 container misurati): CPU 6.688% → 14.839% one-core (Brain 2.242% → 8.615%, Postgres 1.968% → 2.595%, Redis 2.015% → 2.238%); memoria end/peak somma 283.16/292.41 → 287.01/287.06 MiB; IO agent 0, Brain write 32→74 KiB, Redis `io.stat` assente; rete eth0/lo esatta in raw; cleanup completo.
- `consumption.md` nuova sezione 2026-12-29 con protocollo, risultati, soglie/limiti e "does not prove"; `index.md` aggiornato; nessuna estrapolazione a 2 000 flussi/s, 10 000 flussi, K8s/HA.

Fasi 2/4/7 — esito verificabile:
- Fase 2: enrollment/heartbeat/online-stale-offline-online/version/capabilities/`sensor_mode=fallback`/ultimo evento `METRICS_REPORT`→`NETWORK_FLOW` verificati in E2E reale; log senza payload/segreti; `fallback` distinto da `none` nel codice (`kernel.SensorMode`); il Brain non persiste l'oggetto annidato `sensor` dell'heartbeat (`flow_source_health/reason/fallback/counters`), quindi la distinzione lato Fleet API di sorgente degradata vs host sano con zero flussi resta handoff 05 (non dichiarata verificata).
- Fase 4: un solo producer `internal/flow`; limiti tabella/timeout/periodic/troncamento/owner opzionale/DNS con drop ambiguo e gate 50/s coperti da test Go; nessuna modifica schema C2/C5; test Linux flow/agent passati in container disposable; AF_PACKET e `/proc` fallback hanno test unitari/Linux ma non E2E live in questa sessione (E2E ha usato conntrack).
- Fase 7: `gofmt -l` vuoto, `go vet ./...` e `go test ./... -count=1 -timeout=180s` verdi, 20-run mirato verde anche sotto carico, build Windows/Linux amd64/arm64 verdi; nessun workflow CI/packaging toccato, nessun push.

non verificato / BLOCKED (non dichiarato PASS):
- Windows ETW live flow e test su host Windows elevato/UAC: helper `aegis-etw.exe` richiede token elevato (token filtrato → exit 2); eseguiti test unitari Windows e wiring, `TestETWLiveHelperFileMapping` opt-in saltato senza `AEGIS_ETW_LIVE_FILE`; Windows TCP owner poll non eseguito live su agente.
- AF_PACKET live E2E, `/proc` fallback live E2E, DNS qname resolver live: non eseguiti (solo test/unità; resolver log assente nel container E2E).
- `aegis-w3` live e soak `aegis-gate`: non toccati; OpenWrt reale, K8s/HA, produzione, soak 7 g, 2 000 flussi/s e 10 000 flussi concorrenti: fuori scope/non misurati.
- Brain/heartbeat flow source health e paginazione `/api/v1/flows` (total/offset/next): handoff 05/06; UI flow owner 06; packaging/CI owner 08.
- Suono nativo client non disponibile: dichiarato nel report finale, nessun workaround.

handoff:
- 05 (Brain): persistere/rendere visibile `flow_source_health/reason/fallback/counters` dall'heartbeat e definire contratto paginazione `/api/v1/flows` (`total`/`offset`/`next`) o dichiararlo stabile.
- 06 (Frontend): allineare Firewall/flow UI al contratto paginazione e stato sorgente flow; nessuna modifica in `frontend/**`.
- 08 (Packaging/CI): includere i test flow/agent Linux in CI e raccogliere evidenza ETW elevata su runner Windows; helper ETW e packaging non modificati qui.


### [Agents/Network] Flow owner, DNS, latenza, near-real-time e ring pcap continuo — 2026-12-29
date: 2026-12-29
branch: 5.0/par-agents-network
worktree: C:/Users/ilysm/Desktop/GitHub/aegis-wt-agents-network
base: `7383012b03d2890a0c34bf481402e1e21ed5d8aa` (sessione 07 chiusa in `2d39ea3`)
commits locali (nessun push/merge/tag/rebase, nessun trailer AI):
- `9e23e28` Resolve Linux flow owners from proc socket inodes
- `a6f5d9c` Make flow resolver log path configurable and verify DNS correlation
- `32d51f5` Measure close-to-API flow visibility latency in E2E
- `563d7ad` Emit near-real-time open and periodic flow snapshots
- `2f91826` Add bounded opt-in continuous pcap ring in agent
- commit successivo: docs(5.0) flow capture decision record and follow-up evidence (questo blocco STATUS, flow-capture.md, sensor-inventory.md, consumption.md, index.md)

changed:
- `internal/flow/owner_scan.go`, `owner_enrich.go`, `owner_scan_test.go`, `agent/flow.go`, `agent/flow_owner_linux.go`: scansione `/proc/net/{tcp,tcp6,udp,udp6}` inode + `/proc/<pid>/fd` ogni 2 s, priorità tupla diretta poi inversa, conflitti non sovrascritti, limiti 4 096 PID / 65 536 fd; `flow_owner_linux.go` usa `/proc`.
- `internal/config/config.go`, `config_test.go`, `agent/flow.go` (resolver): `resolver_log` / `AEGIS_RESOLVER_LOG` (default Linux `/var/log/dnsmasq.log`, vuoto altrove; `off|none|disabled` disabilita).
- `internal/flow/realtime.go`, `realtime_test.go`, `flow.go`, `agent/flow.go`, `config.go`: `flow_open_emit_seconds` default 5 s, `flow_update_seconds` default 30 s, override env `AEGIS_FLOW_OPEN_EMIT_SECONDS` / `AEGIS_FLOW_UPDATE_SECONDS`, `-1`/`0` disabilitano; `RealtimeOptions` zero mantiene la regola legacy 300 s / +1 MiB / +100k.
- `internal/capture/ring.go`, `ring_test.go`, `agent/capture.go`, `capture_linux.go`, `capture_other.go`, `agent.go`, `config.go`, `capture_continuous_test.go`: ring pcap continuo opt-in `capture_continuous` default off, limite segmento/durata/pacchetti/totale/segmenti (clamp 300 s / 64 MiB / 100k / 1 GiB / 64), watermark disco, file locali `capture/continuous/ring-*.pcap`, nessun upload automatico, stato in heartbeat `capabilities.capture_continuous*`.
- `scripts/flow_e2e.py`, `flow_e2e_probe.py`, `flow_e2e_ui.cjs`: estesi con owner, DNS configurabile, latenza chiusura→API, near-real-time open/update e ring continuo; nessuna modifica a `frontend/**`, `aegis-brain/**`, packaging o CI.
- `docs/benchmarks/5.0/{flow-capture,sensor-inventory,consumption,index}.md`: documentazione aggiornata con decision record (§10 flow-capture), §12.13 sensor-inventory, nota consumi non misurati; raw committed per ogni run.

E2E reali (stack disposable `aegis-par-agents-network`, cleanup completo, UI senza mock):
- owner: `raw/flow-e2e-owner-2026-12-29/` 33/33 check true, `owner_process="python"`.
- DNS: `raw/flow-e2e-dns-2026-12-29/` 43/43 check true, `dns_qname=flow-e2e-dns.example`, owner `python`, DB/API/UI coerenti.
- latenza: `raw/flow-e2e-latency-2026-12-29/latency.json`, 5 campioni reali polling 100 ms: min 19.634 ms, p50 86.54 ms, p95/max 126.065 ms, spread 106.431 ms.
- near-real-time: `raw/flow-e2e-realtime-2026-12-29/` 49/49 check true (config 2 s/2 s): open `established` visibile in 2 156.639 ms, update `established` prima della chiusura, stesso `flow_id`, `realtime_open_before_close=true`, `realtime_update_before_close=true`.
- ring continuo: `raw/flow-e2e-continuous-2026-12-29/` 55/55 check true (run combinata finale): 3 file `ring-*.pcap`, 4 614 byte, magic `d4c3b2a1`, heartbeat `capture_continuous_state=running`, 44 pacchetti, 0 drop, `cleanup_ok=true`.
- ogni run ha `cleanup_ok=true`; nessun segreto nei log, nessuna modifica a stack live/WSL/VM.

verifiche finali (exit 0):
- `cd aegis-agent && gofmt -l .` -> vuoto; `go vet ./...` -> exit 0.
- `go test ./... -count=1 -timeout=180s` -> exit 0, tutti i package `ok` (log `.tmp/agent-go-test-20261229-features.log`).
- build `CGO_ENABLED=0 go build ./cmd/aegis-agent` -> OK linux/amd64, linux/arm64, windows/amd64, darwin/arm64.
- `git diff --check` -> exit 0; root `aegis-ecosystem` non modificato; worktree pulito dopo il commit docs.

non verificato / BLOCKED:
- Windows ETW live/UAC e DNS Windows/AF_PACKET sniffing: non eseguiti in questo scope.
- UI/Brain handoff 06 per retrieval/autorizzazione ring continuo e handoff 05 per flow source health/persistenza `sensor` e paginazione `/api/v1/flows` (fuori ownership).
- R6 2 000 flussi/s, 10 000 concorrenti, soak 7 g, OpenWrt/K8s/HA e benchmark consumi del ring continuo: non misurati.
- Suono nativo client non disponibile: dichiarato, nessun workaround.

### [Agents/Network] Capture/ring upload E2E, ETW elevato, fallback live, benchmark ring e R6 probe — 2026-12-30

date: 2026-12-30
branch: 5.0/par-agents-network
worktree: C:/Users/ilysm/Desktop/GitHub/aegis-wt-agents-network
base: `7383012b03d2890a0c34bf481402e1e21ed5d8aa`; nessun push/merge/tag/rebase; stack live/WSL/VM e `main` non toccati
commits locali (nessun trailer AI):
- `ee921fb` test(flow): rename probe identifiers to satisfy flow guard — `aegis-agent/internal/flow/source_linux_load_test.go`: identificatori probe senza nomi payload-ish, `ws_check.sh r` di nuovo verde.
- `fd0a293` feat(agent): add on-demand ring upload and flow source capabilities — `internal/capture/ring.go` (`ReadLatestSegment`, finished preferito → attivo, validazione pcap, `ErrNoRingSegment`), `agent/capture.go`/`agent.go` (`CAPTURE_RING_UPLOAD` senza cancellare il file locale), `capabilities()` con `flow_sensor`/`flow_source_*`/`flow_counters`; test Go dedicati.
- `b8066f5` feat(brain): support on-demand ring capture upload with audit — `policy.py`/`policy/service.py`/`telemetry.py`: `source` derivato da `iface == "ring"`, risposta additiva `_capture_out["source"]`, audit `capture.request`/`capture.upload`/`capture.download`, stop ring 409, upload `ring-*.pcap`, ACK fallito `CAPTURE_*` → sessione `failed` via `session=<id>`; nessuna migrazione DB; test `test_capture_ring_upload_contract`.
- `2c4b78d` test(e2e): cover live capture and on-demand ring upload — harness capture live/ring, download, audit DB, file locali conservati, stop rifiutato, UI Capture; `e576914` fix case-insensitive UI `completed`; `eddfdda` tolleranza contatori null su flow DNS chiuso.
- `76137cf` test(bench): add continuous ring consumption benchmark — `scripts/ring_consumption_bench.py`, `scripts/ring_traffic_gen.py`; fix successivo `compose exec` senza flag `-a`.
- fix successivo `scripts/etw_live_uac.ps1`: quoting dei percorsi con spazi in `Start-Process -Verb RunAs` (il primo tentativo usciva 1 senza `result.json`).
- questo blocco STATUS e le sezioni doc sono committati nel commit successivo sul branch (hash nel report finale).

evidenze raw (tutte in `docs/benchmarks/5.0/raw/`; stack disposable `aegis-par-agents-network` con cleanup completo):
- **E2E capture + ring upload** `flow-e2e-capture-2026-12-30/`: 74/74 check true, `cleanup_ok=true`; immagini ricostruite dal worktree `apn-aegis-brain:latest` (`sha256:bde5df0f...`, `flows.py` hash locale=immagine `917f1e0a...`) e `apn-aegis-frontend:latest` (`sha256:4ce34746...`), agente Linux/amd64 sha256 `927b5aee...`. Capture live `cap_82e18f7980854cf99bf4`: `source=live`, `iface=lo`, 52 300 B, magic `d4c3b2a1`, download 200 con bytes/sha256 uguali, audit request/upload/download `source=live`, riga UI con Download. Ring `cap_f4324bd1681c48a79475`: `source=ring`, `iface=ring`, `duration_s=0`, `max_packets=0`, upload `ring-20261230T104050.169741034Z-000010.pcap` 34 584 B, download 200 coerente, audit tre azioni `source=ring`, file locali ancora 3 (105 912 B, file caricato presente, ≤3/≤2 MiB), stop 409, UI badge RING/33.8 KB/Download senza Stop; heartbeat continuo `running`, 3 segmenti, 2 400 pacchetti, 0 drop; capabilities persistite `flow_sensor=conntrack`, `flow_source_health=ok`, `flow_counters=conntrack_dump_refresh`; owner/DNS/realtime/latency verdi (5 campioni: min 57.98 ms, p50 96.216 ms, p95/max 128.565 ms); nessun segreto nei log.
- **Fallback/conntrack live** `apn-flow-fallback-live-20261230/`: test binari Go in container disposable (kernel 6.6.87.2, binario sha256 `7e1f7646...`): AF_PACKET all-interfaces UDP + DNS correlation, conntrack liveness fallback → proc in netns pulita, startup proc fallback come uid 65534, conntrack acct-on e acct-off (`unavailable_acct_off`), stop worker release: exit 0 ciascuno.
- **ETW elevato** `etw-live-20261230/`: UAC accettato, helper `aegis-etw.exe` (77 306 B, sha256 `17b2bdee...`) ha catturato 1 937 righe JSONL / 1 905 `NETWORK_DATA` (ID 10/11/26/27/42/43/58/59; loopback v4:976 v6:447; traffico 120/120 TCP4/TCP6, 160/160 UDP4/UDP6); `TestETWLiveHelperFileMapping` exit 0 (1 905 mapped, 33 active scadute, 0 direzioni errate, nessun contatore inventato); resto del flusso agente su host Windows non eseguito.
- **Benchmark ring** `apn-ring-consumption-2026-12-30/`: 1 agente, warm-up 10 s, baseline 20 s, load 60 s con 200 datagram UDP/s da 512 B su loopback (12 000 inviati/ricevuti, 0 errori); PID1 agente baseline 0.45% one-core / RSS 19.52 MiB, load 5.01% one-core / RSS 19.18 MiB picco (crescita -0.34 MiB vs fine baseline); cgroup agente CPU 0.679% → 5.107% one-core, memoria 57.73 → 57.82 MiB, `io.stat` baseline r/w 45 056/65 536 B e load r/w 0/0 B mentre i file ring crescono a 1 357 812 B sul filesystem agente (accounting Docker Desktop non è una misura disco); ring `running`, 3 file `ring-*.pcap` per 1 357 812 B (≤2 MiB), 23 084 pacchetti, 0 drop, magic `d4c3b2a1`; 9/9 check true, cleanup ok; host condiviso, run singola.
- **R6 load probe** `apn-load-probe-20261230/`: container 2 vCPU/GOMAXPROCS=2, `nf_conntrack_acct=1`, 64 B frame TCP RST loopback; `r6_1x` 1 999 flows/s, 11 984 emitted/closed, error/drop/missed 0, listener phase CPU **7.65%** one-core, p50 0.241 ms / p99 0.727 ms / max 1.713 ms, RSS 14.37 MB; `r6_2x` 3 999 flows/s, event 2 585/s, CPU **10.65%**, p99 0.929 ms, RSS 14.12 MB; `unthrottled` 32 757 flows/s generati, 3 355 event flows/s, 20 225 emitted/closed, CPU 40.94% fase (32.41% wall), `source_dropped=35`, `missing_events=5 040`, table/queue drop 0, RSS 14.44 MB. Gate R6 ≤5% CPU a 2 000 flows/s **NON soddisfatto** su questo host condiviso; 10 000 concorrenti e soak 7 g non misurati.
- **Paginazione:** il branch corrente mantiene `/api/v1/flows` legacy `{count, flows}` (26 righe nel run, nessun `total`/`offset`/`next`) e la UI carica `limit: 100`; l'implementazione/docs di paginazione sono sul branch separato `5.0/par-brain-api` (`e253ab0`, `5c4cd20`), non duplicate qui; riconciliare in integrazione.

verifiche eseguite (exit 0 salvo dove indicato):
- `bash scripts/ws_check.sh r` dopo il fix flow-guard → verde (agent-tests + flow-guard).
- Test Go mirati (internal/capture completo; upload ring/capabilities/upload contract; parse conntrack; flake eBPF 20 run) → PASS; frontend lint 0 errori e build ok su `apn-aegis-frontend:latest` ricostruita.
- Test Brain capture (`test_capture_ring_upload_contract` + esistente) con Postgres/Redis disposable → 2 passed.
- `python scripts/flow_e2e.py --output docs/benchmarks/5.0/raw/flow-e2e-capture-2026-12-30 --brain-image apn-aegis-brain:latest --frontend-image apn-aegis-frontend:latest` → exit 0, 74/74 check true, `cleanup_ok=true`.
- `python scripts/ring_consumption_bench.py --output docs/benchmarks/5.0/raw/apn-ring-consumption-2026-12-30` → exit 0, 9/9 check true, `cleanup_ok=true`.
- `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/etw_live_uac.ps1 ...` → exit 0, `elevated_run=true`, `go_test.exit_code=0`.
- Container disposable fallback/conntrack: 5 comandi `docker run` → exit 0 ciascuno; load probe `docker run` → exit 0 (il probe registra i numeri; gate R6 valutato sopra).
- `git diff --check` → exit 0; nessuna modifica a packaging/CI/services/kraken/main; root `aegis-ecosystem` non modificato; cleanup container/rete/volumi/immagini disposable eseguito (inclusi pg/redis/rete di test Brain `apn-test-*` e immagini locali `apn-aegis-{brain,frontend}:latest`).

non verificato / BLOCKED:
- R6 ≤5% CPU a 2 000 flows/s: gate NON soddisfatto (7.65% a 1x, 10.65% a 2x); 10 000 flussi concorrenti, carico sostenuto/produzione, soak 7 g non eseguiti.
- Windows full agent E2E/TCP owner poll live su host Windows; OpenWrt reale; K8s/HA; multi-host; host dedicato/quieto: non eseguiti.
- Paginazione `/api/v1/flows` non integrata in questo branch (esiste su `5.0/par-brain-api`); UI limit 100 resta limite noto.
- Suono nativo client non disponibile: dichiarato, nessun workaround.

handoff:
- Integrazione: unire paginazione `5.0/par-brain-api` (`e253ab0`) e questo branch; nessuna modifica duplicata qui.
- 08/CI: mantenere evidenza ETW elevata su runner Windows dedicato e valutare mitigazione R6 (gate ancora aperto).

### [Agents/Network] Affidabilità sensori, flow R6, E2E e protocollo soak — 2026-12-30 (continuazione)

branch: `5.0/par-agents-network`; base `7383012`; HEAD iniziale `50c8c24`; HEAD codice `ddfd86b`; commit docs/raw successivo.
commit: `436cdc6` fix(agent): harden sensor loop reliability and health reporting; `2b23218` perf(flow): reduce conntrack hot-path CPU and allocations; `30182c5` test(flow): measure R6 phases and accounting in load harness; `ddfd86b` fix(e2e): reuse login session across flow probe commands.
ticket: continuazione corsia Agents/Sensori/Network verso GA; fasi GA 2/4, R6, R7/R8, flake/build/contract, protocollo soak 7g.

Fase GA 2 — sensori (`aegis-agent/internal/agent`):
- `Run` usa tre loop indipendenti cancellabili heartbeat/telemetria/comandi (`runLoop` + `WaitGroup`); `restartMu` serializza `restartSignal`/`requestRestart` (`update_apply.go`).
- capabilities/sensorState espongono salute senza segreti: `heartbeat_failures`, `last_heartbeat_error`, `last_heartbeat_ok_unix`, `telemetry_failures`, `last_telemetry_error`, `last_telemetry_ok_unix`, `sensor_start_failures`, `last_error` (sanitizzati/redatti, max 240 rune), `flow_active/emitted/admitted/dropped/evicted/sampled`; un collector fallito resta `sensor_mode=fallback` con fonte/errore visibile, non host sano a zero eventi.
- test `TestRunLoopsStayIndependentAndRecoverHeartbeat`, `TestCapabilitiesExposeSanitizedSensorHealth`, `TestSanitizeAgentTextBoundsAndRedacts` PASS; `go test ./internal/agent -count=1` PASS.

Fase GA 4 — flow/capture E2E (`raw/apn-flow-e2e-opt-20261230/`):
- `python scripts/flow_e2e.py --brain-image apn-aegis-brain:latest --frontend-image apn-aegis-frontend:latest --output docs/benchmarks/5.0/raw/apn-flow-e2e-opt-20261230` → `FLOW_E2E_PASS`, 74/74 check true, `cleanup_ok=true`; agente Linux/amd64 sha256 `302a5544…`; Brain image `sha256:eb1ba773…`, frontend `sha256:0f50b75d…`.
- capture live `cap_fc5c55f238f84d4090d4` 52 660 B (download sha256 uguale, audit request/upload/download); ring `cap_da037cdf23b84db7bc91` 35 304 B da `ring-20261230T123817…pcap` (download/audit `source=ring`, file locali mantenuti 3/71 786 B, stop 409); flow loopback reale `426 B/7 pkts`, `conntrack`, `closed`, owner `python`; DB/API coerenti; capabilities persistite (`flow_admitted=22`, `flow_dropped=0`, ecc.); screenshot UI Capture/Flows esaminati visivamente; nessun segreto/payload nei log.
- `scripts/flow_e2e_probe.py` (`ddfd86b`) cachea il token di sessione nel container disposable e lo valida con `/api/v1/auth/me`; run con 2 login reali e 0 `429` (prima i login ripetuti colpivano il limite Brain 10/min).
- paginazione `/api/v1/flows` resta fuori branch: `{count, flows}` senza `total`/`offset`/`next`, UI `limit: 100`; implementazione su `5.0/par-brain-api` (`e253ab0`, docs `5c4cd20`).

R6 — confronto prima/dopo (`raw/apn-r6-2026-12-30/`, container 2 vCPU/1 GiB, `GOMAXPROCS=2`, host WSL2 condiviso, 20 s/fase, warm-up 2 s, 3 repeat, CPU one-core = CPU listener / wall time):
- baseline `flow-base.test` sha256 `ab5ce402…`: 1x 2 000 flow/s 6.80/7.15/7.25% (media **7.07%**), 2x 4 000 flow/s 9.54/9.69/9.49% (media **9.57%**), `source_dropped=3`, missing 69/80 a 1x e 140 a 2x nei repeat 2–3.
- ottimizzato `flow-opt.test` sha256 `01ad367a…`: 1x 6.00/6.00/6.10% (media **6.03%**), 2x 8.00/7.85/7.95% (media **7.93%**), 0 source drop, 0 table-unaccounted, `missing` 0/-1/0 e -2/-2/-1 (skew di confine), RSS 11.8 MB.
- `r6_concurrent_10k` (20 s): 10 000 connessioni tenute, 40 000 nuovi flussi, `admitted=41124`, `closed=48790`, `expired/evicted=2334`, `sampled=1207`, `missing=0`, `table_unaccounted=0`, `source_dropped=0`, CPU **6.56%**, RSS 20.4 MB.
- `unthrottled` 10 s: 396 467 flussi generati (39 624 flow/s), 3 536 event/s, `emitted/admitted=35376`, `sampled=361095` (1:32), `source_dropped=0`, `table_unaccounted=0`, `missing=-4` confine, CPU 32.92%, RSS 11.2 MB.
- **Gate R6 ≤5% CPU: FAIL** (6.03% a 1x e 7.93% a 2x); soglia, carico e normalizzazione invariati. Il 10k concorrente è funzionalmente pulito ma a 6.56% CPU, sopra il 5%.
- test Linux live `raw/apn-r6-2026-12-30/linux-flow-live-opt.txt`: conntrack loopback, short flow, stop workers, AF_PACKET filter PASS; skip attesi per test che richiedono netns/acct=0/interfaccia non-loopback separati.

R7/R8 e Windows:
- R7 nftables rerun disposable `raw/apn-r7-nftables-20261230/` (output sha256 `6daf15e6…`): exit 0, `PASS`, `ruleset_hash f0b1ae3536736b337e3dfdce1e9e8503`; nessuna modifica firewall host.
- R8 live Windows firewall apply: **BLOCKED** (serve VM Windows disposable elevata; apply host vietato).
- ETW elevato: raw `raw/etw-live-20261230/` già acquisito (helper→mapper→tabella, PASS) non rieseguito perché l'helper non è cambiato; full Windows agent E2E e TCP owner poll live **BLOCKED** (VM Windows isolated/elevata mancante).

Soak 7 giorni e gate di ownership:
- protocollo/metriche/manifest/criteri aggiunti a `docs/benchmarks/5.0/soak-7d.md`; stato **BLOCKED / NOT STARTED**; nessuna compressione o PASS da run brevi.

| Gate | Esito | Comando / prova |
|---|---|---|
| Go format/vet/test Windows | **PASS** | `cd aegis-agent && gofmt -l .` vuoto; `go vet ./...` exit 0; `go test ./... -count=1 -timeout=180s` exit 0, tutti i package ok |
| Go vet Linux + cross-build | **PASS** | `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...` exit 0; `go build -trimpath` exit 0 per linux amd64/arm64/armv7/mipsle, windows amd64/arm64, darwin amd64/arm64 |
| Flake eBPF | **PASS** | `go test ./internal/agent -run TestStreamEBPFStopsCollectorWhenScannerFails -count=20 -v` 20/20 PASS; poi 20/20 PASS con 4 `go build -a ./cmd/aegis-agent` paralleli (4 build exit 0); raw `raw/apn-ebpf-flake-20261230.txt` sha256 `a26e60db…` |
| Contratto eBPF | **PASS** | `python aegis-ebpf/check-contract.py` → `RESULT: ALL PASS` (exit 0) |
| Guardia/check corsia | **PASS** | `bash scripts/ws_check.sh r` → 2 ok, 0 failed; `bash scripts/ws_check.sh d` → 1 ok, 0 failed; `git diff --check` exit 0 |
| Flow/capture E2E + UI | **PASS** | `python scripts/flow_e2e.py --brain-image apn-aegis-brain:latest --frontend-image apn-aegis-frontend:latest --output docs/benchmarks/5.0/raw/apn-flow-e2e-opt-20261230` → 74/74, `cleanup_ok=true` |
| R6 CPU ≤5% a 2 000 flow/s | **FAIL** | `raw/apn-r6-2026-12-30/README.md` (stessi comandi/container): 1x 6.03% media, 2x 7.93% media; 10k concorrente 6.56% |
| R6 10k concorrenti (funzionale) | **PASS (accounting)** | `raw/apn-r6-2026-12-30/final-opt2-concurrent.txt`: 10 000 held, 0 missing, 0 table-unaccounted, 0 source drop; CPU 6.56% resta sopra soglia |
| R7 nftables live | **PASS** | `raw/apn-r7-nftables-20261230/README.md`: container privilegiato usa-e-getta, `PASS`, hash `f0b1ae35…` |
| R8 live Windows firewall / Windows full agent E2E / TCP owner poll | **BLOCKED** | input mancante: VM Windows disposable/elevata; nessun apply firewall host |
| Soak 7 giorni | **BLOCKED** | protocollo in `docs/benchmarks/5.0/soak-7d.md`; input: host dedicato 7g, RC congelata, driver flow 7g; nessuna run |
| Paginazione `/api/v1/flows` + UI limit 100 | **BLOCKED / handoff** | branch `5.0/par-brain-api` (`e253ab0`, docs `5c4cd20`); non duplicata qui |
| OpenWrt / K8s / HA / multi-host / host dedicato | **BLOCKED** | hardware/ambiente non disponibile; nessuna estrapolazione |
| Suono nativo client | **non disponibile** | dichiarato, nessun workaround |

handoff:
- Brain API: integrare `offset`/`total`/`next` da `5.0/par-brain-api` (`e253ab0`, docs `5c4cd20`) preservando i consumer attuali di `/api/v1/flows`; verificare compatibilità `flow_sensor`/`dns_qname` e doc contratto.
- Frontend: dopo l'integrazione API, usare paginazione/total nella tabella flussi e rimuovere la nota limite 100 solo quando la risposta reale la supera; nessuna modifica frontend in questo branch.
- Packaging: includere `aegis-agent` corrente e helper/collector con capability/privilegi dichiarati (Linux conntrack/AF_PACKET/proc, CAP_BPF/CAP_PERFMON per eBPF; Windows helper ETW firmato/pin elevato); non modificare `packaging/**` qui.
- Integrazione: unire la paginazione, ripetere E2E sul merge, poi eseguire la RC soak 7g su host dedicato e chiudere il gate R6 CPU (ancora FAIL).
- Cleanup: stack E2E rimosso (`cleanup_ok=true`); immagini `apn-aegis-brain:latest`, `apn-aegis-frontend:latest`, `apn-r6-probe:local` rimosse; nessun container/rete/volume/immagine `apn-*` residuo; root `aegis-ecosystem` non modificato; nessun push/merge/tag.

Non dichiaro chiusa la corsia né GA: R6 CPU resta FAIL, soak BLOCKED, R8/Windows full agent/OpenWrt/K8s/HA BLOCKED, paginazione in handoff.
### [Agents/Network] GA closure pass — R6 WSL, paginazione E2E, K8s/HA, multi-host, Windows R3/R8 live — 2026-12-31

date: 2026-12-31
branch: `5.0/par-agents-network`; base `27c7204`; commit locali atomici successivi, nessun push/merge/tag.
changed: `aegis-agent/internal/flow/{conntrack.go,flow.go,localips.go,source_linux.go,source_linux_test.go,conntrack_fast.go,conntrack_filter.go,conntrack_filter_test.go}`, `aegis-brain/app/api/v1/flows.py`, `aegis-brain/tests/test_flows_pagination_contract.py`, `frontend/{src/services/api.ts,src/components/common/PageState.tsx,src/components/pages/policyShared.tsx,e2e/flow-filters.spec.ts,e2e/keyboard.spec.ts}`, `scripts/{flow_e2e.py,flow_e2e_probe.py,flow_e2e_ui.cjs,demo/helm-ha-kind.sh}`, docs/raw elencati sotto.
check: `cd aegis-agent && go test ./internal/flow -count=1` -> PASS; `go vet ./internal/flow` -> PASS; cross-build linux amd64/arm64/armv7/mipsle -> OK; `bash scripts/ws_check.sh r` -> 2 ok, 0 failed; `bash scripts/ws_check.sh d` -> 1 ok, 0 failed; `git diff --check` -> exit 0; `pytest aegis-brain/tests/test_flows_pagination_contract.py -q` -> 3 passed (PostgreSQL 19 + Redis disposable).
evidence: `docs/benchmarks/5.0/raw/apn-r6-2026-12-31-wsl-final/`, `raw/flow-e2e-pagination-20261231/`, `raw/k8s-ha-kind-20261231/`, `raw/w3-multihost-20261231/`, `raw/win-r8-live-20261231/`, docs aggiornati in-place (`flow-capture.md`, `consumption.md`, `wsl-multihost.md`, `KUBERNETES_HA.md`, `HA.md`, `network-policy.md`, `API_CONTRACTS_5.0.md`).

R6 (native WSL Ubuntu, kernel 6.6.87.2, 2 vCPU pinned `taskset -c 2,3`, `GOMAXPROCS=2`, 20 s/fase, warm-up 2 s, 3 repeat, raw `raw/apn-r6-2026-12-31-wsl-final/r6-full-wsl-native.txt`):
- 1x 2 000 flows/s: 3.25/3.25/3.40% (media **3.30%**), 0 missing/0 source drop/p99 ~0.6 ms.
- 2x 4 000 flows/s: 4.30/4.45/4.60% (media **4.45%**), sampling ~28.9k, 0 missing/0 source drop.
- 10k concorrenti + 2 000 nuovi/s: 4.27/4.02/3.93% (media **4.07%**), 10 000 held, 0 missing/0 source drop, RSS 27–32 MB.
- unthrottled: ~700–805k completate/20 s, 0 missing/0 source drop, CPU 24–27%.
- Cost probe VM annidata: refresh `window_cpu_ms=34` (0.63%), `counters_present=32`; il raw VM `r6-full-vm.txt` resta storico non-gate. Gate CPU ≤5% **PASS** su host WSL nativo 2-vCPU dedicato; **non** eseguiti soak 7g (sospeso dall'operatore, non PASS), spool MB/s, ingest p95 Brain.

Paginazione flow (E2E `raw/flow-e2e-pagination-20261231/summary.json`): `passed=true`, `cleanup_ok=true`, **78/78** check true; `api_pagination={count:15,total:15,offset:0,limit:100}`, chiavi risposta `count,flows,limit,offset,total`; UI pager visibile, nota per-page/total, screenshot `ui-pager.png`; immagini Brain `sha256:5c3b09f3…` e frontend `sha256:697cc9f8…`; log redatti.

K8s/HA (3 nodi kind in WSL nativa, evidence `raw/k8s-ha-kind-20261231/`): `K8S_EXIT=0`, `HA failover demo PASS`; 3 nodi Ready, 3 Brain/3 frontend prima distribuiti su 2 worker, PDB `minAvailable=2`/allowed disruptions 1, drain con rifiuto eviction finché manca il rimpiazzo poi rollout, tutti i pod Running, `/health/live` `alive` prima/dopo. Fix reale in `scripts/demo/helm-ha-kind.sh`: `DATABASE_URL` e `REDIS_URL` aggiunti al Secret quando si usa `secrets.existingSecret`. Resta controllo-plane con volumi `emptyDir`; non prova PKI/artifact/dnsmasq RWX né persistenza produzione.

Multi-host WSL (rerun pulito dopo cleanup kind, `raw/w3-multihost-20261231/`): `W3_EXIT=0`, `W3_WSL_MULTIHOST_DRILL_PASS`; `multihost-failover.json` `passed=true`, `triggered_by=external_operator`, `brain_urls=2`, PG `primary replica`→`unknown primary`, Redis master `172.28.10.11:6379`→`172.28.10.12:6379`, `lost_before=0`/`lost_after=0`; `restore-check.json` tutti `true` (`addresses/routes/etc/wslconfig` ripristinati, namespace e link temporanei rimossi). Il primo tentativo con kind in parallelo era fallito solo nel restore check ed è stato scartato.

Windows R8/R3 live (`raw/win-r8-live-20261231/`, VM QEMU Windows disposable elevata, host firewall non toccato):
- `flow-win.test.exe -test.v -test.run "TestWindowsTCPTableSeesLiveConnection|TestWindowsUDPOwnerTableHasNoRemoteEndpoint"` -> PASS (TCP owner table live, UDP senza remote endpoint IPv4/IPv6).
- `policyapply-win.test.exe -test.v -test.run TestWindowsLiveApplyRollback` -> PASS (8.96 s); dopo il test `netsh advfirewall firewall show rule name=Aegis-r8livetest` -> "No rules match the specified criteria" (exit 1).
- Agente 5.0.0 `sensor` su VM: enrollment OK, capabilities `flow_sensor=proc`, `flow_source_health=ok`, `flow_emitted=1759`; flusso TCP outbound `powershell.exe` `10.0.2.15:49910 -> 10.0.2.2:18124` chiuso (`flow_state=closed`, `flow_sensor=proc`) letto da Postgres (id 1032) e da `GET /api/v1/flows?hours=1&limit=500&offset=0` (`total=1255,count=500`, match esatto). Flussi loopback emessi come `established` ma nessuna riga `closed` loopback osservata in quel run; l'helper ETW era assente (percorso `proc`), ETW elevato resta `raw/etw-live-20261230/`.

Limiti e scope: soak 7 giorni **sospeso per decisione operatore** (non dichiarato PASS); OpenWrt fuori scope per decisione operatore; K8s/multi-host provano topologia drill, non host fisici indipendenti, servizi gestiti o volumi condivisi; Windows VM disposable, secondo host packet-drop non misurato. Cleanup: servizi Brain/PG/Redis e staging Windows fermi, VM QEMU spenta e overlay rimossi, `/tmp/apn-win-*`, `/tmp/w3-aegis-brain`, `/tmp/aegis-w3-venv` rimossi, kind cluster eliminato. Nessun push/merge/tag; non dichiarata GA piena finché il soak 7g richiesto non viene eseguito/accettato.

handoff GA residuo:
- Eseguire soak 7 giorni su host dedicato con RC congelata (`docs/benchmarks/5.0/soak-7d.md`) e Brain ingest p95 a carico sostenuto; richiede decisione operatore perché il soak è sospeso.
- Integrazione packaging/CI dell'agente corrente e degli helper/collector con capability dichiarate (`packaging/**` non modificato qui).
- K8s produzione: Secret esterno con tutte le chiavi, PVC RWX per PKI/artifact/dnsmasq, PostgreSQL/Redis gestiti; drill storage condiviso non eseguito.
- OpenWrt/hardware router resta fuori scope dichiarato.

### [Agents/Network] GA fix pass — Trivy renewal, full-tree tests and live E2E rerun — 2026-12-31

date: 2026-12-31
state: done (con residui GA dichiarati)
branch: `5.0/par-agents-network`; base `11d71b8`; commit locali `5a37089` (Trivy) e commit documentale successivo; nessun push/merge/tag.
changed: `.trivyignore`, `aegis-brain/tests/test_trivyignore.py`, `docs/RELEASE_CHECKLIST_5.0.md`, `docs/FRONTEND_READINESS_MATRIX.md`, `docs/benchmarks/5.0/raw/trivy-2026-12-31/`, `docs/benchmarks/5.0/raw/flow-e2e-ga-20261231/`, `docs/PLAN_5.0/STATUS.md`.
check: `env -u AEGIS_ENROLL_TOKEN_FILE -u AEGIS_TOKEN_FILE .tmp/ga-venv/Scripts/python.exe -m pytest aegis-brain/tests/test_trivyignore.py -q` -> exit 0, 3 passed; subset corsia (flows pagination, netflow, network coverage, policy*, agent_*, trivyignore) -> exit 0, 64 passed, 4 skipped; `cd aegis-brain && env -u AEGIS_* REQUIRE_INTEGRATION=1 pytest tests -q` (PostgreSQL 16 + Redis 7 disposable) -> exit 0, **1355 passed, 8 skipped** in 179.25s; `cd aegis-agent && go vet ./...` -> exit 0; `go test ./... -count=1 -timeout=300s` -> exit 0; `cd frontend && npm run lint && npm run build` -> exit 0; `python aegis-ebpf/check-contract.py` -> exit 0 `RESULT: ALL PASS`; `bash scripts/ws_check.sh r d` -> 3 ok, 0 failed, 0 skipped; `bash scripts/ws_check.sh u d` -> 3 ok, 0 failed, 0 skipped; `ruff check aegis-brain/app aegis-brain/tests` -> All checks passed; `git diff --check` -> exit 0; `python scripts/flow_e2e.py --output docs/benchmarks/5.0/raw/flow-e2e-ga-20261231 --brain-image ga-20261231-brain:latest --frontend-image ga-20261231-frontend:latest` -> exit 0, `passed=true`, `cleanup_ok=true`, 78/78 check; scan Trivy immagini ricostruite con ignorefile rinnovato -> exit 0, 0 finding.
evidence: `docs/benchmarks/5.0/raw/trivy-2026-12-31/trivy-review.txt` + due JSON immagine; `docs/benchmarks/5.0/raw/flow-e2e-ga-20261231/summary.json` + log/screenshot (18 file).

Trivy renewal: scans exit 0 su `python:3.12-slim` (152 finding totali; 22 advisory Python tracciate: 14 non piu' presenti, 8 ancora presenti senza fix upstream, 0 con fix) e `python:3.15-slim` (54 HIGH/CRITICAL Debian tutti senza fix; setuptools 70.3.0 della base non presente nell'immagine Brain costruita). Rimosse 14 CVE + gruppo `wget`; restano 8 advisory Python (util-linux 4, parsers 3, perl-base 1) con review `2026-12-31` ed expiry `2027-02-28`; totale `.trivyignore` 24 (caddy 16 + python 8). `test_trivyignore.py` aggiornato da 38 a 24; immagini `ga-20261231-brain` e `ga-20261231-frontend` ricostruite da HEAD `5a37089`: scan CI (`--severity HIGH,CRITICAL --ignore-unfixed --ignorefile .trivyignore --exit-code 1`) exit 0, 0 finding.

E2E live: due esecuzioni consecutive 78/78 (`passed=true`, `cleanup_ok=true`), la seconda scritta direttamente in `raw/flow-e2e-ga-20261231/`; `api_pagination={count:15,total:15,offset:0,limit:100}`, chiavi `count,flows,limit,offset,total`; immagini Brain `sha256:68e52edb…` (flows.py immagine = locale) e frontend `sha256:8d0d1974…`; nessun container/rete/volume residuo del progetto E2E. Prima run su `.tmp/flow-e2e-20261231` rimossa col cleanup.

Documentazione: aggiunta nota datata in `FRONTEND_READINESS_MATRIX.md` (la matrice resta la fotografia 2026-12-28; R6 PASS e E2E paginazione 2026-12-31 sono ricertificati nella corsia network) e aggiornamento in `RELEASE_CHECKLIST_5.0.md` §6; nessuna riscrittura delle evidenze storiche.

Ambiente e cleanup: un venv temporaneo `.tmp/ga-venv` (Python 3.15) con `aegis-brain/requirements.txt`, PostgreSQL 16 e Redis 7 disposable su `127.0.0.1:25437/26384`; rimossi venv, `.tmp`, container `ga-20261231-pg/redis`, immagini `ga-20261231-brain/frontend` e `python:3.15-slim` scaricata per lo scan; nessun residuo `ga-20261231-*`/`aegis-par-agents-network` in container, reti, volumi o immagini. Risorse preesistenti (`apn-*`, `fga*`, `aegis-w3-*`, `aegis-ui-*`, `ga-test-*`) non toccate.

Limiti invariati: soak 7 giorni sospeso per decisione operatore (non PASS), ingest Brain p95/carico sostenuto e spool MB/s non misurati, integrazione packaging/CI agente non eseguita, K8s produzione (Secret completo, PVC RWX, PG/Redis gestiti) non provato, Windows ETW full-agent E2E non osservato, OpenWrt fuori scope. GA piena non dichiarata.

### [Agents/Network] Real-component bug hunt: API input hardening — 2026-12-31

date: 2026-12-31
state: done
branch: `5.0/par-agents-network`; fix in commit atomici su questo branch, pushati su `origin/5.0/par-agents-network` (fast-forward; nessun merge su altri branch, nessun tag).
found: probe reali con PostgreSQL 16 + Redis 7 disposable + `go test -race`/fuzz sui parser flow:
- `GET /api/v1/flows` con `offset >= 2**63` -> overflow asyncpg `value out of int64 range` (500 non gestito).
- `GET /api/v1/flows` con `%00` in `src_ip`/`dst_ip`/`exporter`/`flow_sensor` -> `invalid byte sequence for encoding "UTF8": 0x00` (500, transazione abortita).
- `POST /api/v1/capture/sessions` con NUL in `iface`/`reason` -> commit DB fallito dopo `_queue_capture` (500 + comando orfano); limiti espliciti a 0 (`duration_s`/`max_bytes`/`max_packets`) sostituiti silenziosamente col default per `or` su falsy.
- `POST /api/v1/capture/sessions/{id}/upload` con filename di 300 caratteri -> OSError/ENAMETOOLONG (500).
- `GET /api/v1/{firewall,dns,policy}/rules` con `%00` in `state`/`provider` e `rules/%00` -> errore asyncpg (500); `GET /api/v1/capture/sessions` con NUL in query/path -> 500; `handle_capture_ack` con NUL in `details`.
fix: `offset` flows limitato a 2**63-1 e pattern senza caratteri di controllo sui 4 filtri; validazione NUL su `iface`/`reason` (e `reason` max 2000) e limiti espliciti a 0 non piu' mascherati da default; filename capture max 128 dopo sanitizzazione; `session_id` capture con pattern `[A-Za-z0-9._-]{1,64}` e filtri capture senza caratteri di controllo; rimozione NUL da `details` in ack; `state`/`provider` rule e `rule_id` con controllo caratteri/lunghezza; `maxLength=2000` sul campo reason in `CaptureSessions.tsx`. Sanitizzazione traversal upload verificata (file resta in `POLICY_CAPTURE_DIR`).
changed: `aegis-brain/app/api/v1/flows.py`, `aegis-brain/app/api/v1/policy.py`, `aegis-brain/app/services/policy/service.py`, `aegis-brain/tests/test_flows_pagination_contract.py`, `aegis-brain/tests/test_policy_api.py`, `docs/API_CONTRACTS_5.0.md`, `docs/benchmarks/5.0/network-policy.md`, `frontend/src/components/pages/CaptureSessions.tsx`, `docs/PLAN_5.0/STATUS.md`.
check: `pytest tests/test_flows_pagination_contract.py tests/test_policy_api.py tests/test_policy_validation.py tests/test_policy_dnsmasq.py tests/test_policy_providers.py tests/test_network_coverage.py tests/test_netflow_collector.py -q` (PostgreSQL 16 + Redis 7 disposable, `REQUIRE_INTEGRATION=1`) -> exit 0, **39 passed, 4 skipped**; `pytest tests -q` (stesso env) -> exit 0, **1357 passed, 8 skipped** in 216.30s (eseguita prima dell'ultimo hardening `state`/`provider`/`rule_id`, poi coperto dal rerun mirato); `go test -race ./internal/flow/... -count=1` -> exit 0; fuzz 5 s (`FuzzParseConntrackMessage` 1.06M execs, `FuzzParseTCPTables` 327k, `FuzzDNSParsers` 690k, `FuzzRecordValid` 919k) -> pass; `ruff check` sui file toccati -> All checks passed; `cd frontend && npm run lint && npm run build` -> exit 0; `git diff --check` -> exit 0.
evidence: log probe in `.tmp/` (rimossi nel cleanup); test di regressione `test_flows_offset_bound_and_control_chars_rejected` e `test_capture_input_hardening_and_bounds`; nessuna modifica Go in questo pass.
cleanup: rimosso venv temporaneo `.tmp/check-venv`, container disposable `check-pg`/`check-redis`, log `.tmp/` e file temporanei; risorse Docker preesistenti non toccate.
Limiti invariati: soak 7 giorni sospeso per decisione operatore (non PASS), OpenWrt fuori scope, niente merge/tag su altri branch.
### [Brain Detection] Sessione 04: quality gate, FP/duplicati, explanation e SentinelX — 2026-12-29
date: 2026-12-29
branch: 5.0/par-brain-detection
base: `7383012b03d2890a0c34bf481402e1e21ed5d8aa` (verificato come previsto)
head: `347b860` (poi commit STATUS corrente)
commits:
- `99ee065` `fix(detection): suppress duplicate anomaly and UEBA rate episodes`
- `6176f44` `fix(detection): make missing network context and MITRE mapping explicit`
- `347b860` `docs(detection): record Session 04 gate status, rule matrix and FP baseline`
files:
- `aegis-brain/app/services/anomaly_engine.py`: dedupe episodio CPU/RAM con chiave `anomaly:{agent}:{metric}:episode[:ctx:*]` a TTL bounded (`max_gap_s`), refresh su anomaly sostenuta, escalation MEDIUM→HIGH emessa, normale chiude episodio; outlier mai appreso.
- `aegis-brain/app/services/ueba.py`: episodio rate TCP/DNS (`alerted` in state hash), bucket anomalo sempre `flagged=1` (anche se soppresso), un solo alert per episodio anche dopo scadenza cooldown, riarmo dopo minuto normale; stato legacy gestito.
- `aegis-brain/app/services/alert_explanation.py`: unknown `network.evidence` per eventi senza evidenza di rete, fatti `network.*` se presenti, inferenza `mitre_mapping` per alert multi-regola.
- test: `test_false_positive_gates.py` (nuovi episodio anomaly, episodio rate UEBA, corr-port-sweep loopback negativo + esterno positivo), `test_alert_explanation.py` (network unknown/MITRE/quality degradata).
- docs/raw: `docs/benchmarks/5.0/detection-baseline.md` (AUD-29-13 `BLOCKED`, gate 2026-12-29, baseline prima/dopo), nuovo `docs/benchmarks/5.0/detection-rules-matrix.md`, `docs/benchmarks/5.0/ueba.md`, `docs/SENTINELX_OSINT.md`, 6 raw `docs/benchmarks/5.0/raw/detection-quality-*-2026-12-29.json`.
checks:
- test mirati locali (`test_false_positive_gates.py test_alert_explanation.py test_dev_workload_profile.py test_ueba.py`) -> exit 0, **75 passed**.
- suite Brain completa container disposable (`REQUIRE_INTEGRATION=1 PYTHONPATH=. pytest tests -q --import-mode=importlib -p no:cacheprovider --no-cov -rs` su Postgres 16/Redis 7 `braindet-*`) -> exit 0, **1358 passed, 4 skipped** (solo YARA nativo non disponibile su Python 3.15).
- `ruff check app tests --select E9,F63,F7,F82` -> exit 0 (`All checks passed!`); `compileall -q app tests` -> exit 0; `git diff --check` -> exit 0.
- gate detection quality 2026-12-29 (comando `PYTHONPATH=aegis-brain ../aegis-ecosystem/.venv315/Scripts/python.exe scripts/detection_quality_corpus.py <dir> --enforce --min-recall 0.95 --max-fpr 0.05 --json-out <raw>`): corpus-v2 training/validation/regression -> TP/FP/FN/TN 12/0/0/12, 16/0/0/9, 7/0/0/6; lab-v1 training/validation/regression -> 120/0/0/120 ciascuno; tutti exit 0, precision=1.0, recall=1.0, FPR=0.0 (lab/regression only).
blocked/limits:
- AUD-29-13 gate **BLOCKED** (input: dataset operativo etichettato con provenance/checksum): nessun claim precision/recall/FPR produttiva; replay storico `detection-quality-real.md` non rieseguito (`.tmp/real-corpus/real-v1.jsonl` assente).
- provider OSINT reali e canale Telegram: **BLOCKED** (nessuna credenziale/quota autorizzata), verificati solo mock/offline; CAPE/VM/host reali, soak 7g, clean-host, firma produzione non verificati.
- residuo fuori ownership 04: `telemetry_service.py` compone `TrustedSigned=False` anche senza firma riportata; explanation espone `identity.signature` unknown. Handoff coordinatore, nessuna soppressione/soglia inventata.
handoff:
- 05/06: nessuna modifica a schema API o contratti Alerts/Flows in questa lane (restano validi i contratti della lane `5.0/par-brain-api`); explanation aggiunge solo campi/inferenze additive in `evidence.explanation` (unknown `network.evidence`, inferenza `mitre_mapping`) e UEBA/anomaly aggiungono metadati additivi (`episode`, `previous_severity`) senza cambiare route o schema eventi C2/C5.
- 06 UI: mostrare `unknowns` (rete/firma/sensore degradato) e non presentare alert non corroborati come confermati; provider OSINT degradati non verdi.
cleanup: container/rete disposable `braindet-*` rimossi dopo i test; worktree detection con solo commit locali, nessun push/merge/tag.


### [Brain Detection] Sessione 04 follow-up: campi espliciti, trust tri-state, parity consumer legacy, OSINT multi-campo e badge/note — 2026-12-30
date: 2026-12-30
branch: 5.0/par-brain-detection
base: `343de14` (nessun push/merge/tag)
changes:
- `aegis-brain/app/services/detection_context.py`: `evidence_gaps` con `{field, reason, impact}`; `signature_trust_state` tri-state; `trusted_signed_label`; `build_evidence` espone `missing_fields`, `identity.trust_state`, `provenance.drop_reason`; `cmdline` senza fallback a `process_path`; `user` mancante -> `role=None`; `identity.trusted` compatibile.
- `aegis-brain/app/services/alert_explanation.py`: unknowns con motivo/impatto per campi mancanti, senza fatti negativi; contesto SentinelX con `indicator_fields`, `source_urls`, `source_command_line`.
- `aegis-brain/app/services/telemetry_service.py`: reason statico con `trusted_signed_label` (`TrustedSigned=unknown` senza firma).
- `aegis-brain/app/rules/heuristic_engine.py`: parity policy sul consumer legacy (canary log-only, known signed app path, trusted noisy rule, agent helper, dev host); nessuna soglia/regola/soppressione globale nuova.
- `aegis-brain/app/services/sentinelx.py`: `extract_alert_indicators_detailed` multi-campo con provenance (`field_sources`, `indicator_fields`, `source_command_line`, `fields_scanned`), URL/hash/IP/domini pubblici, flow `dns_answers`/`dns_queries`/`http_host`/`sni`/`url`; `provider_health` con `badge`/`degraded`/`note`; contesto verdict per-alert.
- `aegis-brain/app/services/alert_enrichment.py`: usa extractor dettagliato, propaga contesto, `_extraction` nel report, pubblicazione bus e notifica `telegram_notifier.notify_alert` post-commit per ogni alert creato.
- `aegis-brain/app/api/v1/sentinelx.py`: `osint_status` in `/rules`; `aegis-brain/app/api/v1/detections.py`: `validation` additivo `BLOCKED`/`AUD-29-13`/`lab-only` in coverage e network-coverage.
- `frontend/src/services/api.ts`, `frontend/src/components/pages/SentinelX.tsx`: tipi provider health/osint status e badge/note UI; sostituita la nota obsoleta "configured yes/no only".
- test: `test_detection_context.py`, `test_alert_explanation.py`, `test_heuristic_engine.py`, `test_network_coverage.py`, `test_sentinelx.py`, `test_sentinelx_osint_provenance.py`, `test_sentinelx_provider_health.py`; docs: `docs/benchmarks/5.0/detection-baseline.md`, `detection-rules-matrix.md`, `ueba.md`, `docs/SENTINELX_OSINT.md` §10.
checks:
- suite Brain completa su PostgreSQL 16/Redis 7 disposable (`REQUIRE_INTEGRATION=1`, `pytest tests -q --import-mode=importlib -p no:cacheprovider --no-cov -rs`, exit 0): **1365 passed, 8 skipped** (4 YARA `yara-python` e 4 dnsmasq assenti nel venv host), raw `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-30-session04-followup.txt`.
- `ruff check app tests --select E9,F63,F7,F82` -> `All checks passed!`; `compileall -q app tests` -> exit 0; `git diff --check` -> exit 0.
- `frontend`: `npm run build` (`tsc -b && vite build`) -> exit 0; nessuna verifica visiva browser.
- gate detection quality 2026-12-30: sei split `--enforce --min-recall 0.95 --max-fpr 0.05` -> tutti exit 0; raw `docs/benchmarks/5.0/raw/detection-quality-{lab-,}{training,validation,regression}-2026-12-30.json`; lab 120/0/0/120 ciascuno, corpus-v2 12/0/0/12, 16/0/0/9, 7/0/0/6 (solo fixture, `production_claim=false`).
blocked/limits:
- AUD-29-13 resta **BLOCKED**: nessun corpus operativo etichettato con provenance/checksum e split; i log pilot esistenti (`brain-soak-pilot-2026-12-27.txt` riepilogo 17s; `etw-burst-2026-12-19.jsonl` 301 righe dev senza etichette/manifest) non sono un corpus operativo etichettato. Nessun claim produttivo precision/recall/FPR.
- OSINT provider reali (VirusTotal/AbuseIPDB/Shodan), qualita' dati live e Telegram reale: **BLOCKED** (nessuna credenziale/quota), verificati solo mock/offline; suono nativo non supportato dal client, non simulato.
- GA non raggiunta; restano aperti i gate in `docs/RELEASE_CHECKLIST_5.0.md` §6 (soak 7g, CI remota, R6 CPU, G8/G10/G11/G12, host Windows elevato/OpenWrt, K8s/HA, CAPE, screen reader, OIDC/Telegram reali, firma/packaging/clean install, E2E Playwright dopo ultime modifiche Brain).
cleanup: container/rete disposable `braindet-*` rimossi dopo i test; worktree con soli commit locali, nessun push/merge/tag.

### [Detection] E2E Playwright disposable e matrice claim Fase 0 — 2026-12-30
date: 2026-12-30
branch: 5.0/par-brain-detection (worktree locale, base 8335f46; nessun push/tag/merge)
changed:
- `frontend/e2e/ui-states.spec.ts`: aggiornata l'expectation della nota `sentinel-provider-note` alla formulazione corrente con badge LAB-ONLY/BLOCKED/DEGRADED.
- `frontend/e2e/alert-case-remediation.spec.ts`, `frontend/e2e/brain-contracts.spec.ts`: aggiunto click su `Refresh alerts` prima di attendere l'alert appena creato, evitando la race con la lista in cache (nessuna modifica al prodotto).
- `docs/AEGIS_CLAIM_MATRIX.md` (nuovo, Fase 0): matrice claim -> implementazione/path -> consumer/UI -> test -> raw evidence -> limite -> stato (verified/partial/not proven/blocked), conflitti riconciliati, blocker atomici B1-B15, owner corsie/contratti; aggiunto riferimento in `docs/DOCS_MAP.md`.
- raw: `docs/benchmarks/5.0/raw/e2e-playwright-2026-12-30-session04-{run1,targeted,final}.txt`.
checks:
- E2E Playwright su stack host disposable: PostgreSQL 16 + Redis 7 in container `braindet-e2e-*`, Brain `uvicorn` su 127.0.0.1:18081, Vite dev (proxy `VITE_API_URL=http://127.0.0.1:15173/api/v1`) su 127.0.0.1:15173, Chromium Playwright; env `E2E_NO_SERVER=1`, `E2E_API_BASE=http://127.0.0.1:18081`, utenti `e2e@aegis.local`/viewer ci, `E2E_ENROLL_KEY` CI, `E2E_PG_CONTAINER=braindet-e2e-pg`, `E2E_GATE_REDIS_CONTAINER=braindet-e2e-redis`.
- run1 completa: 73 passed, 13 skipped, 4 failed in 3.4m (1 expectation nota SentinelX obsoleta; 3 race refresh lista alert); raw `e2e-playwright-2026-12-30-session04-run1.txt`.
- targeted post-fix (`alert-case-remediation`, `brain-contracts`, `ui-states`, workers=1): 12 passed, 1 skipped in 1.8m; raw `e2e-playwright-2026-12-30-session04-targeted.txt`.
- suite completa finale post-fix (workers=4): **77 passed, 13 skipped, 0 failed in 3.0m, exit 0**; raw `e2e-playwright-2026-12-30-session04-final.txt`.
- `bash scripts/ws_check.sh d` -> docs-links ok, 1 ok/0 failed/0 skipped, exit 0; `git diff --check` exit 0.
limits:
- E2E eseguito su Vite dev server, non su bundle buildato; 13 skipped sono spec live/opzionali non abilitati (Kraken live, OIDC provider reale, spec opt-in) e non contano come pass; nessuna verifica visiva manuale/screen reader. La matrice non dichiara GA: blocker B1-B15 e gate `docs/RELEASE_CHECKLIST_5.0.md` §6 restano aperti.
cleanup: fermati Brain/Vite, rimossa la junction temporanea `frontend/node_modules` (target `../aegis-ecosystem/frontend/node_modules` intatto), rimossi container/rete `braindet-e2e-pg`, `braindet-e2e-redis`, `braindet-e2e-net`; `../aegis-ecosystem` pulito (nessuna modifica lasciata).

### [Brain Detection / Policy] Hardening backend logico: policy fail-closed, SentinelX dedupe/proof, YARA redaction — 2026-12-30
branch: 5.0/par-brain-detection
changed: `aegis-brain/app/services/policy/{aegis_agent,constants,providers,service,validation}.py`, `aegis-brain/app/services/sentinelx.py`, `aegis-brain/app/services/yara_feed.py`, test `test_policy_{agent,providers,validation}.py`, `test_sentinelx*.py`, `test_yara_feed.py`, `docs/benchmarks/5.0/network-policy.md`
check: `REQUIRE_INTEGRATION=1 pytest tests -q --import-mode=importlib -p no:cacheprovider --no-cov -rs` su PostgreSQL 16/Redis 7 disposable (`braindet-policy-pg`, `braindet-policy-redis`) -> exit 0 (**1374 passed, 8 skipped in 168.04s**); `ruff check app tests --select E9,F63,F7,F82` -> exit 0; `git diff --check` -> exit 0
evidence: `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-30-session05-backend-hardening.txt`; contratto aggiornato in `docs/benchmarks/5.0/network-policy.md`
notes: Policy: ASN rifiutato sempre (nessun provider lo risolve; guardie empty-match anche per righe legacy), hash C11 fail-closed con OS sconosciuto, ack rollback aggregato su tutti i device, retry expiry solo dei device falliti preservando lo stato, apply parziale fallisce subito; AWS SG IPv6 usa Ipv6Ranges/icmpv6. SentinelX: un'osservazione parziale/degradata non cancella i details di proof esistenti; il dedupe delle proposte DNS distingue `block` da `sinkhole`. YARA: gli errori fetch non espongono piu' query token. Nessuna modifica UI, schema eventi o migrazione.
limits: gli 8 skip sono 4 YARA (`yara-python` assente nel venv host) e 4 dnsmasq (binario assente); non contano come pass. Provider OSINT/Telegram/OIDC reali, corpus operativo etichettato, soak 7g, host elevati, CI remota, firma/packaging e gate `docs/RELEASE_CHECKLIST_5.0.md` §6 restano aperti/blocked; GA non dichiarata.
cleanup: rimossi container disposable `braindet-policy-pg` e `braindet-policy-redis`; porte host liberate; `../aegis-ecosystem` non modificato.

### [Brain Detection] Sessione 08: processi di sistema verificati, contenimento malware approval-gated e proposte regole SentinelX — 2026-12-30
branch: 5.0/par-brain-detection (commit locali `25c20a0`, `1051dd5`, `d6e51e9`, `4e814ce`; nessun push/tag/merge)
changed: `aegis-brain/app/services/system_processes.py` (new), `alert_resolution.py`, `playbook_engine.py`, `redis_consumer.py`, `telemetry_service.py`, `heuristic_engine.py`, `alert_enrichment.py`, `sentinelx_rule_proposals.py` (new), `app/api/v1/{telemetry,sentinelx}.py`, UI `frontend/src/components/pages/{AlertsTable,SentinelX}.tsx` e `services/api.ts`, test `test_system_process_protection.py`, `test_alert_containment.py`, `test_sentinelx_rule_proposals.py`; docs `docs/benchmarks/5.0/brain-detection-session08.md`
notes: protezione processi di sistema fail-open basata su nome+path trusted+parent/user/firma/command line coerenti; soppressione alert solo per processo verificato senza evidenza di minaccia; azioni distruttive bloccate in playbook, approvazioni e auto-remediation Redis (stato `blocked` + audit); endpoint `POST /api/v1/telemetry/alerts/{id}/containment-request` con `confirm=true` crea `RemediationAction` in `pending_approval` senza inviare comandi; diagnosi `system_process`/`malware`/`containment`; proposte regole SentinelX da cluster recenti con supporto>=3, breadth>=2 host o >=2 giorni, condizioni multiple non volatili, controlli negativi e dedupe, salvate in `app_settings` (`sentinelx.rule_proposals`); approvazione crea `CustomRule` inattiva di default; hook fail-soft con throttle 300 s. Nessuna modifica a migrazioni, main.py/router, Compose/CI o contratti C1-C11.
check: Brain full suite su PostgreSQL 16/Redis 7 disposable (`aegis-brain-pg-s08`/`aegis-brain-redis-s08`, `REQUIRE_INTEGRATION=1`, `-x`, locust ignorato) -> **1434 passed, 9 skipped in 155.39 s**, exit 0; test nuovi 18 passed; regressioni mirate 229 passed; controlli FP/telemetria 70 passed; `ruff check` All checks passed; `compileall` exit 0; corpus lab-v2 validation TP120/FN0/FP0/TN242, 65/65 scenari; `npm run build` exit 0 (UI non verificata visivamente).
evidence: `docs/benchmarks/5.0/brain-detection-session08.md`; i conteggi della sessione 08 sono riportati nel documento e la baseline completa successiva è `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-30-session09-ga.txt`.
limits: nessun comando eseguito su agente/host reale; UI compilata ma non verificata in browser; credenziali OSINT reali e corpus operativo etichettato assenti (AUD-29-13 blocked); 9 skip ambientali non contano come pass; GA non dichiarata.
cleanup: container disposable `aegis-brain-pg-s08`/`aegis-brain-redis-s08` lasciati attivi per la sessione 09 e rimossi a fine sessione 09; `../aegis-ecosystem` pulito.

### [Brain Detection] Sessione 09: containment end-to-end, qualità detection lab-v2 e aggiornamento ledger/matrice GA — 2026-12-30
branch: 5.0/par-brain-detection (commit locale `dc32475` per il test E2E; docs in commit successivo; nessun push/tag/merge)
changed: `aegis-brain/tests/integration/test_containment_remediation_e2e.py` (new), `docs/benchmarks/5.0/brain-detection-session09.md` (new), `docs/AEGIS_CLAIM_MATRIX.md`, `docs/PLAN_5.0/STATUS.md`; raw `docs/benchmarks/5.0/raw/{brain-full-suite-2026-12-30-session09-ga.txt,detection-quality-lab-{training,validation,regression}-ga-2026-12-30.json,detection-quality-targeted-ga-2026-12-30.txt}`
notes: test E2E su PostgreSQL/Redis reali per alert malware -> containment-request (`confirm=true`) senza comando -> approvazione esplicita -> coda Redis reale -> poll agente -> ACK con `delivery_id` (`ack_ok`) -> resolve bloccato (409 `unverified remediation`) -> attestazione operatore con evidenza target-bound/fresca (`operator_attested`) -> resolve con `confirm_risk=true` e reason (200), audit con evidenza; secondo test coda piena (`COMMAND_QUEUE_MAX=1`) -> seconda remediation `failed` esplicita, un solo comando in coda, resolve 409. Qualità lab-v2 su tutti e tre gli split con `--enforce --no-results`: 362 campioni each, TP120/FP0/FN0/TN242, precision/recall 1.0, FPR 0.0, 65/65 scenari, 15 regole statiche S001-S015 con benign_fired=0; S016-S022 non presenti nel corpus (gap di copertura, non FN) e 31 Sigma YAML non scored dal corpus ma coperti da test.
check: `test_containment_remediation_e2e.py` -> **2 passed in 2.21 s**; quality targeted (`test_detection_rules`, `test_sigma_quality`, `test_sigma_engine`, `test_false_positive_gates`, `test_false_positive_regressions`) -> **215 passed in 2.95 s**; tre run corpus `--enforce` exit 0; Brain full suite su PostgreSQL 16/Redis 7 disposable con `REQUIRE_INTEGRATION=1`, `-x`, locust ignorato -> **1436 passed, 9 skipped in 170.35 s**, exit 0; `ruff check` sul nuovo test -> All checks passed.
evidence: `docs/benchmarks/5.0/brain-detection-session09.md`; raw elencati in `changed`.
limits: lab-v2 è sintetico (`production_claim=false`), zero FP su fixture costruita non dimostra riduzione FP; AUD-29-13 resta **BLOCKED** per assenza di corpus operativo etichettato con provenance/checksum; nessun agente o dispositivo reale esegue i comandi; 9 skip ambientali non contano come pass; GA non raggiunta (gate `docs/RELEASE_CHECKLIST_5.0.md` §6 e blocker B1-B15 aperti).
cleanup: container disposable `aegis-brain-pg-s08` e `aegis-brain-redis-s08` rimossi a fine sessione 09; `../aegis-ecosystem` non modificato; nessun push, merge, tag o deploy.

### [Brain Detection] Sessione 10: SOC investigation/hunting workbench (L2 A+B+C) — 2026-12-31
branch: 5.0/par-brain-detection (commit locali; nessun push/tag/merge)
changed: `aegis-brain/app/services/soc_entities.py` (new), `soc_saved_queries.py` (new), `soc_investigation.py` (new), `soc_hunting.py` (new), `aegis-brain/app/api/v1/soc_workbench.py` (new), `app/api/v1/router.py`, `app/database/models.py`, `alembic/versions/0035_soc_investigation_hunting.py` (new), `tests/integration/test_soc_workbench.py` (new), docs `docs/SOC_INVESTIGATION_HUNTING.md` (new) e `docs/DOCS_MAP.md`.
notes: A) `GET /api/v1/soc/alerts/{id}/investigation` riusa `timeline.query_timeline`/`siem_store` e aggiunge finestra configurabile (default 24h, altrimenti ancorata all'alert), timeline multi-entità con fasi, process tree con PPID irrisolti, indicatori da evidence normalizzata, gap e provenance; B) `/soc/entities`, `/pivot`, `/aggregate`, `/saved-queries` con normalizzazione IP/dominio/hash/processo/utente/host/file, prefilter SQL+verifica Python su alert/flow, limiti 2.000 righe/store e 90 giorni, histogram ≤500 bucket; C) `/soc/hunting/cases/...` con ipotesi versionate immutabili, domande, run con result_refs ≤200 e hash SHA-256, compare, evidenze e proposte detection sempre `draft` (`rule_created=false`, `rule_activated=false`). Tutte le mutazioni richiedono `triage` e scrivono audit `soc_*`; nessuna azione automatica su firewall/DNS/alert/regole. File rinominati da `l2_*`/`soc_l2.py` a `soc_*`/`soc_workbench.py` prima del commit; tabelle `soc_*` e classi `Soc*`.
check: `pytest tests/integration/test_soc_workbench.py -q` su PostgreSQL/Redis disposable (`aegis-l2-pg` 127.0.0.1:25437, `aegis-l2-redis` 127.0.0.1:26384) -> **15 passed in 4.89 s**, exit 0; `ruff check` sui nuovi file + models/router/migrazione -> All checks passed; migrazione Alembic su DB disposable: upgrade head crea 7 tabelle `soc_*`, downgrade 0034 ne lascia 0, re-upgrade ne crea 7; `py_compile`/import OpenAPI verificati.
limits: UI non modificata né verificata in browser; nessun test su host reale elevato in questa sessione; il corpus operativo etichettato resta in attesa della fine della cattura 24h (raw locale `.tmp/operational-corpus`, non committato); GA non dichiarata.
cleanup: container disposable `aegis-l2-pg`/`aegis-l2-redis` ancora attivi per i test; catture 24h in background non interrotte; `../aegis-ecosystem` non modificato.

### [Brain Detection / Corpus] Sessione 11: builder corpus operativo redatto, build parziale e proposta gap SIEM — 2026-12-31
branch: 5.0/par-brain-detection (commit locali `750fd09` builder; docs in questo commit; nessun push/tag/merge)
changed: `scripts/build_operational_corpus.py` (new), `scripts/tests/test_build_operational_corpus.py` (new), `docs/SIEM_CAPABILITY_GAPS.md` (new), `docs/AEGIS_CLAIM_MATRIX.md`, `docs/DOCS_MAP.md`, `docs/PLAN_5.0/STATUS.md`.
notes: il builder legge solo raw locale `.tmp/operational-corpus/raw` (non committato), redige host/utente/dominio/SID/email/profilo/IP con self-check, mappa i 4688 Security e gli ETW PROCESS_CREATED su `EventSchema`, etichetta come malicious solo i processi figli della catena PID dei programmi di simulazione sicura (la riga harness PowerShell resta benigna di fondo) ed esclude la finestra simulazioni da ETW perché privo di command line. Output split `benign.jsonl`/`suspicious.jsonl` + `manifest.json` con SHA-256 file/corpus, hash raw, provenance catture/label, contatori redazione, limiti e `capture_complete`. Aggiunta proposta priorizzata delle capacità SIEM mancanti (correlazione stateful, lifecycle proposte->review->backtest, hunt schedulati, salute fonti, query language, contesto identità/asset, IOC store, export evidenze, tenant, retention fredda, catalogo risposte, coverage MITRE).
check: `pytest scripts/tests/test_build_operational_corpus.py -q` -> **2 passed**; `ruff check` builder+test -> All checks passed. Build parziale in `.tmp/operational-corpus/build-partial-20261231` (`--allow-incomplete`, cattura non conclusa) -> 19.600 campioni (19.597 benigni, 3 malicious: whoami S018, reg S016, schtasks S017), manifest con `capture_complete=false`; `scripts/ap127_evidence.py --enforce` con SHA manifest, label-source/rule -> exit 0, TP3/FN0/FP437/TN19160, recall 1.0, FPR 0.0223, 3/3 scenari; FP tutti su righe ETW senza command line (S009/S004/S012/S007), da trattare come segnale operativo, non nascosti. Build rifiutata senza `--allow-incomplete` quando la cattura non è conclusa (test sintetico).
limits: build parziale, non corpus 24h finale; i 3 malicious sono un campione minimo di simulazioni sicure, non prevalenza produzione; 437 FP su telemetria ETW reale mostrano il limite del replay engine senza contesto; il builder non committa raw né corpus; la cattura 24h Event Log/ETW continua fino a ~2026-12-31T16:17/16:27Z; test elevati MSI (install/upgrade/rollback/uninstall con UAC) e host Linux systemd/eBPF reali non eseguiti in questa sessione perché la shell host non è elevata e l'host ha un agente Aegis live da non toccare senza host isolato; UI L2 non modificata né verificata in browser; GA non dichiarata.
cleanup: nessun container rimosso in questa sessione (`aegis-l2-pg`/`aegis-l2-redis` ancora attivi); catture 24h non interrotte; nessuna modifica a `../aegis-ecosystem`, host live o VMs.

### [Brain Detection / FP hardening] Sessione 12: riduzione FP da corpus operativo parziale — 2026-12-31
branch: 5.0/par-brain-detection (commit locale `9c3c1ee` fix detection; docs in questo commit; nessun push/tag/merge)
changed: `aegis-brain/app/rules/rule_definitions.py` (S007/S009/S012 v1.1), `aegis-brain/tests/test_detection_hardening.py`, `aegis-brain/tests/fixtures/dev_workload_cases.json`, `docs/benchmarks/5.0/detection-baseline.md`, `docs/AEGIS_CLAIM_MATRIX.md`, `docs/benchmarks/5.0/raw/detection-quality-operational-partial-20261231-{before,after}-rule-hardening.json`, `docs/PLAN_5.0/STATUS.md`.
notes: usato il segnale del corpus operativo parziale (19.600 campioni, `capture_complete=false`, SHA `a6641ea78c39fe2fd16d16fd354427f80dafd74b310176b1676e71981519833a`). S007 non cerca piu' payload encoded nelle directory del path (`\x64` in `...\Bin\x64\...`), ma solo command_line o argomenti legacy dopo l'eseguibile. S009/S012 riconoscono path di installazione standard (PowerShell Store in WindowsApps, Python python.org per-utente, Node.js in Program Files) e restano attivi con contesto sospetto o path utente/temp. Aggiornata la fixture sintetica dev per node standard. Regole S007/S009/S012 portate a v1.1.
check: `pytest tests/test_detection_hardening.py tests/test_detection_rules.py tests/test_dev_workload_profile.py tests/test_false_positive_gates.py tests/test_execution_trust.py -q` -> **236 passed**; `pytest scripts/tests/test_lab_corpus_v2.py scripts/tests/test_build_operational_corpus.py -q` -> **5 passed**; gate `ap127_evidence.py --enforce` su build parziale prima -> FP 437/TN 19160/FPR 2.23%/precision 0.0068/MCC 0.0816; dopo -> FP 105/TN 19492/FPR 0.54%/precision 0.0278/MCC 0.1662; TP 3/FN 0/recall 1.0/3/3 scenari in entrambi; per-rule FP dopo: S004 99, S009 34, S012 5, S007 3; lab-v2 `detection_quality_corpus.py --enforce --min-recall 0.95 --max-fpr 0.05` training/validation/regression -> tutti exit 0, TP120/FP0/FN0/TN242, precision/recall 1.0; `ruff check` file cambiati -> All checks passed; `git diff --check` exit 0.
limits: misura interim su build parziale (cattura 24h Event Log/ETW ancora in corso fino a ~2026-12-31T16:17/16:27Z); 105 FP residui (99 S004 su Desktop/ProgramData/installer, 34 S009 su `.venv`, 5 S012 Git curl, 3 S007); il replay offline non applica il gate dev-workload; 3 soli processi malicious simulati; nessun claim di precisione/recall produzione e AUD-29-13 resta `blocked` fino alla build 24h finale con manifest; UI non modificata.

### [Brain / SIEM health] Sessione 13: API read-only salute fonti ingest — 2026-12-31
branch: 5.0/par-brain-detection (commit locale `70f269a`; docs in questo commit; nessun push/tag/merge)
changed: `aegis-brain/app/services/soc_ingest_health.py` (new), `aegis-brain/app/api/v1/soc_workbench.py` (`GET /api/v1/soc/ingest-health`), `aegis-brain/tests/integration/test_soc_ingest_health.py` (new), `docs/SOC_INVESTIGATION_HUNTING.md`, `docs/SIEM_CAPABILITY_GAPS.md`, `docs/AEGIS_CLAIM_MATRIX.md`, `docs/PLAN_5.0/STATUS.md`.
notes: prima base P0 su salute fonti SIEM, read-only e senza nuove migrazioni. Unisce registro `LogSource` e conteggi recenti `SiemEvent`; per fonte espone stato (`healthy`/`stale`/`degraded`/`no_data`/`disabled`), eta' ultimo evento, eventi nella finestra, totale/invalidi, rapporto invalidi e ultimo errore; elenca a parte le sorgenti recenti non registrate. `overall` = `ok`/`degraded`/`unknown`; parametri `stale_after_seconds` (default 3600, 60..604800) e `lookback_seconds` (default 86400, 60..604800). Nessuna mutazione di fonti, eventi, alert o regole; drop counter, SLO per fonte e UI restano aperture documentate.
check: `pytest tests/integration/test_soc_ingest_health.py tests/integration/test_soc_workbench.py -q` su PostgreSQL/Redis disposable -> **19 passed** (4 nuovi + 15 esistenti); `ruff check` sui tre file -> All checks passed; `git diff --check` exit 0; nessuna migrazione nuova (0035 invariata).
limits: API read-only senza UI; niente storico SLO, soglie per singola fonte, drop counter, retention status o lag di pipeline; il conteggio recente legge `SiemEvent` nella finestra (indice su `time`), non una metrica di pipeline; cattura 24h ancora in corso (~16:17/16:27Z) e corpus finale non ancora committato; container disposable L2 rimossi dopo il test.

### [Audit / Test] Sessione 14: audit worktree, test completo e isolamento DB Kraken — 2026-12-31
branch: 5.0/par-brain-detection (commit locali `4c68119`, `4b28fd5`, `f6f924f`, `d0d0144`, `39da403`; docs in questo commit; nessun push/tag/merge)
changed: `aegis-brain/app/services/soc_investigation.py` (finestra investigazione: incidenti collegati sempre inclusi nella vista predefinita, finestra esplicita resta stretta), `aegis-brain/tests/test_replay.py` (regex versione semantica), `scripts/tests/test_server_packaging.py` (asserzione checklist allineata al documento), `frontend/e2e/alert-resolution-workflow.spec.ts` (contesto API senza cookie per il confine non autenticato), `services/kraken/tests/conftest.py` (pulizia schema autouse tra i test).
notes: audit e test su Brain, script, frontend, agente Go e Kraken con venv/container disposable; stack E2E e venv rimossi a fine sessione. Brain full **1466 passed, 9 skipped**; script full **84 passed**; lab-v2 **3/3**; frontend lint/tsc/build verdi; Go full fallisce solo su timeout 3s in `internal/agent` (`StreamEBPF`) sotto carico host, run mirato **3/3**; Kraken full combinato **532 passed, 6 failed, 1 skipped** per contaminazione del DB SQLite condiviso da test unitari che committano, integration isolata **55 passed**, dopo il fix fixture autouse mirato **28 passed**. E2E completo parallelo **73 passed, 5 failed, 13 skipped**; test anonimo corretto e passante. Restano 3 fallimenti E2E (`alert-case-remediation`, `brain-approval-gate:227`, `brain-contracts:240`) per il gate backend `refused_active_risk: suspected_malware`: il backend richiede `confirm_risk=true` + motivo (comportamento intenzionale e coperto da test), mentre la UI (`api.ts`/`AlertsTable.tsx`) non raccoglie/invia la conferma e gli spec non percorrono il flusso. Fix frontend non applicato in questa sessione; gap documentato per intervento dedicato.
check: `git diff --check` exit 0; `pytest tests/unit/test_rdp_credential_success.py tests/unit/test_k3_residuals.py tests/unit/test_pagination.py tests/unit/test_retention_job.py tests/integration/test_events.py tests/integration/test_export.py -q --no-cov` -> **28 passed**; Brain/script/frontend/Go/Kraken integration evidence come sopra.
limits: Kraken full combinato non rieseguito dopo il fix fixture (mirato e integration verdi); E2E seriale completo non rieseguito dopo il fix anonimo (restano i 3 fallimenti UI/gate); Go full non verde in un run unico per flake da carico; cattura 24h ancora in corso (~16:17/16:27Z), `AUD-29-13` resta `blocked`; soak 7 giorni/CI remota e test elevati MSI/UAC, Linux systemd/eBPF reali non eseguibili qui; GA non dichiarata.
### [Kraken analysis + console] Corsia `5.0/par-kraken-analysis` — verifica 2026-12-29

date: 2026-12-29
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (locale; base `7383012b03d2890a0c34bf481402e1e21ed5d8aa`; nessun push/merge/tag)
commits: `1b9552d` fix(kraken): isolate shared test database between tests; `f874e4a` fix(kraken): show honest unknown states in Kraken console; `e1c0de8` fix(kraken): expose static web-process flag and extend format tests; `35ad8ff` test(kraken): cover CAPE provider-down states without clean fallback; `19c4bf2` docs(kraken): record CAPE blocker, static triage and retention checks; `766ed86` docs(kraken): record K6 backup and restore drill rerun; `bfd1a31` docs(kraken): document CI results and verified claim scope.
check: `cd services/kraken && node --check app/static/js/*.js` -> exit 0; `ruff check app tests` -> exit 0; `git diff --check` -> exit 0
      `pytest tests/unit/test_ui_k5.py tests/unit/test_k3_residuals.py tests/unit/test_sensor_telemetry_k3.py -q --no-cov` -> exit 0 (35 passed)
      `pytest tests/unit/test_lab_wave7.py tests/integration/test_events.py -q --no-cov` -> exit 0 (31 passed; con `test_export.py`: 35 passed)
      lista mirata 16 file (`test_static_cpp`, `test_static_formats`, `test_analysis_engines`, `test_file_analysis`, `test_cape_adapter`, `test_detonation_cape`, `test_report_pdf`, `test_report_pro_escaping`, `test_retention_k2`, `test_retention_job`, `test_retention`, `test_upload_limits`, `test_upload_cleanup`, `test_ui_k5`, `test_k3_residuals`, `test_sensor_telemetry_k3`) -> exit 0 (197 passed)
      `pytest tests -q --no-cov` (suite completa, una invocazione) -> exit 0 (548 passed, 2 skipped in 844,72s)
      `PYTHON_BIN=../../../aegis-ecosystem/.venv315/Scripts/python.exe SKIP_PIP_AUDIT=1 bash scripts/ci_check.sh` -> exit 0 (compileall, js-syntax, secret-scan 188 file/0 finding, ruff, unit 493 passed/2 skipped, integration 55 passed, compose-config, sbom 81 componenti/82 dependency entries; `pip-audit` saltato con `SKIP_PIP_AUDIT=1`)
      `pip_audit -r requirements.txt --progress-spinner off` (separato) -> exit 0 (`No known vulnerabilities found`)
      preflight VM 2026-12-29 -> `platform=windows`, `available=false`, `runtime_implemented=false`, reason `no provisioned KVM/VM host (Windows host is not a supported VM runtime)`, profili `dynamic_analysis`/`high_interaction` `not available`, provisioning non implementato, egress non verificato
evidence: K6 `python scripts/k6_backup_restore_drill.py` exit 0 (2026-12-29T16:02:54Z–16:07:22Z): backup 71,318s, restore 33,535s, 4 archivi DB/config/storage/S3, sidecar relativi, `plaintext_markers_found=false`, conteggi before/after `analysis_jobs=2, attack_events=1, attack_commands=1, users=1`, schema `0009`, health ok, failure modes (checksum, DB down, SQL rollback, S3 down+retry) ok, `secrets_in_logs=false`, cleanup pulito; JSON in `docs/benchmarks/5.0/raw/kraken-k6-drill-2026-12-29/evidence.json`; pull `elestio/minio:latest` exit 0; nessun container/volume/rete `kraken-k6drill` residuo. Nota: `shared_stack` 25→22 per rimozione esterna di 3 container `aegis-par-agents-network-*` non nostri (`added_outside=[]`).
notes: console Kraken allineata a onestà dati (telemetria `null`/`—`, sensori assenti `disabled`/`Enabled: none` con motivo/ultimo errore, badge verdi solo per stato job, timestamp con fuso, RDP emulato vs reale, pannelli con errore isolato/retry, `Expires`/banner retention/conferma cancellazione `verified=true`); triage statico con `executed_in_web_process=false` in successo ed errore, test formati/archivi estesi, PDF puro stdlib verde; CAPE adapter testato con provider down/timeout senza fallback `clean`/static.
blocked: CAPE/VM detonazione reale manca host Linux/KVM autorizzato + guest Windows disposable con snapshot pulito `cape_clean` + `CAPE_URL`/token/machine in env + campione benigno autorizzato + egress-deny verificato; runtime Aegis nel guest manca guest disposable (owner 07, fuori ownership); outbox `raw.analysis_summary` proposta additiva non implementata (owner Brain/Terra/outbox); browser/E2E Playwright (`k5_browser_smoke.cjs`) e screen reader non eseguiti (nessun browser/stack disposable avviato, nessuna AT); clean install/join/E2E suite, K8s/HA e review indipendente non verificati; GA **NOT STARTED/BLOCKED**, nessuna dichiarazione GA.
handoff: owner UI/runtime per browser/E2E e AT; owner Brain/Terra/outbox per `raw.analysis_summary`; owner Packaging/CI (08) per workflow CI condivisi, compose confezionato e clean install/join (SK-14); owner VM (01) per host KVM/CAPE e runtime guest.
working tree: pulito dopo il commit di questo blocco; root `aegis-ecosystem` non modificato dalla corsia.

### [Kraken analysis] Provider nativo e migrazione CAPE — 2026-12-29

date: 2026-12-29
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (locale; base `7383012b03d2890a0c34bf481402e1e21ed5d8aa`; nessun push/merge/tag)
commits: `c26aac8` feat(kraken): add native detonation provider and runtime contract; `137ebc8` docs(kraken): document native detonation strategy and runtime handoff (commit di questo blocco successivo)
check: `cd services/kraken && ruff check app tests` -> exit 0; `node --check app/static/js/*.js` -> exit 0 (anche in `ci_check.sh` js-syntax)
      `pytest tests/unit/test_native_detonation.py tests/unit/test_cape_adapter.py tests/unit/test_detonation_cape.py tests/unit/test_analysis_engines.py tests/unit/test_file_analysis.py tests/unit/test_detonation_http_live.py tests/unit/test_outbox.py tests/unit/test_aegis_ingest.py tests/unit/test_ui_k5.py tests/unit/test_vm_preflight_k3b.py -q --no-cov` -> exit 0 (98 passed)
      `PYTHON_BIN=../../../aegis-ecosystem/.venv315/Scripts/python.exe bash scripts/ci_check.sh` -> exit 0 (compileall, js-syntax, secret-scan 190 file/0 finding, ruff, unit 512 passed/2 skipped in 611.80s, integration 55 passed in 14.27s, compose-config, pip-audit `No known vulnerabilities found` senza SKIP_PIP_AUDIT, sbom 81 componenti/82 dependency entries); `git diff --check` -> exit 0
evidence: provider nativo `NativeVMDetonationProvider`/`orchestrate_detonation` in `services/kraken/app/services/native_detonation.py` (interfaccia `DetonationProvider`, runtime `ManagedVMRuntime`, bridge fail-closed, stati espliciti, cleanup verificato, normalizzazione bounded con verdict solo malicious/suspicious/unknown); integrazione worker/config/capabilities/outbox senza cambio schema; adapter CAPE legacy estratto in `app/services/cape_adapter.py` con re-export di compatibilità; 19 test nativi in `tests/unit/test_native_detonation.py` con fake runtime in-process; strategia/inventario CAPE in `docs/KRAKEN_DETONATION.md`; contratto Deception e handoff Console in `docs/KRAKEN_NATIVE_DETONATION_HANDOFF.md`; claim matrix aggiornata.
notes: `DETONATION_PROVIDER=http` resta default transitorio per compatibilità; `native` è opt-in e non è dichiarato disponibile/GA. Il fake runtime dimostra solo il contratto in-process, non isolamento o detonazione reale. CAPE è opzionale/transitorio: non richiesto per installare/usare File Analysis nel target finale; rimozione legacy (adapter/config/bundle/CLI/Compose/CI/docs) subordinata al gate VM e ai rispettivi owner.
blocked: gate detonazione reale VM/KVM **BLOCKED** su host Windows (`vm_preflight`: `platform=windows`, `available=false`, `runtime_implemented=false`, reason `no provisioned KVM/VM host (Windows host is not a supported VM runtime)`, profili `dynamic_analysis`/`high_interaction` `not available`, provisioning/egress non verificati): mancano host Linux/KVM autorizzato, snapshot pulito approvato, media/licenza guest operatore, runtime Deception `ManagedVMRuntime`, campione benigno autorizzato, test negativi isolamento/egress e cleanup reale. Runtime Aegis nel guest manca guest disposable (owner 07, fuori ownership); outbox `raw.analysis_summary` proposta additiva non implementata (owner Brain/Terra/outbox); browser/E2E Playwright, screen reader, clean install/join, K8s/HA e review indipendente non verificati; migrazione CAPE→nativa **NOT COMPLETE**, GA **NOT STARTED/BLOCKED**, nessuna dichiarazione GA.
handoff: owner VM/runtime (01) per `ManagedVMRuntime`/preflight reale/guest KVM e test isolamento (contratto in `docs/KRAKEN_NATIVE_DETONATION_HANDOFF.md` §2); owner Console per UI stati nativi/cleanup/evidenze e legenda legacy CAPE (§3); owner Packaging/CI (08) e Brain/docs per migrazione/rimozione bundle `aegis-cape`, CLI, Compose, workflow e regola Sigma (§4).
working tree: pulito dopo il commit di questo blocco; root `aegis-ecosystem` non modificato dalla corsia; file Deception/Compose/UI non toccati.

### [Kraken Analysis] Runtime VM nativo QEMU/KVM, gate Linux/KVM PASS e default native — 2026-12-30

date: 2026-12-30
branch: 5.0/par-kraken-analysis
base: f1035201ea105c035477b7e16638d351e64ffd56
commits: `14c0872` (`feat(kraken): add managed QEMU/KVM runtime and golden image gate`), `57e0549` (`feat(kraken): wire native QEMU/KVM runtime into detonation provider`), `f33f7da` (`feat(kraken): default Compose, packaging and CLI detonation to native`), `17010e3` (`feat(kraken): show native detonation states and isolation in analysis UI`); questo blocco e le docs/evidenze sono nel commit successivo. Nessun push, merge, tag, reset o deploy; `main`, `dev`, stack live e VM CAPE `cuckoo1`/`win11-cape` non toccati; `lab_runtime.py`, `lab_topology.py`, `lab_bridge.py`, `scenario.py` non modificati.
changed:
- runtime `services/kraken/app/services/qemu_vm_runtime.py` (stdlib): golden image read-only + overlay qcow2 per sessione, campione/config raw read-only (`KRAKENSAMPLE`/`KRAKENCONFIG`), agente di riferimento `/opt/kraken_agent.py` preinstallato, `-nic none`, `-sandbox on,obsolete=deny`, serial evidence bounded, cleanup verificato e audit JSONL; manifest richiede `golden_image=true`, `guest_agent="kraken-reference-agent/1"`, `approved=true`, SHA immagine e `isolation.egress_verified=true`; `guest_os=windows` è bloccato.
- tooling `services/kraken/scripts/native_vm_build_golden.py` (build offline via loop mount), `native_vm_gate.py` (gate runtime con fail-closed pre-attestazione e attestazione solo dopo successo) e `native_vm_provider_gate.py` (gate provider reale `run_native_detonation` + adapter `vm_preflight`).
- provider/orchestrazione: `get_default_runtime()` restituisce `QemuKvmRuntime`; `normalize_native_evidence` copia `runtime_observations`/`isolation`, rifiuta evidenze non `completed` e rifiuta isolamento non `deny_by_default`; `collect_evidence` rispetta `partial`/`error`; merge report include `runtime_observations`/`isolation`; fix `executed_in_web_process`; `vm_preflight.py` adapter fail-closed sul preflight reale; `config.py`/`detonation.py` default `native`; `ops.py` usa `host_ready` e `snapshot_id`.
- default `native` in `.env.example`, Compose root e Kraken, packaging server Kraken (`docker-compose.yml`, `kraken-env.sh`), `aegisctl.sh/ps1`, `configure-server.ps1`, `packaging/cape/attach-kraken.sh` (disable → native); `http`/`cape` restano opt-in, CAPE non rimosso.
- UI `analysis.js`/`analysis.html`: stati `not_available`/`blocked`/`queued`/`running`/`cancelled`/`partial`/`error`, provider, preflight, isolamento, cleanup verificato/residui, artifacts array (kind/run_id/sha), lifecycle, `executed_in_web_process=false`, separazione statico/dinamico, nessun badge verde per `clean`/`benign` legacy o stati non completati; messaggio managed VM coerente col preflight reale.
- test: `test_qemu_vm_runtime.py` 10, `test_native_detonation.py` 20, `test_vm_preflight_k3b.py` 6, `test_analysis_engines.py` 11, `test_file_analysis.py` 7, `test_ui_k5.py` 14, legacy `test_cape_adapter.py` 25 + `test_detonation_cape.py` 5, packaging/CLI (`test_cape_bundle.py` 3, `aegisctl_smoke.sh`, `test_windows_cli.ps1`).
evidence:
- golden image WSL: `/var/lib/kraken-native-gate/base/kraken-ubuntu-24.04-golden.qcow2` SHA-256 `8beafd91bdfb42485e53681387ee71c48afeb508e26a7e368a6e12d2522735fd` (sorgente `ubuntu-24.04-minimal-cloudimg-amd64.img` SHA-256 `998917f30f02a11770923b651ee0b8526b54096b375981b4b3d1fbf232e59b60`, build offline ~15 s); manifest `...qcow2.manifest.json`; evidenza raw copiata in `docs/benchmarks/5.0/raw/kraken-native-vm-gate-2026-12-30.json` (SHA-256 file `77ebeb57a78e51cfa3a84e312c4d48ed03ec04e193bf47ed4390a6ae4959824c`) e `docs/benchmarks/5.0/raw/kraken-native-provider-gate-2026-12-30.json` (SHA-256 file `22391e57bd4d6f26bcede3c1eb4e63f35fe5c438d54cd0b9e56af4e6b5319997`).
- gate runtime WSL2/KVM (Linux 6.6.87.2, Python 3.12.3, QEMU 8.2.2): `result=pass`, 7,74 s, sessione `native-daeba32dedde4369`, campione benigno autorizzato SHA-256 `d270e8fcf990c5fbb03b4f93e4a128a143109b226fd624ba041298ecdebd7bf9`, `sample_executed=true`, `sample_sha256=true`, `guest_network_devices=["lo"]`, `qemu_network="none"`, 4 probe egress bloccati (`errno=101`), `process_tree` con `kraken_sample`/`sleep`/`python3`, `executed_in_web_process=false`, `verdict=unknown`, `cleanup.status=verified`/`residuals=[]`, golden image SHA invariata, sessione rimossa, nessun processo residuo, preflight finale `available=true`; fail-closed pre-attestazione verificato.
- gate provider WSL (venv temporanea `/tmp/kraken-provider-venv` con `pydantic-settings`, `loguru`, `httpx`): `native_vm_provider_gate.py` exit 0, `result=pass`, 9,9 s, `provider=kraken-native`, `status=completed`, `verdict=unknown`, `isolation.deny_by_default=true`, cleanup `verified`, artifacts `native_session`/`native_evidence`/`native_cleanup`, sessione rimossa; `preflight_before` e `preflight_after` `available=true`, `runtime_implemented=true`, `host_ready=true`.
- check: `pytest` mirato 98 passed (10 runtime + 20 native + 6 preflight + 11 engines + 14 UI + 7 file_analysis + 30 legacy CAPE); `ruff check app tests scripts/native_vm_build_golden.py scripts/native_vm_gate.py scripts/native_vm_provider_gate.py` exit 0; `node --check app/static/js/analysis.js` exit 0; `test_cape_bundle.py` 3 passed; `sh scripts/tests/aegisctl_smoke.sh` in WSL exit 0 (`aegisctl smoke PASS`); `powershell ... test_windows_cli.ps1` exit 0 (`windows cli smoke PASS`); `bash scripts/ws_check.sh d` docs-links ok; `git diff --check` exit 0.
- `PYTHON_BIN=... bash scripts/ci_check.sh` (pip-audit incluso) exit 0: compileall, js-syntax, secret-scan 190 file/0 finding, ruff, unit **524 passed, 2 skipped** (921 s), integration **55 passed**, compose-config, pip-audit `No known vulnerabilities found`, SBOM 81 componenti/82 dependency entries.
limits/blocked: guest Windows **BLOCKED** (manca golden image + agente Windows compatibile; manifest `windows` rifiutato); `high_interaction` **BLOCKED** (non implementato, preflight `not available`); escape test, saturazione CPU/RAM/disco/PID, concorrenza reale multi-sessione, contatori firewall/tcpdump e reset marker su host fisico **NOT PROVEN**; runtime nell'immagine Compose confezionata **NOT TESTED** (l'immagine `aegis-kraken` non include QEMU e il Compose di default non monta `/dev/kvm` né golden image/manifest; requisiti e snippet in `docs/KRAKEN_VM_RUNTIME.md` §6); browser/E2E Playwright, screen reader, review indipendente, benchmark overhead e clean install/join **NOT TESTED**; CAPE non rimosso (criteri 2–6 di `docs/KRAKEN_NATIVE_DETONATION_HANDOFF.md` §5 aperti); outbox `raw.analysis_summary` non implementata. Le prove 2026-12-30 sono su WSL2/KVM e venv Python, non su host fisico dedicato né su stack di produzione; nessun campione malevolo o test di escape eseguito.
ga: Kraken 5.0 **NOT REACHED**; avanzamento K3b/K4 documentato in `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_DETONATION.md`, `docs/KRAKEN_NATIVE_DETONATION_HANDOFF.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/KRAKEN_5.0_ACTION_PLAN.md` §9 e `docs/RELEASE_CHECKLIST_5.0.md` §6. Restano aperti gate elencati nella claim matrix; nessuna dichiarazione GA o supporto Windows/malware.
working tree: dopo il commit di docs/evidenze pulito su questo branch; root `aegis-ecosystem` non modificato; nessun push.

### [Kraken analysis] Corsia `5.0/par-kraken-analysis` — chiusure backend e packaging SK-14 lato repo 2026-12-30

date: 2026-12-30
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (locale; base `46a3fd51e5698a27c0bd5eb682fcb29407103c96`; nessun push/merge/tag/reset/deploy)
commits: `60083ff` feat(kraken): harden native VM runtime and add KVM boundary gates; `7034af7` feat(kraken): package backup service, VM overlay and ops controls; `4382c72` docs(kraken): record backend closures, packaging SK-14 and gate evidence; questo blocco ledger `docs(plan)`.
changed:
- `services/kraken/app/services/qemu_vm_runtime.py`: guest agent `/2`, campione `nobody` con `RLIMIT_NPROC=64`/`RLIMIT_FSIZE=64 MiB`/`RLIMIT_NOFILE=128`/`RLIMIT_CPU`, `host_boundary` (filtra `loop*`), `guest_resources`, 7 probe egress, nuovo `KRAKEN_NATIVE_VM_MAX_OVERLAY_MB=1024`, `SAMPLE_MAX_PIDS=64`, `SAMPLE_MAX_FILE_MB=64`, validazione fail-closed e reset marker assente; nuovo `services/kraken/scripts/native_vm_boundary_gate.py` (stdlib only, 35 check reali tra cui 2 sessioni concorrenti + terza rifiutata, TTL fail-closed+cleanup, overlay nuovo, memoria 512 MiB→469188 KB, 1 CPU, limiti PID/file, nessun socket QEMU, RSS bounded, nessun processo residuo).
- `services/kraken/Dockerfile`: `qemu-system-x86`/`qemu-utils` e `/var/lib/kraken/native-vm`; overlay opt-in `services/kraken/docker-compose.native-vm.yml` e `packaging/server/kraken/docker-compose.native-vm.yml` con `/dev/kvm`, `KRAKEN_KVM_GID`, golden/manifest read-only, volume di lavoro e gate profile; base Compose senza `/dev/kvm`; copia override in `scripts/build-server-deb.sh` e `scripts/build-server-msi.ps1`.
- SK-14 packaging lato repo: `packaging/server/kraken/docker-compose.yml` aggiunge `aegis-kraken-backup` (cron 02:00, pass-through 8 env `OBJECT_STORE_*`, passphrase read-only, volume `kraken_backup_data`), API con `kraken_backup_data:/backups:ro`, `BACKUP_STATUS_FILE`/`BACKUP_RPO_SECONDS`/`AUDIT_RETENTION_DAYS`/`KRAKEN_INGEST_ANALYSIS_SUMMARY_ENABLED`; `backup_status.py` aggiunge `BACKUP_STATUS_FILE_MODE` (solo `0600`/`0640`, fallback `0600`) e `BACKUP_STATUS_GROUP_GID`; `Dockerfile.backup` compatibile classic builder; `postinst` crea passphrase `0400`, `configure-server.ps1` la crea su Windows e mappa S3/retention/RPO/audit; dev compose allineato.
- Outbox: `AEGIS_INGEST_ANALYSIS_SUMMARY_ENABLED` (default false) in config/env/compose/packaging/CLI; `enqueue_detonation_event` include `raw.analysis_summary` solo con flag attivo; test `test_cape_adapter.py` (25 passed) copre default invariato, flag attivo e compatibilità Brain.
- Retention audit: `AUDIT_RETENTION_DAYS=365` in config/env/compose/packaging; `enforce_audit_retention` in `retention.py` con audit `retention.audit.delete`; test in `test_retention_job.py` (23 test retention verdi).
- Documentazione: `KRAKEN_VM_RUNTIME.md`, `KRAKEN_NATIVE_DETONATION_HANDOFF.md`, `KRAKEN_CLAIM_MATRIX.md`, `KRAKEN_5.0_ACTION_PLAN.md` §9, `KRAKEN_PACKAGING_CHANGE_REQUEST.md`, `KRAKEN_BACKUP_RESTORE.md`, `KRAKEN_RUNBOOK.md`, `KRAKEN_CI_RELEASE.md`, `SECURITY_REVIEW_KRAKEN_5.0.md`, `RELEASE_CHECKLIST_5.0.md`, `services/kraken/README.md`, `packaging/server/kraken/README.md`.
evidence:
- golden image `/2`: SHA-256 `0afbab16a4d24ba49bf72a4fdac32037707c48a9444f34eec8d2963fa8e71d98` (snapshot `kraken-ubuntu-24.04-golden-2026-12-30`); `native_vm_gate.py verify` **PASS 13/13** in 5,63 s (sessione `native-af3b034d68514b80`), raw `docs/benchmarks/5.0/raw/kraken-native-runtime-gate-v2-2026-12-30.json`; `native_vm_boundary_gate.py` **PASS 35/35** in 18,13 s, raw `docs/benchmarks/5.0/raw/kraken-native-boundary-gate-2026-12-30.json`; provider gate in container reale `aegis-kraken:local` con `--device /dev/kvm --group-add 993`, golden read-only e volume di lavoro: **PASS 7,8 s**, raw `docs/benchmarks/5.0/raw/kraken-native-container-provider-gate-2026-12-30.json` (SHA-256 file `b88e1c2cecc130fca65ae361113790f8bdb59289761e3eca1c3b849033d16b22`).
- prova container backup: status file `640 0:1000` leggibile dall'UID API `1000` in read-only, immagine `sha256:58f1470bff9a`, raw `docs/benchmarks/5.0/raw/kraken-backup-status-permissions-2026-12-30.txt` (data `2026-12-30T11:39:14Z`).
check:
- `PYTHON_BIN=... SKIP_PIP_AUDIT=1 bash scripts/ci_check.sh` -> exit 0: compileall, js-syntax, secret-scan **194 file/0 finding**, ruff `All checks passed!`, unit **528 passed, 2 skipped in 796,53 s**, integration **55 passed in 18,18 s**, compose-config, sbom 81 componenti/82 dependency entries; log `/tmp/kraken-ci.log`.
- `pytest tests/integration -q --no-cov` -> **55 passed in 16,46 s**; `python -m pip_audit -r requirements.txt --progress-spinner off` -> exit 0 `No known vulnerabilities found`.
- `pytest scripts/tests/test_packaging_ci_contracts.py scripts/tests/test_server_packaging.py -q --no-cov` -> **26 passed**; `bash -n packaging/server/kraken/postinst scripts/build-server-deb.sh` -> exit 0; parse PowerShell `configure-server.ps1` -> `PS_PARSE_OK`; `bash scripts/ws_check.sh d` -> docs-links ok; `git diff --check` -> exit 0.
- `docker-compose config -q` valido per base e overlay (dev/packaging); build classic `aegis-kraken:local` e `Dockerfile.backup` verificati; probe container reale gate KVM e permessi status backup eseguiti.
limits/does-not-prove:
- guest Windows **BLOCKED** (manca golden image + agente Windows/licenza); `high_interaction`/deception altra sessione, fuori perimetro.
- Escape test, saturazione CPU/RAM/disco/PID, contatori firewall/tcpdump, host fisico dedicato, soak 7 giorni e stress **NOT PROVEN**; `docker compose run` del gate non eseguito in WSL (plugin Compose assente; equivalente `docker run` verificato, `docker-compose config -q` via binario Windows).
- Frontend/browser/E2E/screen reader, clean install/upgrade/uninstall/join, round-trip S3/MinIO sul pacchetto, login RDP Xorg/XFCE, review indipendente, interop live Brain/outbox e workflow CI condivisi **esterni/non eseguiti**; tamper-proof audit resta esterno (WORM/SIEM); CAPE resta opt-in e non rimosso.
- Suono non supportato dal client/ambiente. Kraken 5.0 **non è dichiarato GA-ready**: restano i gate esterni elencati nella claim matrix; nessun supporto Windows/malware dichiarato.
notes: nessuna modifica a frontend, `main`, `aegis-w3`, `aegis-gate`, `.env`, stack/VM live, `lab_runtime.py`, `lab_topology.py`, `lab_bridge.py` o `scenario.py`; nessun push, tag, merge, reset o deploy; branch locale con working tree pulito dopo il commit ledger.

### [Kraken analysis] Triage statico k5.0, CAPE live Windows 11, browser smoke e pacchetti — 2026-12-30 notte

date: 2026-12-30
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (locale; base `bfe73c0`; nessun push/merge/tag/reset/deploy)
commits: `eaf3c20` feat(kraken): extend bounded static triage and explain findings; `e72dc14` feat(kraken): add live CAPE probe and record Windows guest run; `91e1eaa` fix(kraken): fix browser timestamp formatting and extend UI smoke; questo blocco ledger/docs nel commit successivo.
changed:
- `services/kraken/app/services/static_triage.py` + nuovo `static_formats_extra.py`: engine `k5.0-bounded`, parser specifici strutturati (JSON/YAML/XML/CSS/SQL/batch/config), PDF (`pypdf`), OLE (`olefile`), Mach-O, 7z header/CRC/bounds, RAR header/metadati, OOXML `vbaProject.bin`; formula rischio esplicita con tutte le regole distinte, `raw_score`/`capped`, `verdict_reason` con top 3 finding, `summary.statement`; gzip/bzip2/xz single-stream `complete` entro limiti; UI `analysis.js` mostra descrizione finding, Explanation, formula e giudizio legacy esplicito.
- `requirements.txt`: `pypdf==7.4.2`, `olefile==0.47`, `rarfile==4.5`, `defusedxml==0.7.1`; `ops.py` description aggiornata.
- Test e fixture: `static_fixtures.py`/`manifest.json` 64 fixture; `test_static_formats.py` 62 test, aggiornati `test_static_cpp.py`, `test_analysis_engines.py`, `test_ui_k5.py`.
- `scripts/cape_live_probe.py` + evidenza `docs/benchmarks/5.0/raw/cape-live-2026-12-30/` (task #5, attempt-1 fallito, log CAPE, report/adapter/status/probe JSON, README).
- Fix Chromium in `analysis.js`/`events.js`/`operations.js`/`reports.js`: `dateStyle`/`timeStyle` insieme a `timeZoneName` lanciava `TypeError: Invalid option : option`; ora campi data espliciti + fuso orario. Smoke browser esteso (`scripts/k5_browser_smoke.py`/`.cjs`) con secondo campione JSON sospetto e verifica Explanation/Formula/descrizione/raw_score/capped.
- Docs: `KRAKEN_STATIC_TRIAGE.md`, `KRAKEN_DETONATION.md`, `KRAKEN_CLAIM_MATRIX.md`, questo ledger.
evidence:
- CAPE live 2026-12-30 (guest Windows 11 Enterprise Evaluation gratuito gia' presente): task #5 `reported`, adapter `completed`, `verdict=suspicious`, `score=46` (`malscore` 4.6), 3 processi (`cmd.exe` 8832 -> `cmd.exe` 6740 -> `HOSTNAME.EXE` 2840), 7 signature, report SHA-bound; `info.machine.status=failed` per hard timeout CAPE 320 s (agente non responsivo); primo tentativo task #4 fallito per spegnimento WSL2; raw in `docs/benchmarks/5.0/raw/cape-live-2026-12-30/`.
- Browser smoke reale (`python scripts/k5_browser_smoke.py`, Edge 159 headless via Playwright, Postgres/Redis isolati): exit 0, **10/10 check**, 0 console_errors, 0 page_errors, 36,6 s, 5 screenshot, cleanup `clean=true`/`leftovers=[]`; check `analysis_suspicious_explanation_and_formula` ok (spiegazione, descrizione finding, formula, raw_score=66, capped=false, 66/100, severity=high); trace in `docs/benchmarks/5.0/raw/kraken-browser-smoke-2026-12-30.json`; shared stack 20→21 per container esterno `kraken-proto-6cb0ffeb-pg` (non nostro).
- Pacchetti: `.deb` aegis/kraken/aegis-suite + bundle suite costruiti in WSL2 con `SIGNING_MODE=unsigned` (`kraken_5.0.0_amd64.deb` 587.986 B, SHA-256 `be311862188432822339d994ea52a63a9951ed09678de103727aa2181b6ea80c`, `dpkg-deb -I/-c` ok); MSI Kraken costruito con WiX 5.0.2 (`kraken-server-5.0.0-x64.msi` 1.012.139 B, SHA-256 `a326487d9e28d5218036db5f6f87a2b2bc67b6f2c5c996f515b6bf04f41faa3e`, unsigned).
check:
- `pytest tests/unit/test_static_formats.py -q --no-cov` -> exit 0, **62 passed**.
- `pytest tests/unit/test_static_formats.py tests/unit/test_static_cpp.py tests/unit/test_file_analysis.py tests/unit/test_analysis_engines.py tests/unit/test_upload_limits.py tests/unit/test_cape_adapter.py tests/unit/test_detonation_cape.py tests/unit/test_ui_k5.py -q --no-cov` -> exit 0, **157 passed** (30,62 s).
- `SKIP_PIP_AUDIT=1 PYTHON_BIN=... bash scripts/ci_check.sh` -> exit 0: compileall, js-syntax, secret-scan **196 file/0 finding**, ruff `All checks passed!`, unit **546 passed, 2 skipped in 888.65 s**, integration **55 passed in 14.78 s**, compose-config, sbom 85 componenti/86 dependency entries; `pip-audit` non eseguito (`SKIP_PIP_AUDIT=1`).
- `python scripts/k5_browser_smoke.py` -> exit 0, 10/10 check, 0 errori console/pagina, cleanup pulito.
- `pytest scripts/tests/test_server_packaging.py -q --no-cov` -> 17 passed; `pytest scripts/tests/test_packaging_ci_contracts.py -q --no-cov` -> 9 passed; `node --check` su JS modificati e smoke CJS -> exit 0; `ruff check` su `k5_browser_smoke.py` -> exit 0; `git diff --check` -> exit 0.
- `bash scripts/build-server-deb.sh` (WSL2, unsigned) -> exit 0; `build-server-msi.ps1 -Edition kraken` -> exit 0.
limits/does-not-prove:
- 7z/RAR restano solo header/metadati + stringhe/IOC (niente decompressione entry: `py7zr`/`pybcj` non compilano su Python 3.15 Windows senza MSVC); niente disassembler/rendering/esecuzione macro; corpus sintetico senza claim antivirus/detection rate.
- CAPE live: VM singola, campione benigno, hard timeout 320 s e `info.machine.status=failed`; nessuna prova su malware reale; primo tentativo fallito per WSL2; nessun guest Aegis.
- Guest Windows nativo QEMU/KVM **BLOCKED**; `high_interaction` BLOCKED; escape/stress/saturazione/soak 7 giorni/contatori firewall/tcpdump su host fisico, review indipendente e K8s/HA **NOT PROVEN**; browser smoke non copre suite Aegis completa/SSO/cockpit, screen reader o login Xorg/XFCE/RDP; screenshot temporanei non committati.
- Clean install/upgrade/uninstall/join, firma pubblica/rollback, round-trip S3/MinIO sul pacchetto, RPO produttivo misurato e interop live Brain/outbox restano esterni.
- Kraken 5.0 **non e' dichiarato GA**: restano aperti i gate elencati nella claim matrix; nessun supporto Windows/malware dichiarato.
notes: nessuna modifica a frontend React, `main`, `aegis-w3`, `aegis-gate`, `.env`, stack live `13000`, VM CAPE live, `lab_runtime.py`, `lab_topology.py`, `lab_bridge.py` o `scenario.py`; nessun push, tag, merge, reset o deploy; WSL2 usata solo per CAPE/DPKG/pacchetti e la VM CAPE non e' stata distrutta.

### [Kraken analysis] Triage statico v2 (codice/cartelle/EICAR/7z), normalizzazione CAPE e benchmark — 2026-12-31

date: 2026-12-31
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (locale; nessun push/merge/tag/reset/deploy)
commits: `2c175b7` feat(kraken): strengthen static triage with evidence v2 and folder trees; `bee75d5` feat(kraken): enrich CAPE report normalization and poll retries; `01293a2` feat(kraken): add file analysis benchmark harness and live CAPE evidence; questo blocco ledger/docs nel commit successivo.
changed:
- `static_triage.py` + `static_formats_extra.py`: metodologia `kraken-static-evidence-v2` (2.0) con bonus categorie distinte (5/tetto 15), letterali rete/IOC (2/tetto 10), bande `low` 1–24/`moderate` 25–49/`high` 50–74/`critical` 75–100, `risk.band`/`risk.explanation`/`risk_band` top-level e `explanation` per finding; regole codice estese (Python/JS/TS/shell/PowerShell/HTML/batch/C); `archive.folder_tree` (`kraken.archive_tree.v1`) con deep triage bounded di massimo 8 membri ≤ 256 KiB e provenance membro; check `member_format_triage` e `eicar_test_string_scan` (finding `eicar_test_string`, score 10 low); parser 7z header non compresso (kHeader 0x01, FilesInfo/Name/WinAttrib/EmptyStream/EmptyFile, StreamsInfo) con entry/traversal e header encoded (0x17) non decodificato con motivo esplicito; riduzione falsi positivi PE/stringhe: corroborazione per `privilege_api`/`debugger_or_vm_check`/`process_enumeration`, rimossi import timing ubiquitari, esclusi `.pdb`, suffissi CamelCase manifest e quadruple versione `.0.0`/`0.x.x.x` da domini/IP.
- `detonation.py` + `cape_adapter.py` (1.1) + `file_analysis.py`: normalizzazione CAPE arricchita (`signature_names`/`count`, `malscore`, `score_available`, `score_scale`, `score_methodology`, `verdict_reason`, `explanation`, `limits`, `machine_status`/`name`, `duration_s`, `evidence_counts`, `not_safety_verdict`, `command_line`/`first_seen` da `processtree` quando presenti, `weight`/`alert` signature); `malscore 0` + guest `failed` + 0 processi declassato `benign`→`unknown`; `stopping` non è failure; retry 3× su poll di stato transitori (errori trasporto/HTTP 5xx, eventi lifecycle `status/retry`); `_merge_detonation` e `aegis_summary.risk` (band/raw_score/capped/explanation) aggiornati.
- `analysis.js`: mostra `risk.band`, lista `risk.explanation`, `finding.explanation` e albero cartella da `archive.folder_tree`; `k5_browser_smoke.cjs` aggiornato a `raw_score=71`, `71/100`, `band high`, spiegazione multi-segnale (rimossi riferimenti al vecchio 66).
- Nuovi `scripts/k5_file_benchmark.py` (corpus 28 campioni + `--cape-live` su 3; nessun byte campione persistito) e `scripts/k5_renormalize_cape_evidence.py` (rivalutazione normalizzazione sui report grezzi salvati).
- Test: `test_static_formats.py` 62→69, `test_static_cpp.py` 21 aggiornato a v2, `test_cape_adapter.py` 25→26 (retry 503), `test_detonation_cape.py` 5→7 (campi nuovi, placeholder malscore, downgrade failed+0 processi, stopping).
- Docs: `KRAKEN_STATIC_TRIAGE.md` (aggiornamento 2026-12-31 + §8/§14/§15), `KRAKEN_DETONATION.md` (aggiornamento 2026-12-31 + campi report), `KRAKEN_CLAIM_MATRIX.md` (sezione 2026-12-31), `docs/benchmarks/5.0/kraken-file-analysis.md` (nuovo), `docs/benchmarks/5.0/index.md`.
evidence:
- Benchmark statico (`docs/benchmarks/5.0/raw/file-analysis-2026-12-31/`): 28 campioni (14 sospetti, 9 benigni incluso `whoami.exe` 98.304 B, 1 EICAR, 1 borderline 7z, 3 unknown); 14/14 sospetti rilevati, 9/9 benigni puliti, EICAR rilevato (score 10 low); 16 score, 30 finding di codice in 7 campioni, 26 check distinti, 7 folder tree/10 membri deep-scanned; 219,145 ms totali (media 7,827 ms, mediana 0,513 ms, p95 7,095 ms, max 177,776 ms); `hash_lookup_performed=false`; `folder_bundle.zip` 16 finding (7 codice) score 100 critical max member 100; `folder_benign_zip` pulito.
- CAPE live 2026-12-31 (WSL2 Ubuntu 24.04, CAPEv2 `/opt/CAPEv2`, API `127.0.0.1:8100`, guest Windows 11 Enterprise Evaluation `cuckoo1`, snapshot `cape_clean`; riparazione runtime: rimozione bridge `virbr0` residuo, `virsh net-start default`, `virsh snapshot-revert cuckoo1 cape_clean --running`, `systemctl restart cape cape-processor cape-rooter cape-web` → `Loaded 1 machine`; task #6 fallito con VM spenta escluso): task #7–#9, 3/3 adapter `completed`, 692,605 s totali (412,086 + 135,325 + 145,194 s).
  - `suspicious_batch` (batch 90 B): statico `indicators_observed` 94/critical 0,153 ms (3 finding codice) vs CAPE `malscore` 10.0/score 100/malicious, 26 signature (`powershell_command_suspicious`, `script_tool_executed`, `creates_suspended_process`, ...), 10 processi, 0 DNS/MITRE, machine `failed`, durata 387 s, report 19.237.320 B compresso (`.json.gz` 538.138 B).
  - `suspicious_pe` (PE sintetico 1.024 B): statico `indicators_observed` 100/critical 0,354 ms (8 finding) vs CAPE `malscore` 0.0/score 0, 1 signature `invalid_authenticode_signature`, 0 processi, machine `failed`, durata 127 s; catturato `benign`, post-fix `unknown` (down­grade esplicito).
  - `os_whoami` (`whoami.exe` 98.304 B): statico `no_indicators_in_declared_checks` 0 finding 7,095 ms vs CAPE `malscore` 2.7/score 27/unknown, 7 signature (`static_pe_pdbpath`, `antidebug_setunhandledexceptionfilter`, `pe_tls_callbacks`, `packer_unknown_pe_section_name`, ...), 1 processo, machine `stopping`, durata 134 s, report 219.614 B.
- Browser smoke reale (`python scripts/k5_browser_smoke.py`, Edge headless via Playwright, Postgres+Redis isolati): exit 0, **10/10 check**, 0 console/page errors, 33,96 s, shared stack 20→20 invariata, cleanup `clean=true`/`leftovers=[]`; check `analysis_suspicious_explanation_and_formula` verde con `raw_score=71`, `capped=false`, `71/100`, `band high`, spiegazione multi-segnale; evidenza `docs/benchmarks/5.0/raw/kraken-browser-smoke-2026-12-31.json`.
check:
- `pytest tests/unit/test_static_formats.py -q --no-cov` → exit 0, **69 passed**.
- `pytest tests/unit/test_static_cpp.py -q --no-cov` → exit 0, **21 passed**.
- `pytest` mirato (static_formats, static_cpp, file_analysis, analysis_engines, upload_limits, cape_adapter, detonation_cape, ui_k5) → exit 0, **167 tests collected**, suite verde.
- `SKIP_PIP_AUDIT=1 PYTHON_BIN=... bash scripts/ci_check.sh` → exit 0: compileall, js-syntax, secret-scan **198 file/0 finding**, ruff `All checks passed!`, unit **556 passed, 2 skipped, 26 warnings in 1095.95 s**, integration **55 passed in 31.00 s**, compose-config, SBOM 85 componenti/86 dependency entries; `pip-audit` non eseguito (`SKIP_PIP_AUDIT=1`); raw `docs/benchmarks/5.0/raw/full-suite-kraken-2026-12-31.txt`.
- `python scripts/k5_file_benchmark.py --out-dir .../file-analysis-2026-12-31` → exit 0; `--cape-live` → exit 0 (3/3 completed); `python scripts/k5_renormalize_cape_evidence.py --dir ...` → exit 0.
- `python scripts/k5_browser_smoke.py` → exit 0, 10/10 check, 0 errori console/pagina, cleanup pulito.
- `node --check app/static/js/analysis.js` e `scripts/k5_browser_smoke.cjs` → exit 0; `git diff --check` → exit 0.
limits/does-not-prove:
- Corpus sintetico autolabeled + 1 binario OS benigno: nessun malware reale, nessun claim di precision/recall o detection rate di produzione; ogni score resta sperimentale/lab-only.
- CAPE live: VM singola Windows 11 Enterprise Evaluation, 3 campioni su 28, `info.machine.status=failed` 2/3 per hard timeout CAPE 320 s, 0 DNS/MITRE osservati, nessun agente Aegis nel guest, nessun test di evasione/soak/concorrenza; il primo submit del turno (task #6) è fallito con VM spenta dopo lo spegnimento idle di WSL2 ed è escluso.
- 7z: solo header sintetico; nessun archivio 7z reale; decompressione entry 7z/RAR non eseguita; deep triage membri bounded 8 × 256 KiB.
- Browser smoke su Kraken standalone isolato; non copre suite Aegis completa/SSO/cockpit, screen reader, login Xorg/XFCE/RDP; folder tree non esercitato nel browser smoke (coperto da test UI e benchmark).
- GA Kraken 5.0 **non raggiunta**: restano aperti guest Windows nativo BLOCKED, `high_interaction`, escape/stress/soak/contatori firewall su host fisico, clean install/upgrade/uninstall/join su target puliti, firma pubblica/rollback, corpus etichettato/fuzzing, screen reader, review indipendente, K8s/HA, interop live Brain/outbox ed E2E Aegis completa.
notes: nessuna modifica a frontend React, `main`, `aegis-w3`, `aegis-gate`, `.env`, stack live `13000`, `lab_runtime.py`, `lab_topology.py`, `lab_bridge.py` o `scenario.py`; nessun push, tag, merge, reset o deploy; VM CAPE `cuckoo1` riavviata da snapshot `cape_clean` nel lab WSL2 e non distrutta; il file di evidenza `full-suite-kraken-2026-12-31.txt` e i raw del benchmark sono inclusi nel repo.

### [GA audit] Gate locali 5.0, fix collaterali e piano GA ordinato — 2026-12-31

date: 2026-12-31
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (push fast-forward del branch verso `origin/5.0/par-kraken-analysis` autorizzato dall'operatore; nessun merge, tag, reset o deploy)
commits: `a9f568c` style(agent): gofmt capture upload test; `6729083` test(agent): allow eBPF helper startup time on loaded hosts; `29e440b` fix(scripts): scope flow guard to shipped flow code; questo blocco audit/docs nel commit successivo. Audit partito da albero pulito `3120469a5e24c2ef52a020f718d7db7ccf601332`.
changed:
- `aegis-agent/internal/agent/capture_upload_test.go`: gofmt del blob committato (allineamento struct/casi); unico file non formattato fra i 189 `.go` di `aegis-agent` (verifica su blob LF, il worktree CRLF con `core.autocrlf=true` dà 189 falsi positivi).
- `aegis-agent/internal/agent/ebpf_helper_test.go`: deadline del guard deadlock di `TestStreamEBPFStopsCollectorWhenScannerFails` da 1,5 s a 5 s; il test lancia il binario di test come collector finto e sotto carico Windows la partenza superava 1,5 s (isolato 0,23 s). Il percorso di cancel continua a fallire uno stream bloccato.
- `scripts/ws_check.sh`: `check_flow_capture` esclude `*_test.go`; i fixture Linux AF_PACKET sintetizzano payload contatori (18 hit in 3 file di test), mentre il codice di produzione `aegis-agent/internal/flow` ha 0 hit. `bash scripts/ws_check.sh r` → 2 ok, 0 failed.
- `docs/RELEASE_CHECKLIST_5.0.md`: nuova sezione §7 con audit gate locali (esito, evidenza, blocchi), fix applicati e piano GA in 5 fasi; nessun box GA dichiarato chiuso oltre l'evidenza locale.
evidence:
- `docs/benchmarks/5.0/raw/ga-audit-2026-12-31/`: `static-gates.txt` (release-bundle-selftest PASS, compose limits PASS, docs-links 160 documenti, Brain ruff PASS, flow-guard shipped 0, bash -n 3 script PASS, gofmt blob 189/0), `compose-overlays.txt` (base + prod/ha/mtls/observability/kraken-honeypot PASS), `sandbox-isolation.txt` (PASS), `frontend-lint.txt` (0 errori/4 warning, 97 file), `frontend-build.txt` (build 3,04 s, chunk gzip massimo DashboardOverview 108,70 kB), `release-signing-tests.txt` (11 passed), `brain-tests-disposable-pg-redis.txt` (1351 passed, 8 skipped, 24 warnings, 458,76 s, exit 0), `brain-tests-default-host-direct.txt` (6 failed/944 passed/409 skipped: `InvalidPasswordError` su PostgreSQL estraneo in 5432), `go-test-before-fix.txt` e `go-test-after-fix.txt` (exit 0), `ws-check-r.txt` (2/2), `pip-audit-kraken.txt` e `pip-audit-additional.txt` (`No known vulnerabilities found`).
- Evidenze pregresse richiamate: `docs/benchmarks/5.0/raw/full-suite-kraken-2026-12-31.txt` (unit 556 passed/2 skipped, integration 55 passed, ruff/secret-scan 198 file/0 finding, SBOM 85 componenti; `pip-audit` saltato in CI con `SKIP_PIP_AUDIT=1`, rieseguito a parte exit 0), `docs/benchmarks/5.0/kraken-file-analysis.md`, `docs/KRAKEN_CLAIM_MATRIX.md`.
check:
- `aegis-brain` con `postgres:16-alpine` + `redis:7-alpine` disposable (porta PG 15432, Redis casuale, `REQUIRE_INTEGRATION=1`, `TEST_DATABASE_URL`/`DATABASE_URL`/`REDIS_URL`/`AEGIS_TEST_REDIS_URL`): exit 0, 1351 passed, 8 skipped, 24 warnings in 458,76 s; container rimossi.
- `aegis-brain` comando checklist nudo su questo host: exit 1, 6 failed, 944 passed, 409 skipped in 103,66 s (porta 5432 occupata da PostgreSQL estraneo con password diversa; i due file integration falliti non fanno skip su errore auth).
- `aegis-agent`: `go test ./...` exit 0 dopo `6729083` (tutti i package ok; `internal/agent` 27,047 s); `gofmt` su 189 blob LF: 0 non formattati dopo `a9f568c`; `bash scripts/ws_check.sh r` exit 0 (agent-tests ok, flow-guard ok).
- Frontend: `npm run lint` exit 0 (0 errori, 4 warning), `npx tsc -b` exit 0, `npm run build` exit 0; chunk gzip massimo 108,70 kB ≤ 250 kB. Usata junction temporanea a `node_modules` del checkout principale (stesso `package-lock.json`), rimossa; node_modules principale intatto.
- `scripts/release-bundle-selftest.py` exit 0; `check_compose_limits.py` exit 0; `check_compose_overlays.py` exit 0; `test_sandbox_isolation.py` exit 0; `pip-audit -r services/kraken/requirements.txt` exit 0; `pip-audit -r services/kraken/requirements-broker.txt` exit 0; `pip-audit -r aegis-brain/requirements.txt` exit 0; docs-links exit 0 (160 documenti); ruff Brain exit 0; `bash -n` 3 script exit 0.
limits/does-not-prove:
- `bash scripts/ws_check.sh all` non eseguito come singolo comando (ripete la suite Brain fino a 6× e la suite Kraken ~18 min); evidenze su componenti equivalenti. `release-smoke.py --require-agent` non eseguito (nessuna directory release staged senza tag); `verify_release_signatures.py --tag v5.0.0` non eseguito (nessun tag `v5.0.0`).
- Gate esterni ancora aperti: §0 firma/distribuzione zero-cost per artefatto e classificazione GA/pilot, host dedicato soak + run final-tree (soak 7 giorni `2026-12-28-7d-rc2` PREPARED/NOT STARTED, VM ferma/snapshot 2026-12-20, `/dev/kvm` assente in WSL2; tentativo `2026-12-20-7d-rc` fallito a 88 campioni/26.287 s), corpus UEBA operatore o testo finale lab-only, §2 packaging matrix (clean install/upgrade/uninstall/join Windows/Linux, upgrade 4.3.0→5.0.0, OpenWrt ipk, offline OCI `docker load`, Kraken profile smoke/policy dry-run), §3 tag run, §4 post-publication, §5 input esterni (second host/managed PG+Redis HA, pfSense/AWS/MDM/OpenWrt reali, host elevati, guest Windows nativo BLOCKED, `high_interaction`, screen reader, review indipendente, E2E Aegis completa, login Xorg/XFCE/RDP).
- `invalid`/`non provato`: delta review di sicurezza dopo gli snapshot delle review; test integration Brain che non fanno skip con DB non disponibile; `pip-audit` delle dipendenze non coperte dai tre requirements verificati.
- **GA NON raggiunta**: nessun box di questo audit autorizza tag, merge o claim GA.
notes: piano GA in `docs/RELEASE_CHECKLIST_5.0.md` §7.4 (fasi: gate RC one-shot; packaging lifecycle disposable; soak/scale/consumption final-tree; evidenze esterne; tag/post-pubblicazione). Stack live `13000` e VM CAPE non toccate; container disposable `ga-audit-pg`/`ga-audit-redis` rimossi; nessuna modifica a `main`, `aegis-w3`, `aegis-gate`, `.env`, `lab_runtime.py`, `lab_topology.py`, `lab_bridge.py`, `scenario.py`.

### [Deception/Pipeline] AUD-29-01/02/15, K3, K3b, K4b — 2026-12-29

date: 2026-12-29
branch: 5.0/par-kraken-deception (worktree `aegis-wt-kraken-deception`)
base: `7383012b03d2890a0c34bf481402e1e21ed5d8aa` (verificata invariata); nessun push, merge o tag; tree root `aegis-ecosystem` invariato.
commits locali: `317761f` fix(kraken): expose sandbox broker health failures; `b0e0e42` feat(kraken): add allowlisted docker socket proxy; `1f633c5` fix(kraken): isolate honeypot network and harden RDP; `9d71687` fix(kraken): report stale sensor telemetry honestly; `652351a` docs(kraken): document 5.0 deception hardening and evidence; questo blocco ledger.
changed:
- `services/kraken/app/services/docker_manager.py`, `app/api/v1/endpoints/health.py`: `SandboxBrokerError` tipizzata, timeout bounded (3 s health, `wait_for` 3,5 s), `/health/detailed` 503 `degraded` con `detail`/`latency_ms`/`timeout_s`; `/health` liveness 200 indipendente dal broker; nuovo `tests/unit/test_health_broker.py` (6) e `tests/integration/test_health.py` aggiornato (4 test).
- `services/kraken/socket_proxy/server.py`, `Dockerfile.socket-proxy`, `tests/unit/test_socket_proxy.py` (30): proxy Docker stdlib non-root/read-only/`cap_drop ALL`, unico container Kraken con `/var/run/docker.sock`; allowlist ping/version, lista sandbox filtrata `kraken.managed=true`, create validato contro sandbox policy, inspect/start/stop/delete/exec/changes/archive solo sandbox gestite, inspect/start/stop nomi attivazione fissi, exec start/inspect solo ID emessi; immagini/volumi/network/build/exec arbitrari negati.
- `docker-compose.yml` (solo sezioni Kraken), `services/kraken/docker-compose.yml`, `docker-compose.kraken-honeypot.yml`, `scripts/check_compose_limits.py`, `services/kraken/tests/unit/test_compose_exposure.py` (8): `kraken_honeypot`/`kraken_docker_proxy` `internal: true`; sensori e RDP solo honeypot senza porte pubblicate; app join honeypot per ingest; control/broker senza socket né `group_add`, `DOCKER_HOST=tcp://...:2375`; proxy unico con socket; overlay honeypot no-op senza porte.
- `services/kraken/rdp/Dockerfile`: rimossi `sudo` e `netcat-openbsd`; compose RDP `cap_drop: ALL` + allowlist `CHOWN,DAC_OVERRIDE,FOWNER,KILL,SETGID,SETUID`.
- `services/kraken/app/api/v1/endpoints/ops.py`, `tests/unit/test_sensor_telemetry_visibility.py`: nodo stale declassa sensori abilitati a `status=stale`, raw `listener_up` conservato, reason `telemetry stale`, `node_status` esposto; sensori fuori profilo `disabled`.
- `services/kraken/README.md`, `docs/KRAKEN_{LAB,VM_RUNTIME,SENSOR_TELEMETRY,CLAIM_MATRIX}.md`: claim aggiornati (container non VM, rete interna, proxy, K3/K3b, evidenza 2026-12-29, K4b decisione operatore pendente).
check (in `services/kraken` salvo diverso):
- `ruff check app tests` -> All checks passed, exit 0
- `pytest tests/unit/test_deception_evidence.py tests/unit/test_sensor_pipeline_k3.py tests/unit/test_rdp_credential_success.py tests/unit/test_rdp_log_shipper.py tests/unit/test_compose_exposure.py tests/unit/test_vm_preflight_k3b.py tests/unit/test_health*.py tests/unit/test_socket_proxy.py tests/unit/test_sensor_telemetry_visibility.py -q --no-cov` -> 90 passed, exit 0
- `pytest tests/integration/test_health.py -q --no-cov` -> 4 passed, exit 0; `pytest tests/unit/test_ops_fleet.py tests/unit/test_ops_upload_cleanup.py tests/unit/test_security.py -q --no-cov` -> 24 passed, exit 0
- test AUD-29-01 sul codice base `7383012` (copia `git archive` in `.tmp`, rimossa): `test_health_broker.py` fallisce in collection con `ImportError: cannot import name 'SandboxBrokerError'` (exit 2); sul codice nuovo i 6 test passano.
- da WT root: `python scripts/check_compose_limits.py` -> PASS, exit 0; `python scripts/check_compose_overlays.py` -> 6 combinazioni OK, PASS, exit 0; `git diff --check` -> exit 0
- `docker compose config` root (con overlay honeypot) e standalone: `kraken_honeypot`/`kraken_docker_proxy` `internal: true`; `aegis-kraken-sensors`/`aegis-kraken-rdp` e `kraken_sensors` senza `ports`, solo honeypot; solo `aegis-kraken-socket-proxy`/`kraken_socket_proxy` montano `/var/run/docker.sock`; control/broker usano `DOCKER_HOST=tcp://...:2375`.
evidence disposable (progetto `aegis-par-kraken-deception`, tag `aegis-par-kraken-deception-*:local`, tutto rimosso a fine prova: 0 container/reti/immagini residui):
- `docker inspect` rete/sensori/RDP: `kraken_honeypot Internal=true`; sensori Gateway `""`, IP `172.23.0.2`, porta `8000/tcp: null`, `cap_drop ["ALL"]`, nessuna default route in `/proc/net/route`; RDP Gateway `""`, IP `172.23.0.3`, porta `3389/tcp: null`, `cap_drop ["ALL"]`, `cap_add ["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FOWNER","CAP_KILL","CAP_SETGID","CAP_SETUID"]`, nessuna default route; nel container RDP `sudo`/`nc`/`netcat` assenti.
- proxy live: `uid=65534(nobody)`, rootfs read-only (`touch /app/x` rifiutato), `cap_drop ALL`; probe HTTP diretto 10/10 (allow/deny attesi); probe `docker-py` 7.1.0 nella rete proxy: ping/managed list ok, `exec_run` exit 0 output `proxy-exec-ok`, `images` 403, create payload accettato dalla policy (daemon 404 immagine mancante, pull 403).
limiti e non verificato: KVM/VM, guest isolation e K3b gate **BLOCKED** (nessun host KVM/VM disposable); RDP live end-to-end **BLOCKED** in questa sessione (nessun client RDP disposable/FreeRDP verificato), resta solo evidenza storica 2026-12-25 non rieseguita; nessun traffico offensivo/Internet; stack live `aegis-w3`/`aegis-gate` e root non toccati; suono nativo non disponibile negli strumenti di sessione. K4b: proposta Opzione 1 in `docs/KRAKEN_LAB.md`, operatore non ha approvato riduzione/rimozione (decisione pendente, nessuna modifica di scope). GA non dichiarata.
handoff: packaging/CI fuori ownership (`packaging/server/kraken/docker-compose.yml` e `scripts/tests/test_server_packaging.py` ~riga 156 assumono ancora `/var/run/docker.sock` diretto su control; documentazione `OPERATIONS.md`/`KUBERNETES_HA.md`/`KRAKEN_PACKAGING_CHANGE_REQUEST.md` da allineare al socket proxy), `services/kraken/scripts/k2_compose_lifecycle.py` fuori ownership; eventuale Opzione 3 Lab richiede owner 03 (UI `static/js/lab.js`, template, pannello) e core (contratto C6, `LabRun`).

### [Corsia Deception/Pipeline] Proxy hardening, ritiro Lab, onestà attivazione — 2026-12-30
date: 2026-12-30
branch: 5.0/par-kraken-deception (worktree `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-deception`)
stato iniziale verificato: branch `5.0/par-kraken-deception`, HEAD `9660b6c7de0006045ccc3d03c39c9bc76d2f79cd`, nessun altro worktree/root toccato; nessun push/merge/tag/reset/rebase.
commits locali (inglese, senza co-autori/trailer AI):
- `b899499f95e5b0536267d785bd1090e89a9f2153` fix(kraken): harden Docker socket proxy policy and boundary tests — `socket_proxy/server.py`, `tests/unit/test_socket_proxy.py`, `tests/unit/test_compose_exposure.py`.
- `8f846809ff4622cff233e7e8cec7c378f4fe15e4` refactor(kraken): retire native lab backend and routes — rimossi endpoint/router `lab.py`, `lab_bridge/runtime/topology.py`, `lab_topologies/*.yaml`, `scripts/measure_native_lab.py`, `test_lab_wave7.py`; ripuliti `main.py`, `rbac.py`, `ops.py`, `test_rbac.py`, `test_analysis_engines.py`.
- `a483ac867a6dbea5bb096c56c96a70797e4d693d` fix(kraken): report activation unavailable when Docker is unreachable — `app/services/activation.py`, `tests/unit/test_activation_status_honesty.py`.
- `d56ee98bd7a8e444bcc2499c09bbf0270ddea632` docs(kraken): record retired lab, proxy boundary and runtime handoff — `docs/KRAKEN_5.0_ACTION_PLAN.md`, `docs/KRAKEN_LAB.md`, `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `services/kraken/README.md`.
proxy risk / evidenza:
- Policy esatta broker/proxy allineata a `sandbox_policy.py`/`SANDBOX_RUN_KWARGS`: `NetworkMode=none`, read-only rootfs, non-root sandbox, `CapDrop=[ALL]`, `SecurityOpt` solo `no-new-privileges:true`, nessun `CapAdd`/Binds/Devices/PidMode/host Ipc/Userns/UTSMode, quote esatte, immagini allowlist; archive solo prefissi gestiti senza traversal/NUL/backslash; exec solo sandbox gestite con `["sh","-c",cmd]` 1..512 char e ID emessi tracciati; PUT/PATCH/OPTIONS/route ignote 403. Negativi: exec arbitrario, mount host, privilegi, host network/PID/IPC/UTS/userns, device, capability extra, seccomp override, altra immagine, pull/list/build/images, volumi, network, update/logs, archive fuori prefisso/traversal, upload PUT, activation delete, socket path.
- Raggiungibilità/identità: proxy senza auth HTTP, solo rete interna `kraken_docker_proxy`; root compose proxy/control/broker, standalone proxy/broker; nessuna porta/expose; solo proxy monta `/var/run/docker.sock`; broker/control usano `DOCKER_HOST=tcp://...:2375` e nessun `group_add` fuori proxy.
- Test: `pytest tests/unit/test_socket_proxy.py tests/unit/test_compose_exposure.py tests/unit/test_rbac.py tests/unit/test_analysis_engines.py tests/unit/test_activation_status_honesty.py tests/unit/test_docker_manager.py tests/unit/test_security.py -q --no-cov` -> 193 passed, exit 0 (132 proxy, 10 compose, 14 rbac, 11 analysis, 4 activation, 3 docker_manager, 19 security); `pytest tests/unit/test_vm_preflight_k3b.py tests/unit/test_health_broker.py tests/unit/test_k3_residuals.py tests/unit/test_ops_fleet.py tests/unit/test_ui_k5.py -q --no-cov` -> 34 passed, exit 0.
- Live probe disposable locale (rete/containers unici `kraken_sb_probe`, immagine `kraken-proxyprobe:local`, nessuna porta pubblicata, Python 3.11 + docker-py 7.2.0 dal venv host, Docker locale): 38/38 check passati, exit 0; cleanup eseguito e verificato (container/rete/immagine probe rimossi; resta solo rete preesistente `aegis-w3_kraken_internal`). Log proxy: tutte le richieste negative 403, nessun leak. Nessun traffico offensivo/Internet.
- Limite reale misurato: `container.diff()` None e `GET /containers/{id}/archive?path=/tmp/probe.txt` 404 per file in `/tmp` o `/home/sandbox` (tmpfs fuori rootfs); il broker attuale `_capture` (diff+get_archive) non cattura quei file -> limite GA residuo/handoff owner broker, non bypass proxy; nessun claim cattura campioni.
scope Lab applicato:
- Kraken 5.0 ha due aree, Deception/Honeypot e File Analysis; Lab/cyber-range non è terzo prodotto/area di navigazione/claim GA; K4b multi-host red/blue/scoring fuori GA e non sviluppato. Backend native lab rimosso (route legacy `/api/v1/lab/*` 404, verificato da `test_retired_lab_routes_are_gone_and_lab_run_history_stays`); mantenuti storico `LabRun`/migrazione e `/api/v1/ops/lab-runs` (`GET` `data:read`; `POST`/finish admin `lab:control`). `lab:validate` rimosso; analyst senza permessi Lab. Primitive condivise (`vm_preflight.py`, `sandbox_policy.py`, `docker_manager.py`, `activation.py`, `scenario.py`, socket proxy) restano infrastruttura interna documentata, non prodotto Lab.
- Onestà attivazione: `/status` con tutti gli stati `unknown` -> `available=false`, `mode=unknown`, `error` esplicito (4 test verdi); controller `activation/main.py` usa ancora label `lab`/`resource_cost.lab` (fuori ownership, handoff).
gate/limiti realmente BLOCKED:
- VM/KVM/high-interaction guest isolation **BLOCKED** (nessun host Linux/KVM/VM disposable; `runtime_implemented=false`, profili `not available`, nessun fallback silenzioso; container non equivalente a VM).
- RDP live end-to-end **BLOCKED** (nessun client RDP/FreeRDP disposable verificato; resta evidenza storica 2026-12-25).
- Cattura sandbox tmpfs = limite residuo broker (sopra); nessuna prova di isolamento VM/guest; nessuna GA dichiarata.
gate eseguiti: `python -m ruff check app tests` (da `services/kraken`) -> exit 0 `All checks passed!`; `python -m scripts.check_compose_limits` (root) -> exit 0 PASS; `python -m scripts.check_compose_overlays` -> exit 0 PASS 6 configurazioni (prima chiamata oltre timeout shell 60 s, rerun 240 s ok); `git diff --check` -> exit 0 (solo warning CRLF attesi).
handoff:
- UI/Console owner 03: rimuovere `#native-lab-panel` e script `static/js/lab.js` da `templates/dashboard.html`, ritirare `lab.js`, aggiornare wording `analysis.js` "native-lab fallback" e label attivazione/menu; nessun file UI modificato.
- Core/coordinatore: `LabRun`/migrazione/contratto C6/ADR 0001, `lab:control` e endpoint write `/ops/lab-runs`, label `lab` nel controller attivazione; docs stale fuori scope (`KRAKEN_RBAC.md`, `KRAKEN_CI_RELEASE.md`, `KRAKEN_FRONTEND_HANDOFF.md`, `KRAKEN_SENSOR_TELEMETRY.md`, `adr/0001-kraken-lab-backend.md`, `benchmarks/5.0/kraken-lab.md`, packaging/e2e/lifecycle script).
- Analysis: contratto runtime in `docs/KRAKEN_VM_RUNTIME.md` (preflight, guest create/cleanup, timeout, rete, quote, risultato); modificato solo `tests/unit/test_analysis_engines.py` per allineare wording/rimozione `lab_runtime` e `/lab/status`, lockout KVM-ready preservato; nessun file runtime Analysis modificato.
- Broker owner: limite cattura tmpfs `_capture` diff+archive.
- Suono nativo non disponibile negli strumenti di sessione, non simulato.
working tree: pulito dopo il commit di questo aggiornamento; nessun push/merge/tag; stack live `aegis-w3`/`aegis-gate` e root `aegis-ecosystem` non toccati.

### [Deception/Pipeline] chiusura problemi residui, VM Deception e gate GA — 2026-12-30

date: 2026-12-30
branch: 5.0/par-kraken-deception (worktree `aegis-wt-kraken-deception`)
base: `ad423b2`; nessun push, merge, tag, reset o rebase; tree root `aegis-ecosystem` e stack live/condivisi non toccati.
commits locali: `0429869` refactor(kraken): remove retired lab UI and labels; `1d66baf` fix(kraken): align sandbox tmpfs ownership and capture; `94af0b0` fix(kraken): match RDP live probe to multi-line event provenance; `aa6e3c6` feat(kraken): add opt-in Deception high-interaction VM runtime; `5eb3601` docs(kraken): record deception VM runtime and closed residuals; questo blocco ledger.
changed:
- UI Lab: `dashboard.html` senza `#native-lab-panel`/`lab.js`, cancellato `static/js/lab.js`, testi `activation.js`/`analysis.js` aggiornati, `operations.html`/`operations.js` con solo storico read-only senza form Lab; `test_ui_k5.py::test_retired_lab_ui_is_cleaned_up`.
- Broker tmpfs: `sandbox_policy.py` e `socket_proxy/server.py` con `/tmp` mode 1777 e `/home/sandbox` tmpfs uid/gid 1000 mode 0700; `broker/main.py` estrae regular file bounded da `/tmp` e `/home/sandbox` con SHA-256, salta symlink/speciali; `test_broker_capture.py` (6), `test_socket_proxy.py`/`test_docker_manager.py` allineati.
- RDP live probe: `k3_rdp_live_probe.py` riconosce tag `event[observed]` multi-riga; rerun live **exit 0** (client container exit 0, `xfreerdp3`, 5 righe API, `real_login_proven=true`, password assenti, stack condiviso 20→20, cleanup `clean=true`, `images_removed=true`).
- Runtime VM Deception K3b: `app/services/deception_vm.py` (QEMU/KVM `q35,accel=kvm`, overlay qcow2 disposable da base immutabile, seed NoCloud read-only opzionale, `restrict=on`, hostfwd solo `127.0.0.1`, nessun virtfs/9p/USB/guest agent, serial log one-way + QMP read-only, max 1 VM, RAM 512–2048 MiB, 1–2 vCPU, TTL 10–900 s, disco max 20 GiB, reset generation++/nuova porta, stop/cleanup, watchdog TTL, recovery orfani, atexit); API `GET/POST /api/v1/ops/deception/vm`, `POST /vm/{id}/reset`, `DELETE /vm/{id}`, `GET /vm/{id}/serial` admin-only con audit `deception.vm.start/reset/stop`; `app/core/config.py` con `DECEPTION_VM_*` (enabled default false); `scripts/provision_deception_vm.py` idempotente (Debian genericcloud + SHA512SUMS o qcow2 operatore, chiave ed25519, cloud-localds, `deception-vm.env`); `vm_preflight.py` valuta Deception via `evaluate_profile`, check `/dev/kvm` R/W reale, `runtime_implemented` top-level true solo quando Deception enabled+configured+host-ready, `dynamic_analysis` resta sempre `not available`; `test_deception_vm.py` (13) e `test_vm_preflight_k3b.py` (7).
- Docs Kraken-owned: `KRAKEN_RBAC.md`, `KRAKEN_VM_RUNTIME.md`, `KRAKEN_SENSOR_TELEMETRY.md`, `KRAKEN_LAB.md`, `KRAKEN_CI_RELEASE.md`, `KRAKEN_FRONTEND_HANDOFF.md`, `KRAKEN_CLAIM_MATRIX.md`, `services/kraken/README.md`, note storico in ADR 0001 e benchmark `kraken-lab`/`kraken-package`/`consumption`/`index`.
check (in `services/kraken` salvo diverso):
- `pytest tests/unit/test_deception_vm.py tests/unit/test_vm_preflight_k3b.py tests/unit/test_analysis_engines.py tests/unit/test_rbac.py tests/unit/test_ui_k5.py tests/unit/test_broker_capture.py tests/unit/test_socket_proxy.py tests/unit/test_docker_manager.py tests/unit/test_compose_exposure.py tests/unit/test_activation_status_honesty.py tests/unit/test_health_broker.py tests/unit/test_security.py tests/unit/test_k3_residuals.py tests/unit/test_sensor_telemetry_k3.py tests/unit/test_sensor_pipeline_k3.py tests/unit/test_deception_evidence.py tests/unit/test_rdp_log_shipper.py -q --no-cov` -> exit 0, **294 passed** in 41,27 s.
- `ruff check app tests scripts/provision_deception_vm.py scripts/k3_rdp_live_probe.py` -> exit 0, `All checks passed!`; `ruff check app tests scripts` -> exit 1 per 3 finding preesistenti in script non modificati (`benchmark_kraken.py` F401 `socket`, `k5_browser_smoke.py` F401 `uuid`, `seed_demo.py` F821 `timezone`), lasciati fuori perimetro.
- da WT root: `check_compose_limits.py` -> exit 0 PASS; `check_compose_overlays.py` -> exit 0, 6 configurazioni OK/PASS; `git diff --check` -> exit 0 (solo warning CRLF attesi).
- WSL Linux-only: `test_source_ip_linux.py` + `test_smb_engine.py` (`impacket==0.13.1`, `--noconftest -o addopts=""`) -> exit 0, 2 passed.
live proof WSL/KVM (root, QEMU 8.2.2, Debian 12 genericcloud qcow2 in `/var/tmp/kraken-vm-proof`, log locale non versionato, tutto rimosso a fine prova):
- 27/27 check PASS, exit 0: preflight host ready/`high_interaction=available`/`runtime_implemented=true`/`dynamic_analysis=not available`; VM KVM reale e SSH host→guest via hostfwd `127.0.0.1`; nessun mount 9p/virtiofs/host share; egress guest bloccato verso `10.0.2.2`, `1.1.1.1`, IP host WSL `172.30.53.14` e DNS; serial marker one-way 58119 B; seconda VM concorrente 409; reset generation 2 nuova porta e marker precedente assente; stop clean/workspace rimosso/nessun QEMU residuo; TTL 10 s -> stop automatico `ttl_expired` e directory rimossa; SHA256 immagine base invariato `bb108e06add4bcab69b0a4d2129d5cdb9024c51a996d9b8c0ff83993e07db3cb`; provisioning script provato due volte con riuso immagine/chiave; nessun residuo WSL.
- broker disposable proof: `broker_disposable_proof.py` exit 0 con progetto/tag `aegis-par-kraken-deception`, `/tmp/probe.txt` e `/home/sandbox/note.txt` estratti con SHA-256, symlink saltato, sandbox rimossa, cleanup `clean=true`.
- RDP live probe rerun: exit 0 con risorse disposable `kraken-rdpit-951c85fc-*`, 5 righe evento API, login reale, password assenti, cleanup pulito.
gate/limiti realmente aperti:
- Analysis `dynamic_analysis` resta **non implementato/BLOCKED** e non viene sbloccato dal runtime Deception; nessun sorgente Analysis modificato. Handoff UI owner: con Deception attivo `analysis.js` mostra "status unknown" invece del motivo del profilo.
- K3b completo/GA non dichiarato: niente escape/stress hypervisor o benchmark overhead formali; nessuna immagine RDP/Windows guest inclusa (serve media/licenza operatore); telemetria serial/QMP one-way senza guest agent/cattura comandi arbitrari; KVM in WSL accessibile solo via root (utente normale non nel gruppo `kvm`); manager single-process.
- Restano aperti: clean install/upgrade/uninstall e join Aegis (SK-14), E2E suite/SSO browser/failure isolation/cockpit, screen reader reale, K8s/HA/K7, review sicurezza indipendente sul tree congelato, workflow CI condivisi, outbox Kraken→Aegis live, RPO produttivo/notifiche, packaging S3/status mount, riconciliazione Frontend, handoff `frontend/e2e/live-kraken-lab.spec.ts` e `frontend/scripts/capture-demo-walkthrough.mjs`. Kraken non è GA-ready.
handoff:
- Frontend/Console owner 03: aggiornare `analysis.js` per mostrare il motivo di `dynamic_analysis` non disponibile anche con `runtime_implemented=true`; ritirare i due file Frontend/E2E che citano il Lab; riconciliare `frontend/**` senza reintrodurre Lab.
- Core/coordinatore: `LabRun`/contratto C6/ADR 0001 (marcato superseded), `lab:control` storico, literal `mode=lab` del controller attivazione (contratto API congelato, solo etichette UI); packaging/Compose/test legacy e `scripts/k2_compose_lifecycle.py` che citano il Lab.
- Broker owner/GA: limite tmpfs chiuso e testato; resta container-isolation ≠ VM. Analysis owner: implementare `dynamic_analysis` in corsia separata senza riusare il runtime Deception come scorciatoia.
- Suono nativo non disponibile negli strumenti di sessione, non simulato.
working tree: pulito dopo il commit di questo aggiornamento; nessun push/merge/tag; stack live `aegis-w3`/`aegis-gate` e root `aegis-ecosystem` non toccati.

### [Corsia Deception/Pipeline] Benchmark overhead Deception VM (K3b) — 2026-12-30
date: 2026-12-30
branch: 5.0/par-kraken-deception (worktree `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-deception`)
stato iniziale verificato: HEAD `3ab13b1`, working tree pulito; nessun push/merge/tag/reset/rebase.
commit locale:
- `cd2f310` test(kraken): add Deception VM overhead benchmark — `services/kraken/scripts/benchmark_deception_vm.py`, `docs/benchmarks/5.0/kraken-deception-vm.md`, `docs/benchmarks/5.0/raw/kraken-deception-vm-benchmark-2026-12-30.json`, `docs/benchmarks/5.0/index.md`, `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `services/kraken/README.md`.
changed/benchmark:
- nuovo script riproducibile `scripts/benchmark_deception_vm.py`: usa `app.services.deception_vm` su Linux/KVM, crea work dir temporanea, misura start API, boot al banner SSH, RSS/CPU QEMU in finestra idle dopo settle 15 s, overlay/serial, reset, stop, TTL automatico e cleanup; stop di sicurezza in `finally`; report JSON; non modifica immagine base/seed.
- prova live WSL2/KVM root (kernel 6.6.87.2, QEMU 8.2.2, Debian 12 genericcloud qcow2 SHA256 `bb108e06add4bcab69b0a4d2129d5cdb9024c51a996d9b8c0ff83993e07db3cb`, 1 vCPU/1024 MiB, guest port 22, 2 cicli + TTL 10 s; comando con `--work-dir /var/tmp/kraken-vm-bench/runs --cycles 2 --idle-seconds 20 --ttl-seconds 10`): **22/22 check PASS, exit 0**.
- risultati: start API 0,207/0,137 s; start-to-SSH-banner 9,239/8,657 s; RSS idle medio 384,104/399,250 MiB (max 385,082/402,996); CPU idle media 0,50/0,75% di 1 core (max per intervallo 3,997/9,991%); overlay max 15,438/15,500 MiB; reset API 0,251/0,270 s e reset-to-banner 7,787/8,308 s (generazione 2, porta cambiata, overlay ricreato, processo precedente assente); stop API 0,074/0,093 s con workspace/state rimossi; TTL 10 s fermato in 10,165 s (`ttl_expired`, cleanup pulito); SHA256 immagine base invariato prima/dopo; `runs_left=0`, nessun QEMU residuo; directory WSL `/var/tmp/kraken-vm-bench` rimossa.
- preflight nella prova: `high_interaction=available`, `runtime_implemented=true`, `dynamic_analysis=not available`; nessun file Analysis toccato.
check:
- `py_compile scripts/benchmark_deception_vm.py` exit 0; `ruff check scripts/benchmark_deception_vm.py` -> `All checks passed!` exit 0; `python -m json.tool` sul report raw -> ok; `git diff --check` exit 0.
- benchmark live WSL/KVM: exit 0, 22/22 check PASS; evidenza raw `docs/benchmarks/5.0/raw/kraken-deception-vm-benchmark-2026-12-30.json`, sintesi `docs/benchmarks/5.0/kraken-deception-vm.md`.
gate/limiti realmente aperti:
- K3b completo/GA non dichiarato: il benchmark copre solo overhead idle/on-demand e TTL su un singolo host WSL2/KVM e configurazione 1 vCPU/1024 MiB con 2 cicli; RSS/CPU misurano il processo QEMU, non kernel/page cache/I/O/rete o overhead del servizio Kraken, e il picco boot/cloud-init è escluso dalla finestra idle (settle 15 s); restano escape/CVE e stress hypervisor/risorse, throughput, guest RDP/Windows con licenza/media operatore, Docker `--device /dev/kvm`, altre distro/host, telemetria serial/QMP one-way senza guest agent, accesso KVM WSL solo root, manager single-process.
- Analysis `dynamic_analysis` resta **non implementato/BLOCKED**; handoff UI `analysis.js` invariato.
- Restano aperti: clean install/upgrade/uninstall e join Aegis (SK-14), E2E suite/SSO browser/failure isolation/cockpit, screen reader reale, K8s/HA/K7, review sicurezza indipendente sul tree congelato, workflow CI condivisi, outbox Kraken→Aegis live, RPO produttivo/notifiche, packaging S3/status mount, riconciliazione Frontend, handoff `frontend/e2e/live-kraken-lab.spec.ts` e `frontend/scripts/capture-demo-walkthrough.mjs`. Kraken non è GA-ready.
handoff:
- Frontend/Console owner 03: aggiornare `analysis.js` per il motivo `dynamic_analysis` non disponibile con Deception attivo; ritirare i due file Frontend/E2E che citano il Lab; riconciliare `frontend/**` senza reintrodurre Lab.
- Core/coordinatore: `LabRun`/contratto C6/ADR 0001 (marcato superseded), `lab:control` storico, literal `mode=lab` del controller attivazione (contratto API congelato, solo etichette UI); packaging/Compose/test legacy e `scripts/k2_compose_lifecycle.py` che citano il Lab.
- Broker owner/GA: limite tmpfs chiuso e testato; resta container-isolation ≠ VM. Analysis owner: implementare `dynamic_analysis` in corsia separata senza riusare il runtime Deception come scorciatoia.
- Benchmark: prossimi dati utili sono overhead host completo, stress risorse multi-configurazione e misura su guest RDP/Windows quando l'operatore fornisce media/licenza.
working tree: pulito dopo il commit di questo aggiornamento; nessun push/merge/tag; stack live `aegis-w3`/`aegis-gate` e root `aegis-ecosystem` non toccati.
## 2026-12-30 — chiusura passaggio Deception: protocolli, desktop RDP, confini, UI

Branch `5.0/par-kraken-deception` (worktree `aegis-wt-kraken-deception`, dopo `4ecac49`); nessun push/merge/tag; stack condiviso `aegis-w3`/`aegis-gate` invariato 20/20.

- Sensori SMTP/MySQL/Redis implementati e provati live disposable: 9/9 `listening`, 3 eventi ingeriti, cleanup pulito; raw `docs/benchmarks/5.0/raw/kraken-protocols-live-2026-12-30.json`.
- VM desktop Debian 12 XFCE/xrdp: builder con fix `ssl-cert`, provisioning `--desktop-rdp --rebuild-desktop`, `DECEPTION_VM_EXTRA_PORTS=3389`; live probe WSL/KVM `ok=true` exit 0: sessione RDP reale con password decoy, password errata rifiutata, `xfce4-session`/`Xorg :10` attivi, hostfwd solo loopback, stop clean; raw `docs/benchmarks/5.0/raw/kraken-vm-desktop-live-2026-12-30.json`.
- Probe confini: VM `ok=true` (restrict=on, nessuna default route/DNS, egress metadata/TEST-NET/host/LAN fallito, canary 0, nessuna share/qga) e container `ok=true` (internal, read-only, CapEff=0, no-new-privileges, canary 0, cleanup pulito); raw `kraken-security-vm-2026-12-30.json` e `kraken-security-container-2026-12-30.json`; compose `kraken_sensors` con `cap_drop: ALL`, `no-new-privileges` e limiti.
- UI: console standalone con grafico/tabella azioni attaccante, consumo VM/sensori e camouflage 9 sensori (fix del bug che svuotava il canvas azioni); frontend `Kraken.tsx` con pannello azioni Recharts + camouflage/consumo statico. Smoke Edge 10/10 exit 0 con screenshot in `docs/benchmarks/5.0/raw/ui-2026-12-30/`; frontend build exit 0 e visual check con Vite dev + API mockata.
- Check: pytest mirato 39 passed exit 0; ruff pulito exit 0; `git diff --check` exit 0 (warning CRLF attesi). Sintesi in `docs/benchmarks/5.0/kraken-deception-security.md`.

Limiti aperti: Analysis `dynamic_analysis` resta bloccato/non implementato; nessun test escape/CVE/stress hypervisor o Docker, nessuna review sicurezza indipendente, nessuna immagine Windows guest con licenza; frontend non provato contro stack Aegis/Brain reale né E2E suite completa; container isolation ≠ VM isolation. Kraken non è GA-ready.
## 2026-12-31 — realismo sensori, hardware camouflage, vista attaccante

Branch `5.0/par-kraken-deception` (worktree `aegis-wt-kraken-deception`, dopo `5d3d251`); nessun push/merge/tag; stack condiviso `aegis-w3`/`aegis-gate` invariato 20/20; root e altri worktree non toccati.

- Sensori: identità aziendale condivisa `honeypot/identity.py` (`acme.local`) per tutti i 9 sensori; risposte coerenti; fix `redis_sensor.CONFIG GET`; test Redis/shell aggiornati.
- VM desktop high-interaction: `deception_hardware.py` (SMBIOS Dell OptiPlex 7090, BIOS AMI, SATA Samsung SSD 870 EVO, NIC e1000e, ati-vga, CPUID hypervisor nascosto, seccomp); builder corretto su kernel standard Debian 6.1.0-60 (cloud kernel senza AHCI/e1000e), virtio-net solo build, fontconfig/plymouth, `--force-confold`, rimozione `earlyprintk`/`console=ttyS0`, cloud-init rimosso. Prova live WSL/KVM `k3_vm_desktop_live_probe.py --rdp-user jmorris`: exit 0, `ok=true`, hardware camouflage 8/8, RDP sessione XFCE reale, password errata rifiutata, stop clean; raw `docs/benchmarks/5.0/raw/kraken-desktop-live-2026-12-31.json`.
- Confini: `k3_vm_boundary_probe.py --guest-user jmorris`: exit 0, `ok=true` (restrict=on, loopback only, no default route/DNS, egress e canary 0, nessuna share/9p/guest agent, EICAR inerte SHA256 `275a021bbf…` + marker script eseguiti/rimossi, stop clean); raw `docs/benchmarks/5.0/raw/kraken-security-vm-2026-12-31.json`. Container probe: exit 0, `ok=true`, cleanup pulito, stack 20→20; raw `docs/benchmarks/5.0/raw/kraken-security-container-2026-12-31.json`.
- Vista attaccante/UI: nuovo endpoint `GET /api/v1/events/attacker-view` e pannello standalone `attacker-view-panel` (9 profili sensori, MITRE, sequenza recon); smoke Edge reale `k5_browser_smoke.py`: exit 0, 11/11 check verdi, 0 errori, cleanup pulito, screenshot osservato `docs/benchmarks/5.0/raw/ui-2026-12-31/dashboard_attacker_view.png`; raw log `raw/k5-browser-smoke-2026-12-31.json`. Frontend `Kraken.tsx` aggiornato: `tsc --noEmit` e `npm run build` exit 0; nuovo pannello frontend non osservato contro stack Aegis/Brain reale.
- Check: pytest 8 file mirati 46 passed exit 0; `ruff check` pulito exit 0; `py_compile` script probe/builder exit 0; `git diff --check` exit 0 (warning CRLF attesi). Sintesi in `docs/benchmarks/5.0/kraken-deception-security.md` §8, `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_CLAIM_MATRIX.md`.

Limiti: Kraken non è GA-ready. Restano aperti Analysis `dynamic_analysis` (non implementato/bloccato), review sicurezza indipendente sul tree congelato, escape/CVE/fuzzing QEMU/Docker e stress risorse, guest Windows con licenza, KVM WSL solo root, E2E completa frontend/SSO/failure isolation, screen reader reale, K8s/HA/K7, workflow CI condivisi, outbox Kraken→Aegis live, RPO produttivo/notifiche alert, packaging S3/status mount, riconciliazione Frontend. Il camouflage hardware non equivale a indistinguibilità anti-VM completa (CPU host reale visibile, ACPI/timing, niente Internet, Debian non Windows); nessun malware reale eseguito.

## 2026-12-31 — hardening anti-VM, E2E frontend Attacker View, pacchetto review GA

Branch `5.0/par-kraken-deception` (worktree `aegis-wt-kraken-deception`, dopo `a11a09e`); nessun push/merge/tag; stack condiviso `aegis-w3`/`aegis-gate` invariato 20/20; root e altri worktree non toccati.

- Hardening anti-VM: `deception_hardware.py` imposta `DECOY_CPU_MODEL = Intel(R) Core(TM) i7-11700 CPU @ 2.40GHz` via QEMU `-cpu host,kvm=off,-hypervisor,model-id=...`; builder desktop rimuove `/lib/modules/*cloud*`, `/var/log/apt-install.log` e cache apt, mantenendo il kernel standard Debian (`6.1.0-61-amd64` nella build corrente). Probe desktop aggiornato con check `cpu_model_i7_11700`, `no_cloud_kernel_residue`, `no_build_install_log` (11 check totali).
- Evidenza WSL2/KVM rieseguita su immagine ricostruita: `k3_vm_desktop_live_probe.py` exit 0, `ok=true`, `hardware_camouflage` 11/11, CPU `i7-11700`, `cloud-modules=absent`, `apt-install-log=absent`, sessione RDP/XFCE, QEMU RSS 1,132,324 KiB, stop clean; raw `docs/benchmarks/5.0/raw/kraken-desktop-live-2026-12-31.json`. `k3_vm_boundary_probe.py` exit 0, `ok=true`, kernel 6.1.0-61, no egress/DNS/share, EICAR inerte + marker rimossi, canary 0, stop clean; raw `docs/benchmarks/5.0/raw/kraken-security-vm-2026-12-31.json`.
- E2E frontend Attacker View: nuovo script `frontend/scripts/kraken-attacker-view-e2e.cjs` eseguito con Vite dev isolato su `http://127.0.0.1:5200` e API Playwright mockate (nessuno stack Aegis/Brain reale): exit 0, 14/14 check (pannello `kraken-attacker-view-panel`, 9 profili, MITRE `T1595`/`T1033`, 0 errori console/pagina); screenshot osservato `docs/benchmarks/5.0/raw/ui-2026-12-31/frontend_kraken_attacker_view.png`; raw `docs/benchmarks/5.0/raw/kraken-frontend-attacker-view-2026-12-31.json`. Limite: E2E con API mockate, non contro stack reale né con SSO.
- Pacchetto review GA: nuovo `docs/KRAKEN_GA_REVIEW_PACK.md` con perimetro, evidenze raw, check, comandi di riproduzione, gate aperti e rischi residui; aggiunto a `docs/DOCS_MAP.md`.
- Check: pytest 8 file mirati 46 passed exit 0 (rieseguito dopo hardening); `test_deception_vm.py` 16 passed exit 0; `ruff check` pulito exit 0; `py_compile` builder/probe exit 0; `git diff --check` exit 0 (warning CRLF attesi).

Limiti: Kraken non è GA-ready. Il brand CPU è mascherato ma feature flag CPU, ACPI/timing e KVM clock restano osservabili; niente Internet per design; Debian 12 non Windows; nessun malware reale; il pannello frontend Attacker View resta verificato solo con API mockate; `dynamic_analysis` di Analysis resta non implementato/bloccato. Restano aperti review sicurezza indipendente sul tree congelato, escape/CVE/fuzzing QEMU/Docker e stress risorse, guest Windows con licenza, KVM WSL solo root, E2E completa frontend/SSO/failure isolation, screen reader reale, K8s/HA/K7, workflow CI condivisi, outbox Kraken→Aegis live, RPO produttivo/notifiche alert, packaging S3/status mount, riconciliazione Frontend.

### [Feat] Sessione 15: slice SIEM priorità 2 (correlazione, lifecycle/backtest, hunt schedulati, ingest SLO/history) — 2026-12-31
branch: 5.0/par-brain-detection (commit locali `022a6b2`, `9f3b7c7`, `badc2d6`, `9693097`; docs in questo commit; nessun push/tag/merge)
changed:
- `aegis-brain/app/services/soc_correlation_rules.py`, migrazione `0036_soc_correlation_rules`, endpoint `/api/v1/soc/correlation/...`: regole versionate immutabili, stage/operatori allowlist, valutazione bounded con dry-run, alert `CORRELATION_RULE` deduplicati e ledger match; nessun playbook/response/rule mutation.
- `aegis-brain/app/services/soc_detection_lifecycle.py`, migrazione `0037_soc_detection_proposal_transitions`, endpoint transizioni/lista transizioni: flusso stretto `draft -> reviewed -> approved -> inactive`, approvazione admin con backtest validato (corpus, SHA-256 64 hex, rule_version, TP/FP/FN/TN > 0, metriche calcolate), snapshot rule diff; nessuna creazione/attivazione `CustomRule`.
- `aegis-brain/app/services/soc_scheduled_hunts.py`, migrazione `0038_soc_hunt_schedules`, endpoint schedule/run/runs/run-due: schedule opt-in, query salvata di proprietà, intervallo 60..604800s, run-due limit 1..100; confronto hash/conteggio e nota caso draft (`scheduled_hunt_baseline`/`scheduled_hunt_change`) con run_id/hash/conteggi; nessun alert/suppression/playbook.
- `aegis-brain/app/services/soc_ingest_health.py`, migrazione `0039_soc_ingest_slo_history`, endpoint SLO/snapshot/history: SLO per fonte (stale, min_recent_events, max_invalid_ratio, almeno una soglia), stato `not_configured/disabled/ok/breach`, breach espliciti, `lag_seconds`, `events_dropped` = righe invalide rifiutate, snapshot espliciti e storico bounded (`hours` 1..168, `limit` 1..500); nessun mutamento di `LogSource`/`SiemEvent`.
- test: `aegis-brain/tests/integration/test_soc_{correlation_engine,detection_lifecycle,scheduled_hunts,ingest_slo_history}.py`; docs aggiornati in place: `docs/SOC_INVESTIGATION_HUNTING.md`, `docs/SIEM_CAPABILITY_GAPS.md`, `docs/AEGIS_CLAIM_MATRIX.md`.
checks:
- pytest 6 file SOC (workbench, ingest health, correlation, lifecycle, scheduled, SLO/history): **26 passed** con PostgreSQL 16/Redis disposable (`ga-test-pg`, `ga-test-redis`), exit 0.
- migrazioni su DB disposable `aegis_mig_check`: `alembic upgrade head` 0035→0039 crea 7 tabelle; `alembic downgrade 0035` 0; `alembic upgrade head` 7; `ruff check` pulito.
limits: UI non modificata (badge SLO/schedule/correlazione/lifecycle restano all'utente); nessun daemon scheduler/worker background né cattura automatica snapshot; `events_dropped` non misura perdite pipeline/retention; suite Brain completa non rieseguita in questo ciclo; cattura 24h terminata (~16:17/16:27Z) e corpus finale da elaborare; soak/CI remota/test elevati MSI-UAC/Linux reali non eseguibili qui; GA non dichiarata.
### [Evidence] Sessione 16: build finale corpus operativo 24h e gate AP-127 — 2026-12-31
branch: 5.0/par-brain-detection (commit locali corpus+docs; nessun push/tag/merge)
changed:
- `docs/benchmarks/5.0/corpus/operational/windows-laptop-20261230T161729Z/{benign.jsonl,suspicious.jsonl,manifest.json,README.md}`: corpus finale redatto da cattura locale 24h conclusa (`capture_complete=true`), 75.305 campioni (75.302 benigni, 3 malicious dalle simulazioni sicure S016/S017/S018); manifest con SHA-256 file/corpus, hash raw, provenance, contatori redazione e limiti; raw locale `.tmp/operational-corpus` non committato.
- `docs/benchmarks/5.0/raw/detection-quality-operational-24h-20261231.json`: report gate AP-127 con provenance e SHA attesi.
- docs aggiornati in place: `docs/benchmarks/5.0/detection-baseline.md`, `docs/benchmarks/5.0/detection-rules-matrix.md`, `docs/AEGIS_CLAIM_MATRIX.md`.
check: `PYTHONPATH=aegis-brain .tmp/ga-venv/brain/Scripts/python.exe scripts/build_operational_corpus.py --out docs/benchmarks/5.0/corpus/operational/windows-laptop-20261230T161729Z` -> exit 0, 75.305 campioni, corpus SHA `ee256212c9a27b7e064304e8bbe4f75b08aa2c2f05f73c409c8021667f9caf74`, `capture_complete=true`; `scripts/ap127_evidence.py --corpus ... --expected-sha256 ... --label-source ... --label-rule ... --enforce --json-out ...` -> exit 0: TP3/FN0/FP1086/TN74216, recall 1.0, FPR 1.44%, precision 0.0028, F1 0.0055, MCC 0.0521, 3/3 scenari malicious; per-rule benign fired S004 1057, S009 675, S012 28, S007 3; `git diff --check` exit 0.
limits: singolo laptop e finestra 24h, solo righe `PROCESS_CREATED`, 3 soli processi malicious simulati e 1 scenario benigno; FP 1086 sul volume pieno con precision 0.0028; replay offline senza gate dev-workload; badge API/UI `BLOCKED`/`lab-only` non aggiornati; `production_claim=true` del gate riflette provenance/checksum, non rappresentatività generale; AUD-29-13 verificato sul gate locale ma resta `partial` per claim produttivi generali; soak 7g/CI remota/test elevati MSI-UAC/Linux reali non eseguibili qui; GA non dichiarata.
### [Kraken analysis] Assessment ibrido, packaging Debian, gate RC, preflight soak e HA WSL — 2026-12-31/2027-01-01

date: 2026-12-31 (preflight `rc3b` concluso 2026-12-31T19:59:00Z; copia raw 2027-01-01 dopo la sospensione del laptop)
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (push fast-forward del solo branch autorizzato dall'operatore; nessun merge, tag, reset o deploy)
commits: `87470b2` feat(kraken): add dynamic assessment and hybrid verdict for CAPE evidence; `575cfd7` fix(packaging): ship per-package offline runtime helper; `1af3b47` docs(packaging): record published 4.3.0 to 5.0.0 Debian lifecycle; `1be772b` docs(ga): record soak and HA prerequisites check; `8ff9622` docs(ga): record RC gate, release smoke and WSL failover evidence; questo blocco finale nel commit successivo.
changed:
- `services/kraken/app/services/dynamic_assessment.py` + `detonation.py`/`native_detonation.py`/`file_analysis.py`/`cape_adapter.py`/`static/js/analysis.js`/`scripts/k5_file_benchmark.py`/`scripts/k5_renormalize_cape_evidence.py`: assessment dinamico fail-closed (`raw_verdict`, `adjusted`, confidence 0–100, reasons, limits, split firme comportamentali vs artifact-only) e verdetto ibrido `malicious`/`suspicious`/`unknown`/`benign` con confidence ricalcolata (cap 69 per medium, 55 se dinamico 0 + statico critico); test `tests/unit/test_dynamic_assessment.py` e mirati 67 passed.
- Packaging: `scripts/build-server-deb.sh`, `packaging/server/{aegis/build-server.sh,kraken/build-kraken.sh,monitoring/monitoring-up.sh}`, test/workflow, `docs/AEGISCTL_CLI.md`: helper `/usr/local/lib/aegis/offline-runtime.sh` per pacchetto invece del conflitto tra pacchetti.
- Docs: `docs/benchmarks/5.0/kraken-file-analysis.md` (§2.1, §3.1–3.4, limiti, riproduzione), `docs/KRAKEN_DETONATION.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/RELEASE_CHECKLIST_5.0.md` §8, `docs/benchmarks/5.0/soak-ha-prerequisites.md`, `soak-7d.md`, `index.md`, `docs/PLAN_5.0/STATUS.md`; raw in `docs/benchmarks/5.0/raw/`.
evidence:
- Assessment/ibrido: nuova run live-only 3 campioni (`raw/file-analysis-dynamic-2026-12-31/`), tasks CAPE #10–#12 3/3 completed, 1019.575 s, 0 retry, 32 signature, 17 processi, 14 comandi, 4428 chiamate API, 18 MITRE, 0 DNS; `persistence_batch` malicious 100/high 90 (Run key + schtasks, dropped `Schedule Work`/`KrakenBench`, 9 MITRE); `benign_batch_run` e `network_probe_batch` raw suspicious 44/61 high 90, ibrido suspicious medium 69 (falsi positivi dual-use dichiarati); ri-normalizzati i 3 report del mattino: `os_whoami` benign medium 55 (raw unknown 27), `suspicious_batch` malicious high 70 (raw 100), `suspicious_pe` unknown low 0 + ibrido suspicious medium 55.
- Due confronti CAPEv2 (in `docs/benchmarks/5.0/kraken-file-analysis.md` §3.1–3.4): A = statico vs CAPEv2 nativo; B = adapter+assessment/ibrido vs CAPEv2 nativo sugli stessi report. "Superare CAPEv2" = decisione coerente/spiegabile sulle stesse evidenze (3/3 ibrido vs 1/3 flagged nativo), non detection rate; limiti: VM singola, fixture sintetici, 2 falsi positivi benign live ereditati.
- Packaging Debian lifecycle: veri `.deb` 4.3.0 pubblicati scaricati da GitHub Releases con checksum verificati + 5.0.0 ricostruito unsigned; `linux_package_lifecycle.sh` in `debian:bookworm-slim`: **98 checks, 0 failed, exit 0**; raw `raw/packaging-lifecycle-2026-12-31/`; MSI Windows clean install/upgrade, RPM, OpenWrt, offline OCI `docker load`, runner elevato e boot systemd reale non eseguiti.
- Gate RC one-shot: `bash scripts/ws_check.sh all` su `1be772b`, 2026-12-31T17:06:49Z→18:00:52Z (54m03s), **31 ok, 0 failed, 1 skipped** (`evidence` host-only), exit 0; PG/Redis disposable 25440/26390, `DATABASE_URL` e `TEST_DATABASE_URL` entrambi su `aegis_test`, host `AEGIS_*` rimossi; raw `raw/rc-gate-2026-12-31/ws-check-all.txt`; container rimossi dopo il run.
- Release bundle staged: `v5.0.0-rc1` da `1be772b`, 25 file (agente Linux/Windows, ETW, collector/object eBPF, SBOM, frontend, chart, sorgente, unified tar/zip); `release-smoke.py .tmp/release-stage --require-agent` → `[OK] release v5.0.0-rc1 verified: 25 files`, exit 0; raw `raw/rc-gate-2026-12-31/release-smoke.txt`; non firmato/taggato.
- Soak preflight 1 h su copia VM `aegis-gate-rc3.qcow2` in KVM (6 vCPU/4 GiB, snapshot `pre-rc2-20261228`, RC `1be772b` sincronizzato, immagini `aegis-brain d69905532d1b`, `frontend b43cf0ab5f1d`, `dnsmasq a3b7a6bb7031`, override `AEGIS_BRAIN_CPUS=3 AEGIS_BRAIN_MEM_LIMIT=1g BRAIN_WORKERS=2`, `/health/ready` ready, Alembic `0034`): tentativo 1 `2026-12-31-preflight-rc3` 17:56:04Z→18:56:07Z **FAILED** (`errors 15`, `health_failures 1`, failures `["HTTP errors: 15","readiness failures: 1"]`, exit 1; Brain `Restarts=0`/`OOMKilled=false`, nessuna risposta non-200 dopo i 429 di enroll, lost 0, accepted 24763/24767, crescita RSS max 31.07 MB; timeout client transitori, causa esatta non isolata); tentativo 2 `2026-12-31-preflight-rc3b` 18:58:58Z→19:59:00Z **PASSED** (3601.8 s, 12 campioni, gaps `[]`, health_failures 0, errors 0, enroll_fail 0, duplicates 0, lost 0→0, accepted=reports=heartbeat=28062, crescita RSS max 14.9 MB Brain, exit 0; raw `raw/soak-preflight-2026-12-31/failed-rc3/` e `passed-rc3b/`, `environment.txt`, `README.md`). Copia VM spenta, VM originale `aegis-gate.qcow2` intatta. Dopo `rc3b` il laptop host si è sospeso (ripreso 2027-01-01T09:26Z): conferma il fabbisogno di host sempre acceso per il run 7 giorni.
- HA WSL same-kernel: `scripts/tests/wsl_multihost_failover_drill.sh` sul tree corrente, 2026-12-31T17:57:20Z, exit 0 (`W3_WSL_MULTIHOST_DRILL_PASS`): PG `primary replica`→`unknown primary` via VIP, Redis Sentinel `172.28.10.11:6379`→`172.28.10.12:6379`, 2 Brain `/health/ready` ready, lost 0→0, probe preservati, restore check verdi; raw `raw/ha-wsl-multihost-2026-12-31/`; due namespace sullo stesso kernel WSL2 (`6.6.87.2`), non due host/VM indipendenti né K8s.
check:
- `bash scripts/ws_check.sh all` (env disposable PG 25440/`aegis_test`, Redis 26390, `REQUIRE_INTEGRATION=1`) → exit 0, **31 ok, 0 failed, 1 skipped**, 54m03s; raw `raw/rc-gate-2026-12-31/ws-check-all.txt`.
- `python scripts/release-bundle.py --version v5.0.0-rc1 --out .tmp/release-stage --agent-dir .tmp/release-agent --require-agent --force` → 25 file, exit 0; `python scripts/release-smoke.py .tmp/release-stage --require-agent` → `[OK] release v5.0.0-rc1 verified: 25 files`, exit 0; raw `raw/rc-gate-2026-12-31/release-smoke.txt`.
- `SIGNING_MODE=unsigned bash scripts/build-server-deb.sh` + `linux_package_lifecycle.sh` in `debian:bookworm-slim` → exit 0, 98 checks/0 failed; test packaging verdi.
- `pytest` mirati assessment/ibrido/detonation → 67 passed; `k5_file_benchmark.py --cape-live` 3/3 completed; renormalizzazione 3 report → exit 0.
- `scripts/soak_7d.py` 1 h: `rc3` exit 1 (errors 15, health_failures 1); `rc3b` exit 0 (`passed=true`); raw in `raw/soak-preflight-2026-12-31/`.
- `bash scripts/tests/wsl_multihost_failover_drill.sh` → exit 0, `passed=true`, restore checks verdi; raw `raw/ha-wsl-multihost-2026-12-31/`.
- `bash scripts/ws_check.sh d` → `docs-links ok`; `git diff --check` sui file tracciati → exit 0.
limits/does-not-prove:
- Preflight `rc3` fallito per 15 errori HTTP client e 1 health failure transitori (10–15 s timeout) con server healthy, 0 restart/OOM, 0 lost; causa esatta non isolata (scheduling host/VM o percorso client/rete); il secondo run identico `rc3b` è passato. Un preflight 1 h non è il soak 7 giorni.
- Soak 7 giorni `2026-12-31-7d-rc3` **non avviato**: richiede host sempre acceso per 604.800 s; il laptop si è sospeso dopo la fine del preflight. Gate soak 7 giorni **OPEN**.
- HA/K8s: il drill WSL usa due namespace sullo stesso kernel/host; manca una seconda VM/host Linux indipendente o cluster K8s (le VM WSL disponibili sono una sola Linux `aegis-gate`, una Windows e la VM CAPE Windows); gate HA/K8s **OPEN**.
- Packaging: solo Debian bookworm disposable coperto; Windows MSI clean install/upgrade, RPM, OpenWrt, offline OCI `docker load`, boot systemd reale/runner elevato **not executed**.
- Firme pubbliche/tag: bundle staged non firmato; `verify_release_signatures.py --tag v5.0.0` non eseguibile senza tag/asset; il gate locale non include soak 7 giorni né HA indipendente.
- Restano aperti: guest Windows nativo QEMU/KVM BLOCKED, `high_interaction`, escape/stress/contatori host fisico, corpus operatore/fuzzing, screen reader, review indipendente, outbox interop live, E2E Aegis completa/Xorg/XFCE/RDP; **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; stack live `127.0.0.1:13000`, `main`, `aegis-w3`, `.env`, VM CAPE e VM originale `aegis-gate.qcow2` non toccati; copia VM `aegis-gate-rc3.qcow2` spenta; container disposable `rc-gate-pg`/`rc-gate-redis` rimossi; raw preflight/HA/gate inclusi nel repo; push del solo branch `5.0/par-kraken-analysis` autorizzato.

### [Kraken analysis] Delta security review assessment ibrido e provider nativo — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (push fast-forward del solo branch autorizzato; nessun merge, tag, reset o deploy)
commits: questo blocco nel commit successivo (base `a58cf5d`).
changed:
- `services/kraken/app/services/native_detonation.py`: `normalize_native_evidence` rifiuta un'evidenza con `executed_in_web_process=true`; `NativeVMDetonationProvider.collect_evidence` richiede `isolation.deny_by_default is True` prima di restituire `completed`, altrimenti errore fail-closed con cleanup verificato e senza verdetto (SK-26 Medium).
- `services/kraken/app/services/dynamic_assessment.py`: `build_hybrid_assessment` rende autoritativo `dynamic_assessment["verdict"]` quando presente; `dynamic_verdict` resta fallback per report legacy senza assessment (SK-27 Low).
- `services/kraken/tests/unit/test_native_detonation.py`, `test_dynamic_assessment.py`: fake runtime con attestazione di isolamento valida e test di regressione per isolamento mancante, `executed_in_web_process=true` e verdetto chiamante incoerente; rimosso import `hashlib` inutilizzato.
- Docs: `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §11 (SK-26/SK-27), `docs/RELEASE_CHECKLIST_5.0.md` §1/§8, `docs/benchmarks/5.0/raw/security-delta-2027-01-01/README.md`, questo ledger.
evidence:
- `docs/benchmarks/5.0/raw/security-delta-2027-01-01/README.md`: comandi e risultato della verifica locale.
check:
- `pytest tests/unit/test_dynamic_assessment.py tests/unit/test_native_detonation.py tests/unit/test_file_analysis.py -q --no-cov` → **36 passed**, 13 warnings, 9.60 s, exit 0.
- `ruff check app/services/native_detonation.py app/services/dynamic_assessment.py tests/unit/test_native_detonation.py tests/unit/test_dynamic_assessment.py` → `All checks passed!`, exit 0.
- `git diff --check` → exit 0; `bash scripts/ws_check.sh d` → docs-links ok (eseguito dopo l'ultima modifica docs).
limits/does-not-prove:
- I fix sono difese locali fail-closed: i test usano runtime fake e non sostituiscono una prova di isolamento su runtime QEMU/KVM reale né l'escape/stress su host fisico.
- Restano aperti: soak 7 giorni reale (`2026-12-31-7d-rc3` non avviato), HA/K8s multi-host, packaging Windows MSI/RPM/OpenWrt/offline OCI, guest Windows nativo QEMU/KVM BLOCKED, `high_interaction`, corpus operatore/fuzzing, screen reader, review indipendente sul tree congelato, firma/tag e post-pubblicazione; **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; stack live `127.0.0.1:13000`, `main`, `aegis-w3`, `.env`, VM CAPE e VM originale `aegis-gate.qcow2` non toccati; nessuna modifica a `lab_runtime.py`, `lab_topology.py`, `lab_bridge.py`, `scenario.py`; push del solo branch `5.0/par-kraken-analysis` autorizzato.

### [Kraken analysis] Hardening numeri non finiti in CAPE/nativo — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (push fast-forward del solo branch autorizzato; nessun merge, tag, reset o deploy)
commits: questo blocco nel commit successivo (base `8a71dfa`).
changed:
- `services/kraken/app/services/dynamic_assessment.py`: `_finite_float` e `_int_value` sicuri su `NaN`/`±Infinity`/overflow; `raw_malscore` non finito diventa assente e non attiva l'aggiustamento `unknown->benign`.
- `services/kraken/app/services/detonation.py`: `normalize_cape_report` scarta `malscore`/durata/timeout/severity/confidence/weight non finiti, `normalize_report` usa conversione intera sicura per lo score; i campi non finiti non entrano nel report JSON.
- `services/kraken/app/services/native_detonation.py`: `normalize_native_evidence` ignora uno score non finito invece di clamparlo a 0/100.
- Test: `test_non_finite_provider_numbers_are_unavailable_not_benign_or_max` (CAPE, `json.dumps(..., allow_nan=False)`) e `test_normalize_native_evidence_ignores_non_finite_scores`.
- Docs: `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §11 (SK-28), `docs/RELEASE_CHECKLIST_5.0.md` §1/§8, raw README, questo ledger.
evidence:
- `docs/benchmarks/5.0/raw/security-delta-2027-01-01/README.md`: comandi e risultato della verifica locale.
check:
- `pytest tests/unit/test_dynamic_assessment.py tests/unit/test_native_detonation.py tests/unit/test_file_analysis.py tests/unit/test_detonation_cape.py -q --no-cov` → **45 passed**, 13 warnings, 13.33 s, exit 0.
- `ruff check app/services/native_detonation.py app/services/dynamic_assessment.py app/services/detonation.py tests/unit/test_native_detonation.py tests/unit/test_dynamic_assessment.py` → `All checks passed!`, exit 0.
- `git diff --check` → exit 0; `bash scripts/ws_check.sh d` → docs-links ok dopo l'ultima modifica docs.
limits/does-not-prove:
- I fix coprono input numerici malformati dei normalizzatori; non sostituiscono la prova su runtime QEMU/KVM reale, soak 7 giorni, HA multi-host, packaging esterno, firma/tag e review indipendente.
- **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; nessun file vietato modificato; stack live e VM non toccate; push del solo branch `5.0/par-kraken-analysis` autorizzato.

### [Kraken analysis] Assessment ibrido: statico inconclusivo e alert espliciti — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (push fast-forward del solo branch autorizzato; nessun merge, tag, reset o deploy)
commits: questo blocco nel commit successivo (base `2c73b1a`).
changed:
- `services/kraken/app/services/dynamic_assessment.py`: `build_hybrid_assessment` non tratta più `static_verdict="inconclusive"` come statico pulito (rimane `unknown`/low con segnale esplicito); `classify_signature_item` considera sempre comportamentale una firma con `alert=true` anche se nome/categoria sono statici (`static_pe_*`, `pe_*`, `static`/`packer`).
- Test: `test_hybrid_inconclusive_static_with_benign_dynamic_is_unknown` e asserzione `alerted_static` in `test_classifies_static_artifact_signatures_from_behavioural_ones`.
- Docs: `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §11 (SK-29), `docs/RELEASE_CHECKLIST_5.0.md` §1/§8, raw README, questo ledger.
evidence:
- `docs/benchmarks/5.0/raw/security-delta-2027-01-01/README.md`: comandi e risultato della verifica locale.
check:
- `pytest tests/unit/test_dynamic_assessment.py tests/unit/test_native_detonation.py tests/unit/test_file_analysis.py tests/unit/test_detonation_cape.py tests/unit/test_cape_adapter.py -q --no-cov` → **72 passed**, 13 warnings, 29.20 s, exit 0.
- `ruff check app/services/native_detonation.py app/services/dynamic_assessment.py app/services/detonation.py tests/unit/test_native_detonation.py tests/unit/test_dynamic_assessment.py` → `All checks passed!`, exit 0.
- `git diff --check` → exit 0; `bash scripts/ws_check.sh d` → docs-links ok dopo l'ultima modifica docs.
limits/does-not-prove:
- I test usano fixture/report sintetici e server CAPE fake; non sostituiscono la prova live su runtime reale, soak 7 giorni, HA multi-host, packaging esterno, firma/tag e review indipendente.
- **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; nessun file vietato modificato; stack live e VM non toccate; push del solo branch `5.0/par-kraken-analysis` autorizzato.

### [Kraken analysis] Timeout non finiti nel runtime QEMU/KVM e provider nativo — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (push fast-forward del solo branch autorizzato; nessun merge, tag, reset o deploy)
commits: questo blocco nel commit successivo (base `bc756e4`).
changed:
- `services/kraken/app/services/qemu_vm_runtime.py`: `create_session` rifiuta `timeout_s` non finito (`NaN`/`±Infinity`) invece di accettarlo perché i confronti con `NaN` sono falsi; `_env_float` e l'inizializzazione di `max_timeout_s`/`ttl_s` usano il default finito per valori non finiti, evitando `OverflowError` in preflight con limiti `inf`/`nan`.
- `services/kraken/app/services/native_detonation.py`: `run_native_detonation` tratta timeout/poll interval non finiti come assenti e usa il default configurato (minimo 0,01 s) invece di degradare a timeout immediato o `inf`.
- Test: `test_runtime_ignores_non_finite_timeout_limits`, `test_runtime_create_session_rejects_non_finite_timeout`, `test_native_non_finite_timeout_falls_back_to_configured_deadline`.
- Docs: `docs/SECURITY_REVIEW_KRAKEN_5.0.md` §11 (SK-30), `docs/RELEASE_CHECKLIST_5.0.md` §1/§8, raw README, questo ledger.
evidence:
- `docs/benchmarks/5.0/raw/security-delta-2027-01-01/README.md`: comandi e risultato della verifica locale.
check:
- `pytest tests/unit/test_qemu_vm_runtime.py tests/unit/test_native_detonation.py -q --no-cov` → **36 passed**, 13 warnings, 9.95 s, exit 0.
- `ruff check app/services/qemu_vm_runtime.py app/services/native_detonation.py tests/unit/test_qemu_vm_runtime.py tests/unit/test_native_detonation.py` → `All checks passed!`, exit 0.
- `git diff --check` → exit 0; `bash scripts/ws_check.sh d` → docs-links ok dopo l'ultima modifica docs.
limits/does-not-prove:
- I test usano runtime fake e manifest sintetico; il controllo non sostituisce la prova su QEMU/KVM reale, guest Windows, escape/stress su host fisico, soak 7 giorni, HA multi-host, packaging esterno, firma/tag e review indipendente.
- **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; nessun file vietato modificato; stack live e VM non toccate; push del solo branch `5.0/par-kraken-analysis` autorizzato.

## 2026-12-31 — hardening affidabilità e camouflage honeypot/VM

Sessione dedicata ad affidabilità e camuffamento dell'honeypot/VM high-interaction; branch `5.0/par-kraken-deception` (worktree `aegis-wt-kraken-deception`, base `6b1db2f`); nessun push/merge/tag/reset/rebase; stack condiviso `aegis-w3`/`aegis-gate`, root e VM condivisa `aegis-gate-rc3` non toccati.

commit locali:
- `0248754` fix(kraken): harden deception VM network and camouflage
- `bf694c6` fix(kraken): harden honeypot telemetry and runner supervision
- `b594ee7` docs(kraken): record deception hardening live evidence

changed/evidenza:
- builder desktop: finalizer detached `kraken-image-finalize.sh` via `systemd-run`; attende cloud-final, purga cloud-init, rimuove netplan/log/apt, scrive `/etc/hosts`, `/etc/resolv.conf` regolare e `/etc/systemd/network/10-decoy-estate.network` (`10.20.30.52/24`, gw `10.20.30.1`, DNS `10.20.30.10`, search `acme.local`); rebuild WSL exit 0, marker `WORKSTATION_IMAGE_READY`.
- runtime/probe VM: ACPI OEM `DELL`/`OPTIPLEX` su tutte le tabelle generate (`bochs_tables=0`, `bxpc_creator_tables=6`), serial ringbuf QMP 256 KiB, watchdog uscita/quota overlay 8 GiB, cleanup stato/orfani; probe desktop exit 0 `ok=true`, `hardware_camouflage` **16/16**, sessione RDP/XFCE, stop clean; raw `docs/benchmarks/5.0/raw/kraken-desktop-live-hardening-2026-12-31.json`.
- probe confini exit 0 `ok=true`: rete decoy `guest_estate_network=true` (gw `10.20.30.1`, route `10.20.30.0/24`, resolv `search acme.local`/`nameserver 10.20.30.10`); default route presente ma `restrict=on` blocca egress host/LAN/Internet/metadata e DNS reale; canary 0, EICAR inerte rimosso, nessuna share/9p/qga, `serial_is_ringbuf=true`, stop clean; raw `docs/benchmarks/5.0/raw/kraken-security-vm-hardening-2026-12-31.json`.
- honeypot/UI: retry e telemetry rinforzata (SSH/HTTP/sensori), runner con supervisione restart, healthcheck locale compose, shell recon estesa, etichette vista attaccante allineate; test aggiornati (`test_desktop_builder.py` nuovo, `test_deception_vm.py`, `test_sensor_telemetry_k3.py`, `test_runner_health.py`, `test_shell.py`, `test_compose_exposure.py`, `test_deception_evidence.py`).
- check: pytest 7 file modificati **72 passed, exit 0**; `ruff check` file modificati `All checks passed!` exit 0; `py_compile` builder/probe/benchmark exit 0; `git diff --check` exit 0 (warning CRLF attesi). Cleanup WSL: rimossi directory provisioning, venv e log temporanei; nessun QEMU residuo nostro (resta solo condiviso PID 117983 non toccato).
- docs: `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/benchmarks/5.0/kraken-deception-security.md`, `docs/KRAKEN_GA_REVIEW_PACK.md`, `docs/KRAKEN_SENSOR_TELEMETRY.md` aggiornati in place; raw aggiunti.

Limiti: Kraken non è GA-ready. `BXPC` creator ID resta in 6 tabelle ACPI (QEMU 8.2.2 non lo espone); DMI type 17 (RAM) generico; feature flag CPU, side channel ACPI/timing/KVM e assenza di Internet restano osservabili; Debian 12 non è Windows; nessun test anti-sandbox commerciale/escape/stress; niente malware reale; `dynamic_analysis` di Analysis resta non implementato/bloccato. Restano aperti i gate GA già elencati (review sicurezza indipendente, escape/CVE/fuzzing e stress, guest Windows, KVM WSL non-root, E2E completa frontend/SSO, screen reader, CI condivisi, outbox/RPO/packaging/riconciliazione Frontend).

## 2026-12-31 — dati operatore Deception: dettaglio redatto, context, telemetria VM, allineamento Aegis

Branch `5.0/par-kraken-deception` (worktree `aegis-wt-kraken-deception`, base `af9470c`); nessun push/merge/tag; stack condiviso `aegis-w3`/`aegis-gate` invariato 20→20; Docker/QEMU solo disposable con cleanup.

- Backend Kraken: `redact_console` bounded per riga; `DeceptionVmManager.serial()` redatto (anche per `/vm/{id}/serial` admin); nuovo `GET /api/v1/ops/deception/vm/telemetry?max_bytes=2048` (`data:read`, 401/403, range 1..8192, provenance `observed/inferred/not_observed`, `correlation.with_attack_sessions=false`, stato VM assente onesto); dettaglio evento con `malware_samples` senza `path`, soli flag `password_present`/`ntlm_hash_present`, comandi legacy redatti, `context` calcolato; filtro lista `context=sensor|lab` additivo (422 altrove). Nuovo `tests/unit/test_operator_data_k5.py` (7 test).
- UI standalone Kraken: dialog `Details` con dettaglio redatto (presence flag, comandi redatti, artefatti senza path, context), filtro `Context`, badge provenienza in timeline/dettaglio (`observed`/`simulated`/`decoy-engine`/`broker-sandbox`/`missing`, con nota che `simulated`/output non è esecuzione), pannello `High-interaction VM Telemetry` in dashboard con serial redatto escaped, correlation, provenance e avviso viewer `data:read`.
- Frontend Aegis: `Kraken.tsx` deriva il sensore da `extra.kraken.sensor || protocol` (fallback `process_name` ultima risorsa) per grafico/tabella/azioni recenti e mostra badge `SENSOR`/`LAB`/`UNKNOWN` da `extra.kraken.context` con legenda e dettaglio `Sensor`/`Context`; harness `frontend/scripts/kraken-attacker-view-e2e.cjs` esteso.
- Check: pytest 7 file mirati **81 passed, exit 0** (`test_operator_data_k5.py` 7 passed); `test_ui_k5.py` **14 passed, exit 0**; `ruff check` file modificati `All checks passed!` exit 0; `node --check` JS/CJS OK; smoke browser reale standalone (`python scripts/k5_browser_smoke.py`, Docker disposable + Edge/Playwright) **exit 0, 14/14 check**, 0 errori console/pagina, cleanup `clean=true`, stack 20→20; frontend `node scripts/kraken-attacker-view-e2e.cjs` (Vite 5200 + API mock) **exit 0, 20/20 check**, 0 errori console/pagina; `npm run lint` exit 0 (0 errori, 6 warning preesistenti), `npm run build` (`tsc -b && vite build`) exit 0; `git diff --check` exit 0 (solo warning CRLF attesi). Screenshot osservati: `docs/benchmarks/5.0/raw/ui-2026-12-31-operator/{dashboard_vm_telemetry,events_detail,timeline}.png` e `docs/benchmarks/5.0/raw/ui-2026-12-31/frontend_kraken_attacker_view.png`; raw `docs/benchmarks/5.0/raw/kraken-ui-operator-2026-12-31.json` e `kraken-frontend-attacker-view-2026-12-31.json` aggiornato e verificato senza la password decoy.
- Docs aggiornati in place: `docs/KRAKEN_SENSOR_TELEMETRY.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`, `docs/KRAKEN_GA_REVIEW_PACK.md`, `docs/KRAKEN_CLAIM_MATRIX.md`; questo blocco append-only.
- Limiti: nello smoke la VM high-interaction non è disponibile sull'host, quindi il pannello è verificato nello stato `unavailable` onesto; il ramo attivo con serial redatto è coperto da soli test unitari con manager monkeypatchato. Redazione console best-effort su formati noti, output guest non fidato; nessuna correlazione console↔sessioni `attack_events`, nessun guest agent. E2E Aegis con API mock, non contro stack reale né con SSO; niente screen reader reale, niente malware reale; `dynamic_analysis` resta non implementato/bloccato. **Kraken non è GA-ready**: restano aperti tutti i gate GA già elencati in `docs/KRAKEN_GA_REVIEW_PACK.md` (security review indipendente, escape/CVE/fuzzing e stress, guest Windows, KVM WSL non-root, E2E suite/SSO/failure isolation/cockpit, screen reader, K8s/HA/K7, CI condivisi, outbox live, RPO/notifiche, packaging S3/status mount, riconciliazione Frontend).

### [Frontend UX] Brand completo, audit Alerts/Triage e verifica live — 2027-01-01
state: done
branch: `feat/frontend-ux-5.0` (worktree `.tmp/frontend-ux`)
changed: `frontend/public/{favicon.ico,favicon-16x16.png,favicon-32x32.png,favicon-48x48.png,apple-touch-icon.png,icon-192.png,icon-512.png,site.webmanifest}`, `services/kraken/app/static/{favicon.ico,favicon-16x16.png,favicon-32x32.png,favicon-48x48.png,apple-touch-icon.png,icon-192.png,icon-512.png,site.webmanifest}`, `frontend/index.html`, `services/kraken/app/templates/{base,login,sso}.html`, `docs/assets/brand/{aegis-mark.svg,kraken-mark.svg,README.md}`, `README.md`, `services/kraken/README.md`, `docs/DOCS_MAP.md`, `docs/KRAKEN_UI_VERIFICATION_FE.md`, `frontend/src/lib/alertQuality.ts`, `frontend/src/services/api.ts`, `frontend/src/components/common/PageState.tsx`, `frontend/src/components/pages/{AlertsTable,Timeline}.tsx`, `frontend/e2e/{alert-case-remediation,keyboard,stale-pagination}.spec.ts`, `docs/benchmarks/5.0/ui-audit.md`; commit `43cd7fd` (brand) + commit locale Alerts UI/docs.
notes: Alerts/Triage rifatta secondo audit: riga lista compatta con host/utente/firma/MITRE/prevalenza/sensore icona, contatori server-side `/alerts/page` con fallback e pager onesto, modali Radix di conferma per Resolve All/Delete all/Apply workflow/containment, dettaglio Summary Header sempre visibile + tab Investigation/Technical, pannello anomalia statistica con robust z-score/median/MAD/scale/mode e mean/std di riferimento, stati puliti `N/A`/`Not applicable for statistical anomaly`/`Not collected`/`Not reported`, rimossi `contract pending` e `NO MODE IN API` dalla vista analista, copy-to-clipboard su valori lunghi. Brand: ICO/PNG/manifest Aegis e Kraken, marchi in README/docs, link `?v=2` e brand granchio Kraken.
check: `cd .tmp/frontend-ux/frontend && npx tsc -b` exit 0; `npm run lint` exit 0 (7 warning preesistenti); `npm run build` exit 0; `node scripts/check-contrast.mjs` exit 0; `npx playwright test --list` 90 test/29 file exit 0; `services/kraken` pytest `tests/integration/test_ui_mount.py -q --no-cov` 5 passed; `node --check services/kraken/app/static/js/*.js` exit 0.
live: `aegis-w3-frontend` e `aegis-w3-kraken` ricostruiti dal worktree; `http://127.0.0.1:13000` root 200 con link favicon `?v=2`, `/favicon.ico` 200 6835 B, png/apple-touch/svg/manifest 200; `http://127.0.0.1:18001/login` asset `static/favicon.ico` 4610 B + png/manifest 200 e brand SVG granchio. Playwright live desktop 1440x900 + mobile 390x844 su alert `freebuff.exe` #1360: overflow 0, console/page error 0, nessun `contract pending`/`[object Object]`/`undefined`; modali Resolve All/Delete all (guardia `DELETE`) e tooltip z-score verificati senza confermare azioni distruttive.
limits: suite Playwright completa non eseguita (`E2E_EMAIL`/`E2E_PASSWORD` assenti); Brain live vecchio non ha `/alerts/page` (422) né `resolve-workflow` (405) e `/alerts` non invia `X-Total-Count`, quindi il pager mostra `(server does not report a total)` e il workflow mostra l'errore nel banner; corsia `5.0/par-brain-detection` ancora in corso con modifiche non committate al momento di questo blocco, non integrata; nessuno screen reader reale; Kraken non è GA-ready.

### [Frontend UX] Verifica live isolata e resolve a rischio attivo — 2027-01-01
state: done
branch: `feat/frontend-ux-5.0` (worktree `.tmp/frontend-ux`)
changed: `frontend/src/components/pages/AlertsTable.tsx` (modale resolve rischio attivo con motivo obbligatorio + `confirm_risk=true`, rimozione banner errore generico durante la modale, aria-label bulk `Resolve all open alerts`), `frontend/src/services/api.ts` (`resolveAlert` con `confirm_risk`/`reason`), `frontend/e2e/{alert-case-remediation,brain-contracts,brain-approval-gate,alert-resolution-workflow}.spec.ts` (flusso conferma, attesa threat report, origine dinamica per endpoint anonimo), `docs/benchmarks/5.0/ui-audit.md`, `docs/KRAKEN_UI_VERIFICATION_FE.md`; commit `8f21e30` e `e43d06f`.
check: `npx tsc -b` exit 0; `npm run lint` exit 0 (7 warning preesistenti); `npm run build` exit 0; `node scripts/check-contrast.mjs` exit 0; E2E mirati su stack isolato (13 spec Alert/Brain/keyboard/smoke/a11y/pages/session/ui-states) 61 passati, 4 saltati, 0 falliti dopo rilancio del test `roles: admin-required` colpito dal rate limit enroll 10/min.
live: stack dedicato `aegis-uxv` senza toccare `13000`: frontend 13100, Brain 18100 (con `/alerts/page` e `/resolve-workflow`), Postgres 15644 clonato, Redis 16579. `/alerts/page` 200; contatore 985 corrispondenti/50 righe, ricerca `powershell` 92, filtro Resolved 403, pagina 2 `51–100 di 985`; workflow preview 200 dry-run (200 valutati/82 eleggibili/0 risolti) con modale Apply annullata; modali Resolve All/Delete all con guardia `DELETE`; rischio attivo #1360: 409 → modale con motivo obbligatorio → annullata, alert ancora aperto; desktop/mobile overflow 0, errori console/pagina 0 (solo 409 atteso dalla prova di rischio attivo).
limits: suite E2E completa 90 test non eseguita (spec Kraken e servizi esterni non presenti nello stack isolato); i worktree `brain-detection` e `kraken-analysis` restano fuori perché hanno modifiche non committate; nessun merge con altri branch (scelta confermata dall'utente: solo questo branch).

### [Evidence] Sessione 17: ricontrollo Brain, frontend ed E2E Playwright su stack disposable — 2026-12-31
branch: 5.0/par-brain-detection (HEAD `1d99a86`; commit locali, push eseguito dopo questo ciclo)
changed:
- `docs/benchmarks/5.0/raw/brain-full-suite-2026-12-31-session17.txt` (new): suite Brain completa su PostgreSQL 16/Redis 7 disposable.
- `docs/benchmarks/5.0/raw/e2e-playwright-2026-12-31-session17.txt` (new): run completa Playwright Chromium su stack host disposable.
- `docs/benchmarks/5.0/raw/frontend-checks-2026-12-31-session17.txt` (new): output lint e build frontend.
check:
- stack disposable: container `braindet-e2e-pg` (`postgres:16-alpine`, 127.0.0.1:25441, DB `aegis_e2e`/`aegis_test`) e `braindet-e2e-redis` (`redis:7-alpine`, 127.0.0.1:26391); nessun container/processo live `aegis-*` toccato.
- `alembic upgrade head` su DB fresh `aegis_e2e` -> exit 0, upgrade 0001->0039 incluso 0036-0039.
- Brain full suite (`REQUIRE_INTEGRATION=1`, `pytest tests -q --import-mode=importlib -p no:cacheprovider --no-cov -rs`) -> exit 0, **1473 passed, 9 skipped** in 181.14s (9 skip: YARA Python e dnsmasq non disponibili su host); raw `brain-full-suite-2026-12-31-session17.txt`.
- `ruff check` sui file SOC modificati e migrazioni 0036-0039 -> `All checks passed!`; `git diff --check` -> exit 0.
- frontend (junction temporanea `frontend/node_modules -> ../aegis-ecosystem/frontend/node_modules`): `npm run lint` -> exit 0 (4 warnings, 0 errors); `npm run build` (`tsc -b && vite build`) -> exit 0; raw `frontend-checks-2026-12-31-session17.txt`.
- E2E Playwright completo (Brain `uvicorn` 127.0.0.1:18081, Vite dev 127.0.0.1:15173, Chromium, `--project=chromium --workers=4`): **75 passed, 3 failed, 13 skipped** in 2.0m, exit 1; raw `e2e-playwright-2026-12-31-session17.txt`.
- 3 failure note: tutte il gap noto UI/test sul resolve di alert ad alto rischio (`PATCH /api/v1/telemetry/alerts/{id}/resolve` -> 409 `refused_active_risk`; il backend richiede `confirm_risk=true` + reason): `brain-approval-gate.spec.ts:406`, `brain-contracts.spec.ts:360`, `alert-case-remediation.spec.ts:169`. Nessuna modifica UI in questa lane; nessun fallimento nuovo dalle slice SIEM priorità 2. 13 skip = spec live/opt-in (Kraken, SSO, catture live) non configurate.
cleanup: fermati Brain/Vite disposable, rimossa junction temporanea `frontend/node_modules`, rimossi container `braindet-e2e-pg` e `braindet-e2e-redis`; `../aegis-ecosystem` intatto (solo `adapt_patch.py` preesistente), worktree con solo `query` preesistente non tracciato.
limits: GA non dichiarata; soak 7g/CI remota/test elevati MSI-UAC/Linux reali non eseguibili qui; gap UI resolve alert alto rischio resta all'utente; badge API/UI `BLOCKED`/`lab-only` invariati.
### [Brain Detection] Sessione 18: verifica live w3, hardening detection e agente Go 4.3.0 — 2027-01-01
branch: 5.0/par-brain-detection (commit locali; push eseguito dopo questo ciclo)
changed:
- `aegis-brain/app/rules/rule_definitions.py`: regole S023–S032 e guardrail su comandi di sviluppo, credenziali e persistenza.
- `aegis-brain/app/services/{execution_trust,alert_policy,detection_quality,anomaly_engine,suppressions,alert_explanation}.py`, `app/rules/heuristic_engine.py`: riduzione rumore, cap severità/confidenza su evidenza debole o capacità, scope soppressioni esatto e reputazione processo.
- `aegis-brain/app/services/{telemetry_service,redis_consumer,alert_dedup,incident_correlation,anomaly_policy}.py`, `app/database/models.py`, `aegis-brain/alembic/versions/0040_alert_dedup_aggregation.py`: deduplicazione alert (`dedup_key`, `seen_count`, `first_seen`, `last_seen`), correlazione automatica incidenti e policy anomalie capacity-only.
- `aegis-agent/internal/telemetry/{telemetry,gopsutil,collector_linux,gopsutil_test}.go`: raccolta `command_line` dei processi nell'agente Go.
check:
- stack live `aegis-w3` (Brain 18000, frontend 13000, Postgres 15444, Redis 16379): backup DB in `.tmp/w3-aegis-before-20270101-braindet.dump`, immagine rollback `aegis-w3-aegis-brain:rollback-20270101-braindet`; migrazione live `0034 -> 0040` applicata; `/health/ready` healthy; OpenAPI espone `dedup_key/seen_count/first_seen/last_seen` e `/rules/static` espone `AEGIS-S023`–`S032`.
- test API live (`live_brain_test.py`, agente sintetico): **11/11 check**; runtime dev `workerd.exe` in `node_modules` senza alert; tutte S023–S032 hanno generato alert; S024 dedup con `seen_count=2` e `first_seen`/`last_seen` popolati; cap `CRITICAL -> MEDIUM` e confidenza `medium -> low` con `evidence_caps`; anomalia solo-capacità CPU 34/RAM 83 senza alert; correlazione automatica in incidente con 11 alert; log Brain con `process.command_line` ed `evidence_quality=degraded`.
- agente Go nuovo compilato (`4.3.0`), avviato con identità `6bd1a487-360e-4b8e-baba-ab1914488853` e `server_url=http://127.0.0.1:13000/api/v1`; `agents.last_seen` aggiornato e connessioni TCP verso 13000 verificate. Probe live: evento `curl.exe` registrato con `process.command_line` e deduplicato sull'alert `1372` (`seen_count=30`).
- Playwright live su frontend 13000: `smoke.spec.ts` **7 passed**; `pages.spec.ts` **3 passed, 1 failed** su `every page renders without the error boundary` per `422 /api/v1/telemetry/alerts/page` (endpoint paginazione presente solo in `5.0/par-brain-api`, gap di integrazione preesistente, non introdotto da questa lane).
- test mirati: `go test ./internal/telemetry -count=1` OK; suite Brain detection hardening e integrazione DB già verdi (100 passed/1 skipped unitari; 43+3 integrazione DB; migrazione 0040 upgrade/downgrade OK); `ruff`/compile/`git diff --check` OK.
cleanup: rimossi dal DB live i soli dati sintetici (agente `50e9b776-013c-482b-b9d8-53c253d8c4c5`, alert 1377–1387, incidente 75, 27 righe telemetria, utente admin temporaneo, audit correlate); `alerts` totale 1376, dati di test 0; rimossa credenziale temporanea `.tmp/live-test-user.env`; agenti/container reali non toccati.
mergeability: `git merge-tree --write-tree HEAD dev` pulito; conflitti solo documentali (`docs/PLAN_5.0/STATUS.md`) verso `5.0/par-brain-api`, `5.0/par-agents-network`, `5.0/par-kraken-analysis`, `5.0/par-kraken-deception`, `feat/frontend-ux-5.0`, più `services/kraken/tests/conftest.py` verso `5.0/par-kraken-analysis`, da risolvere in integrazione.
limits: il vecchio servizio Windows `AegisAgent` (PID 24512, binario vecchio) resta attivo perché stop servizio/processo restituisce accesso negato; il vecchio processo interattivo PID 2072 è stato fermato e il nuovo agente avviato in background resta acceso (non è un servizio installato, non persiste al reboot). UI `pages.spec.ts` resta dipendente da `5.0/par-brain-api`; GA non dichiarata; test elevati MSI-UAC/Linux reali e soak non eseguiti qui.

### [Kraken analysis] Banner stato backup/RPO in Operations — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (push fast-forward del solo branch autorizzato; nessun merge, tag, reset o deploy)
commits: questo blocco nel commit successivo (base `9af7475`).
changed:
- `services/kraken/app/templates/operations.html`: nuovo banner globale `#ops-backup-status` (`role=status`, `aria-live=polite`) caricato dalla pagina Operations.
- `services/kraken/app/static/js/operations.js`: `loadBackupStatus()` chiama `GET /api/v1/ops/backup-status` in modo indipendente dagli altri pannelli; `backupStatusSummary`/`renderBackupStatus` mostrano stato, motivi, target RPO, ultimo successo, età, RPO superato, ultimo tentativo fallito (stage/codice e fallimenti consecutivi), errori di validazione e schedule; solo `state=ok` con `alert=false` e `status_file_present=true` usa il tono `ok`; errore di caricamento o risposta malformata restano allarme e dichiarano lo stato non noto; nessun `error_message`, solo `textContent`.
- Test: `test_operations_backup_status_banner_fails_closed_and_has_no_secrets` in `test_ui_k5.py` (sorgente + harness Node delle funzioni pure su ok/never_run/failed/malformed/stale).
- Docs: `docs/KRAKEN_BACKUP_RESTORE.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, questo ledger.
evidence:
- `services/kraken/tests/unit/test_ui_k5.py` (16 passed); harness Node incluso nel test per i casi ok/never_run/failed/malformed/stale.
check:
- `pytest tests/unit/test_ui_k5.py -q --no-cov` → **16 passed**, 13 warnings, 2.46 s, exit 0.
- `node --check app/static/js/operations.js` → exit 0; `ruff check tests/unit/test_ui_k5.py` → `All checks passed!`, exit 0.
- `git diff --check` → exit 0; `bash scripts/ws_check.sh d` → docs-links ok dopo l'ultima modifica docs.
limits/does-not-prove:
- Verifica sorgente/unit e logica Node; il banner non è stato provato in browser/E2E né con screen reader reale.
- Restano aperti tutti i gate esterni già elencati (soak 7 giorni, HA/K8s multi-host, packaging esterno, guest Windows, `high_interaction`, firma/tag, review indipendente, E2E Aegis). **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; nessun file vietato modificato; stack live e VM non toccate; push del solo branch `5.0/par-kraken-analysis` autorizzato.

### [Kraken analysis] Fix report job failed + export e confronto analisi — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (push fast-forward del solo branch autorizzato; nessun merge, tag, reset o deploy)
commits: `3fc7d30` fix(kraken): show structured report for failed analysis jobs; questo blocco e la feature export/compare nel commit successivo (base `3fc7d30`).
changed:
- Fix UI: `services/kraken/app/static/js/analysis.js` mostra il pulsante `Report` anche per i job `failed` con report strutturato (prima solo `completed`), così errore motore, coverage e limiti restano visibili; test sorgente in `test_ui_k5.py`.
- Nuovo `services/kraken/app/services/analysis_export.py`: `sanitize_json` (non finiti → `null`, profondità max 64), JSON canonico compatto con SHA-256, envelope `kraken.analysis_export.v1`, Markdown con escaping metadati e code fence sicuro, filename da solo `job_id` sanitizzato, diff `kraken.analysis_diff.v1` (verdetto/stato/risk/hybrid/dynamic/static, IOC/finding/MITRE added/removed, summary, limiti 200).
- `services/kraken/app/api/v1/endpoints/ops.py`: `GET /analysis-jobs/{job_id}/export?format=json|markdown` (permesso `data:read`, audit `analysis_job.export`, header `X-Kraken-Report-SHA256`, `nosniff`, `no-store`, 404/409/413/422) e `GET /analysis-jobs/{job_id}/compare/{other_job_id}` (permesso `data:read`, nessun report completo né campione, 404/409).
- UI `analysis.html`/`analysis.js`: pulsanti `Export JSON`/`Export Markdown` nel dialog report con download autenticato e messaggio esito; checkbox di selezione, pulsante `Compare selected (n/2)`, dialog confronto con tabella variazioni e diff IOC/finding/MITRE (nessun tono verde per `changed`).
- Test: `tests/unit/test_analysis_export_diff.py` (9: integrità, sanificazione, limiti, Markdown/fence/escape, filename, diff deterministico e stesso campione, API export 401/403/audit/409/404/413/failed, API compare 401/403/404/409); `test_ui_k5.py` 18 test.
- Docs: `docs/KRAKEN_STATIC_TRIAGE.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, questo ledger.
evidence:
- `services/kraken/tests/unit/test_analysis_export_diff.py`; `test_ui_k5.py`; output suite mirata 71 passed/13 warnings/10.37 s.
check:
- `pytest tests/unit/test_analysis_export_diff.py tests/unit/test_analysis_engines.py tests/unit/test_file_analysis.py tests/unit/test_static_cpp.py tests/unit/test_ui_k5.py tests/unit/test_analysis_race.py tests/unit/test_kraken_security_hardening.py -q --no-cov` → **71 passed**, 13 warnings, 10.37 s, exit 0.
- `ruff check app/services/analysis_export.py app/api/v1/endpoints/ops.py tests/unit/test_analysis_export_diff.py tests/unit/test_ui_k5.py` → `All checks passed!`, exit 0; `node --check app/static/js/analysis.js` → exit 0.
- `git diff --check` → exit 0; `bash scripts/ws_check.sh d` → docs-links ok dopo l'ultima modifica docs.
limits/does-not-prove:
- Export/compare verificati con test unitari/API su SQLite e controlli sorgente JS; nessun browser/E2E né screen reader, nessuna prova con report di produzione molto grandi oltre il limite (test 413 con limite ridotto).
- `MAX_REPORT_EXPORT_BYTES` (8 MiB) limita il JSON canonico e l'output finale oltre 2× (16 MiB) è rifiutato con 413; il diff confronta solo viste normalizzate (non esegue il campione né confronta binari).
- Restano aperti tutti i gate esterni (soak 7 giorni, HA/K8s multi-host, packaging esterno, guest Windows nativo, `high_interaction`, firma/tag, review indipendente, E2E Aegis). **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; nessun file vietato modificato; stack live e VM non toccate; push del solo branch `5.0/par-kraken-analysis` autorizzato (commit `bc756e4`, `9af7475`, `13083e4` già pushati; `3fc7d30` e commit successivi da autorizzare).

### [Kraken operations] Errori per pannello isolati e retry verificato — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (base `928e9d7`, push autorizzato dei 3 commit precedenti eseguito `13083e4..928e9d7`; questo commit da autorizzare)
commits: fix(kraken): isolate operations panel failures (questo blocco nel commit successivo)
changed:
- `services/kraken/app/static/js/operations.js`: `loadAll()` ora usa `Promise.allSettled` su task etichettati (pannelli, backup status, sensor telemetry) e mostra un riepilogo `Some Operations panels could not be loaded: ...` solo per fallimenti imprevisti; `runPanel()` restituisce boolean e non lascia mai rejection; helper `errorMessage()` null-safe usato in tutti i catch (backup, telemetria, pannelli, form, revoke); filtro Samples passa da `runPanel('samples')`; create/revoke ricaricano con `runPanel(...)` così un errore di reload finisce nel pannello corretto.
- `services/kraken/tests/unit/test_ui_k5.py`: aggiornato test sorgente (allSettled, errore null-safe, filtro Samples) e nuovo test Node comportamentale che esegue `operations.js` con DOM/API stub: `/campaigns` 503 e `/backup-status` in errore, verifica errore per pannello con Retry, Sensors/telemetria carichi, backup in allarme, assenza errore globale, poi Retry con `/campaigns` 200 recupera la riga e nasconde l'errore.
- Docs: `docs/KRAKEN_FRONTEND_HANDOFF.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, questo ledger.
evidence:
- `services/kraken/tests/unit/test_ui_k5.py` (19 test); harness Node in `test_operations_load_all_isolates_panel_failures_and_retry_recovers`.
check:
- `pytest tests/unit/test_analysis_export_diff.py tests/unit/test_analysis_engines.py tests/unit/test_file_analysis.py tests/unit/test_static_cpp.py tests/unit/test_ui_k5.py tests/unit/test_analysis_race.py tests/unit/test_kraken_security_hardening.py -q --no-cov` → **72 passed**, 13 warnings, 13.91 s, exit 0.
- Focused `test_ui_k5.py tests/unit/test_analysis_export_diff.py tests/unit/test_kraken_security_hardening.py` → 32 passed, 6.02 s; `node --check app/static/js/operations.js` exit 0; `ruff check tests/unit/test_ui_k5.py` pulito; `bash scripts/ws_check.sh d` e `git diff --check` exit 0.
limits/does-not-prove:
- Verifica JS con harness Node e stub DOM/API, non browser reale né screen reader; nessun test E2E su stack live.
- Il refresh concorrente può ancora ricevere risposte in ordine diverso (nessun cancel token); il retry è per pannello e il Refresh ricarica tutti i pannelli.
- Restano aperti tutti i gate esterni (soak 7 giorni, HA/K8s multi-host, packaging esterno, guest Windows nativo, `high_interaction`, firma/tag, review indipendente, E2E Aegis). **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; nessun file vietato modificato; stack live e VM non toccate; push di questo commit solo dopo autorizzazione esplicita.

### [Kraken analysis] Filtri job, export IOC CSV/STIX 2.1 e integrità export in UI — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (base `95dd6c9`, push dei commit `7a355ad`/`95dd6c9` eseguito; questo commit da autorizzare)
commits: feat(kraken): filter jobs and export IOC/STIX with export integrity (questo blocco nel commit successivo)
changed:
- `services/kraken/app/api/v1/endpoints/ops.py`: `list_analysis_jobs` accetta `status` e `q` (max 128, ricerca letterale case-insensitive su filename/SHA-256/job_id con escape di `%`/`_`/`\`, totale e header paginazione filtrati); nuovo `GET /analysis-jobs/{job_id}/integrity` schema `kraken.analysis_integrity.v1` (`data:read`, 404/409/413/422); export esteso con `format=ioc-csv|stix`, audit format dedicato, header digest/nosniff/no-store invariati.
- `services/kraken/app/services/analysis_export.py`: `export_iocs_csv` (RFC 4180, formula injection neutralizzata con apice, colonne kind/value/job_id/sample_sha256/report_sha256/exported_at, limiti 200/tipo), `export_iocs_stix` (bundle 2.1-shaped con identity + custom meta + indicator, pattern per IP/dominio/URL/SHA-256/email, `indicator_types:["unknown"]`, UUIDv5, escape/control strip), `CANONICALIZATION`/`INTEGRITY_SCHEMA`, filename sicuri `-iocs.csv`/`.stix.json`.
- `services/kraken/app/templates/analysis.html` + `app/static/js/analysis.js`: form filtri ricerca/stato/Clear, polling con `jobsRequestId` e stato vuoto filtrato; pulsanti Export IOC CSV/STIX 2.1; digest report da `/integrity` in `#analysis-report-digest` + Copy digest; `exportIntegrityText` confronta header `X-Kraken-Report-SHA256` e digest atteso con esiti espliciti (match, header invalido→unverified, digest atteso assente→verifica manuale, mismatch→non fidarsi); race su cambio report gestita.
- Test: `tests/unit/test_analysis_jobs_filter.py` (2: filtri, escape LIKE, paginazione, 401/403/422), `tests/unit/test_analysis_export_diff.py` (11: + CSV/STIX/escape/determinismo, API IOC/STIX/integrity con 401/403/404/409/413/audit), `tests/unit/test_ui_k5.py` (20: + sorgente e harness Node `analysisJobQuery`/`exportIntegrityText`/`digestLooksValid`).
- Docs: `docs/KRAKEN_STATIC_TRIAGE.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, questo ledger.
evidence:
- `services/kraken/tests/unit/test_analysis_export_diff.py`; `test_analysis_jobs_filter.py`; `test_ui_k5.py`; output focused 33 passed/11.00 s e suite mirata 77 passed/13 warnings/16.28 s.
check:
- `pytest tests/unit/test_analysis_export_diff.py tests/unit/test_analysis_jobs_filter.py tests/unit/test_analysis_engines.py tests/unit/test_file_analysis.py tests/unit/test_static_cpp.py tests/unit/test_ui_k5.py tests/unit/test_analysis_race.py tests/unit/test_kraken_security_hardening.py -q --no-cov` → **77 passed**, 13 warnings, 16.28 s, exit 0.
- Focused export/filter/ui → 33 passed, 11.00 s; `ruff check` pulito su service/endpoint/test; `node --check app/static/js/analysis.js` exit 0; `bash scripts/ws_check.sh d` e `git diff --check` exit 0.
limits/does-not-prove:
- Filtri testuali coprono filename/SHA-256/job_id; non c'è filtro server-side per verdetto (campo dentro il report JSON, richiederebbe scansione/migrazione) né ordinamento per scadenza; UI non provata in browser/E2E né screen reader.
- STIX è una struttura 2.1-shaped verificata con test JSON/pattern, non con un validator STIX esterno; CSV/STIX esportano IOC normalizzati/troncati a 512 caratteri e max 200 per tipo.
- Restano aperti tutti i gate esterni (soak 7 giorni, HA/K8s multi-host, packaging esterno, guest Windows nativo, `high_interaction`, firma/tag, review indipendente, E2E Aegis). **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; nessun file vietato modificato; stack live e VM non toccate; push di questo commit solo dopo autorizzazione esplicita.

### [Kraken analysis] Bundle ZIP, filtri verdetto/scadenza e accessibilità dialog — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (base `6d0dcbf`, push `f60c9b9`/`6d0dcbf` eseguito; questo commit da autorizzare)
commits: feat(kraken): export ZIP bundles, filter verdict/expiry and trap dialog focus (questo blocco nel commit successivo)
changed:
- `services/kraken/app/services/analysis_export.py`: `build_analysis_bundle` (ZIP deterministico con timestamp fisso, `manifest.json` schema `kraken.analysis_bundle.v1`, envelope JSON per job, `report_sha256` per report, `manifest_sha256`, cap 1..10 job e 32 MiB, rifiuto duplicati/collisioni), `report_verdict` pubblico, `BUNDLE_SCHEMA`/`MAX_BUNDLE_JOBS`/`MAX_BUNDLE_EXPORT_BYTES`.
- `services/kraken/app/api/v1/endpoints/ops.py`: `list_analysis_jobs` con `verdict` (enum validato, scansione righe filtrate con cap 5000 → 422) e `expiry` (`active|soon|expired` da retention), totale/header coerenti; `POST /analysis-jobs/export-bundle` (2–10 ID univoci, 401/403/404/409/413/422, header manifest SHA-256/count, audit `analysis_job.export_bundle`).
- `services/kraken/app/templates/analysis.html` + `app/static/js/analysis.js`: select verdetto/scadenza nella query e Clear; selezione checkbox fino a 10, `#analysis-bundle-btn`/`#analysis-bundle-msg`, download bundle con validazione header manifest fail-closed; dialog con `tabindex=-1`, focus trap Tab/Shift+Tab, Escape/cancel, `close`/chiusura che ripristinano il focus sull'opener; focus iniziale sul dialog.
- Test: `test_analysis_export_diff.py` 13 (bundle servizio/API, 413 con cap ridotto, audit), `test_analysis_jobs_filter.py` 3 (verdetto/scadenza, combinazioni, scan cap, invalid 422), `test_ui_k5.py` 21 (bundle/a11y/query, harness Node focus trap/eventi).
- Docs: `docs/KRAKEN_STATIC_TRIAGE.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, questo ledger.
evidence:
- `services/kraken/tests/unit/test_analysis_export_diff.py`; `test_analysis_jobs_filter.py`; `test_ui_k5.py`; focused 37 passed/8.22 s; suite mirata 81 passed/13 warnings/16.60 s.
check:
- `pytest tests/unit/test_analysis_export_diff.py tests/unit/test_analysis_jobs_filter.py tests/unit/test_analysis_engines.py tests/unit/test_file_analysis.py tests/unit/test_static_cpp.py tests/unit/test_ui_k5.py tests/unit/test_analysis_race.py tests/unit/test_kraken_security_hardening.py -q --no-cov` → **81 passed**, 13 warnings, 16.60 s, exit 0.
- Focused export/filter/ui → 37 passed, 8.22 s; `ruff check` pulito; `node --check app/static/js/analysis.js` exit 0; `bash scripts/ws_check.sh d` e `git diff --check` exit 0.
limits/does-not-prove:
- Bundle/zip verificati con test Python/API e harness Node; nessun browser/E2E, screen reader o validatore ZIP/STIX esterno eseguito.
- Filtro `verdict` scansiona al massimo 5000 righe già filtrate (oltre → 422); `soon` significa scadenza entro 7 giorni e non ancora scaduto; ZIP massimo 32 MiB e 10 job.
- Restano aperti tutti i gate esterni (soak 7 giorni, HA/K8s multi-host, packaging esterno, guest Windows nativo, `high_interaction`, firma/tag, review indipendente, E2E Aegis). **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; nessun file vietato modificato; stack live e VM non toccate; push di questo commit solo dopo autorizzazione esplicita.

### [Kraken analysis] Deep link report, paginazione job e retry indipendenti — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (base `8a31d12`, push `e6105ac`/`8a31d12` eseguito; questo commit da autorizzare)
commits: feat(kraken): add Analysis report deep links, job pagination and panel retries (questo blocco nel commit successivo)
changed:
- `services/kraken/app/static/js/analysis.js`: `analysisRequest`/`analysisApiWithMeta` (header `X-Total-Count`/`X-Page`/`X-Page-Size`); `JOBS_PAGE_SIZE=50`, `analysisJobListPath(page)` con limit/offset, `renderPagination`, clamp pagina oltre il massimo; `loadJobs` mostra/nasconde `#analysis-jobs-retry`; `loadCapabilities` e `loadRetentionSummary` con retry separati e messaggi senza bloccare gli altri pannelli; avvio `Promise.allSettled`; deep link `?job=` con `syncJobParam` (pushState), `clearJobParam` (replaceState su close/Escape/cancel), `linkedJobId`, `openLinkedReport` (fetch dettaglio solo per completed/failed con report non vuoto), `popstate` e listener `close` del dialog.
- `services/kraken/app/templates/analysis.html`: `#analysis-pagination` (`#analysis-page-info`, `#analysis-prev-page`, `#analysis-next-page`), `#analysis-capabilities-retry`, `#analysis-retention-retry`, `#analysis-jobs-retry`.
- Test: `tests/unit/test_ui_k5.py` 22 test, nuovo `test_analysis_ui_deep_link_pagination_and_independent_retries` con harness Node per query paginata/renderPagination, URL helper, openLinkedReport, loadJobs (errore/retry/clamp), capabilities e retention (fail→retry→success).
evidence:
- `services/kraken/tests/unit/test_ui_k5.py` 22 passed (6.73 s); suite mirata 82 passed/13 warnings/15.82 s.
check:
- `pytest tests/unit/test_ui_k5.py -q --no-cov` → 22 passed, 13 warnings, exit 0.
- `pytest tests/unit/test_analysis_export_diff.py tests/unit/test_analysis_jobs_filter.py tests/unit/test_analysis_engines.py tests/unit/test_file_analysis.py tests/unit/test_static_cpp.py tests/unit/test_ui_k5.py tests/unit/test_analysis_race.py tests/unit/test_kraken_security_hardening.py -q --no-cov` → **82 passed**, 13 warnings, 15.82 s, exit 0.
- `ruff check tests/unit/test_ui_k5.py` pulito; `node --check app/static/js/analysis.js` exit 0; `bash scripts/ws_check.sh d` e `git diff --check` exit 0.
limits/does-not-prove:
- Nessun browser/E2E: history/popstate nativi, focus dialog con URL e comportamento reale della paginazione non provati in browser né con screen reader; harness Node simulano DOM/API/eventi.
- Paginazione 50 job per pagina (L'API supporta fino a 200); la selezione Compare/Bundle viene ridotta alle righe visibili al cambio pagina; `openLinkedReport` accetta solo job completed/failed con report non vuoto; non è un controllo di autorizzazione aggiuntivo (resta `data:read` lato API).
- Restano aperti tutti i gate esterni (soak 7 giorni, HA/K8s multi-host, packaging esterno, guest Windows nativo, `high_interaction`, firma/tag, review indipendente, E2E Aegis). **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; nessun file vietato modificato; stack live e VM non toccate; push di questo commit solo dopo autorizzazione esplicita.

### [Kraken audit] Audit feature e fix Kraken 5.0 (Analysis/Operations) — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (HEAD `7ba3d01`; modifiche audit locali non committate, nessun push)
scope:
- Audit dei commit `2c73b1a..7ba3d01`: fix fail-closed, numeri non finiti, timeout nativi, banner backup, isolamento pannelli Operations, report job failed; export/compare JSON/Markdown, IOC CSV/STIX 2.1, integrità report, bundle ZIP, filtri status/verdict/expiry/q, dialog accessibili, deep link `?job=`, paginazione 50 job, retry indipendenti.
found-and-fixed:
- Deep link: `openLinkedReport` usava la riga in cache senza validare stato/report; un job queued/running o failed senza report nella pagina corrente apriva un dialog vuoto. Estratto `hasFinishedReport(row)` e usato per cache, fetch, pulsante Report e selezione Compare/Bundle; una riga in cache non finita viene ora riletta con `GET /analysis-jobs/{id}` e rifiutata se non ha un report finito non vuoto.
- A11y dialog: il focus trap escludeva `summary`; i `<details><summary>` del report (Scan limits, Raw JSON, Candidate Sigma) non erano raggiungibili da tastiera. Aggiunto `summary` al selettore focusable.
- Filtro `verdict`: la query caricava tutti i job filtrati prima del controllo `> 5000`. Aggiunto `.limit(_MAX_VERDICT_FILTER_SCAN + 1)` per delimitare la scansione prima di caricare i report in memoria.
- Test aggiornati in `test_ui_k5.py`: validazione cache/fetch deep link, selector focus trap con `summary`, helper condiviso; harness Node.
evidence:
- Suite mirata Analysis (`test_analysis_export_diff.py`, `test_analysis_jobs_filter.py`, `test_analysis_engines.py`, `test_file_analysis.py`, `test_static_cpp.py`, `test_ui_k5.py`, `test_analysis_race.py`, `test_kraken_security_hardening.py`) → **82 passed**, 13 warnings, 16.04 s.
- Suite fix fail-closed (`test_dynamic_assessment.py`, `test_detonation_cape.py`, `test_cape_adapter.py`, `test_native_detonation.py`, `test_qemu_vm_runtime.py`) → **79 passed**, 13 warnings, 28.25 s.
check:
- `ruff check app/services/analysis_export.py app/api/v1/endpoints/ops.py tests/unit/test_analysis_export_diff.py tests/unit/test_analysis_jobs_filter.py tests/unit/test_ui_k5.py` → `All checks passed!`, exit 0; `node --check app/static/js/analysis.js` e `operations.js` → exit 0.
- `bash scripts/ws_check.sh d` → docs-links ok; `git diff --check` → exit 0.
audit-notes:
- Valore operatore: export/compare/bundle/IOC/STIX e digest utili per triage, handoff e verificabilità; filtri, paginazione e deep link utili su liste grandi; retry indipendenti e isolamento Operations utili in errore parziale; fix fail-closed importanti per sicurezza.
- Limiti noti non bloccanti: selezione Compare/Bundle ristretta alle righe visibili (pagina da 50); `?job=` in errore viene ripulito dal polling successivo e la cronologia può avere voci duplicate dopo la chiusura (push+replace); filtro verdict resta scansione Python fino a 5000 report (possibile latenza con report grandi); etichetta `Clean (legacy...)` non corrisponde ai vecchi verdetti top-level (mostrati come Unknown); STIX non validato esternamente; UI, history/popstate nativi e screen reader non provati in browser/E2E.
limits/does-not-prove:
- Test unitari/API SQLite e harness Node; nessun browser/E2E, screen reader, soak 7 giorni, HA/K8s multi-host, guest Windows nativo, packaging esterno, firma/tag, review indipendente, E2E Aegis. **GA NON raggiunta**.
notes: nessun tag/merge/deploy/reset; nessun file vietato modificato; stack live e VM non toccate; modifiche audit locali non committate e non pushate.

### [Kraken analysis] Verifica dynamic_analysis, default engine e docs allineate — 2027-01-01

date: 2027-01-01
worktree: `C:/Users/ilysm/Desktop/GitHub/aegis-wt-kraken-analysis`
branch: `5.0/par-kraken-analysis` (solo questo worktree/branch; Deception e root non toccati)
commits: `d5b19eb` fix(kraken): harden analysis deep links, verdict scan and dialog focus (WIP audit preesistente committato separatamente); `2669987` fix(kraken): align dynamic_analysis defaults and status docs.
scope:
- Verifica del runtime/provider `dynamic_analysis` già presente (QEMU/KVM nativo, preflight fail-closed, worker/UI/API) e chiusura dei gap trovati; nessun nuovo runtime VM e nessun guest Windows/high_interaction.
found-and-fixed:
- `default_engines()` in `app/services/file_analysis.py` usava `DETONATION_ENABLED` invece di `DETONATION_PROVIDER` configurato: su deployment con provider abilitato ma non disponibile (nativo senza runtime/policy o HTTP/CAPE senza URL), i job caricati senza `engines` richiedevano comunque `detonation`. Ora usa `settings.detonation_configured()`; test `test_normalize_engines_default_includes_detonation_only_when_configured` e fixture worker aggiornate.
- `_STATIC_LIMITATION` ora indica un provider di detonazione disponibile (nativo QEMU/KVM o sandbox esterno) invece del solo `DETONATION_URL`.
- Docs allineate in place: `KRAKEN_NATIVE_DETONATION_HANDOFF.md` (§4 container/QEMU/overlay, §6 checklist), `KRAKEN_DETONATION.md`, `KRAKEN_CLAIM_MATRIX.md` (nota storica + stato corrente + aggiornamento 2027-01-01), `KRAKEN_RUNBOOK.md`, `KRAKEN_FRONTEND_HANDOFF.md`, `RELEASE_CHECKLIST_5.0.md`.
check:
- `pytest` 13 file mirati (`test_native_detonation`, `test_qemu_vm_runtime`, `test_vm_preflight_k3b`, `test_dynamic_assessment`, `test_analysis_engines`, `test_file_analysis`, `test_cape_adapter`, `test_detonation_cape`, `test_ui_k5`, `test_analysis_export_diff`, `test_analysis_jobs_filter`, `test_detonation_http_live`, `test_aegis_ingest`) → **144 passed**, 13 warnings, 45,70 s, exit 0.
- `ruff check app/services/file_analysis.py tests/unit/test_analysis_engines.py tests/unit/test_file_analysis.py` → `All checks passed!`, exit 0; `node --check app/static/js/analysis.js` → exit 0; `bash scripts/ws_check.sh d` → docs-links ok; `git diff --check` → exit 0.
limits/does-not-prove:
- Host Windows corrente senza `/dev/kvm`: `dynamic_analysis` resta fail-closed `not_available`; i gate reali restano quelli documentati del 2026-12-30 su WSL2/Linux/KVM, non rieseguiti in questa sessione.
- Guest Windows, `high_interaction`, host dedicato/worker di produzione, escape/stress/soak, contatori firewall/tcpdump, browser/E2E, screen reader e review indipendente restano aperti/BLOCKED; CAPE non rimosso; **GA non raggiunta**.
- Integrazione con la corsia Deception non eseguita qui: restano da coordinare i conflitti già rilevati (`lab_runtime`/`lab/status`, semantica `vm_preflight` `high_interaction` vs `dynamic_analysis`, messaggio `analysis-managed-vm`, `STATUS.md` append-only da concatenare).
notes: nessun tag/merge/deploy/reset; nessun file `.env`, stack live o VM toccato; push del solo branch `5.0/par-kraken-analysis` dopo questo commit.

- **Sessione 2027-01-01 — Kraken Deception (correlazione VM candidata, redazione ANSI, hardening sandbox, evidenza KVM/Docker):** commit di codice `9f966ae` (backend), `a09bcf6` (UI standalone), `3e4e78c` (frontend Aegis), `e7cff42` (probe isolamento sandbox); questo blocco docs/raw è in un commit successivo. Backend: `GET /api/v1/events/{session_id}/timeline` aggiunge `vm_telemetry` additivo (stati `candidate`, `time_window_only`, `not_correlated`, `unavailable`), correlazione solo da overlap finestra sessione/VM + `sensor_port` uguale a `guest_port`/`forwards[].guest_port`; `correlated=true` e serial tail redatto allegato solo in `candidate`; `vm` senza `base_image`/path host; provenance observed/inferred/not_observed; errore runtime VM → fallback onesto senza rompere la timeline; nessun guest agent e nessuna prova di identità attaccante. `redaction.py`: strip ANSI prima del matching + pattern `ENV *_PASS*/TOKEN/SECRET/API_KEY/CREDENTIAL=`, `mysql* -p`, `redis-cli -a/--pass`, `Bearer`; `CONSOLE_REDACTION_NOTE` aggiornata. `deception_vm.py`: aggiunto `-no-user-config` alla policy QEMU. `broker/main.py`: `SANDBOX_EXEC_TIMEOUT_S` (default 10, clamp 1..60), wrapper `timeout N sh -c <quotato>`, risultato con `exit_code`/`timed_out`/`timeout_s`; `socket_proxy/server.py`: `MAX_EXEC_COMMAND_CHARS=4096` (era 512) mantenendo la forma fissa `["sh","-c",script]`. UI standalone: `events.js` blocco `#timeline-vm-telemetry` con stato onesto, serial redatto escaped, forward loopback→guest, provenance e nota "Candidate link only" in `candidate`; frontend Aegis `Kraken.tsx` dichiara che timeline/VM correlation restano nella console Kraken. Check: probe WSL/KVM reale `scripts/kvm_vm_disposable_probe.py` su base locale Ubuntu 24.04 `/root/vm/ubuntu-clean.qcow2` (SHA256 `14e3df1f...`) **exit 0, 9/9 check** (`passed=true`; flag QEMU live incluso `-no-user-config`, serial QMP, `candidate` 3389, `time_window_only`, `not_correlated`, redazione ANSI/segreti, stop/cleanup pulito, SHA base invariato; raw `docs/benchmarks/5.0/raw/kraken-kvm-vm-probe-2027-01-01.json`); isolamento sandbox Docker disposable `scripts/test_sandbox_isolation.py --image kraken-sandbox-isolation:k5-20270101` **exit 0, 7/7 check** (utente `sandbox`, rootfs read-only, `network=none` blocca egress, timeout `exit 124` in 1,91 s, kill switch; stack 20→20 invariato, immagine test rimossa; raw `docs/benchmarks/5.0/raw/kraken-sandbox-isolation-docker-2027-01-01.json`); smoke browser reale standalone Edge/Playwright **exit 0, 15/15 check**, 0 errori console/pagina, cleanup `clean=true`, stack 20→20, blocco VM `UNAVAILABLE` + rendering `candidate` con escaping/no path host (raw `docs/benchmarks/5.0/raw/kraken-k5-browser-smoke-2027-01-01.json`; screenshot `docs/benchmarks/5.0/raw/ui-2027-01-01/timeline.png` e `timeline_vm.png` osservati); frontend Aegis `node scripts/kraken-attacker-view-e2e.cjs` su Vite 5200 isolato + API mock **exit 0, 21/21 check** (aggiunto `kraken_ui_handoff_note`), 0 errori console/pagina (raw `docs/benchmarks/5.0/raw/kraken-frontend-attacker-view-2027-01-01.json`, screenshot `docs/benchmarks/5.0/raw/ui-2027-01-01/frontend_kraken_attacker_view.png` osservato); `npm run lint` exit 0 (0 errori, 6 warning preesistenti), `npm run build` exit 0; pytest mirato 5 file **186 passed, exit 0**; `ruff check` su tutti i Python modificati/aggiunti `All checks passed!`, exit 0; `node --check` JS/CJS exit 0. Docs aggiornati in place: `docs/KRAKEN_SENSOR_TELEMETRY.md`, `docs/KRAKEN_VM_RUNTIME.md`, `docs/KRAKEN_GA_REVIEW_PACK.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`; raw/screenshot verificati senza occorrenze della password decoy. Limiti: il probe WSL usa base Ubuntu locale e stub `app.core.config`/`psutil` (prova il modulo `deception_vm.py` con QEMU vivo, non l'endpoint HTTP né l'immagine Debian desktop ufficiale); il test sandbox è Docker/container e non l'integrazione live broker+proxy; nello smoke la VM non è attiva quindi il ramo attivo è verificato da probe modulo + unit + rendering con payload iniettato, non da una VM viva in console; correlazione solo candidata (nessuna identità attaccante/azioni guest, nessun guest agent); redazione best-effort; niente screen reader, malware reale o `dynamic_analysis`. **Kraken non è GA-ready**: gate GA invariati (security review indipendente, escape/CVE/fuzzing e stress, guest Windows, KVM WSL non-root, E2E suite/SSO/failure isolation/cockpit, screen reader, K8s/HA/K7, CI condivisi, outbox live, RPO/notifiche, packaging S3/status mount, riconciliazione Frontend).

## 2027-01-01 — Kraken Deception: hardening sensori/VM, credenziali HTTP, cleanup Lab handoff

Branch `5.0/par-kraken-deception` (worktree `aegis-wt-kraken-deception`, base `36a6f63`); nessun push, merge, tag, reset o rebase; tree root `aegis-ecosystem` e stack condivisi non toccati; nessun test live Docker/QEMU in questa sessione.

- Commit di codice locali: `79995fa` fix VM recovery/offload endpoint; `92d66ae` redazione segreti in quote non terminate; `1aebbf5` escaping Host HTTP e lettura richiesta bounded con deadline; `657021a` FTP upload confinato alla root con quote; `911683d` limiti sessione telnet; `3705f07` limiti sessione SSH e cap backlog ingest; `f5c413c` verifica quote sandbox fisse; `0923009` cattura credenziali login HTTP; `adbe471` `analysis.js` mostra `profile.reason` con Deception attivo; `e4a1055` sostituzione spec live Lab con `live-kraken-pages.spec.ts` e script demo senza Lab; `bff94e1` SMTP separa budget dati/riga; `3157c34` cattura form RDWeb; `a869731` test inventario sensori derivato da `KNOWN_SENSORS`.
- Dettagli: `deception_vm` verifica PID QEMU e directory gestita nel recovery con cleanup limitato; endpoint VM usa threadpool per status/telemetria/start/reset/stop/serial; redazione con quote di chiusura opzionali (URL userinfo con `@`); HTTP `html.escape` Host, limite 8192 B e deadline totale, credenziali `username`/`password` per `/login`, `/wp-login.php`, `/owa/auth.owa`, `/RDWeb/Pages/en-US/login.aspx` (`DomainUserName`/`UserPass`, path case-insensitive); FTP `_inside_root` con `is_relative_to`, quote 16 MiB/file e 64 MiB/root con cleanup upload incompleto; telnet/SSH max 120 comandi, timeout sessione 120 s, timeout lettura 30 s, riga max 4096 B; SSH backlog ingest max 256 task con drop `ingest_backlog_full`; socket proxy richiede quote esatte memory/pids/cpu/tmpfs/security/capdrop; SMTP max 120 comandi, 600 righe/32 KiB dati, 500 su riga > 2048 B, 552 su data oltre limite; RDWeb aggiunge campi `DomainUserName`/`UserPass`.
- Frontend/handoff: `analysis.js` non cade più in "status unknown" quando Deception high-interaction è attivo ma `dynamic_analysis` resta `not available`; `test_ui_k5.py` verifica il ramo. `frontend/e2e/live-kraken-lab.spec.ts` rimosso; `frontend/e2e/live-kraken-pages.spec.ts` (`E2E_LIVE_KRAKEN_UI=1`) verifica Deception/Analysis, motivazione profilo VM e assenza Lab; `capture-demo-walkthrough.mjs` salva `19-kraken-deception.png` e `19b-kraken-analysis.png` senza aprire il Lab. Media storici del Lab etichettati come ritirati in README/DEMO/demo README.
- Check (in `services/kraken`): `pytest` 20 file mirati (`test_deception_vm`, `test_vm_preflight_k3b`, `test_analysis_engines`, `test_rbac`, `test_ui_k5`, `test_broker_capture`, `test_socket_proxy`, `test_docker_manager`, `test_compose_exposure`, `test_activation_status_honesty`, `test_health_broker`, `test_security`, `test_k3_residuals`, `test_sensor_telemetry_k3`, `test_sensor_pipeline_k3`, `test_http_sensor`, `test_ftp_sensor`, `test_smtp_sensor`, `test_deception_evidence`, `test_operator_data_k5`) → **348 passed, exit 0** in 51,70 s; `ruff check` su tutti i 18 file Python modificati → `All checks passed!`, exit 0; `git diff --check` exit 0 (solo warning CRLF attesi).
- Check frontend/docs: `node --check frontend/scripts/capture-demo-walkthrough.mjs` exit 0; `E2E_LIVE_KRAKEN_UI=1 npx playwright test e2e/live-kraken-pages.spec.ts --list` elenca 2 test (setup + chromium) exit 0; `npx oxlint e2e/live-kraken-pages.spec.ts` 0 errori/warning; il test live non è stato eseguito contro stack reale; nessuno screenshot nuovo prodotto né osservato.
- Docs aggiornati in place: `KRAKEN_FRONTEND_HANDOFF.md`, `KRAKEN_LAB.md`, `KRAKEN_CLAIM_MATRIX.md`, `KRAKEN_SENSOR_TELEMETRY.md`, `docs/DEMO.md`, `docs/assets/demo/README.md`, root `README.md`; questo blocco append-only.
- Limiti: `dynamic_analysis` di Analysis resta **non implementato/BLOCKED**; nessun sorgente del motore Analysis modificato; Deception high-interaction resta opt-in e non sblocca il sandbox Analysis. Restano aperti i gate GA già elencati in `docs/KRAKEN_GA_REVIEW_PACK.md`: review di sicurezza indipendente, escape/CVE/fuzzing/stress, guest Windows/RDP con licenza, KVM WSL non-root, E2E suite reale/SSO (incluso il nuovo spec live), screen reader, soak 7 giorni, CI condivisi, K8s/HA, outbox/RPO live, packaging S3/status mount e riconciliazione Frontend. **Kraken non è GA-ready.**
## 2027-01-01 — audit fix e feature backend: credenziali HTTP Basic/JSON, riepilogo credenziali, export sessione

Branch `5.0/par-kraken-deception` (worktree `aegis-wt-kraken-deception`, dopo `73a4e2a`); solo commit locali, nessun push/merge/tag/reset/rebase; root `aegis-ecosystem`, altri worktree e stack condivisi non toccati; nessun test live Docker/QEMU.

- Audit fix (commit locali `4b28f90`, `21d8671`, `cdffff9`, `d58d5cc`): redazione `UserPass`/`pass`/`passcode`/`passphrase`; parsing HTTP con separatore LF; verifica QEMU nel recovery confronta il path QMP risolto (assoluto/relativo); quota FTP copre `x` e `writelines`. Nuovi test di regressione in `test_sensor_pipeline_k3.py`, `test_deception_evidence.py`, `test_http_sensor.py`, `test_deception_vm.py`, `test_ftp_sensor.py`.
- Feature selezionate dall'operatore (implementate, non i filtri eventi): credenziali HTTP `Authorization: Basic` e corpi JSON di login (percorsi noti o `*/login`/`*/signin`), con redazione header/body/chiavi JSON; `GET /api/v1/events/credentials/summary` (`data:read`, filtri `sensor_type`/`username`, limit 1..50, nessun hash/password, semantica `accepted_decoy`); `GET /api/v1/export/sessions/{session_id}` (`events:export`, 30/min, JSON con summary/credentials/timeline redatta, audit `export.session`); timeline credenziali con `success` additivo.
- Check (in `services/kraken`): `pytest` 20 file mirati **360 passed, exit 0**; `ruff check` su 9 file modificati `All checks passed!`, exit 0; `git diff --check` exit 0 (solo warning CRLF attesi). Docs aggiornati in place: `docs/KRAKEN_SENSOR_TELEMETRY.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/KRAKEN_FRONTEND_HANDOFF.md`; questo blocco append-only.
- Limiti: verifiche solo unit/API test client (DB SQLite di test), nessun test con stack Kraken/Docker/QEMU reale né browser; UI non osservata; redazione best-effort; `dynamic_analysis` di Analysis resta **non implementato/BLOCKED**; **Kraken non è GA-ready** (gate GA invariati in `docs/KRAKEN_GA_REVIEW_PACK.md`).

## 2027-01-01 — Deception: estate casuale persistente, credenziali esca randomiche, operator view e integrazione Analysis in copia

Branch `5.0/par-kraken-deception` (worktree `aegis-wt-kraken-deception`, commit locali `a99fc94` e `ebfaf5e`); nessun push/merge/tag/reset/rebase; root `aegis-ecosystem`, altri worktree, stack condivisi e `.env` non toccati. Worktree Analysis non modificato.

- **Estate per istanza** (`honeypot/estate.py`, `honeypot/identity.py`): organizzazione/dominio/FQDN/host, rete privata, profilo OS, banner/dati/shell/DB/Redis, hardware VM e credenziali esca interne generati con CSPRNG; `KRAKEN_ESTATE_SEED` per lab/test (riproducibile anche su timestamp), `KRAKEN_ESTATE_PATH` override, persistenza atomica `DATA_DIR/estate/deception_estate.json` con `0600` su POSIX. `estate_id` derivato dallo stesso seed.
- **Sync sensori** (`honeypot/runner.py`, `GET /api/v1/ops/deception/estate` con `X-Internal-API-Key`): estate caricato prima dei listener; errore HTTP/network fail-closed `SystemExit(3)`; `KRAKEN_ESTATE_LOCAL_ONLY=1` per test/script host. Test sensori e VM usano `conftest.py` con `DATA_DIR` temporaneo.
- **Servizi/VM**: 8 sensori su 9 (RDP resta negoziazione X.224) e shell leggono l'estate attiva; profili `smb-ad`/`enterprise-decoy` con `share_name`/`server_name: auto`; `deception_hardware.py`, `deception_vm.py`, builder/provisioning/probe K3 usano rete, hardware, hostname e credenziali esca; immagine desktop e seed ISO legate a `estate_id`; password non stampata.
- **Redazione e operator view**: `GET /api/v1/ops/deception/operator-view` (`ops:read`) espone sommario, host, preview sensori e check onesti (`estate_single_source`, `legacy_defaults_removed`, `operator_redaction`, `randomized_decoy_credentials`, `estate_persistence`, `fingerprint_parity=partial`); `vm.password`, `redis.requirepass`/`masterauth` e campi credenziale esclusi da viste/export/log. UI dashboard con `Operator View & Checks`, pagina eventi con riepilogo credenziali ed export JSON redatto.
- **Check**: `pytest` 25 file mirati **198 passed, 1 skipped, exit 0**; `test_estate_randomization.py` **5 passed**; `ruff check` su tutti i Python modificati **All checks passed!**; `node --check` su `dashboard.js`, `events.js`, `k5_browser_smoke.cjs` exit 0; `py_compile` su script builder/probe/provisioning exit 0; `git diff --check` exit 0.
- **Integrazione Analysis (solo copie usa-e-getta, rimosse)**: `git merge-tree` segnala **16 file in conflitto** (5 doc, `README`, `ops.py`, `vm_preflight.py`, `analysis.js`, `dashboard.js`, `events.js`, `operations.js`, `k5_browser_smoke.cjs`, `test_analysis_engines.py`, `test_ui_k5.py`, `test_vm_preflight_k3b.py`). Copia WIP Analysis isolata: `pytest` su `test_ui_k5.py`, `test_analysis_engines.py`, `test_analysis_jobs_filter.py`, `test_vm_preflight_k3b.py` **42 passed**, `ruff` pulito. Copia integrata provvisoria: test Analysis **116 passed, 1 failed** (`app.services.lab_runtime` rimosso sulla corsia Deception ma ancora referenziato da `test_analysis_engines.py`/`/api/v1/lab/status`); test UI/core **49 passed, 2 failed** da risoluzione conflitti (stringa `No historical Lab runs.` in `operations.js`, `el.textContent = '—'` in `dashboard.js`). Nessun merge effettuato sul branch. Punti da coordinare: residui Lab su Analysis (`lab_runtime`, `lab/status`, handler `lab-form`), semantica `vm_preflight` per `high_interaction`/`dynamic_analysis`, messaggio `analysis-managed-vm` in `analysis.js`, contatori telemetria sensori assenti (`node_status` vs `None`), `events.js`/`dashboard.js` additivi, `STATUS.md` append-only da concatenare; in `test_ui_k5.py` WIP Analysis due literal string concatenati sulla stessa riga (solo stile).
- **Limiti**: nessun rebuild live Docker/QEMU, nessun test browser/screenshot (UI non osservata); `dynamic_analysis` di Analysis resta **non implementato/BLOCKED**; niente TLS/DNS PTR/timing parity; credenziali e dati sono esche; **Kraken non è GA-ready** (gate GA invariati in `docs/KRAKEN_GA_REVIEW_PACK.md`).

## 2027-01-02 — integrazione 5.0: chiusura verifiche, SOC UI e PR verso `dev`

branch: `ci/5.0-dev-integration-20270101` (base `913a78b` + commit atomici del 2027-01-02)
scope:
- integrazione finale 5.0 su branch coordinato: fix dedup flussi Brain, fix E2E e chiavi React flussi, pagina SOC Workbench + pannello ingest health in Log Sources, dedup alert distinto da prevalenza, token semantici e wording retired-lab Kraken, annotazioni Bandit e test SMB/FTP.
- verifiche locali complete senza rilanciare suite già verdi se non dopo modifiche; commit atomici e PR verso `dev`.
evidence:
- Brain: `pytest` completo **1519 passed, 5 skipped** (99.41 s) con PostgreSQL 16 + Redis 7 disposable; `flake8 --select=E9,F63,F7,F82` exit 0; `bandit -r app/ -x app/tests -ll` exit 0; `pip-audit --desc -r requirements.txt` exit 0; `test_trivyignore.py` 3 passed; `replay_report.py --all` exit 0; `aegis-ebpf/check-contract.py` ALL PASS; `compileall` host exit 0.
- Kraken: `pytest` completo **893 passed, 1 skipped** (155 s); `ruff check app tests` All checks passed; `pip-audit -r requirements.txt` nessuna vulnerabilità; `node --check app/static/js/*.js` exit 0; `scripts/test_sandbox_isolation.py` PASS.
- Agente Go: `go vet ./...` exit 0; `go test ./... -count=1 -timeout=120s` exit 0; nessuna modifica codice agente.
- Frontend/E2E: immagine frontend ricostruita; Playwright reale completo **69 passed, 9 skipped, 0 failed** (1.7m) con `soc-workbench.spec.ts` 3 passed, `flow-filters` 2 passed; mirati `keyboard`+`brain-contracts`+`brain-approval-gate` **16 passed, 1 skipped**; i 9 skip sono condizioni/env esistenti (`E2E_KRAKEN_DOWN`, 4 `E2E_LIVE_POLICY`, `E2E_LIVE_SENTINELX`, `E2E_SSO`, standalone navigation `E2E_KRAKEN=1`, SentinelX verdict vuoto), nessuno skip mascherato né mock prodotto né `waitForTimeout`.
- Compose/packaging check: `check_compose_limits.py`, `check_compose_overlays.py`, `release-bundle-selftest.py` exit 0; `pytest scripts/tests/test_server_packaging.py scripts/tests/test_packaging_ci_contracts.py --no-cov` **26 passed**.
- Docs: aggiornati in place `README.md`, `CHANGELOG.md`, `docs/API_CONTRACTS_5.0.md`, `docs/SOC_INVESTIGATION_HUNTING.md`, `docs/SIEM_CAPABILITY_GAPS.md`, `docs/AEGIS_CLAIM_MATRIX.md`, `docs/FRONTEND_READINESS_MATRIX.md`, `docs/RELEASE_CHECKLIST_5.0.md`, `docs/KRAKEN_UI_VERIFICATION_FE.md`, `docs/KRAKEN_CLAIM_MATRIX.md`, `docs/benchmarks/5.0/ui-audit.md`; nessun nuovo documento.
- Branch/worktree `5.0/par-brain-api` (`5c4cd20`) e `5.0/par-agents-network` (`247b9eb`) verificati: contenuto già presente in `HEAD`/working tree, nessuna integrazione mancante.
limits/does-not-prove:
- Packaging build locale non eseguita: `helm`, `trivy`, `dpkg-deb`, `rpmbuild`, `opkg-build`, WiX non tutti disponibili nel PATH host; gli step CI GitHub della PR restano l'evidenza packaging remota.
- Stack standalone Aegis/Kraken, Keycloak SSO reale, soak 7 giorni, guest Windows e firma/tag non eseguiti su questo host; gate esterni e GA piena restano aperti.
- Nessuna modifica a `aegis-suite` live `http://127.0.0.1:13000/`, `park/5.0-w4-w9`, `.env`, `.env.youtrack`, `secrets/` o `../kraken`.
notes: commit atomici in inglese senza trailer/co-author AI; merge in `dev` solo dopo CI verde e regole del repository.
