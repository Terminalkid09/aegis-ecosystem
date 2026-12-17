# Evidence index, 5.0

Every file another brief names is listed here, including the ones that do not
exist yet. `draft` = exists but is missing date, commit, command or raw output
(the missing piece is named). `missing` = not produced yet, with the stream
that owns it. Updated by WS-Q on 2026-12-17 on `dev` (`5ff13a3`) from the
actual tree and `docs/benchmarks/5.0/raw/` contents.

| File | Claim it will support | Owner | State |
|---|---|---|---|
| `metrics-multiprocess.md` | Scrapes from different workers return the same series set and no worker's series disappear | W0 T1 | done — raw `raw/metrics-probe.json` committed |
| `shared-state.md` | Which in-process state must be shared across workers, and what was moved | W0 T3 | done — raw `raw/redis-ha-drill.json`, `raw/enroll-drill.json` committed |
| `baseline.md` | Pre-5.0 ingest p95, throughput, image sizes, DB size, slow queries, agent RSS/CPU | W0 T8 | draft — raw output not committed; slow queries, 200 rps p95 and agent RSS rows were `not measured` at W0 |
| `sensor-inventory.md` | What each sensor class collects on each OS, with the command that proves it | WS-S S1 | draft — raw output not committed; commands and host in file |
| `s2-windows-etw-burst.md` | Windows ETW 50-process burst recovered (same row, canonical name) | WS-S S2 | draft — raw output not committed |
| `syslog.md` | Syslog ingest works end to end on Linux and on Windows | WS-A A7 | **missing** — no file; syslog listener code and tests are on `dev`, dedicated evidence file not written |
| `spool.md` | Agent spool survives a Brain outage without losing accepted events | WS-G G6 | **missing** — no file; outage transcript needs a host with service control |
| `router.md` | Event routing delivers to the right pipeline stage under load | WS-G G7 | draft — build evidence only, **not executed on hardware** (no OpenWrt device); raw output not committed |
| `flow-capture.md` | Flow capture covers the declared protocols on the declared interfaces | WS-R R0/R6 | draft — design + measured/live clauses named; raw output not committed |
| `network-policy.md` | The network policy blocks what it says and allows what it says | WS-N N0/N6 | draft — design + live/mocked rows in file; raw output not committed |
| `kraken-lab.md` | Kraken lab reproduces the declared scenarios | WS-K K7 | draft — design only for multi-host, single-host scenario evidence in file; no multi-host proof |
| `detection-baseline.md` | Detection quality on the labelled corpus, with checksum | WS-DT DQ1/DQ6 | done — corpus-v2 fixture raw `raw/detection-quality-*.json` + `raw/detection-rule-stats.json`; DQ6 lab corpus `corpus/lab-v1/` raw `raw/detection-quality-lab-*.json` (lab-generated, **not a production claim**) |
| `ui-audit.md` | Frontend claims hold on the audited screens | WS-U U1/U3/U5 | draft — measurements recorded in file, raw output not committed; local lab host only |
| `legacy-references.md` | No reference to `aegis-link` remains in code, compose, docs or scripts | WS-L L1 | present — historical inventory/burn-down; not a numeric claim (live check is `scripts/ws_check.sh l`) |
| `agent-idle-cpu.md` | Agent idle CPU spike root cause and measured removal | WS-G / lab | draft — before/after numbers in file; raw output not committed |
| `honeytoken-mechanisms.md` | Decoy-file access detection on real hosts | WS-H | draft — measured rows and named live gaps in file; raw output not committed |
| `soak-7d.md` | Seven-day soak without a sampling gap | WS-Q Q1 | **missing** — starts on the frozen RC on a dedicated host; wall clock, never compressed |
| `report-2026-12-17.md` | Wave 2 integrated state, numbers, blockers and inputs | WS-Q Q5 | done — this week's report |

`report-<date>.md` files are the per-wave summaries owned by WS-Q and are not
listed individually in the historical rows above; the current one is
`report-2026-12-17.md`.

## Created in Wave 0

The directory, this index and `README.md` are Q0. State is refreshed from the
tree, not copied from the brief; a missing file stays `missing`, not `draft`,
and a file without its raw output is `draft` with the missing piece named.
