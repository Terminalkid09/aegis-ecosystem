# Evidence index, 5.0

Every file another brief names is listed here, including the ones that do not
exist yet. `draft` = exists but is missing date, commit, command or raw output
(the missing piece is named). `missing` = not produced yet, with the stream
that owns it. Updated by WS-Q on 2026-12-23 on `5.0/integration-w3-w4` from
the actual tree and `docs/benchmarks/5.0/raw/` contents.

| File | Claim it will support | Owner | State |
|---|---|---|---|
| `metrics-multiprocess.md` | Scrapes from different workers return the same series set and no worker's series disappear | W0 T1 | done — raw `raw/metrics-probe.json` committed |
| `shared-state.md` | Which in-process state must be shared across workers, and what was moved | W0 T3 | done — raw `raw/redis-ha-drill.json`, `raw/enroll-drill.json` committed |
| `wsl-multihost.md` | Real PostgreSQL/Redis failover and two Brain replicas across two network stacks, with exact restore | Wave 3 W3 / WS-Q | present — 2026-12-23 WSL two-network-namespace drill passed product `multi_host_failure_drill.sh`: PG `primary replica` -> `unknown primary`, Redis Sentinel `172.28.10.11:6379` -> `172.28.10.12:6379`, both Brains JSON-ready, lost 0 -> 0, probe loss 0, RTO 3 s script-level, post-failover VIP writes, restore all true; raw `raw/w3-multihost-2026-12-23/`; same WSL2 kernel, not independent physical hosts/managed services |
| `baseline.md` | Pre-5.0 ingest p95, throughput, image sizes, DB size, slow queries, agent RSS/CPU | W0 T8 | draft — raw output not committed; slow queries, 200 rps p95 and agent RSS rows were `not measured` at W0 |
| `sensor-inventory.md` | What each sensor class collects on each OS, with the command that proves it | WS-S S1 | draft — raw output not committed; commands and host in file |
| `s2-windows-etw-burst.md` | Windows ETW 50-process burst recovered (same row, canonical name) | WS-S S2 | done — 2026-12-12 run 595 events / 50-50 created-exited; 2026-12-19 UAC rerun 301 events / 50-50, raw `raw/etw-burst-2026-12-19.txt` + `.jsonl` committed; active-ETW CPU residual open |
| `syslog.md` | Syslog ingest works end to end and is rate-limited per source | WS-A A7 | draft — loopback UDP check and ephemeral compose red-team raw committed (`raw/w3-live-redteam-2026-12-18.txt`); production host parity not executed |
| `spool.md` | Agent spool survives a Brain outage without losing accepted events | WS-G G6 | **not executed** — file exists; needs a host with service-control permission to stop/start the agent without touching operator data |
| `router.md` | Event routing delivers to the right pipeline stage under load | WS-G G7 | draft — build evidence only, **not executed on hardware** (no OpenWrt device); raw output not committed |
| `flow-capture.md` | Flow capture covers the declared protocols on the declared interfaces | WS-R R0/R6 | draft — design + measured/live clauses named; raw output not committed |
| `network-policy.md` | The network policy blocks what it says and allows what it says | WS-N N0/N6 | present — provider evidence as before (nftables/dnsmasq real, pfSense/AWS mocked, live Linux/Windows device apply §2.6) plus Firewall & DNS console page (rules lifecycle, device status, flows/DNS prefill) in §2.8; browser apply/rollback on real Postgres/agent not run |
| `kraken-lab.md` | Kraken lab reproduces the declared scenarios | WS-K K7 | draft — design only for multi-host, single-host scenario evidence in file; no multi-host proof |
| `kraken-package.md` | Standalone Kraken 5.0.0 package builds, lifecycle and live core/lab/activation start | WS-K / WS-P | present — 3 debs + 3 MSIs rebuilt; lifecycle **98 checks, 0 failed** in fresh Debian 12 rootfs (stub systemd/docker); extracted `.deb` stack started core+control, first-run admin, live `redteam-assault` 5/5 checkpoints, 5 LAB events, activation lab->off; raw `raw/kraken-package-2026-12-23/`; clean VM boot and clean elevated Windows MSI start open |
| `detection-baseline.md` | Detection quality on the labelled corpus, with checksum | WS-DT DQ1/DQ6 | done — corpus-v2 fixture raw `raw/detection-quality-*.json` + `raw/detection-rule-stats.json`; DQ6 lab corpus `corpus/lab-v1/` raw `raw/detection-quality-lab-*.json` (lab-generated, **not a production claim**) |
| `detection-quality-real.md` | FP/FN/precision/F1/MCC on external real process-creation telemetry (Nextron goodware + OTRF attack scenarios) | WS-DT DQ6 extension | done for public external replay — 2,099 rows (596 benign, 1,503 malicious), corpus sha256 `d8dd8f83…`; after fixes TP 106 / FN 1,397 / FP 27 / TN 569, recall 0.0705, FPR 0.0453, precision 0.7970, F1 0.1296, MCC 0.0467, scenarios 71/105; gate **fails recall**; raw `raw/detection-quality-real-v1.json` + sources manifest `raw/detection-quality-real-sources.json`; conservative scenario labels, one benign host-day, not a production claim |
| `kubernetes-vs-compose.md` | Whether Kubernetes is required and how to size 100 hosts / 5,000 ev/s | Wave 5 S4 decision | draft — analysis/decision only: Compose default, no K8s bundle now; ramp saturates ~400 ev/s at Brain 1.0 CPU cap; K8s runtime **not tested** (no cluster/context, no kind/minikube/helm); 60-min gate and multi-replica test open |
| `ui-audit.md` | Frontend claims hold on the audited screens | WS-U U1/U3/U5 | draft — measurements recorded in file; local lab host only; Wave 5 Firewall & DNS screen added (keyboard test 2 passed, lint/tsc/build exit 0, no raw browser log committed) |
| `legacy-references.md` | No reference to `aegis-link` remains in code, compose, docs or scripts | WS-L L1 | present — historical inventory/burn-down; not a numeric claim (live check is `scripts/ws_check.sh l`) |
| `agent-idle-cpu.md` | Agent idle CPU spike root cause and measured removal | WS-G / lab | draft — before/after numbers in file; raw output not committed |
| `honeytoken-mechanisms.md` | Decoy-file access detection on real hosts | WS-H | draft — measured rows and named live gaps in file; raw output not committed |
| `soak-7d.md` | Seven-day soak without a sampling gap | WS-Q Q1 | 6 h confirmation **passed** — attempt `2026-12-18-6h2` failed (host suspended ~12 h; `elapsed_s=56386.7` vs 21600, errors 20, 42 samples); runner fixed for trailing gap/elapsed; rerun `2026-12-19-6h3` passed: 20 agents, 71 samples, elapsed 21602.0 s, max gap 0, errors 0, lost 0, accepted/heartbeat/reports 210116, Brain RSS max 157,915,545 B, raw report+JSONL committed; formal seven-day RC gate **not executed** |
| `consumption.md` | Aegis/Kraken consumption baseline and optimization status | Wave 4 E0/E5 | done on dev host — latest same-run 10-container pair **536.59 → 373.58 MiB max** and **3.624 → 2.682% one-core / 0.453 → 0.335% host** after Brain one worker + pure-Python anomaly (≤800 MB & ≤3% met); raw `raw/w5-efficiency-before.txt` / `-after.txt`; 6 h soak under 20-agent load passed with stack RSS first 413.9 MB / per-container max sum 496.5 MB (473.5 MiB), Brain max 157,915,545 B; battery estimate recorded (`raw/w5-battery-estimate-2026-12-19.txt`) but 1 h unplug not measured; Windows MSI 5.0.0 upgrade over 4.3.0 and ETW burst 50/50 local UAC evidence; active-ETW CPU/Linux battery open |
| `scale-100x5000.md` | 100 hosts / 5,000 ev/s for 60 minutes | Wave 5 S0/S5 | harness + observer + exploratory ramp done — 20-host ramp 200→2000 ev/s saturates ~400 ev/s with Brain CPU max 101.82% (1.0-cap) vs Postgres 23.87% / Redis 13.32% (pre-efficiency config); stage raw `raw/scale-ramp-2026-12-19/`; `--min-achieved-ratio` default 0.98 gate; 60-minute gate **passed on a dedicated QEMU/KVM VM** (8 vCPU, full Compose TLS, Brain 8 workers, PG `pg_stat_statements`, Redis AOF-only) — 4,914.5 ev/s (98.29%), 0 errors/lost, p95 342 ms, raw `raw/scale-100x5000-2026-12-20/`; single VM in WSL, not multi-host HA/managed services; 7-day soak still open; local encrypted restore drill passed (`raw/q4-restore-drill-2026-12-18.txt`, `raw/q4-dr-drill-2026-12-18.json`) |
| `report-2026-12-17.md` | Wave 2 integrated state, numbers, blockers and inputs | WS-Q Q5 | done — historical weekly report |
| `report-2026-12-18.md` | Wave 3 closure state, findings and blockers | WS-Q Q5 | done — current weekly report with Wave 4, Wave 5 S0 and 2026-12-19 continuation addendum (soak failure/fix/rerun, ramp, efficiency, UAC checks, policy UI, battery estimate) |

`report-<date>.md` files are the per-wave summaries owned by WS-Q; historical
reports are kept in place. The current one is `report-2026-12-18.md`.

## Created in Wave 0

The directory, this index and `README.md` are Q0. State is refreshed from the
tree, not copied from the brief; a missing file stays `missing`, not `draft`,
and a file without its raw output is `draft` with the missing piece named.
