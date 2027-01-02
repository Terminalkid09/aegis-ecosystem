# R6 flow load benchmark — before/after (2026-12-30)

Branch `5.0/par-agents-network`, base HEAD `50c8c24ec9820c462ea291df2ed5dda61e31cc9c`.
Host: Windows 11, Docker Desktop (WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`),
shared dev host; probe container `--cpus=2 --memory=1g --privileged --user 0:0`,
inside `unshare -n` with `lo` up, `nf_conntrack_acct=1` and raw iptables
`CT` target, `GOMAXPROCS=2`. Traffic is loopback TCP RST flows, conntrack dump
refresh source, 16 workers, 64 B frames. CPU is listener process CPU divided by
phase wall time, normalised to one core (100% = one fully busy core, even with
a 2-vCPU container quota). RSS is process RSS at the end of the phase.

## Variants

- `flow-base.test` — `git archive HEAD aegis-agent` (`50c8c24`) plus the same
  enhanced harness with `Stats.Admitted` accounting removed (HEAD has no
  `Admitted` field). sha256 `ab5ce402e9eb3e4ed644a7f72c9bdcafb1409619e1dcc4fc9f414805b1a315cf`.
- `flow-opt.test` — current worktree `internal/flow` after hot-path changes
  (iterative conntrack parser, direct-mapped IP cache, canonical pair-key table,
  entry pool, fast IPv4/local IP helpers, `SO_RCVBUFFORCE` receive buffers).
  sha256 `01ad367a727739ad6a3f926eae0e3d857081b4c9ea7fbceeab4c9ecee367be55`.
  Binaries are not committed (8.3–8.7 MB each); the hashes above identify them.

Build: `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c ./internal/flow -o ../.tmp/apn-r6/flow-opt.test`
(base binary built the same way from `.tmp/apn-r6/base-src`).

## Commands

Common wrapper: `docker run --rm --name <name> --cpus=2 --memory=1g --privileged
--user 0:0 -v "$(cygpath -m .tmp/apn-r6):/probe:rw" apn-r6-probe:local bash -c
'unshare -n bash -c "ip link set lo up; echo 1 > /proc/sys/net/netfilter/nf_conntrack_acct; iptables -t raw -A PREROUTING -j CT; cd /probe; <env> ./<binary> -test.v -test.run ^TestLinuxFlowLoadProbe$ -test.timeout 400s"'`.

- `final-base.txt`: `flow-base.test`, `AEGIS_FLOW_LOAD_PROBE=1`,
  `AEGIS_FLOW_LOAD_DURATION_MS=20000`, `AEGIS_FLOW_LOAD_WARMUP_MS=2000`,
  `AEGIS_FLOW_LOAD_REPEAT=3`, `AEGIS_FLOW_LOAD_PHASES=r6_1x,r6_2x`, `GOMAXPROCS=2`.
- `final-opt2.txt`: same environment with `flow-opt.test`.
- `final-opt2-concurrent.txt`: `flow-opt.test`, 20 s,
  `AEGIS_FLOW_LOAD_PHASES=r6_concurrent_10k` (10 000 held connections ramped
  at 1 500/s, 1 100 ms settle, then 2 000 new flows/s).
- `final-opt2-unthrottled.txt`: `flow-opt.test`, 10 s,
  `AEGIS_FLOW_LOAD_PHASES=unthrottled`.
- `linux-flow-live-opt.txt`: live Linux flow tests on `flow-opt.test` in a
  disposable netns container with conntrack hooks/acct; expected skips are
  tests requiring separate netns/acct=0/non-loopback interface.
- `baseline-output.txt`, `baseline-cpu.prof`, `opt-cpu.prof`: profiling
  inputs; `Dockerfile` builds the throwaway probe image used for both runs.

## Results

`r6_1x` target 2 000 flows/s, `r6_2x` target 4 000 flows/s; each repeat is 20 s
after a 2 s warm-up.

| Run | 1x CPU % (one core) | 2x CPU % (one core) | Accounting |
|---|---|---|---:|
| baseline r1 | 6.80 | 9.54 | 1x/2x missing 0 / 0, source_dropped 0 |
| baseline r2 | 7.15 | 9.69 | 1x missing 69, 2x missing 140, source_dropped 1 each |
| baseline r3 | 7.25 | 9.49 | 1x missing 80, 2x missing -3 (boundary), source_dropped 1 in 1x |
| **baseline mean** | **7.07** | **9.57** | final `source_dropped=3`, `emitted=276521` |
| optimized r1 | 6.00 | 8.00 | missing 0 / -2, source_dropped 0, table_unaccounted 0 |
| optimized r2 | 6.00 | 7.85 | missing -1 / -2, source_dropped 0, table_unaccounted 0 |
| optimized r3 | 6.10 | 7.95 | missing 0 / -1, source_dropped 0, table_unaccounted 0 |
| **optimized mean** | **6.03** | **7.93** | final `source_dropped=0`, `emitted=275648`, `admitted=275648`, `sampled=88348`, RSS 11.8 MB |

- Small negative `missing_events`/`generator_unaccounted_events` (-1…-4) are
  boundary-accounting skew at phase exit (generator completed count vs source
  events admitted/closed), not hidden drops: `table_unaccounted_events=0`,
  `source_dropped_delta=0`, `table_dropped_delta=0`, `queue_dropped_delta=0`.
  Baseline `source_dropped=3` was real and coincided with the 69/80/140 missing
  events in repeats 2–3.
- Optimized 1x/2x latency p50/p95/p99: r1 1x 0.213/0.401/0.559 ms, r1 2x
  0.311/0.531/0.738 ms; r2 1x 0.216/0.393/0.557 ms, r2 2x 0.306/0.521/0.726 ms;
  r3 1x 0.213/0.389/0.546 ms, r3 2x 0.308/0.519/0.745 ms. All 20 s phases had
  `errors=0`.
- Concurrent 10k (`final-opt2-concurrent.txt`): `hold_connected=10000`,
  `baseline_active=10000`, `completed=40000`, `sampled=1207`,
  `admitted=41124`, `closed=48790`, `expired=2334`, `evicted=2334`,
  `missing_events=0`, `table_unaccounted_events=0`, `source_dropped=0`,
  listener CPU **6.56%**, RSS 20.4 MB. The negative `generator_unaccounted`
  (-12331) is the 10k pre-existing held flows not part of the new-flow
  generator expectation; the table closed/expired them with zero unaccounted
  events.
- Unthrottled 10 s (`final-opt2-unthrottled.txt`): 396 467 generated flows
  (39 624 flows/s achieved), event 3 536/s, `emitted=35376`, `admitted=35376`,
  `sampled=361095`, `sample_factor=32`, `source_dropped=0`,
  `table_unaccounted_events=0`, `missing_events=-4` (boundary), listener phase
  CPU 32.92%, RSS 11.2 MB.

## Gate verdict

**R6 CPU gate ≤5% one-core at 2 000 flows/s: FAIL.** Optimized mean is 6.03%
at 1x and 7.93% at 2x; the 5% threshold was not lowered, the workload was not
reduced and the normalisation was not changed. The 10 000 concurrent run now
passes functional/accounting checks (10 000 held, 0 missing, 0 table
unaccounted, 0 source drops) but its measured listener CPU (6.56%) is also
above 5%. No 7-day soak was run. Host is a shared 2-vCPU container on WSL2,
not a dedicated production-like NIC host; do not extrapolate to Kubernetes,
HA, multi-host or production.
