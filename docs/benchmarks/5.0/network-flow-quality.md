# NETWORK_FLOW quality investigation (5.0 Wave 3)

Lane: `NETWORK_FLOW` end-to-end producer and event boundary.
Worktree: `.tmp/network-flow-wt`, branch `feat/network-flow`.
Commits: `6eb3dd2` (capture/attribution hardening), `c8a1fa5` (quality evidence), `12311bd` (Windows UDP probe and live poll benchmark), `f6f0bd8` (ETW network data mapper), `bf7fd18` (ETW stream consumer), `b15b432` (Linux live cost probe), `9750686` (Linux controlled low-load measurements), `ca796db` (sampler/DNS/state-limit hardening), `925e97d` (TCP table allocation bound), `6af3683` (Linux source stop/fallback lifecycle), `0fd904f` (record validation, owner/state consistency), `e0d06a5` (parser, counter and fallback status hardening), `be3195f` (bounded parser fuzz targets), plus the atomic follow-up commits on this branch (accounting/liveness/DNS, Windows IPv6, load benchmarks, report, Windows UDP limits, ETW schema/handoff, reliability/limits audit document), plus the resolver-log reconciliation commit (section 5, 2026-12-27), the GA continuation commit (section 9, 2026-12-27), and wave 2 closure commits `0c16788` (flow table/DNS optimization), `0d1a0dc` (AF_PACKET filter/source drops), `ce986d4` (ETW flow producer wiring), plus this report commit (section 10, 2026-12-27). Base before this lane: `8613137`.
Ownership: agent flow producer/capture/lifecycle/attribution, flow tests, ETW flow wiring (helper/guard/agent, explicitly authorized in the interactive box), and this lane document.
Not changed: Brain/detection, Frontend, Kraken, Packaging, Sensori non-flow, `feat/sensors`, shared schema/API, `docs/benchmarks/5.0/flow-capture.md`, or the live stack `127.0.0.1:13000`.

Integration reference (read-only): branch `feat/integration-frontend-network-flow`, HEAD `c757a65 fix(frontend): keep unknown flow counters out of zero traffic`, merge `f2e5847` of `feat/frontend` (`731394f`) and `feat/network-flow` (`c8a1fa5`), matrix `docs/FRONTEND_READINESS_MATRIX.md`. The Frontend fix lives only on that branch; it is not part of `feat/network-flow`.

## 1. Gate verdict

Labels: `PASS`, `FAIL`, `BLOCKED`, `NOT STARTED`. A `BLOCKED` gate has its real prerequisite listed; no synthetic benchmark or compile-only result is promoted to a live pass.

| Gate | Verdict | Evidence / prerequisite |
|---|---|---|
| G0 isolated worktree/branch and ownership | PASS | All work in `.tmp/network-flow-wt` on `feat/network-flow`, base `964491d`, upstream `origin/feat/network-flow`; no merge, cherry-pick, rebase, tag, deploy, or edits to `dev`/`main`, Frontend, Brain, Kraken, Packaging, or live stack `127.0.0.1:13000/`. Resolver-log adoption (`feat/sensors` read-only) and GA continuation stayed in ownership. Wave 2 (2026-12-27): interactive box approved the ETW wiring changes in `aegis-ebpf/aegis_etw.c`, `aegis-agent/internal/guard/etw/etw.go`, and `aegis-agent/internal/agent/{agent.go,flow.go,flow_windows.go}` and the elevated UAC ETW probe; no shared schema/API change, no `flow-capture.md` edit, no other branch edit. All disposable resources created for Linux/load/G12 were removed; only ignored `.tmp` evidence remains. |
| G1 event contract and honest absences | PASS | `python aegis-ebpf/check-contract.py` -> `RESULT: ALL PASS` (includes NETWORK_FLOW linux/windows/netflow validates); `TestEventJSONHonestAbsences` proves counters/owner are omitted, not zeroed. |
| G2 semantics, lifecycle, DNS logic, concurrency | PASS | Historical closure evidence remains in sections 5 and 9 (`be3195f`, `c757a65` frontend reference, resolver reconciliation). Wave 2 code HEAD `ce986d4`: host `go test -race -count=1 ./internal/flow ./internal/agent ./internal/event ./internal/guard/etw` PASS (flow 21.795s, agent 3.690s, event 1.556s, guard/etw 2.119s); plain tests PASS (7.263s/1.387s/0.522s/0.882s); `GOARCH=386 go test ./internal/flow` PASS 9.286s; host/Linux/Windows/386 `go vet` PASS; five cross-builds PASS; `python aegis-ebpf/check-contract.py` ALL PASS; `git diff --check` exit 0; `TestETWLiveHelperFileMapping` PASS; MinGW helper compile `-O2 -Wall -Wextra` exit 0. New deterministic tests cover comparable `flowKey`, O(1) DNS total accounting, sampledOut TTL, router transit DNS surrogate, conntrack accounting probe, AF_PACKET BPF attach, ETW line consumer, guard NETWORK_DATA routing (including malformed marker counting), agent ETW heartbeat and Windows source precedence/fallback (section 10). |
| G3 Linux live conntrack counters and close lifecycle | PASS (with prerequisites) | Historical live evidence in sections 5 and 9. Wave 2 code HEAD `ce986d4` rerun in a fresh disposable privileged container `nf-wave-20261227-main` (kernel `6.6.87.2-microsoft-standard-WSL2`, Debian 13 image, fresh netns, conntrack hook, `nf_conntrack_acct=1` set only in that test namespace): `TestLinuxConntrackLiveLoopback` PASS 8.72s; `TestLinuxConntrackLiveShortFlowBeforeRefresh` PASS 0.27s; `TestLinuxAFPacketFilterAttach` PASS 0.03s; `TestLinuxProcNetLiveLoopback` PASS 0.03s; `TestConntrackAccountingModeProbe` PASS 0.00s; G12 real agent run produced closed loopback TCP flow with `flow_bytes=455`, `flow_packets=7` (section 10). Prerequisites unchanged: root/CAP_NET_ADMIN, ctnetlink, active conntrack hook, `nf_conntrack_acct=1`. Events still omit counters; only the 5 s dump fills them. |
| G4 Linux default kernels with `nf_conntrack_acct=0` | PASS (honest absence) | Historical live evidence in sections 5 and 9. Wave 2 HEAD `ce986d4` fresh netns hooks active with `nf_conntrack_acct=0`: `TestLinuxConntrackLiveNoAccounting` PASS 0.49s; `TestConntrackAccountingModeProbe` PASS 0.00s proves `1` -> `conntrack_dump_refresh`, `0`/other/empty -> `unavailable_acct_off`, missing file -> `unknown` (never treated as enabled or zero). Counters stay absent on wire and `flow_counters` stays explicit; kernel sysctl is never changed by the agent. |
| G5 Linux source liveness and fallback | PASS | Historical evidence in sections 5 and 9. Wave 2 HEAD `ce986d4`: fresh no-hooks netns `TestLinuxConntrackLivenessFallback` PASS 1.88s (disabled 0.76s, active 0.84s); hooks+acct=1 `TestLinuxSourceStopReleasesWorkers` PASS 2.68s (AF_PACKET cycles stop 0.550/0.549/0.561s, conntrack stop 0.509s; threshold 1500ms unchanged); `TestLinuxStartSourcesStartupProcFallbackStatus` SKIP in privileged hooks container as expected (historical PASS as unprivileged nobody in section 5). `flow_source_dropped` now counts `ENOBUFS` source loss (conntrack/AF_PACKET loops) separately from invalid/table/queue drops; source health/reason/fallback/counters remain explicit in heartbeat. |
| G6 Linux proc, AF_PACKET and DNS paths | PASS per component | Historical evidence in sections 5 and 9 (including resolver-log-with-conntrack-primary PASS 0.80s). Wave 2 HEAD `ce986d4` in disposable container: `TestLinuxAFPacketFilterAttach` PASS 0.03s (classic BPF accepted by kernel; filter accepts IPv4 TCP/UDP/ICMP with or without one 802.1Q tag, attach is best-effort and keeps previous all-frames behavior if refused); `TestLinuxAFPacketLiveAllInterfaces` PASS 0.26s; `TestLinuxAFPacketLiveDNSCorrelation` PASS 0.26s; `TestLinuxProcNetLiveLoopback` PASS 0.03s; `TestLinuxConntrackLiveLoopback` PASS 8.72s; `TestLinuxAFPacketLiveDNSCorrelation` remains inline UDP/53 heuristic; `TestRouterProfileTransitAndResolverLogSurrogate` PASS host. `ENOBUFS` increments `SourceDropped`/`flow_source_dropped` in the conntrack and AF_PACKET receive loops. No IPv6 or multi-VLAN AF_PACKET claimed; no high-rate AF_PACKET cost measured in wave 2. |
| G7 Windows live TCP owner table (IPv4+IPv6) | PASS on this Windows host | `TestWindowsTCPTableSeesLiveConnection` PASS 3.00s (IPv4 loopback TCP; tuple, state, `OwnerPID > 0`, `OwnerProcess` non-empty); `TestWindowsTCP6TableSeesLiveConnection` PASS 2.00s (IPv6 loopback TCP owner table parsed and resolved). |
| G8a Windows UDP IPv4 | BLOCKED live agent; PASS-unit + PASS-live helper capture | Active Windows flow producer now prefers ETW when guard ETW supervisor is running (unified profile, ETW enabled, elevated helper) and feeds the table from helper `NETWORK_DATA`; otherwise it falls back to TCP owner-table poll `flow_sensor=proc` with degraded status. Wave 2 `aegis-ebpf/aegis_etw.c` enables keyword `0x30` and emits `NETWORK_DATA` for Kernel-Network UDPv4 events 42/43; guard routes raw lines to the flow callback; agent `ETWLineConsumer` maps/merges them; live elevated capture produced loopback UDPv4 16 send + 16 recv events and `TestETWLiveHelperFileMapping` PASS (section 10). Missing: run the real elevated Windows `aegis-agent.exe` through helper -> guard -> ETWLineConsumer -> Brain and verify UDPv4 flow/direction/PID/absent counters. Windows `profile=sensor`/`router` does not start guard ETW (EndpointEnabled false) and stays proc TCP-only; `profile=endpoint` has no flow producer. Prerequisite: isolated elevated Windows agent E2E. |
| G8b Windows UDP IPv6 | BLOCKED live agent; PASS-unit + PASS-live helper capture | Same wave 2 wiring and scope as G8a for UDPv6 events 58/59 with 16-byte addresses (`inet_ntop`): live elevated capture produced loopback UDPv6 16 send + 16 recv events, all mapped by `TestETWLiveHelperFileMapping`; guard/agent stream tests PASS. UDPv6 flow source is not claimed live end-to-end until the real elevated Windows agent run verifies it through Brain; `profile=sensor`/`router` remains proc TCP-only and `profile=endpoint` has no flow producer. |
| G8c Windows owner attribution | PASS live for TCP IPv4+IPv6; BLOCKED for UDP flow owner | Historical TCP owner-table live evidence remains valid (`OwnerPID > 0`, resolved basename IPv4 3.01s, IPv6 2.00s; exit race leaves owner unknown). UDP owner table still exposes only local bound socket PID, not remote flow owner, so no UDP owner is claimed. ETW Kernel-Network data events carry PID only (no process name): live helper capture mapped PID on every loopback record and `owner_process` stayed absent; existing ID 12 `CONNECTION_ESTABLISHED` enrichment path is unchanged but not live-tested against the active ETW flow producer. |
| G8d Windows counters | BLOCKED (source limit; ETW counters unverified) | Owner table has no counters; TCP EStats remain admin-gated, mutating and not enabled; UDP has no per-flow counters API. Kernel-Network data events expose only per-event `size`; live wave 2 capture and `TestETWLiveHelperFileMapping` still show `seqnum=0`/`connid=0` and no proven retransmit/offload/loopback aggregation rule, so `size` stays decoded but not mapped. Flow records from ETW expiry have no `flow_bytes`/`flow_packets`; events omit them (no invented zero). G8d remains BLOCKED. |
| G8e Windows ETW tuple producer | PASS-live helper capture + PASS-unit guard/agent/flow wiring; BLOCKED live Windows agent E2E | Wave 2 commits `ce986d4`: helper `aegis-ebpf/aegis_etw.c` now enables keyword `0x30` and emits `NETWORK_DATA` JSONL for all 8 Kernel-Network data IDs 10/11/26/27/42/43/58/59 (plus existing ID 12 `CONNECTION_ESTABLISHED`); guard ETW routes raw `NETWORK_DATA` lines to a callback without entering the guard event outbox (malformed marker lines are forwarded and counted rejected); agent builds an atomic `ETWLineConsumer` when guard ETW exists; `flow_windows.go` selects ETW as active source when the supervisor runs and degrades to proc poll if it stops; heartbeat exposes `flow_etw_lines/mapped/rejected` and `flow_source_dropped`. Elevated UAC live helper run on Windows 11 build 26300 (session `AegisNF11571410684`, cleaned): 357 JSONL lines = 331 `NETWORK_DATA` + 18 process + 8 connect attempts; loopback all 8 IDs present `{10:33,11:32,26:16,27:16,42:16,43:16,58:16,59:16}`, IPv4 97 / IPv6 64; `TestETWLiveHelperFileMapping` PASS `lines=357 mapped=331 rejected=26 active_before_tick=45 expired=45`, loopback direction unknown, PID present, no counters/owner/close invented, expiry state `expired`. Boundaries: active ETW flow source requires `profile=unified` (mode full/default), `ETWEnabled` and elevated helper; Windows sensor/router profile stays proc TCP-only; endpoint profile has no flow producer. Missing for live pass: real elevated Windows agent end-to-end to Brain/UI; ETW producer CPU/RSS cost unmeasured; `size` not aggregated. |
| G9 Linux endpoint DNS | PASS (resolver log primary / AF_PACKET fallback) | Conntrack primary has no inline DNS; agent polls `/var/log/dnsmasq.log` while conntrack is active. Live isolated test `TestLinuxResolverLogWithConntrackPrimaryLive` PASS 0.80s: dnsmasq query line -> `ObserveDNS` -> new outbound conntrack flow gets `dns_qname` and `direction=outbound`. AF_PACKET fallback inline UDP/53 live `TestLinuxAFPacketLiveDNSCorrelation` PASS (3.30s with acct=1, 0.24s clean). Concurrent pending queries for one client are all dropped and counted `flow_dns_ambiguous`; no FIFO guess. Reconciliation HEAD (2026-12-27): resolver polling now uses inode-bound `TailResolverLog`/`ResolverLogState` from `feat/sensors` (`37b33e8`/`8f0746c`) reviewed/adapted: rotation via `os.SameFile`, truncate reset, partial-line wait, 64 KiB oversized skip, missing-file cursor preservation, 4096 queries/poll cap, push-active polling; deterministic flow/agent tests and live container test PASS 0.80s. Limit: resolver log must be readable and dnsmasq must log queries; copytruncate/same-inode rewrite above old offset undetectable; still correlation, never proof or process attribution. |
| G10 Linux router/OpenWrt transit and resolver log | BLOCKED runtime; PASS-unit surrogate | No OpenWrt image/device/VM locally (`docker images` and filesystem checked in prior wave); no spending allowed. Wave 2 surrogate checks on HEAD `ce986d4`: `TestRouterProfileTransitAndResolverLogSurrogate` PASS (LAN->WAN `transit`, router-originated `outbound`, resolver-log tailer, qname attached to new transit non-DNS flow by client+time heuristic, ambiguous queries dropped/counted, no qname on router-originated flow); `TestRouterProfileTransitAndResolverLogSurrogate`, `Test.*Router|Transit|Resolver` host tests PASS; linux arm64/arm/mipsle cross-builds PASS (section 10). Surrogate cannot prove router runtime, nftables/conntrack integration or real LAN/WAN traffic. Prerequisite: real OpenWrt device/image with root, conntrack/nftables, readable dnsmasq query log, real transit traffic, recorded model/OpenWrt version. |
| G11 load, memory, eviction and conntrack cost | PASS isolated high-rate probe (2026-12-27) + PASS controlled low-load (prior) + targeted live; BLOCKED production-like/NIC and ETW; R6 <=5% CPU budget not met | Historical controlled low-load and first isolated probe remain in sections 5 and 9. Wave 2 HEAD `ce986d4` rerun `TestLinuxFlowLoadProbe` in disposable container `nf-wave-20261227-load` (`--cpus=2 --memory=1g`, kernel `6.6.87.2-microsoft-standard-WSL2`, acct=1, GOMAXPROCS=2, table cap 10,000, queue cap 8,192, loopback TCP RST 64 B, 16 workers, 6 s phases): PASS 20.29s. `r6_1x` offered 2000/s -> completed 12,000, event 1,998 flows/s, p50/p95/p99 0.240/0.448/0.629 ms, listener CPU 6.79%, RSS 11,010,048 B, sampled 11 factor 2, source_dropped 0, missing 0. `r6_2x` offered 4000/s -> completed 24,000, event 2,750 flows/s, p50/p95/p99 0.367/0.665/0.937 ms, listener CPU 10.63%, RSS 11,878,400 B, sampled 7,500 factor 4, source_dropped 0, missing 0. `unthrottled`: completed 211,121, offered 35,146/s, event 3,470 flows/s, p50/p95/p99 0.365/0.740/1.263 ms, listener phase CPU 40.34% (total 31.69% over 7.95 s), RSS 12,472,320 B, sampled 184,680 factor 32, `source_dropped=38`, missing 5,596 (2.65%), source health stayed `ok`, `flow_counters=conntrack_dump_refresh`; final emitted 49,334 sampled 192,191 source_dropped 38. Limits: shared WSL2 host, 2-CPU cgroup contention, loopback tiny flows, no NIC/NAT/offload/soak; R6 <=5% CPU not met (6.79% at 1x, 10.63% at 2x); production-like/NIC and ETW producer cost remain BLOCKED (section 10). |
| G12 integrated agent -> Brain -> Frontend | PASS-live disposable stack on HEAD (Linux conntrack); Windows ETW E2E BLOCKED | Wave 2 ran on HEAD `ce986d4` in disposable network `nf-wave-20261227-net` with Postgres 16, Redis 7, Brain image `aegis-w3-aegis-brain:latest`, Frontend image `aegis-w3-aegis-frontend:latest`, and a new Linux agent binary built from HEAD (`/tmp/aegis-agent-nf`, 13,059,374 B, sha256 `dfb81a58...669e88`, ELF x86-64) in a privileged container with conntrack hook and `nf_conntrack_acct=1`. Host Docker published-port forwarding was broken (`127.0.0.1:39300` stuck SYN_SENT), so agent/API/Playwright ran on the disposable container network as allowed by the brief. Enrollment succeeded (`device_id=3fb89c1f-c2f0-4fe3-ab13-925ce47c1d7f`, `flow_sensor=conntrack`, `push_source=true`, `cap=7`); loopback TCP flow with real counters closed via RST. Brain API `GET /api/v1/flows?hours=1&limit=100` returned `agent_hostname=nf-g12-host-nf`, `flow_sensor=conntrack`, `flow_proto=tcp`, `flow_state=closed`, `direction=unknown`, `src/dst=127.0.0.1`, `flow_bytes=455`, `flow_packets=7`, `owner_process=null`, `dns_qname=null` (`G12_API_PASS`). Playwright 1.63 + Chromium 156 logged in as admin, opened Fleet & policies -> Firewall, read `policy-flows-table` row `nf-g12-host-nf / conntrack · unknown / 127.0.0.1:55778 → 127.0.0.1:41699 / tcp · closed / 455 / 7 / unknown process`, 0 console errors after login (`G12_UI_PASS`); screenshot `.tmp/nf-g12/ui-flows.png` and table text `.tmp/nf-g12/ui-flows.txt`. All containers/network removed; credentials files deleted (artifact details section 10). Scope: Linux conntrack flow; Windows ETW full agent E2E and Windows proc UI rerun remain unproven; historical integration branch `c757a65` PASS remains separate; UI artifact also has two earlier proc rows rendered `0 / 0` (known integration-branch `isZeroTraffic` gap, not the verified conntrack row). |

## 2. Reported symptoms: cause, evidence, disposition

| Symptom | Root cause found | Disposition |
|---|---|---|
| Missing flows / conntrack empty | Wrong ctnetlink IDs, root tuple offsets, nested flag masking. | Fixed in `flow/conntrack.go` against kernel UAPI and real bytes in privileged netns. |
| Flows with 0/0 or wrong counters | Wrong attribute IDs 6/7 vs 9/10, host byte order, only one leg. Events never carry counters; dumps only with `nf_conntrack_acct=1`. | Fixed IDs/endianness/nesting, sum orig+reply, 5 s refresh, zero counters omitted; default acct=0 remains genuinely unknown. |
| Short/lingering flows closed early or duplicated | Missing TCP protoinfo state, wrong `IPS_CONFIRMED` bit, single FIN closed AF_PACKET, destroy re-emitted, TIME_WAIT rows. | Fixed parser/lifecycle; short flow before refresh tested to omit counters. |
| Loopback/probing direction | Loopback is real and appears twice on `lo`; old AF_PACKET assigned received only; direction guessed. | All-interface AF_PACKET, loopback outgoing copy skipped; loopback/ambiguous -> `unknown`; only router profile -> `transit`. |
| `unknown process` | Windows only exposed PID; Linux has no owner. | Windows resolves executable basename per unique PID per poll, IPv4+IPv6; owner omitted on failure/exit race; Linux owner absent. |
| Missing/incorrect DNS | Resolver log only polled with no push source; no caps/gating. | Linux resolver log polled every 5 s with push active; strict client key, 120 s window, cap 4096, 50 qnames/s ceiling, sampled/orphan counters; multiple pending queries for one client are ambiguous and dropped (`DNSAmbiguous`), not FIFO-guessed; inode-bound tailer handles rotation, truncate, partial/oversized lines and caps queries per poll (section 5). |
| Timestamps looked like creation time | First-seen timestamp reused with stable FlowID. | `timestamp` is close/expire/emit time; FlowID stable over tuple; consumers key on `(agent_id, flow_id, timestamp, flow_state)`. |
| Windows UDP missing and ETW called a producer | UDP owner table has local endpoints only; helper consumed only Kernel-Network ID 12 (remote + PID). | Wave 2 wires helper/guard/agent for Kernel-Network data events 10/11/26/27/42/43/58/59: helper emits `NETWORK_DATA` with keyword `0x30`, guard routes raw lines to the flow callback, agent `ETWLineConsumer` feeds the table with ETW precedence and proc fallback. UDP, counters, owner name and close stay absent unless independently proven; live Windows agent E2E is still pending (sections 1, 10). |

## 3. Platform x field matrix

Labels: PASS-live = real OS/kernel in this lane; PASS-unit = deterministic unit test; N/A-absent = source cannot supply and field is omitted, never zero; BLOCKED = unverified path.

| Platform / source | 5-tuple + proto | Direction | State / close | Bytes + packets | PID / owner_process | DNS qname | Prerequisites | Tests | Limits |
|---|---|---|---|---|---|---|---|---|---|
| Linux conntrack netlink | IPv4+IPv6 TCP/UDP/ICMP; PASS-live | Local-IP classification; loopback `unknown`; PASS-live | NEW/ESTABLISHED; TIME_WAIT/CLOSE/delete closed; PASS-live | Orig+reply from dump; absent if `acct=0` or before first refresh; PASS-live acct=1 and acct=0 | N/A-absent | N/A inline; resolver log on Linux | root/CAP_NET_ADMIN, ctnetlink, conntrack hook, `acct=1` for counters | unit fixtures + privileged container PASS 8.72s / short-flow 0.26s / no-acct 0.50s; low-load cost probe PASS acct=0/1 (section 5) | Events omit counters; short flows before dump lack counters; hooks absent -> degraded/liveness fallback; controlled low-load real cost measured; high-rate/production cost unmeasured (BLOCKED) |
| Linux AF_PACKET fallback | IPv4 TCP/UDP/ICMP (EtherType 0x0800 or one 802.1Q tag; no IPv6/multi-VLAN); PASS-live | Local-IP set; loopback unknown; external outbound; PASS-live | SYN/new, SYN+ACK/established, FIN both ways, RST immediate; PASS-unit+live | Per-packet deltas, both directions summed (IP bytes); PASS-live | N/A-absent | Inline UDP/53 question parser; PASS-live correlation | root/CAP_NET_RAW; binds all interfaces; classic BPF IPv4 filter attach is best-effort | live container PASS filter attach 0.03s, all-interfaces 0.26s, DNS 0.26s; low-load cost probe 120 packets/8 flows, 5.77 ms CPU (section 5) | BPF filter accepts only IPv4 TCP/UDP/ICMP (with or without one VLAN tag), falls back silently to all frames if refused; no IPv6/multi-VLAN; `ENOBUFS` counted as `SourceDropped`; not started when conntrack primary starts; high-rate AF_PACKET cost unmeasured |
| Linux proc / nf_conntrack fallback | `/proc/net/nf_conntrack` else `/proc/net/{tcp,tcp6,udp,udp6}`; PASS-live | Listener-port orientation; both loopback unknown; PASS-live | ESTABLISHED/NEW; dead/LISTEN skip; close after 2 missing 5 s snapshots; PASS-live | nf_conntrack only both legs; `/proc/net/tcp*` produces absent counters | N/A-absent | N/A | readable proc files | live container PASS 0.03s; low-load cost probe 8 flows avg 1.795 ms/poll (section 5) | 5 s poll misses short flows; no owner/counters on proc files; only bounded low-load cost measured |
| Linux router profile (OpenWrt) | Same sources + transit classification | `transit` only both endpoints non-local; PASS-unit | Same sources | Same sources | N/A-absent | dnsmasq query log `/var/log/dnsmasq.log` parsed and polled with push active; heuristic qname attaches to new transit non-DNS flows by client+time; PASS-unit | readable resolver log | compile/vet/unit only; `TestRouterProfileTransitAndResolverLogSurrogate` PASS | BLOCKED: no real router/OpenWrt; resolver rotation/oversized handling reconciled; no answer-IP correlation; surrogate cannot prove firewall or router runtime |
| Windows TCP owner table (`flow_sensor=proc`) | IPv4+IPv6 TCP only; listener-port orientation; PASS-live IPv4 loopback (3.01s) and IPv6 loopback (2.00s) | Loopback unknown; listener inbound else outbound; PASS-unit+live | SYN new; ESTABLISHED/closing; dead/LISTEN/TIME_WAIT/CLOSED/DELETE_TCB skipped; snapshot disappearance closes after 2 polls; PASS-unit+live | N/A-absent; no counters in table; EStats admin-gated and not enabled; PASS-live absence assertion | PID + executable basename resolved in poll; PASS-live non-empty both IPv4/IPv6; exit race can omit process name | N/A-absent | normal user; used when ETW is disabled/unavailable; agent selects degraded proc fallback when configured ETW helper stops | unit + Windows host live IPv4/IPv6 PASS; live poll benchmark 1.88 ms/op, 102 records/op, 110 KB/op, 553 allocs/op | TCP only; no counters/UDP; short flows between 5 s polls missed; exit race can omit owner process; skipped while ETW is active; poll benchmark is not ETW producer cost |
| Windows UDP owner table (investigated, not a flow source) | IPv4+IPv6 local bound endpoints only (addr, port, PID); no remote tuple; live probe PASS 0.01s | Not derivable without remote; never invented | N/A: connectionless; not invented | N/A-absent | local bound socket PID only, not flow owner; PASS-live probe | N/A | normal user read for local table; remote tuple comes from active ETW source when available | live probe IPv4+IPv6 PASS; table emits no UDP | Not a UDP source; UDP flows depend on ETW wiring (helper capture + unit PASS, live agent E2E blocked) |
| Windows ETW network data events (wired for unified profile; helper live capture PASS-live; active agent E2E BLOCKED) | IPv4+IPv6 TCP+UDP 4-tuple+proto from Kernel-Network IDs 10/11/26/27/42/43/58/59; helper emits `NETWORK_DATA` with keyword `0x30`; PASS-live helper capture + PASS-unit mapper/guard/agent | send=outbound, recv=inbound; TCP recv 11/27 swapped; loopback unknown; PASS-unit + live-file | not mapped: close/established events 13/15/28/31/29/32 exist but unverified; line/stream expiry uses TCP/UDP idle timeout, emits `expired` not `closed`; PASS-unit + live-file | N/A-absent: `size` per-event only, not mapped/aggregated; expiry omits counters; PASS-unit + live-file | PID copied; `owner_process` absent (events carry no name); PASS-unit + live-file | N/A | elevated Administrator token; helper `aegis-etw.c`; agent `profile=unified` (mode full), `ETWEnabled=true`; proc fallback if helper stops | helper MinGW compile PASS; live capture 357 lines / 331 `NETWORK_DATA` / all 8 loopback IDs; `TestETWLiveHelperFileMapping` PASS; guard/agent/flow unit tests PASS; active Windows agent E2E not run | BLOCKED live agent E2E: no real elevated Windows agent run to Brain/UI; Windows `profile=sensor`/`router` stays proc TCP-only and `profile=endpoint` has no flow producer; cost unmeasured; counters/owner name/close absent; existing ID 12 enrichment untested concurrently with ETW active |
| Windows ETW (existing ID 12 enrichment) | Kernel-Network ID 12 gives remote ip:port + PID only (IPv4 TCP connect attempt); no local endpoint, IPv6, UDP or counters; events 15/31 established exist but helper does not emit them | not supplied; agent `EnrichByDst` on CONNECTION_ESTABLISHED can enrich an existing live tuple owner by remote host:port | not supplied | not supplied | PID/name from helper on existing tuple; PASS-unit | N/A | Administrator kernel trace session; helper also emits `NETWORK_DATA` now | unit; not live-tested concurrently with active ETW flow producer | Not a tuple producer; separate enrichment path; live behavior with active ETW source unproven |
| Other OS (`source_other.go`) | no source (declared) | — | — | — | — | — | — | compile only; degraded unsupported_platform | Not covered. |

Provenance/confidence:
- 5-tuple/proto: high (kernel source or packet header).
- Counters: high when present (conntrack dump acct=1 or AF_PACKET); unknown when absent (acct=0, pre-refresh close, proc files, Windows TCP/UDP owner tables). Windows TCP EStats are administrator-gated per connection and not used; never derived from TCP state. Never turn absent into 0.
- Owner: Windows TCP PID high, name high for live process / unknown after exit race; Windows UDP table identifies only the local bound socket PID, not a remote flow owner; Linux always unknown.
- DNS: heuristic correlation (client IP + single pending query within 120 s, no resolver answer IP); confidence medium; never proof of which domain a connection used, and qname attaches only on new non-DNS flow creation in `outbound` or router `transit` direction. Concurrent queries are dropped, not guessed; sampled-out flows consume pending names without attribution. Resolver tailer is inode-bound with a 64 KiB line cap and a 4096 queries/poll bound (section 5).
- State: TCP conntrack/time-wait/delete and AF_PACKET FIN/RST observed; UDP/ICMP presence/timeout; Windows snapshot presence-based.
- Direction: high for non-loopback non-local vs local; `unknown` for loopback/ambiguous/missing local set; `transit` only router profile both endpoints non-local.

## 4. Semantics at the event boundary

- `flow_bytes`/`flow_packets`: sum of both directions observed by the source; present only if > 0; absent (not 0) when the source cannot observe them. AF_PACKET counts IP length (header + payload), not Ethernet framing.
- `direction`: `inbound` / `outbound` / `transit` (router profile only) / `unknown`. Loopback and non-classifiable flows are `unknown`; contract has no `local`.
- `flow_state`: `new`, `established`, `closed`, `expired`; TCP FIN closes AF_PACKET only after both directions saw FIN; conntrack closes at TIME_WAIT/CLOSE/delete. Eviction emits `expired` with `flow_truncated=true`.
- `timestamp`: close/expire/emit observation time. `flow_id`: stable hash of start 5-tuple; periodic updates (every 300 s, or +1 MiB / +100k packets) and final close reuse it with a newer timestamp.
- `flow_sensor`: `conntrack` / `af_packet` / `proc` / `etw` / `unknown`; degradation visible per event and heartbeat.
- Windows active source is selected by the agent: when the guard ETW supervisor is configured and running, `flow_sensor=etw` and the table is fed by helper `NETWORK_DATA`; when ETW is disabled or the helper stops, the agent degrades to `flow_sensor=proc` (TCP owner table poll) with an `etw_*` reason and `SourceFallback=proc`. Active ETW flow production exists only when both the endpoint runtime (guard ETW) and the flow producer start: `profile=unified` (mode full/default), `ETWEnabled=true`, elevated helper. Windows `profile=sensor`/`router` never starts guard ETW (proc TCP-only), and `profile=endpoint` does not start the flow producer. Windows ETW/proc counters stay unavailable and EStats are never enabled automatically.
- Windows ETW data mapping (wired in unified profile): `aegis-etw.c` enables keyword `0x30` and emits `NETWORK_DATA` JSONL for Kernel-Network data IDs 10/11/26/27/42/43/58/59 with `pid`, canonical `saddr`/`sport`/`daddr`/`dport`, `size`, `seqnum`, `connid`; guard `consumeStream` routes raw `NETWORK_DATA` lines (including malformed marker lines for counting) to the flow callback and never converts them into `event.Event`; agent `ETWLineConsumer` calls `ParseETWNetworkDataLine`/`MapETWNetworkData` and observes the table. Proto comes from the event ID (TCP/UDP), family is validated against the ID (IPv4/IPv6), TCP recv 11/27 is swapped from socket-local to sender->receiver order, direction is send=outbound/recv=inbound except loopback=unknown. `size`/`seqnum`/`connid` are decoded but `flow_bytes`/`flow_packets` stay absent; close/established events 13/15/28/31/29/32 are not mapped; `owner_process` is absent (PID only); idle expiry emits `expired`, never a fabricated close. `ETWLineConsumer.Stats()` exposes lines/mapped/rejected in heartbeat as `flow_etw_lines`/`flow_etw_mapped`/`flow_etw_rejected`. `ConsumeETWNetworkDataStream` remains a standalone reader for callers that own a stream; the agent path delivers lines through `ETWLineConsumer.Line`.
- DNS correlation: resolver-log and inline UDP/53 qnames stay heuristic (client IP + single pending query within 120 s, no answer IP); new non-DNS flows in `outbound` or router-profile `transit` direction may receive a pending qname; ambiguous queries are dropped and counted; sampled-out flows consume pending names without attribution.
- Sampling and heartbeat: `sampling: "sampled:1-in-N"` on admitted flows while sampler active; heartbeat adds `flow_sample_factor`, `flow_sampled`, `flow_bad_record`, `flow_dns_orphan`, `flow_dns_sampled`, `flow_dns_correlated`, `flow_dns_ambiguous`, `flow_source_health`, `flow_source_reason`, `flow_source_fallback`, `flow_counters`, `flow_source_dropped`, `flow_dropped`, and when an ETW consumer exists `flow_etw_lines`, `flow_etw_mapped`, `flow_etw_rejected`. Source health: `ok` or `degraded`; reason examples `conntrack_no_events_with_traffic`, `conntrack_recv_error`, `push_sources_unavailable`, `unsupported_platform`, `etw_*`; fallback `proc`; counters `conntrack_dump_refresh`, `unavailable_acct_off`, `packet_capture`, `unavailable`, `unknown` (`unknown` when accounting sysctl is unreadable).
- Ownership/backpressure: caps `CapRouter=2048`, `CapEndpoint=4096`, `CapServer=10000`; rates `RateRouter=200`, `RateEndpoint=1000`, `RateServer=2000`; queue depths router 1024 / endpoint 4096 / server 8192; full queue counted drop.

## 5. Commands and measured evidence

All commands from `.tmp/network-flow-wt` unless noted. Host: Windows 11, Intel Core Ultra 9 285H, Go toolchain in repo, Docker Desktop/WSL2 Linux containers.

```
cd aegis-agent
go test -race -count=1 ./internal/flow/ ./internal/agent/ ./internal/event/
# PASS (flow 7.907s, agent 2.657s, event 1.709s; final run recorded below)
go vet ./internal/flow/... ./internal/agent/... ./internal/event/...
# PASS
GOOS=linux GOARCH=amd64 go vet ./internal/flow/... ./internal/agent/...
# PASS
GOOS=linux GOARCH=amd64 go build ./... && GOOS=linux GOARCH=arm64 go build ./... \
  && GOOS=linux GOARCH=arm GOARM=7 go build ./... && GOOS=linux GOARCH=mipsle go build ./... \
  && GOOS=windows GOARCH=amd64 go build ./...
# CROSS_BUILD_OK
go test -count=1 -v -run 'TestWindowsUDPOwnerTableHasNoRemoteEndpoint|TestWindowsTCPTableSeesLiveConnection|TestWindowsTCP6TableSeesLiveConnection' ./internal/flow/
# PASS: UDP probe IPv4+IPv6 0.01s (connected UDP sockets appear as local endpoints only; no remote tuple);
# TCP IPv4 3.01s (OwnerPID > 0, OwnerProcess non-empty); TCP IPv6 2.00s (parsed owner table and resolved owner)
go test -cpu=1 -run '^$' -bench 'BenchmarkWindowsFetchTCPTableRecords' -benchtime=20x -benchmem ./internal/flow/
# windows/amd64, 20x: 1,880,930 ns/op, 110,255 B/op, 553 allocs/op, 102 records/op
go test -race -count=1 -v -run 'TestParseETWNetworkData|TestETWNetworkData|TestConsumeETWNetworkData' ./internal/flow/
# PASS: 8 Kernel-Network data event IDs mapped (TCP/UDP IPv4/IPv6), loopback direction unknown,
# 21 invalid/incomplete cases rejected, send+recv merge with absent counters and idle expiry;
# stream consumer skips/counts malformed lines, propagates pipe errors and expires short TCP flows
go vet ./internal/flow/... && GOOS=linux GOARCH=amd64 go vet ./internal/flow/...
# PASS
```

Windows API / ETW feasibility checks (read-only, this Windows host):

```
powershell.exe -NoProfile -Command '([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'
# False (session not elevated; live ETW kernel trace session cannot be started)
wevtutil gp Microsoft-Windows-TCPIP
# provider GUID 2f07e2ee-15db-40f1-90ef-9d7ba282188a
wevtutil gp Microsoft-Windows-Kernel-Network
# provider GUID 7dd42a49-5329-4832-8dfd-43d979153a88
```

TDH manifest metadata probe (local tdh.dll, no ETW session, no elevation; temporary probe outside the worktree, removed after use) for `Microsoft-Windows-Kernel-Network` event IDs 10/11/26/27/42/43/58/59:

```
PID uint32, size uint32, daddr uint32 (IPv4) / 16-byte binary (IPv6), saddr uint32 (IPv4) / 16-byte binary (IPv6),
dport uint16, sport uint16, seqnum uint32, connid uint32; events 10/26 also startime uint32, endtime uint32.
```

`wevtutil gp ... /ge:true /gm:true` messages: events 10/11/26/27 TCPv4/v6 transmitted/received `%2 bytes from %4:%6 to %3:%5`; events 42/43/58/59 UDPv4/v6 transmitted/received with the same template; events 13/15/28/31/29/32 close/established/reconnect exist but are not mapped. `Get-WinEvent -ListProvider` shows descriptions for the same events.

Investigation findings (no ETW/kernel/privilege change made):
- Wave 1 historical findings (superseded by the wave 2 subsection below): existing `aegis-ebpf/aegis_etw.c` consumed `Microsoft-Windows-Kernel-Process` and `Microsoft-Windows-Kernel-Network` event ID 12 (IPv4 TCP connect attempt) only. Event 12 carries remote address/port and PID but no local endpoint; the helper writes `CONNECTION_ESTABLISHED` and the agent calls `EnrichByDst` on existing tuples. It is owner enrichment, not a tuple producer; it starts only in an Administrator/elevated session (`is_elevated` check). The helper was not changed in this iteration; guard ETW parsing accepts only process and `CONNECTION_ESTABLISHED` lines.
- Windows UDP owner table (`GetExtendedUdpTable`, `UDP_TABLE_OWNER_PID`) was probed live with connected IPv4 and IPv6 sockets: rows contain only local address, local port and owning PID (12-byte IPv4 row, 28-byte IPv6 row with scope). No remote address/port, state or counter field exists, so a UDP 5-tuple cannot be built; the partial record without remote is rejected by `Record.Valid()`. The producer does not emit UDP.
- Windows TCP counters are not in the owner table. TCP extended statistics APIs are disabled by default, require an Administrator call to `SetPerTcpConnectionEStats`/`SetPerTcp6ConnectionEStats` per connection (mutating connection state), and are TCP-only; no UDP per-flow counters API exists. Counters stay unknown/absent.
- ETW provider capability confirmed by TDH schema: Kernel-Network events 10/11 TCPv4 data, 26/27 TCPv6 data, 42/43 UDPv4 data, 58/59 UDPv6 data carry PID, size, saddr/daddr, sport/dport, seqnum, connid. The pure mapper for these 8 events is unit-tested and is not active: a live ETW proof needs elevation, an extended owned helper/session and agent wiring.
- No ETW producer cost was measured: the 1.88 ms/op benchmark is the TCP owner-table poll only, not the ETW producer. ETW event rate, CPU and memory remain unmeasured and no production budget is claimed.
- The live poll benchmark ran on this Windows host with 8 held loopback TCP connections and 20 iterations (low impact). 102 records/op includes host system entries, not only the test sockets. At a 5 s poll interval 1.88 ms is ~0.04% of one core on this host; this is a real-API sample, distinct from the synthetic table benchmarks, and not a production CPU/memory budget or load test.

Contract / hygiene:

```
python aegis-ebpf/check-contract.py
# RESULT: ALL PASS
git diff --check
# exit 0 (only Git LF->CRLF notices on Windows)
```

Linux live isolated containers (`nf-live-*`, image `aegis-w3-aegis-brain:latest`, disposable, `--privileged --user 0:0 --entrypoint /bin/bash`, read-only mount `.tmp/nf-live-20261226:/nf`; no live stack touched). Container scripts install `iptables` and set `nf_conntrack_acct` explicitly, never the agent:

- Clean (no hooks, `acct=0`): `TestLinuxProcNetLiveLoopback` PASS 0.03s; `TestLinuxAFPacketLiveAllInterfaces` PASS 0.26s; `TestLinuxConntrackLivenessFallback` PASS 1.49s (disabled 0.77s, active 0.47s); `TestLinuxAFPacketLiveDNSCorrelation` PASS 0.24s; conntrack accounting tests SKIP (expected: no hooks/acct).
- Hooks active, `acct=0`: `TestLinuxConntrackLiveNoAccounting` PASS 0.50s.
- Hooks active, `acct=1`: `TestLinuxProcNetLiveLoopback` PASS 0.03s; `TestLinuxConntrackLiveLoopback` PASS 8.72s; `TestLinuxAFPacketLiveAllInterfaces` PASS 2.31s; `TestLinuxAFPacketLiveDNSCorrelation` PASS 3.30s; `TestLinuxConntrackLiveShortFlowBeforeRefresh` PASS 0.26s.
- Primary conntrack + resolver log: `TestLinuxResolverLogWithConntrackPrimaryLive` PASS 0.80s (`agent_flow.test`, isolated privileged container with hooks/acct=1; dnsmasq query line for client IP, outbound conntrack probe, `DNSQname=primary-dns.example`, direction outbound).

Lane-created transient test logs under `.tmp/nf-live-20261226/` were removed during end-of-lane cleanup; the measurements from those runs are recorded below and in the tables above.

### Linux controlled low-load cost probe (real path)

Method and scope:
- Opt-in Linux-only test `TestLinuxFlowCostProbe` (`aegis-agent/internal/flow/source_linux_cost_test.go`, commit `b15b432`), skipped unless `AEGIS_FLOW_COST_PROBE=1` and euid 0. It runs in a disposable privileged container (`--rm --privileged --user 0:0 --network bridge`, image `aegis-w3-aegis-brain:latest`, Debian 13, kernel `6.6.87.2-microsoft-standard-WSL2`, 14 visible CPUs, `GOMAXPROCS=14`). Each run uses `unshare -n`, brings up only `lo`, adds `iptables -t filter -A INPUT -m conntrack --ctstate NEW -j ACCEPT` for the hooks runs, and sets `nf_conntrack_acct` explicitly inside that fresh namespace (never by the agent). The container only installs `iptables`/`iproute2` for hook setup. No host netns, live stack, Frontend, Brain, Sensori or shared files touched.
- Traffic is real loopback traffic controlled by the test: clean run = 8 held TCP connections for 50 `/proc` polls and 8 UDP flows × 15 datagrams of 128 B for AF_PACKET (120 packets); hooks runs = 12 short TCP flows (connect, 64 B write/read, close) plus 32 held TCP flows with 512 B initial payload and 32 update writes of 64 B, held across one production 5 s refresh tick (plus 700 ms margin) and closed. Bounded low load; no concurrent load launched because `docker stats --no-stream` showed other lane containers active.
- Metrics: container cgroup v2 `usage_usec` CPU (only the test process runs at measure time; short windows can exceed 100% of one core because Go runs parallel threads), `/proc/self/status` VmRSS/VmHWM, wall time, table stats, kernel `/proc/sys/net/netfilter/nf_conntrack_count`. Table active counts flows; latency polling resolution is 250 µs. Percentages and throughput are bounded-phase samples, not capacity budgets or production claims; RSS/HWM are single-run observations.
- Reproduction (build static test binary on the Windows host, then run one disposable container per mode):

```
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c ./internal/flow -o ../.tmp/flow-cost-probe/flow.test
# inside the container, with the directory mounted read-only at /nf:
apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iptables iproute2
# clean mode:
unshare -n bash -c 'ip link set lo up; AEGIS_FLOW_COST_PROBE=1 /nf/flow.test -test.v -test.run "^TestLinuxFlowCostProbe$"; /nf/flow.test -test.v -test.run "^TestLinuxConntrackLivenessFallback$"'
# acct=0 or acct=1 mode (value set explicitly):
unshare -n bash -c 'ip link set lo up; iptables -t filter -A INPUT -m conntrack --ctstate NEW -j ACCEPT; echo 1 > /proc/sys/net/netfilter/nf_conntrack_acct; AEGIS_FLOW_COST_PROBE=1 /nf/flow.test -test.v -test.run "^TestLinuxFlowCostProbe$"'
```

- The earlier Linux correctness tests (G3-G6 conntrack loopback counters, no-accounting close, AF_PACKET/DNS, proc net) were not rerun; only the new cost probe and the liveness status test ran on `b15b432`.

| Run / source | Config and limits | Real controlled traffic / flows | Latency and bounded throughput | CPU | Memory | Drop / sampling / health |
|---|---|---|---|---|---|---|
| Clean `/proc` poll | No conntrack hooks, acct=0, fresh netns; 8 held TCP connections | 50 `PollProcOnce` snapshots; `active=8` | Poll latency avg 1.795 ms, p95 2.168 ms, max 3.217 ms; 50 polls in 89.785 ms (~557 polls/s in isolated loop; at 5 s cadence ~0.036% of one core) | 89.794 ms CPU (100.01% of one core during busy poll loop; ~1.80 ms CPU/poll) | RSS 7,733,248 B (~7.4 MiB), HWM 7,864,320 B | sampled 0, dropped 0, bad 0; counters absent, direction unknown; `record_sensor=proc` |
| Clean AF_PACKET | No conntrack hooks, acct=0, fresh netns; loopback only | 8 UDP flows, 15×128 B each = 120 packets sent; 120 captured (0 missed); IP bytes 18,720; flows expired on UDP timeout, not closed | All 8 flows visible 1.191 ms after first send; send loop 17.134 ms (~7,003 pkt/s offered); total window 67.539 ms incl 50 ms settle | 5.766 ms CPU (8.54% of one core over window) | RSS 8,650,752 B (~8.25 MiB), HWM same | missed 0, sampled 0, dropped 0, bad 0; `source_health=ok`, `counters=packet_capture` |
| Conntrack `acct=0` short flows | Hooks active, acct=0, fresh netns | 12 TCP flows: connect, 64 B exchange, close; short emitted 12, counters absent 12 | New-flow visibility avg 0.350 ms, p95 1.498 ms, max 1.498 ms (from dial start, includes handshake); close-event latency avg 0.127 ms, p95 0.552 ms, max 0.552 ms; phase 12.414 ms (~967 flows/s bounded) | 6.561 ms CPU for phase | RSS 5,505,024 B (~5.25 MiB), HWM same | sampled 0, dropped 0, bad 0; events have no counters and events on wire omit `flow_bytes`/`flow_packets`; `source_health=ok`, `counters=unavailable_acct_off` |
| Conntrack `acct=0` updates + 5 s refresh | Hooks active, acct=0; 32 held TCP flows | 32 update writes of 64 B (update window 250.975 ms includes 250 ms settle); one scheduled 5 s dump + health loop in 5,413.734 ms window; kernel conntrack count 45 (32 held + 12 short TIME_WAIT + 1 probe helper) | Update CPU 0.829 ms for 32 updates (~0.026 ms/update incl settle window); refresh idle window 6.612 ms CPU (0.12% of one core); total refresh phase 5,664.7 ms / 7.441 ms CPU (0.13%) | Refresh phase CPU 7.441 ms total | RSS 6,029,312 B (~5.75 MiB), delta +393,216 B from post-short; HWM same | `source_health=ok`, counters mode `unavailable_acct_off`; RSS delta is single-run Go heap/GC, not leak proof |
| Conntrack `acct=0` closes | Same 32 held flows | 32 closes; loop wall 3.684 ms (~8,686 closes/s bounded); 400 ms quiet duplicate window | Close-event latency avg 0.067 ms, p95 0.236 ms, max 0.485 ms | Close loop 3.702 ms CPU; 0.478 ms during drain window | RSS/HWM 6,029,312 B | counters absent 32/32; duplicates 0; final active 0; emitted 44 total; `source_health=ok` |
| Conntrack `acct=1` short flows | Hooks active, acct=1, fresh netns | 12 TCP flows; short emitted 12, counters absent 12 before dump | New-flow visibility avg 0.324 ms, p95 1.479 ms, max 1.479 ms; close latency avg 0.076 ms, p95 0.186 ms, max 0.186 ms; phase 10.167 ms (~1,180 flows/s bounded) | 7.299 ms CPU for phase | RSS 5,505,024 B (~5.25 MiB), HWM same | sampled 0, dropped 0, bad 0; events carry no counters; `source_health=ok` (mode `conntrack_dump_refresh`) |
| Conntrack `acct=1` updates + 5 s refresh | Hooks active, acct=1; 32 held TCP flows | 32 updates (window 250.913 ms incl 250 ms settle); one scheduled 5 s dump in 5,395.980 ms window; kernel conntrack count 45 | Updates 1.151 ms CPU; refresh idle window 5.787 ms CPU (0.11% of one core); total refresh phase 5,646.9 ms / 6.938 ms CPU (0.12%) | Refresh phase CPU 6.938 ms total | RSS 5,767,168 B (~5.5 MiB), delta +262,144 B from post-short; HWM same | `source_health=ok`, counters mode `conntrack_dump_refresh`; counters proven refreshed by 32/32 closed flows carrying bytes>512/packets>=4 |
| Conntrack `acct=1` closes | Same 32 held flows | 32 closes; loop wall 2.337 ms (~13,693 closes/s bounded); 400 ms quiet duplicate window | Close latency avg 0.051 ms, p95 0.120 ms, max 0.264 ms | Close loop 3.209 ms CPU; 0.613 ms during drain window | RSS/HWM 5,767,168 B | counters present 32/32, absent 0; duplicates 0; final active 0; emitted 44 total; `source_health=ok` |

Liveness and honesty checks in the same runs: clean no-hooks namespace `TestLinuxConntrackLivenessFallback` PASS 1.52 s (disabled 0.77 s, active 0.47 s) showed `degraded` status with `conntrack_no_events_with_traffic` and bounded proc fallback; hooks runs kept `SourceHealth=ok` and the exact counters code for acct=0/1. All short flows cited counters absent even at acct=1 (events never carry counters); only the 32 held flows after the 5 s dump had counters at acct=1. No duplicate closed records appeared; each conn run ended with active 0 and exactly 44 emitted records. `Sampled`, `Dropped` and `BadRecord` stayed 0; sampling was not active in this probe.

Interpretation and limits: these are real kernel paths (proc files, AF_PACKET socket, ctnetlink events and dump) measured on a low-load disposable container with a fresh network namespace, not synthetic table operations. They are still single-run samples on a shared WSL2 host; they exclude large host tables, external NIC traffic, production traffic mixes and high event rates. Bounded short-burst throughput figures above are not capacity. A high-rate/saturation or production-like load test on a shared host with other lanes active is BLOCKED and was not run; no production CPU/memory budget is claimed. ETW producer cost on Windows remains unmeasured.

Synthetic benchmarks (final run, `-cpu=1`, `-benchtime=1s`, Windows host, `go test -cpu=1 -run '^$' -bench 'BenchmarkTableObserveAtCap|BenchmarkTableMixedAtCap|BenchmarkTableObserveUpdate|BenchmarkParseConntrackMessage|BenchmarkConntrackDumpRefresh' -benchmem ./internal/flow/`):

| Benchmark | ns/op | B/op | allocs/op | Derived rate (synthetic) |
|---|---:|---:|---:|---|
| TableObserveAtCap4096 (new flow + O(1) eviction) | 1331 | 653 | 14 | ~751k new flows/s; at 1000 admitted/s ~0.133% of one core |
| TableObserveAtCap10000 | 1370 | 653 | 14 | ~730k new flows/s; at 2000/s ~0.274% of one core |
| TableMixedAtCap4096 | 812.3 | 307 | 11 | ~1.23M mixed ops/s |
| TableMixedAtCap10000 | 907.3 | 297 | 10 | ~1.10M mixed ops/s |
| TableObserveUpdate | 405.5 | 120 | 7 | ~2.47M updates/s |
| ParseConntrackMessage | 417.4 | 24 | 2 | ~2.40M netlink messages/s |
| ConntrackDumpRefresh | 835.2 | 144 | 9 | ~1.20M entries/s; 10k-entry synthetic refresh ~8.35 ms per 5 s |

Memory and sampling (Windows host, synthetic tuples):

```
TestFlowTableMemoryFootprint:
# 4096 active flows: 2,077,184 B (507.1 B/flow)
# 10000 active flows: 5,036,184 B (503.6 B/flow)
TestTableSamplingLoad:
# synthetic 20,000 new tuples in 13.8412 ms: admitted=3125 sampled=16875 factor=32
# rate ~1,444,961 records/s
```

Interpretation and unmeasured items:
- The old O(n) eviction scan (~163 us/op, ~16% of a core at 1000 new flows/s) was replaced by an intrusive O(1) LRU; eviction is now included in the ~1.33/1.37 us new-flow op at caps 4096/10000. These are synthetic table operations, not real traffic.
- Memory excludes conntrack dump buffers, batch queue, resolver pending DNS, and Go runtime overhead beyond the synthetic measurement.
- Conntrack parse and dump-refresh benchmarks are synthetic parser/table updates, separate from the controlled Linux live probe above. The live probe measures real proc/AF_PACKET/ctnetlink paths at bounded low load; high-rate/saturation and production-like cost remain BLOCKED (shared host with other lanes active, no heavy stress launched).
- Windows ETW producer cost (CPU/memory/event rate) is unmeasured and stays BLOCKED; Windows owner-table poll sample and synthetic benchmarks do not substitute for it.
- Deployment caps: single-host endpoint default 4096; server sensor profile 10000; router profile 2048 (router runtime BLOCKED).

### Reliability and limits audit (new HEAD `6af3683`)

Deterministic fixes in this audit:
- `ca796db` (`fix(flow): harden sampler, DNS provenance and state limits`, `flow.go` + `flow_limits_test.go`): sampler now halves the factor on under-ceiling windows (always a power of two in 1..64, no growth past 64), resets the window on a backward clock, and keeps `allowed + Sampled == total` under concurrency; a sampled-out outbound non-DNS flow consumes its client's pending DNS as orphan/ambiguous so a later flow cannot inherit that qname; `recentClose` uses one canonical key per closed pair (2050 closed flows fit without early eviction; map stays <=4096 and prunes after the window; trailing ACKs in both orientations are suppressed, fresh SYN admitted); snapshot close occurs on the exact second missing poll; `EnrichByDst` changes an entry only when exactly one live remote match exists and leaves owner/PID unknown on zero or multiple matches; tests cover duplicates/reverse updates, cap eviction/expiry/invalid records, LRU invariants and concurrent sampling/invalid/Tick/DNS with bounded pending memory.
- `925e97d` (`fix(flow): cap TCP table allocation to buffer length`, `tcptable.go` + `tcptable_limits_test.go`): IPv4/IPv6 owner table parser clamps untrusted entry count to the buffer row capacity before allocating; huge/truncated counts return no records instead of attempting an unbounded allocation.
- `6af3683` (`fix(flow): bound Linux source stop and fallback lifecycle`, `source_linux.go` + `source_linux_test.go`): conntrack and AF_PACKET sockets set `SO_RCVTIMEO=500ms`; receive/send/dump workers are bounded by a `WaitGroup` and the fd is closed once by the coordinator after workers exit, never from another goroutine over a blocked syscall; `EINTR`/`ENOBUFS` paths honor context/stop; fatal AF_PACKET receive error marks degraded and optionally starts the bounded proc fallback; conntrack degrade/fallback starts after workers stop. `TestLinuxSourceStopReleasesWorkers` verifies 3 AF_PACKET start/stop cycles and conntrack stop with no worker stacks left, bounded stop time and stable `/proc/self/fd` count.

Commands and results on this HEAD (from `.tmp/network-flow-wt/aegis-agent` unless noted):

```
go test -race -count=1 ./internal/flow/ ./internal/agent/ ./internal/event/
# PASS: flow 8.498s, agent 3.164s, event 1.854s
go vet ./internal/flow/ && GOOS=linux GOARCH=amd64 go vet ./internal/flow/ && GOOS=windows GOARCH=amd64 go vet ./internal/flow/
# PASS
go build ./internal/flow/ && GOOS=linux GOARCH=amd64 go build ./... && go build ./...
# PASS
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o <tmp>/flow.test ./internal/flow
# PASS (isolated Linux test binary)
python aegis-ebpf/check-contract.py
# RESULT: ALL PASS
git diff --check
# exit 0
```

Targeted Linux live tests on the new HEAD (disposable `--rm --privileged --user 0:0 --network bridge` container, image `aegis-w3-aegis-brain:latest`, read-only binary mount; `iptables` installed only inside that disposable container; each run uses fresh `unshare -n`; `lo` brought up by a small Python ioctl script; hooks rule and `nf_conntrack_acct` set only inside the fresh namespace, never by the agent):

- Hooks + `nf_conntrack_acct=1`: `TestLinuxProcNetLiveLoopback` PASS 0.03s; `TestLinuxConntrackLiveLoopback` PASS 8.72s; `TestLinuxConntrackLiveShortFlowBeforeRefresh` PASS 0.27s; `TestLinuxSourceStopReleasesWorkers` PASS 2.20s (af_packet 1.66s, conntrack 0.54s).
- Hooks + `nf_conntrack_acct=0`: `TestLinuxConntrackLiveNoAccounting` PASS 0.49s.
- Clean no-hooks namespace: `TestLinuxConntrackLivenessFallback` PASS 1.88s (disabled 0.77s, active 0.84s).
- Container default bridge network (read-only tests): `TestLinuxAFPacketLiveAllInterfaces` PASS 0.26s; `TestLinuxAFPacketLiveDNSCorrelation` PASS 0.25s; earlier in same audit `TestLinuxAFPacketLiveAllInterfaces`/`DNS` PASS and lifecycle PASS 4.16s (before test marker drain change).
- `TestLinuxFlowCostProbe` was not rerun in this audit (opt-in env unset; previous controlled low-load report on `9750686` remains the final low-load reference). No heavy/realistic benchmark was launched: `docker stats --no-stream` showed active other-lane containers (`aegis-w3-*`, `aegis-*`, `aegis-ui-*`).

Sampling, drop and counter path (producer -> operator):
- In `flow.Table.Observe` (under `t.mu`): invalid `Record` -> `BadRecord++` and `Dropped++`, no emit; `closeOnly` missing entry -> ignored; post-close suppression -> ignored; duplicate/reverse update -> merges into existing entry (no sampler call); new tuple -> `Sampler.Allow(now)`; if denied -> sampled-out branch consumes pending DNS for outbound non-DNS (`DNSOrphan++` or `DNSAmbiguous+=len`), `Stats.Sampled++`, no entry/no emit. New admitted entry may evict the LRU head -> `Evicted++`, emit `expired`+`truncated`; close/expiry emit once; periodic updates also increment `Emitted`; all emits go through the table callback while holding `t.mu` (agent callback is a non-blocking channel send, full channel increments agent `flowDropped`).
- `Sampler.Allow`: first `ceiling` new tuples per 1 s window admitted; above ceiling only every `factor`-th count admitted (`factor` starts at 2, doubles after `count > ceiling*factor` capped at 64, halves after a full window with `count <= ceiling`, resets window on backward clock). `Sampler.Sampled` is the sampler's cumulative denied count; `Table.Stats().Sampled` is the table-visible cumulative denied count and, for a sampler installed on a fresh table without replacement/sharing, tracks the same denials. Window rollover resets window count, never cumulative totals; mutex makes allowed+sampled exact under concurrency. Invalid records/dedup/suppression/closeOnly are not sampled and not added to sampled totals.
- Operator visibility: `aegis-agent/internal/agent/agent.go` `sensorState()` sends heartbeat fields `flow_active`, `flow_emitted`, `flow_evicted`, `flow_sampled`, `flow_sample_factor`, `flow_bad_record`, `flow_dns_orphan`, `flow_dns_sampled`, `flow_dns_correlated`, `flow_dns_ambiguous`, `flow_source_health`, `flow_source_reason`, `flow_source_fallback`, `flow_counters`, `flow_dropped`. `Table.Stats().Dropped` currently equals `BadRecord` (invalid records only) and has no separate heartbeat field; full-queue drops are the separate agent `flowDropped` atomic sent as `flow_dropped`; after-queue send failures are only logged by `runFlowSender` and are not counted. Grep in this worktree found no `aegis_flow_*` exposition in `aegis-brain`; the heartbeat-to-metrics mapping is an external gap. Required contract (Brain/WS-G, not edited here): map each heartbeat `flow_*` field to an operator metric without merging `bad_record`, channel-full `dropped`, and evicted/sampled; define send-failure accounting separately; document which queue/counter owns each number and that counter/DNS evidence remains source-declared, not inference. `flow_counters` keeps the source's explicit mode (`conntrack_dump_refresh`, `unavailable_acct_off`, `packet_capture`, `unavailable`, `unknown`) and byte/packet fields stay absent when the source cannot supply them.
- Unknown/provenance invariants kept: loopback direction `unknown`, no direction with empty local IPs, `transit` only when router profile explicitly enabled; missing owner stays PID 0/blank; ambiguous/missing enrichment returns 0 and leaves owner unknown; DNS is client+time correlation with concurrent queries dropped/counted, sampled-out flows cannot leak pending qnames, and no flow is emitted for invalid records.

### Deeper GA-oriented audit (new HEAD `e0d06a5`, 2026-12-26)

Scope: systematic review of `aegis-agent/internal/flow/**` and associated tests against the frozen contract, ownership and this document. Two atomic local commits fixed only reproducible defects:

- `0fd904f` (`fix(flow): reject malformed records and keep owner/state consistent`, `flow.go`, `flow_limits_test.go`): `Record.Valid` at the table boundary now rejects invalid or zoned IPs, ports outside 1..65535 for TCP/UDP, nonzero ICMP ports, negative counters and values outside the closed direction/sensor/state sets; SYN retransmits/conntrack SYN_SENT rows with `Packets > 1` stay `new` until an `established` update; owner identity merges as a PID/name pair (no process name from a different PID, no PID-free guessed name attached to an existing PID); `EnrichByDst` applies only to TCP, requires a positive PID and rejects conflicting PID/name; conntrack close records no longer populate generic post-close suppression, so a legitimate new conntrack TCP/UDP flow on a reused tuple within 5 s is admitted.
- `e0d06a5` (`fix(flow): harden parsers, counters and fallback status`, `conntrack.go`, `dns.go`, `proc.go`, `proc_source.go`, `tcptable.go`, `localips.go`, `etw.go`, `flow.go`, `source_linux.go` + tests): conntrack parser rejects malformed/truncated/unaligned attributes and short counters, sets `SynSeen` for SYN states, and rejects negative/overflowing per-leg or combined counters without wrapping; DNS query parser rejects responses/non-standard opcodes, names over the RFC 1035 255-byte wire/253-character presentation bounds, invalid UTF-8 and control/dot labels, and resolver lines require a valid canonical client IP and bounded qname; `ObserveDNS` rejects oversized names before queueing; `/proc` fallback keeps partial readable snapshots usable (stale entries close on an empty readable snapshot instead of being skipped on another file's error), rejects negative/invalid/overflowing nf_conntrack counters, skips unknown `/proc/net` state codes and keys TCP listeners by local IP:port with wildcard matching; Windows TCP/IPv6 tables clamp the untrusted count as uint64 before int conversion (32-bit safe), skip unknown states and nonmatching listener IPs, and bound PID conversion on 32-bit targets; ETW mapper rejects PID/size above uint32; Linux startup proc fallback now reports `flow_source_fallback=proc` (previously empty while the caller polled proc).

Verification on the new HEAD (Windows 11, Go 1.27.4 windows/amd64 unless noted; commands from `.tmp/network-flow-wt/aegis-agent` unless noted):

```
gofmt -l internal/flow
# empty
go test -race -count=1 ./internal/flow/ ./internal/agent/ ./internal/event/
# PASS: flow 7.796s, agent 2.530s, event 1.417s
GOARCH=386 go test -count=1 ./internal/flow/
# PASS 5.972s (32-bit count/PID paths exercised)
go vet ./internal/flow/
# PASS
GOOS=linux GOARCH=amd64 go vet ./internal/flow/ ./internal/agent/
# PASS
GOOS=windows GOARCH=amd64 go vet ./internal/flow/ ./internal/agent/
# PASS
GOARCH=386 go vet ./internal/flow/
# PASS
GOOS=linux GOARCH=amd64 go build ./... && GOOS=linux GOARCH=arm64 go build ./... \
  && GOOS=linux GOARCH=arm GOARM=7 go build ./... && GOOS=linux GOARCH=mipsle go build ./... \
  && GOOS=windows GOARCH=amd64 go build ./...
# PASS (all five targets)
python aegis-ebpf/check-contract.py
# RESULT: ALL PASS
git diff --check
# exit 0
```

Targeted Linux live regression on new HEAD `e0d06a5` (disposable `--rm --privileged --user 0:0 --network bridge` container `nf-audit-live-20261226`, image `aegis-w3-aegis-brain:latest`, temporary `/nf` read-only binary mount; container removed and mount directory deleted after the run; no live stack or host netns touched): fresh `unshare -n`, `lo` up, `iptables -t filter -A INPUT -m conntrack --ctstate NEW -j ACCEPT` and `nf_conntrack_acct=1` set only inside that disposable namespace; `iptables` installed only inside that container. Results: `TestLinuxProcNetLiveLoopback` PASS 0.03s, `TestLinuxConntrackLiveLoopback` PASS 8.72s, `TestLinuxConntrackLiveShortFlowBeforeRefresh` PASS 0.27s. This is a correctness regression check of the stricter ctnetlink parser, not a throughput/load measurement. `TestLinuxStartSourcesStartupProcFallbackStatus` is Linux-only and was cross-vetted/built; it was not exercised in the privileged container because push sources were available there.

Benchmark status after this audit: `docker ps` still lists active other-lane containers (`aegis-w3-*`, `aegis-*`, `aegis-ui-*`); heavy/high-rate/realistic/production-like benchmarks remain BLOCKED and were not launched. The controlled low-load probe (`9750686`/`b15b432`) remains the reference and was not rerun; synthetic benchmarks were not rerun or promoted. Not executed: elevated Windows ETW/UDP live tests (WS-S/WS-G wiring pending), real OpenWrt device, and integrated agent -> Brain -> Frontend E2E on the new HEAD.

### Final closure verification (code HEAD `be3195f`, 2026-12-26)

Commit tested for code and tests: `be3195f` (`test(flow): add bounded parser fuzz targets`). Production code is unchanged from `e0d06a5`; `bcc5e9d` was docs-only and this closure adds only `aegis-agent/internal/flow/fuzz_test.go`, this evidence section and the gate-table updates. The final docs commit changes only this file; standard checks were rerun on that final HEAD after the docs commit and are reported in the final handoff.

Environment: Windows 11 host, Go 1.27.4 `windows/amd64`; Docker Desktop Server `29.5.3`, WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`, 14 visible CPUs, ~12.5 GB Docker memory; disposable image `aegis-w3-aegis-brain:latest` (`sha256:a084bf698481b9dd9a17a1ee0a528e33d8c6dc750c29b8863035c11567850b0b`, Debian 13). Precheck: 20 other-lane containers remained active; `docker stats --no-stream` showed low CPU (<8% summed), Windows CPU load was 28-45% across 14 CPUs, and 307 GiB of disk was free. Only short bounded correctness tests and 3 s fuzz targets were run; no high-rate, stress, throughput or production-like benchmark was launched.

Bounded fuzz targets added in `fuzz_test.go` with benign valid seeds and malformed/truncated/boundary seeds, run on `be3195f` from `aegis-agent` with `-parallel=2` (not a load measurement; no failure corpus was produced):

```
for target in FuzzParseConntrackMessage FuzzParseTCPTables FuzzDNSParsers FuzzRecordValid; do
  go test -run '^$' -fuzz="^${target}$" -fuzztime=3s -parallel=2 ./internal/flow/
done
# FuzzParseConntrackMessage: PASS 3.894s; 267,468 execs, 22 new interesting (26 total)
# FuzzParseTCPTables: PASS 4.526s; 7,718 execs, 7 new interesting (10 total)
# FuzzDNSParsers: PASS 3.766s; 90,994 execs, 68 new interesting (71 total)
# FuzzRecordValid: PASS 3.493s; 220,543 execs, 49 new interesting (52 total)
# exit 0; invariants: accepted records valid/bounded, accepted DNS qnames bounded, no panic
```

Linux live cases on `be3195f`, all from one disposable root container (`--rm --name nf-audit-live-20261226b --privileged --user 0:0 --network bridge --entrypoint /bin/bash`, read-only mount `.tmp/nf-audit-live:/nf`, `apt-get update && apt-get install iptables` inside that container only) plus one disposable non-root run (`nf-audit-fallback-20261226b`, binary copied inside the container and run as `nobody`, no capabilities). The root container runs three separate fresh `unshare -n` namespaces plus the container bridge netns. No host netns, sysctl, iptables rule, kernel setting, live stack or other worker resource was changed.

| Case | Kernel / container / namespace and prerequisites | Command run inside container | Result (commit `be3195f`) |
|---|---|---|---|
| Proc + liveness fallback without hooks | WSL2 `6.6.87.2`, root `nf-audit-live-20261226b`, fresh `unshare -n`, `lo` up, no iptables rule, `nf_conntrack_acct` default 0; root/CAP_NET_ADMIN | `TestLinuxProcNetLiveLoopback`; `TestLinuxConntrackLivenessFallback` | PASS 0.03s; PASS 1.90s (disabled 0.77s, active 0.88s) with degraded `conntrack_no_events_with_traffic` and proc fallback asserted |
| Proc + conntrack accounting active | Same container, fresh `unshare -n`, `lo` up, `iptables -t filter -A INPUT -m conntrack --ctstate NEW -j ACCEPT`, `echo 1 > /proc/sys/net/netfilter/nf_conntrack_acct` inside that namespace; root/CAP_NET_ADMIN+CAP_NET_RAW | `TestLinuxProcNetLiveLoopback`; `TestLinuxConntrackLiveLoopback`; `TestLinuxConntrackLiveShortFlowBeforeRefresh`; `TestLinuxSourceStopReleasesWorkers` | PASS 0.03s; PASS 8.72s; PASS 0.27s; PASS 2.16s (composition: `af_packet` 1.63s, `conntrack` 0.53s) |
| Conntrack accounting off | Same container, fresh `unshare -n`, `lo` up, same iptables hook rule, `echo 0 > /proc/sys/net/netfilter/nf_conntrack_acct` inside that namespace; root/CAP_NET_ADMIN | `TestLinuxConntrackLiveNoAccounting` | PASS 0.49s; `SourceHealth=ok`, `Counters=unavailable_acct_off`, closed event omits `flow_bytes`/`flow_packets` |
| AF_PACKET all interfaces + DNS correlation | Same root container, default bridge netns (no `unshare`), non-loopback IPv4 and default gateway present; root/CAP_NET_RAW | `TestLinuxAFPacketLiveAllInterfaces`; `TestLinuxAFPacketLiveDNSCorrelation` | PASS 0.26s; PASS 0.25s; loopback direction `unknown`, external outbound, `dns_qname=live-dns.example` correlated |
| Start/stop/restart worker and fd release | Included in the hooks+acct=1 fresh namespace above; root/CAP_NET_ADMIN+CAP_NET_RAW | `TestLinuxSourceStopReleasesWorkers` | PASS 2.16s; 3 AF_PACKET start/stop cycles and conntrack stop, no worker stacks left, fd count stable |
| Startup proc fallback status | WSL2 `6.6.87.2`, separate `nf-audit-fallback-20261226b` container, default bridge netns, binary run as unprivileged `nobody` (no capabilities) | `TestLinuxStartSourcesStartupProcFallbackStatus` | PASS 0.00s; asserts `SensorProc`, health `degraded`, reason `push_sources_unavailable`, fallback `proc`, counters `unavailable` |

Raw container commands and exit codes (cwd `.tmp`):

```
HOST_NF="$(pwd -W)/nf-audit-live"
# build binary on host from aegis-agent:
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c ./internal/flow -o ../../nf-audit-live/flow.test
MSYS_NO_PATHCONV=1 docker run --rm --name nf-audit-live-20261226b --privileged --user 0:0 --network bridge --entrypoint /bin/bash -v "${HOST_NF}:/nf:ro" aegis-w3-aegis-brain:latest /nf/outer.sh
# /nf/outer.sh: installs iptables; runs unshare -n /nf/clean.sh; unshare -n /nf/hooks1.sh; unshare -n /nf/hooks0.sh; /nf/bridge.sh
# exit 0
MSYS_NO_PATHCONV=1 docker run --rm --name nf-audit-fallback-20261226b --user 0:0 --network bridge --entrypoint /bin/bash -v "${HOST_NF}:/nf:ro" aegis-w3-aegis-brain:latest -c 'cp /nf/flow.test /tmp/flow.test && chmod 755 /tmp/flow.test && su -s /bin/bash nobody -c "/tmp/flow.test -test.v -test.count=1 -test.run ^TestLinuxStartSourcesStartupProcFallbackStatus$"'
# exit 0
```

Standard verification on `be3195f` from `.tmp/network-flow-wt/aegis-agent` unless noted:

```
gofmt -l internal/flow
# empty
go test -race -count=1 ./internal/flow/ ./internal/agent/ ./internal/event/
# PASS: flow 7.771s, agent 2.023s, event 1.398s
GOARCH=386 go test -count=1 ./internal/flow/
# PASS 5.827s
go vet ./internal/flow/ ./internal/agent/ ./internal/event/
# PASS
GOOS=linux GOARCH=amd64 go vet ./internal/flow/ ./internal/agent/
# PASS
GOOS=windows GOARCH=amd64 go vet ./internal/flow/ ./internal/agent/
# PASS
GOARCH=386 go vet ./internal/flow/
# PASS
GOOS=linux GOARCH=amd64 go build ./... && GOOS=linux GOARCH=arm64 go build ./... \
  && GOOS=linux GOARCH=arm GOARM=7 go build ./... && GOOS=linux GOARCH=mipsle go build ./... \
  && GOOS=windows GOARCH=amd64 go build ./...
# CROSS_BUILD_OK
python aegis-ebpf/check-contract.py
# RESULT: ALL PASS
git diff --check
# exit 0
```

Honesty review (item 5): code inspection plus tests/live run confirm unknown/absent states stay non-verdicts. `TestDirectionClassificationWithLocalIPs` keeps loopback, both-local, empty local set and disabled transit at `unknown`; `TestEventJSONHonestAbsences` and `TestLinuxConntrackLiveNoAccounting` omit counters instead of writing zero and omit absent owner fields; source status reports `unavailable_acct_off`/`unavailable`/`unknown` rather than a zero counter; `TestLinuxConntrackLivenessFallback` and `TestLinuxStartSourcesStartupProcFallbackStatus` expose degraded/fallback provenance; `TestProcNetListenerKeyedByIPAndUnknownStateSkipped`, `TestProcNetOrientsListenerRowsAndSkipsDeadStates` and `TestTCPTableClampsHugeCountAndSkipsUnknownStateAndWrongIPListener` cover listener IP/wildcard orientation and skip unknown states. No new behavior change was required by this closure.

Observability handoff (missing or unexposed producer fields/states; Brain/Frontend/heartbeat shared files not edited):

| Metric / state not reaching operator | Required field / contract name | Emission point (current code) | Consumption point (current) | Owner / action |
|---|---|---|---|---|
| Invalid records vs generic table drops | Separate `flow_invalid_records` (do not conflate with queue drops); current `Stats.BadRecord` and `Stats.Dropped` increment together | `flow.Table.Observe` on `!rec.Valid()` (`BadRecord++`, `Dropped++`) | Heartbeat sends only `flow_bad_record`; `Table.Stats().Dropped` has no heartbeat field | WS-G heartbeat + Brain metrics mapping; keep invalid, sampled, evicted and queue drops distinct |
| Full agent flow queue drops | Existing `flow_dropped` -> stable Brain series (e.g. `aegis_flow_dropped_total`) | Agent `startFlowProducer` table callback when non-blocking channel send fails (`flowDropped.Add(1)`) | Heartbeat emits `flow_dropped`; no `aegis_flow_*` exposition found in Brain | WS-G/Brain mapping; do not merge with bad records or evictions |
| Post-queue send failures | Separate `flow_send_failed` counter (batch failure and single-event fallback failure) | Agent `runFlowSender` logs `Warn` only; no counter increment | None (log only) | WS-G transport/agent; add bounded counter and heartbeat/Brain field, distinguish rejected vs retried |
| Conntrack socket receive errors / drops | `flow_source_recv_errors` (and `ENOBUFS` drop count if separated) | `conntrackMonitor.recvErrors` increments in `source_linux.go` receive loop; health reason `conntrack_recv_error` is emitted | Heartbeat exposes health/reason only; `recvErrors` count has no field; `ENOBUFS` on AF_PACKET is ignored with `continue` and not counted | WS-G heartbeat + flow source status if authorized; do not silently equate `continue` with zero drops |
| AF_PACKET kernel socket drops on `ENOBUFS` | `flow_source_socket_drops` | `startAFPacketListener` `EINTR`/`ENOBUFS` branch currently checks stop/context and continues, no increment | None | WS-G/flow owner; add counted drop path when heartbeat contract permits |
| ETW consumer accounting | Proposed `flow_etw_lines`, `flow_etw_mapped`, `flow_etw_rejected` | `ConsumeETWNetworkDataStream` returns `ETWStreamStats{Lines,Mapped,Rejected}`; scanner errors returned to caller | None: helper/guard/transport not wired, nothing consumes stats or emits heartbeat fields | WS-S helper/guard + WS-G transport; wire consumer, count malformed/pipe errors and expose only after live test |
| DNS counters (`DNSOrphan`, `DNSSampled`, `DNSCorrelated`, `DNSAmbiguous`) | Existing `flow_dns_*` fields -> stable Brain series | `flow.Table.Tick`/`Observe`/`takeDNSLocked`/DNS caps update `Stats` | Heartbeat emits `flow_dns_orphan`, `flow_dns_sampled`, `flow_dns_correlated`, `flow_dns_ambiguous`; no Brain `aegis_flow_*` mapping found | Brain/WS-G mapping; keep DNS as correlation, never proof |
| Source health/reason/fallback/counters (`SourceHealth`, `SourceReason`, `SourceFallback`, `Counters`) | Existing `flow_source_*`/`flow_counters` fields -> operator health panel/no-data state | `SetSourceStatus` in Linux/Windows/other sources; startup/ runtime fallback sets `SourceFallback=proc` (including `e0d06a5` startup branch) | Heartbeat emits `flow_source_health`, `flow_source_reason`, `flow_source_fallback`, `flow_counters`; no Brain `aegis_flow_*` mapping found | Brain/WS-G mapping; expose degraded/fallback and `unknown` counters explicitly, never zero |
| Sampling (`Sampled`, `SampleFactor`) | Existing `flow_sampled`, `flow_sample_factor` -> stable Brain series | `flow.Table.Observe` + `Sampler` update `Stats.Sampled`/`Factor` | Heartbeat emits `flow_sampled`, `flow_sample_factor`; no Brain `aegis_flow_*` mapping found | Brain/WS-G mapping; label sampled estimates separately from exact observations |

### Resolver-log reconciliation and Network hardening preservation (2026-12-27)

Branch `feat/network-flow` base `1563d40`; ownership scope only `aegis-agent/internal/{flow,agent}` and this lane doc. `feat/sensors` (`c1cc301`) was read only and not modified, merged, cherry-picked or pushed. Decision: adopt Sensori's inode-bound tailer design (`37b33e8` resolver tailer + `8f0746c` push-active polling) after code/test review; preserve all Network hardening already in this branch.

Changes:
- `aegis-agent/internal/flow/resolverlog.go` (new): `ResolverLogState{offset, info}`, `Offset()`, `ResolverQuery`, `TailResolverLog`; binds reads to the opened inode with `os.SameFile`, resets cursor on truncation, waits for complete lines, skips lines >64 KiB and counts them, preserves cursor when the file is missing, resets when a new inode appears, caps 4096 queries per poll, and returns parsed queries together with a read error so callers do not lose already-parsed names after advancing the cursor.
- `aegis-agent/internal/agent/flow_resolver.go` (new): `pollFlows(now, pushStarted)` runs proc polling only when no push source is active and always calls `pollResolverLog`; `pollResolverLog` uses `TailResolverLog(&a.flowDNSState)`, adopts queries before handling a read error, logs non-notexist errors and oversized skips at debug level, and guards nil table/log.
- `agent.go` replaces `flowDNSOff` with `flowDNSState flow.ResolverLogState`; `flow.go` uses `pollFlows`; `resolverLogPath` is the Linux default `/var/log/dnsmasq.log` and empty on Windows/other platforms; old offset-only scanner removed; `flow_linux_test.go` uses a temporary resolver path and `flowDNSState`.
- Tests added: 7 tailer tests in `flow/resolverlog_test.go` (oversized skip, complete-line wait/no duplicates, unconsumed oversized partial, rotation to larger inode + truncate reset, missing/recreated file state, query cap/resume, nil/empty guards), 4 agent tests in `agent/flow_resolver_test.go` (rotation/oversized/push-active, missing file no-op, ambiguous query drop, empty path no-op). Agent tests set local IPs explicitly to match Network's intentional direction semantics (`unknown` when the local-IP set is empty); the old implicit-outbound assumption was not restored.
- Preserved Network hardening without duplication: ambiguous DNS drop/counters, strict client+time window, 50 qnames/s ceiling, IPv6/proc6 parsers, all-interface AF_PACKET, honest absent counters/owners, and existing flow semantics/tests.

Verification on this HEAD:
```
gofmt -l <changed files>
# empty
go test -count=1 ./internal/flow/ ./internal/agent/ ./internal/event/
# PASS: flow 5.922s, agent 1.979s, event 0.544s
go test -race -count=1 ./internal/flow/ ./internal/agent/ ./internal/event/
# PASS: flow 8.177s, agent 3.019s, event 1.384s
GOARCH=386 go test -count=1 ./internal/flow/
# PASS 5.919s
go vet ./internal/flow/ ./internal/agent/ ./internal/event/
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./internal/flow/ ./internal/agent/ ./internal/event/
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./internal/flow/ ./internal/agent/ ./internal/event/
GOARCH=386 go vet ./internal/flow/ ./internal/agent/ ./internal/event/
# all PASS
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./... # and linux/arm64, linux/arm GOARM=7, linux/mipsle, windows/amd64
# CROSS_BUILD_ALL_OK
python aegis-ebpf/check-contract.py
# RESULT: ALL PASS
for t in FuzzParseConntrackMessage FuzzParseTCPTables FuzzDNSParsers FuzzRecordValid; do go test -run '^$' -fuzz="^${t}$" -fuzztime=3s -parallel=2 ./internal/flow/; done
# all PASS (4.011s, 4.726s, 4.860s, 3.724s), no failure corpus
git diff --check
# exit 0
```
Targeted checks also PASS on host: `TestSampledOutboundFlowDiscardsPendingDNS`, `TestDNSConcurrentQueriesAreNotMisattributed`, `TestDNSQnameCapsAreCounted`, `TestParseProcNetIPv6`, `TestParseConntrackIPv6Message`, `TestParseTCP6Table`, `TestEventJSONHonestAbsences`, `TestParseNfConntrackRejectsInvalidCounters`, `TestWindowsTCP6TableSeesLiveConnection` (2.00s). Disposable Linux container runs (`aegis-w3-aegis-brain:latest`, `--rm`, local image, no live stack/lane containers touched): deterministic flow/agent resolver, DNS ambiguity/caps, IPv6/proc6 and honest-absences tests PASS; `TestLinuxResolverLogWithConntrackPrimaryLive` PASS 0.80s in a bridge container with `iptables` installed only inside that ephemeral container and a conntrack rule added in its own namespace; `TestLinuxAFPacketLiveAllInterfaces` PASS 0.27s then 0.24s, `TestLinuxAFPacketLiveDNSCorrelation` PASS 0.25s, `TestLinuxProcNetLiveLoopback` PASS 0.03s. `TestLinuxSourceStopReleasesWorkers` failed on the first combined container run (3.37s), then PASS 3.46s isolated and PASS 3.96s combined; that untouched test has a 1.5 s per-cycle stop threshold and ran under shared-host load, so the transient is recorded, not hidden.

### Network closure wave 2 (code HEAD `ce986d4`, 2026-12-27)

Commits: `0c16788` (comparable `flowKey`, O(1) `dnsTotal`, `netip` conntrack/proc IPv4 parsing, `sampledOut` lookup TTL, router transit DNS correlation), `0d1a0dc` (classic BPF AF_PACKET filter, `SourceDropped` on `ENOBUFS`, accounting probe `unknown`/`unavailable_acct_off`/`conntrack_dump_refresh`), `ce986d4` (helper `NETWORK_DATA` keyword `0x30`, guard raw-line routing, agent atomic `ETWLineConsumer`, Windows ETW precedence/proc fallback, heartbeat `flow_source_dropped`/`flow_etw_*`). All code changes were authorized for the ETW helper/guard/agent paths in the interactive box; no schema/API/shared-doc change.

Host checks (from `.tmp/network-flow-wt/aegis-agent`; Windows 11 `windows/amd64`, Go toolchain in repo, code BEFORE docs commit):

```
gofmt -l internal/flow internal/agent internal/guard/etw
# listed 20 files with pre-existing CRLF line endings; none of the new files;
# after tr -d '\r' there is no gofmt diff; gofmt -w applied to edited LF files
go test -race -count=1 ./internal/flow ./internal/agent ./internal/event ./internal/guard/etw
# PASS: flow 21.795s, agent 3.690s, event 1.556s, guard/etw 2.119s
go test -count=1 ./internal/flow ./internal/agent ./internal/event ./internal/guard/etw
# PASS: flow 7.263s, agent 1.387s, event 0.522s, guard/etw 0.882s
GOARCH=386 go test -count=1 ./internal/flow
# PASS 9.286s
go vet ./internal/flow/... ./internal/agent/... ./internal/event/... ./internal/guard/etw/...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./internal/flow/... ./internal/agent/... ./internal/guard/etw/...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./internal/flow/... ./internal/agent/... ./internal/guard/etw/...
GOARCH=386 go vet ./internal/flow/... ./internal/guard/etw/...
# all PASS
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build ./...
GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build ./...
GOOS=linux GOARCH=mipsle CGO_ENABLED=0 go build ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...
# all five exit 0
AEGIS_ETW_LIVE_FILE=<winpath>/.tmp/etw-live/etw-live.jsonl go test -count=1 -v ./internal/flow -run '^TestETWLiveHelperFileMapping$'
# PASS 0.06s: ETW_LIVE lines=357 mapped=331 rejected=26 loopback_id_counts=map[10:33 11:32 26:16 27:16 42:16 43:16 58:16 59:16]
# loopback=map[v4:97 v6:64] active_before_tick=45 expired=45
python aegis-ebpf/check-contract.py
# RESULT: ALL PASS
git diff --check
# exit 0 (LF->CRLF notices only)
x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -o .tmp/aegis-etw-check.exe aegis-ebpf/aegis_etw.c -ladvapi32 -ltdh -lws2_32
# exit 0 (MinGW-W64 16.2.0; no warnings)
```

Windows ETW live helper capture (UAC approved in the interactive box; session `AegisNF11571410684`; no persistent host setting; session stopped and `logman query -ets` clean; raw capture `.tmp/etw-live/etw-live.jsonl`, 357 lines): 331 `NETWORK_DATA` + 18 process + 8 `CONNECTION_ESTABLISHED`; loopback all 8 Kernel-Network data IDs `{10:33,11:32,26:16,27:16,42:16,43:16,58:16,59:16}`; IPv4 97 / IPv6 64; direction unknown on loopback, PID/sensor correct, no counters/owner name/close invented, 45 live entries expired at `TCPIdleTimeout` without close (`TestETWLiveHelperFileMapping`). This proves provider -> elevated helper -> NETWORK_DATA -> mapper/table on a real Windows host; it does NOT prove `aegis-agent.exe` guard/transport/Brain E2E.

Linux disposable container `nf-wave-20261227-main` (`--entrypoint /bin/sh --user 0:0 --privileged --cpus=2 --memory=1g`, image `aegis-w3-aegis-brain:latest`, temporary `iptables`/`iproute2` install inside the ephemeral container, fresh namespaces, kernel `6.6.87.2-microsoft-standard-WSL2`; log `/tmp/nf-main.log`, script `.tmp/nf-linux/run_main.sh`):

```
TestLinuxAFPacketFilterAttach                     PASS 0.03s
TestLinuxProcNetLiveLoopback                      PASS 0.03s
TestLinuxConntrackLiveLoopback                    PASS 8.72s
TestLinuxAFPacketLiveAllInterfaces                PASS 0.26s
TestLinuxSourceStopReleasesWorkers                PASS 2.68s
  af_packet cycles stop 0.550s/0.549s/0.561s (threshold 1500ms)
  conntrack stop 0.509s (threshold 1500ms)
TestLinuxAFPacketLiveDNSCorrelation               PASS 0.26s
TestLinuxConntrackLiveShortFlowBeforeRefresh      PASS 0.27s
TestLinuxStartSourcesStartupProcFallbackStatus    SKIP 0.01s (privileged container has push source)
TestLinuxResolverLogWithConntrackPrimaryLive      PASS 0.80s (agent test binary)
TestLinuxConntrackLivenessFallback                PASS 1.88s (fresh no-hooks netns: disabled 0.76s, active 0.84s)
TestLinuxConntrackLiveNoAccounting                PASS 0.49s (fresh hooks netns acct=0)
```

Load probe `nf-wave-20261227-load` (`--cpus=2 --memory=1g`, privileged, fresh netns hooks, acct=1, GOMAXPROCS=2, table cap 10,000, queue cap 8,192, 16 generator workers, 64-byte loopback TCP RST, 6 s phases; log `/tmp/nf-load.log`, script `.tmp/nf-linux/run_load.sh`): `TestLinuxFlowLoadProbe` PASS 20.29s; `TestConntrackAccountingModeProbe` PASS 0.00s (enabled/disabled/other/empty/missing modes).

| Phase | Offered / completed | Event flows/s | Latency p50/p95/p99/max (ms) | Listener phase CPU | RSS/HWM | Sampled / factor | Source drops / missing | Drain |
|---|---:|---:|---|---:|---|---:|---:|---:|
| `r6_1x` (2,000/s) | 2,000/s, 12,000, 0 errors | 1,998 | 0.240 / 0.448 / 0.629 / 1.470 | 410 ms / 6,036 ms = 6.79% | 11,010,048 / 11,010,048 B | 11 / 2 | 0 / 0 | 0 ms |
| `r6_2x` (4,000/s) | 4,000 offered/s, 24,000, 0 errors | 2,750 | 0.367 / 0.665 / 0.937 / 4.068 | 640 ms / 6,023 ms = 10.63% | 11,878,400 / 11,902,976 B | 7,500 / 4 | 0 / 0 | 0 ms |
| `unthrottled` | 35,146 offered/s, 211,121, 0 errors | 3,470 | 0.365 / 0.740 / 1.263 / 18.147 | phase 2,440 ms / 6,049 ms = 40.34%; total 2,520 ms / 7,951 ms = 31.69% | 12,472,320 / 12,636,160 B | 184,680 / 32 | 38 / 5,596 (2.65%) | 1,901.9 ms |

Final: `emitted=49334 sampled=192191 evicted=0 table_dropped=0 bad=0 queue_dropped=0 source_dropped=38 sample_factor=32`. `source_health=ok`, `flow_counters=conntrack_dump_refresh` throughout; `source_dropped` is counted separately (`ENOBUFS` path in conntrack/AF_PACKET receive loops) and the missing events at unthrottled saturation are not hidden. R6 <=5% CPU is not met on this 2-CPU container (6.79% at 1x, 10.63% at 2x); production-like/NIC and ETW cost remain BLOCKED (section 10).

G12 disposable agent -> Brain -> API/UI on HEAD: PASS-live Linux conntrack (`G12_API_PASS`, `G12_UI_PASS`); full steps, artifacts, evidence scope and cleanup in section 10.

## 6. Limits, blocked gates and prerequisites

1. Accounting: counters require `nf_conntrack_acct=1`; default kernels have 0. The agent reads `/proc/sys/net/netfilter/nf_conntrack_acct` and maps `1` -> `conntrack_dump_refresh`, `0`/other/empty -> `unavailable_acct_off`, unreadable/missing -> `unknown`; it never invents zero and never changes the sysctl. Events never carry counters; only the 5 s dump fills them, so flows closing before refresh legitimately have no counters.
2. Liveness: ctnetlink bind succeeds without hooks; liveness monitor marks degraded and can fall back to bounded `/proc` poll (5 s, optional `DisableFallback`). Fallback never starts AF_PACKET or changes privileges automatically. `flow_source_dropped` now counts `ENOBUFS` from both conntrack and AF_PACKET receive loops (e.g. 38 in the unthrottled wave 2 probe); non-`ENOBUFS` conntrack receive errors remain health-reason only, not a separate drop counter.
3. DNS: conntrack primary has no inline DNS; uses readable `/var/log/dnsmasq.log` (live tested in isolated container). AF_PACKET fallback parses inline UDP/53. Windows has no DNS source. Concurrent queries for one client are dropped/counted, never misattributed; sampled-out non-DNS flows in `outbound`/`transit` consume pending names as orphan/ambiguous instead of leaking them. Resolver polling uses an inode-bound tailer (`TailResolverLog` + `ResolverLogState`): rotation via `os.SameFile`, truncate reset, partial-line wait, 64 KiB oversized skip, missing-file cursor preservation, 4096 queries/poll cap, push-active polling; on read error already-parsed queries are adopted before return. Limits: copytruncate/same-inode rewrite above the old offset undetectable; log path fixed (`/var/log/dnsmasq.log`); oversized count debug-only; router `transit` correlation is still heuristic, not process or answer-IP proof.
4. Windows sources: TCP owner table IPv4+IPv6 live tested (3.01s/2.00s) with PID/resolved basename; loopback direction unknown; 5 s poll misses short flows; exit race leaves PID with blank `owner_process`. Wave 2 adds active ETW flow production when guard ETW supervisor and flow producer are both active: requires `profile=unified` (mode full/default), `ETWEnabled=true`, elevated helper (`aegis-etw.c` keyword `0x30`); helper emits `NETWORK_DATA` for Kernel-Network 10/11/26/27/42/43/58/59; guard routes raw lines to flow; agent `ETWLineConsumer` observes table; agent sets ETW source active when supervisor runs and degrades to proc TCP poll with `etw_*` reason when it stops. Windows `profile=sensor`/`router` never starts guard ETW (stays proc TCP-only) and `profile=endpoint` does not start the flow producer. Windows UDP owner table still exposes only local endpoints; Windows counters (G8d) have no active source: ETW per-event `size` is not aggregated (no proven retransmit/offload/loopback rule; `seqnum=0`/`connid=0` observed), EStats stay admin-gated and disabled. ETW data events carry PID only; `owner_process` is omitted from ETW flow records; existing ID 12 enrichment path is separate and not live-tested with active ETW. Live Windows agent E2E is still required before G8a/G8b/G8e can be called PASS-live; ETW producer CPU/RSS/event-rate cost is unmeasured -> BLOCKED.
5. AF_PACKET fallback: classic BPF filter accepts IPv4 TCP/UDP/ICMP frames with or without one 802.1Q tag (`SO_ATTACH_FILTER` is best-effort: refusal keeps previous all-frames behavior); IPv4 only, no IPv6/multi-VLAN, all matching frames still reach userspace; `ENOBUFS` counted as `SourceDropped`; not started when conntrack primary starts; high-rate AF_PACKET cost not measured in wave 2.
6. Owner lookup race: Windows process exit between table read and query leaves PID present and `owner_process` omitted; Linux sources never provide owner; ETW mapper never supplies a process name.
7. Router/OpenWrt: runtime BLOCKED (no real device/image/VM found locally). Unit/compile coverage only: transit direction classification, router-profile qname correlation on new transit non-DNS flows (surrogate test), resolver-log parser/polling, inode-bound rotation/oversized-line handling; pass `linux/arm64`, `linux/arm (armv7)`, `linux/mipsle` builds/vet and host tests. Surrogate cannot prove router runtime, firewall integration or real LAN/WAN traffic. Real proof needs an OpenWrt device/image with root, conntrack/nftables, readable dnsmasq query log, real transit traffic and recorded device model/OpenWrt version.
8. Load/cost: controlled low-load Linux cost probe PASS on `9750686`/`b15b432` (section 5) and isolated high-rate probe rerun on wave 2 HEAD `ce986d4` in disposable 2-CPU/1 GiB container (`TestLinuxFlowLoadProbe` PASS 20.29s, section 5 table): 1x event 1,998 flows/s, listener CPU 6.79%, RSS 11.0 MB, p95 0.448 ms, missing 0, source_dropped 0; 2x event 2,750 flows/s, CPU 10.63%, RSS 11.9 MB, p95 0.665 ms, sampled 7,500 factor 4, missing 0; unthrottled offered 35,146/s, event 3,470 flows/s, phase CPU 40.34% (total 31.69%), RSS 12.5 MB, p95 0.740 ms, `source_dropped=38`, missing 5,596 (2.65%), sampled 184,680 factor 32; final emitted 49,334, sampled 192,191, source_dropped 38. Limits: shared WSL2 host, 2-CPU cgroup quota saturated at unthrottled, loopback tiny TCP RST flows, no NIC/NAT/offload/mixed protocol/long soak. R6 <=5% CPU budget is NOT met (6.79% at 1x, 10.63% at 2x); "dropped non-zero at 2x" not met (queue absorbed); production-like/NIC and ETW producer cost remain BLOCKED; no production CPU/memory budget claimed.
9. Integrated E2E: wave 2 ran G12 PASS-live on disposable stack on HEAD `ce986d4` for Linux conntrack agent -> Brain API -> Frontend Playwright (section 10; flow closed with counters 455/7, owner/DNS absent, loopback unknown, 0 console errors after login). Scope is Linux conntrack only; Windows ETW full agent E2E and Windows proc UI rerun remain unproven. Historical integration branch `c757a65`/`f2e5847` (producer `c8a1fa5`, Windows proc without counters) remains separate; frontend `isZeroTraffic` fix exists only on that integration branch, and the G12 UI artifact also shows two earlier proc rows rendered `0 / 0` (not the verified conntrack row). Local isolated event-boundary test (`test_network_flow_persists_flow_record_not_telemetry` PASS) remains only a component check.
10. Observability gap (producer -> operator): heartbeat now exposes `flow_source_dropped` (`ENOBUFS` from conntrack/AF_PACKET receive loops) and `flow_etw_lines`/`flow_etw_mapped`/`flow_etw_rejected` when an ETW consumer exists; these join `flow_*` counters. Residual gaps: `Table.Stats().Dropped` (invalid records, same value as `BadRecord`) is not sent separately from `flow_bad_record`; full-queue drops are separate `flow_dropped`; post-queue send failures are logged only, not counted; conntrack `recvErrors` has no separate counter; no `aegis_flow_*` exposition exists in `aegis-brain` in this worktree. Required contract remains in the observability table in section 5; Brain/UI files are outside this lane and were not edited. Do not change flow semantics to fit a UI.
11. GA: `NETWORK_FLOW` is NOT declared GA and is not near GA: mandatory open gates are live Windows agent ETW E2E (G8a/G8b/G8e), Windows counters/owner for UDP (G8c/G8d), real OpenWrt runtime (G10), production-like/NIC/soak cost and R6 <=5% CPU budget (G11), ETW producer cost, and Brain/UI counter-provenance parity (including `isZeroTraffic`/absent fields not becoming zero). Isolated high-rate probe, helper live capture and disposable G12 Linux stack do not close those gates.
12. Disposable-only hygiene: wave 2 G12, Linux and load stacks used new `nf-wave-20261227-*` names after collision checks and were removed (containers, network, credentials `.env` files); live stack `127.0.0.1:13000` was never touched. Windows host port forwarding to Docker containers was broken in this session (published `127.0.0.1:39300` stuck SYN_SENT), so G12 agent/API/Playwright ran on the disposable container network via container runner, which is permitted by the brief but does not validate host port publishing. Temporary evidence under ignored `.tmp/` is not committed.

## 7. Handoff: payload examples and consumer/UI items

Examples are serialized `event.Event` JSON from `TestEventJSONHonestAbsences` (identity/timestamp synthetic).

1) Linux conntrack closed with counters, no owner, DNS correlated:

```json
{"agent_id":"a1","timestamp":"2026-12-26T10:00:00Z","event_type":"NETWORK_FLOW","hostname":"host","os":"linux","agent_version":"2.0.0","schema_version":2,"direction":"outbound","flow_id":"365754813adcb1af","src_ip":"10.0.0.5","src_port":51244,"dst_ip":"203.0.113.10","dst_port":443,"flow_proto":"tcp","flow_state":"closed","flow_bytes":4096,"flow_packets":12,"dns_qname":"example.com","flow_sensor":"conntrack"}
```

2) Linux proc loopback without counters/owner: fields omitted, direction `unknown`:

```json
{"agent_id":"a1","timestamp":"2026-12-26T10:00:00Z","event_type":"NETWORK_FLOW","hostname":"host","os":"linux","agent_version":"2.0.0","schema_version":2,"direction":"unknown","flow_id":"f588f139c65732b6","src_ip":"127.0.0.1","src_port":50001,"dst_ip":"127.0.0.1","dst_port":8080,"flow_proto":"tcp","flow_state":"closed","flow_sensor":"proc"}
```

3) Windows TCP owner table with resolved process, counters omitted:

```json
{"agent_id":"a2","timestamp":"2026-12-26T10:00:00Z","event_type":"NETWORK_FLOW","hostname":"winhost","os":"windows","agent_version":"2.0.0","pid":4321,"schema_version":2,"direction":"outbound","flow_id":"aaaf175f4ad2a978","src_ip":"192.168.1.10","src_port":50000,"dst_ip":"93.184.216.34","dst_port":443,"flow_proto":"tcp","flow_state":"closed","owner_process":"chrome.exe","flow_sensor":"proc"}
```

Sampled event: same payload plus `"sampling":"sampled:1-in-32"`.

### ETW tuple producer handoff (G8e: helper/guard/agent wired; live agent E2E pending)

- Provider: `Microsoft-Windows-Kernel-Network`, GUID `7dd42a49-5329-4832-8dfd-43d979153a88`; existing helper also consumes `Microsoft-Windows-Kernel-Process`. Wave 1 elevated probe (Windows 11 build 26300, session `AegisNetProbe-36156`, 6000 ms, `events=537 prc=0`) proved keyword `0x30` captures all 8 live data IDs `{10:265,11:264,26:2,27:2,42:1,43:1,58:1,59:1}`; keyword `0x10` captured IPv4 only. Wave 2 helper `aegis_ebpf/aegis_etw.c` now uses keyword `0x30` (`0x10` IPv4 + `0x20` IPv6), converts IPv4/IPv6 addresses, and emits `NETWORK_DATA`; elevated UAC run session `AegisNF11571410684` captured 357 lines / 331 `NETWORK_DATA` with all 8 loopback IDs and cleaned the session.
- TDH schema of data events (verified locally, no elevation):

| Event ID | Family / protocol | Opcode | Fields |
|---|---|---|---|
| 10 / 11 | TCPv4 send / recv | 10 / 11 | PID u32, size u32, daddr u32, saddr u32, dport u16, sport u16, startime u32, endtime u32, seqnum u32, connid u32 |
| 26 / 27 | TCPv6 send / recv | 10 / 11 | PID u32, size u32, daddr 16-byte binary, saddr 16-byte binary, dport u16, sport u16, startime u32, endtime u32, seqnum u32, connid u32 |
| 42 / 43 | UDPv4 send / recv | 42 / 43 | PID u32, size u32, daddr u32, saddr u32, dport u16, sport u16, seqnum u32, connid u32 |
| 58 / 59 | UDPv6 send / recv | 42 / 43 | PID u32, size u32, daddr 16-byte binary, saddr 16-byte binary, dport u16, sport u16, seqnum u32, connid u32 |

- Live tuple order (decisive; separate server/client sockets and ports): TCP send 10/26 reports local sender as `saddr:sport` to remote peer `daddr:dport`; TCP recv 11/27 reports **local receiver** as `saddr:sport` and remote sender as `daddr:dport` (socket-local order), so the mapper swaps addresses and ports for 11/27. UDP send 42/58 reports local sender to remote peer; UDP recv 43/59 already reports remote sender to local receiver (packet order), no swap. Observed payload sizes: TCP4 128, TCP6 96, UDP4 64, UDP6 48 per event; `seqnum=0` and `connid=0` in all captured events; IPv4 fields require `ntohl`/`ntohs` and IPv6 `saddr`/`daddr` are 16-byte binary. Probe server PID 39288 (TCP4 27430, TCP6 27431, UDP4 52583, UDP6 52584), client PID 27428 (TCP4 27432, TCP6 27433, UDP4 52585, UDP6 52586).
- Additional events in the manifest: 12/28 connect attempt (existing helper handles ID 12 IPv4 only), 13/29 close, 15/31 established, 16/32 reconnect, 17 connect attempt failed, 18/34 protocol copy; none of 13/15/28/31/29/32 is mapped or emitted by the helper, so state/close stays unclaimed.
- Emitted helper JSONL line (wave 2; mapper ignores `ts_ns`/`ts_wall_ns` and uses receive time): `{"ts_ns":1019669963875700,"ts_wall_ns":1798369034765025700,"event_type":"NETWORK_DATA","etw_id":11,"pid":6512,"saddr":"192.168.1.155","sport":4383,"daddr":"172.67.152.114","dport":443,"size":47,"seqnum":0,"connid":0}`. `aegis_etw.c` emits canonical IP strings and the original numeric ID; guard `consumeStream` routes raw `NETWORK_DATA` lines (valid or malformed marker) to the flow callback without creating `event.Event`; process and ID 12 `CONNECTION_ESTABLISHED` lines keep the existing path. Agent `bootstrapGuard` installs the callback and `startFlowProducer` stores an atomic `flow.ETWLineConsumer`; heartbeat exposes `flow_etw_lines/mapped/rejected`.
- Ownership boundary: `aegis-ebpf/` and `internal/guard/etw/` belong to WS-S, `internal/agent/**` to WS-G, and `internal/flow/**` to WS-R. Wave 2 modified `aegis-ebpf/aegis_etw.c`, `internal/guard/etw/etw.go`, `internal/agent/{agent.go,flow.go,flow_windows.go}`, and flow files only after explicit interactive-box approval for the ETW wiring and elevated probe; no shared schema/API/contract change, no `flow-capture.md` edit, no edit to `feat/sensors`.
- Mapping and consumer implemented and wired in unified profile (`aegis-agent/internal/flow/etw.go`): listener order and validation as above; TCP recv 11/27 swapped; UDP as sent; loopback unknown; PID copied; `flow_sensor=etw`; `owner_process` absent; `size` decoded but not mapped; no close inferred. `ETWLineConsumer.Line` counts lines/mapped/rejected and observes the table; `ConsumeETWNetworkDataStream` remains standalone. Unit tests cover all IDs, 21 invalid cases, malformed lines, merge/expiry/no counters, guard routing (malformed marker forwarded) and agent heartbeat/status; `TestETWLiveHelperFileMapping` maps the live helper file PASS. Agent `flow_windows.go` sets ETW active only when guard ETW configured and running; otherwise degrades to proc TCP poll with `etw_*` reason; ETW and flow producer both run only for `profile=unified` (mode full/default) with `ETWEnabled=true`.
- `size` semantics: the provider message says "%2 bytes transmitted/received from saddr:sport to daddr:dport", so the TDH field `size` is a per-event reported size, not a verified flow total. Live probe showed `size` equal to the probe payload length per event (TCP4 128, TCP6 96, UDP4 64, UDP6 48), but retransmissions/offload/loopback duplication and send+recv aggregation remain unverified; `seqnum` and `connid` were 0 in captured events. Therefore it stays out of the event contract, no sum is computed, and `flow_counters` remains unknown/absent until a live semantic test proves an aggregation rule.
- Wiring acceptance status: (1) helper keyword `0x30` + `NETWORK_DATA` emission DONE (helper compile + live capture); (2) guard forwarding without `CONNECTION_ESTABLISHED` conversion DONE (unit); (3) transport/supervisor owns helper spawn/stop/restart, `aegis-etw.c` exits when not elevated, guard scanner closes on EOF/pipe; no separate completion count for scanner errors; (4) single consumer owner and ETW-over-proc precedence DONE in agent unit tests; (5) real elevated Windows agent end-to-end to Brain/UI NOT RUN (report as BLOCKED until run), including UDPv4/v6, TCPv4/v6, malformed count, helper kill/fallback; (6) ETW producer cost NOT MEASURED. Do not enable EStats automatically; Windows sensor/router profile stays proc TCP-only and endpoint profile has no flow producer (boundary documented in section 4/6).

Handoff items (not edited here; require other ownership):
- **Frontend `isZeroTraffic`**: resolved on `feat/integration-frontend-network-flow` `c757a65` (missing counters shown as unknown, not zero traffic; port unknown filter fixed). Not present on `feat/network-flow`; integration owner keeps parity. Brain does not persist/expose `provenance`/`sampling` -> Brain owner. Wave 2 G12 artifact confirms two earlier proc-source rows still render `0 / 0` on this branch (target conntrack row has real 455/7 counters and `unknown process`), so do not claim UI absence rendering is fixed on `feat/network-flow`.
- **Timestamp/FlowID semantics**: consumers key/dedupe on `(agent_id, flow_id, timestamp, flow_state)`, not `flow_id` alone; order by `timestamp`.
- **Loopback/direction**: `direction=unknown` on loopback is intentional; do not coerce to outbound/inbound.
- **Owner absence**: Windows proc supplies PID/owner_process; ETW supplies PID only (no process name); Linux/AF_PACKET supply neither. Keep missing owner unknown/blank, never fabricated.
- **Counters**: absent means unmeasured; do not chart as zero. Bidirectional-sum semantics (orig+reply) intentional.
- **DNS confidence**: display `dns_qname` as correlated hint; avoid enforcement attribution on concurrent queries; router transit correlation is heuristic client+time, not proof.
- **Shared docs handoff — `docs/benchmarks/5.0/flow-capture.md` (NOT edited here)**: discrepancies with line numbers (read-only source):
  - Line 21: says AF_PACKET uses a BPF filter that "reacts to SYN/FIN/RST and first packet of a tuple"; actual wave 2 classic BPF filter statically accepts IPv4 TCP/UDP/ICMP with or without one 802.1Q tag, parser handles SYN/FIN/RST and first packet; filter attach is best-effort (falls back to all frames if refused), no IPv6/multi-VLAN, `ENOBUFS` counted as `SourceDropped`.
  - Line 23: says Windows ETW events are "already emitted" and mapped in guard, "ETW sees remote leg + counters", "table poll completes the local tuple", "owning process comes from the ETW event". Actual: helper emits `NETWORK_DATA` (8 data IDs + separate ID 12 `CONNECTION_ESTABLISHED`), guard routes raw lines to flow (not mapped in guard parser), `size` is per-event only and counters stay absent, `owner_process` is absent from ETW records (PID only), table poll is fallback when ETW is disabled/stopped (skipped while ETW active), and active ETW flow requires unified profile + elevated helper.
  - Line 24: non-elevated fallback: agent flow heartbeat sets `source_health=degraded`, reason `etw_*`, `source_fallback=proc`, `flow_sensor=proc`; existing `sensor_mode` wording is not live-verified for flow source.
  - Lines 38–49: Windows ETW example shows `flow_bytes`/`flow_packets` and `flow_state=closed`; actual ETW data path emits `expired` on idle timeout with omitted counters and no fabricated close; `closed` belongs to Linux conntrack/AF_PACKET and Windows proc snapshot-close; ETW records omit `owner_process`.
  - Lines 51–58: direction/owner: ETW send=outbound, recv=inbound except loopback `unknown`; Windows ETW `owner_process` is absent (PID only; separate ID 12 enrichment untested concurrently), Linux/AF_PACKET owner absent, router `transit` only both endpoints non-local.
  - Lines 64–70: state machine/handoff text implies close on FIN/RST/protocol close for all sources; actual ETW data path has no close mapped, only `expired`; Windows snapshot closes after two missing polls; conntrack closes TIME_WAIT/CLOSE/delete.
  - Lines 96–109: DNS sources: conntrack primary has no inline DNS; agent polls `/var/log/dnsmasq.log` while push-active; AF_PACKET parses inline UDP/53; Windows absent; router profile now correlates qname heuristically onto new `transit` non-DNS flows (client+time, ambiguous dropped), never answer-IP proof.
  - Lines 180–197 (NetFlow/contract): `flow_sensor` closed set remains `conntrack | af_packet | etw | proc | unknown`; NetFlow collector remains behind a contract PR; not changed in wave 2.
  - Lines 218–219 (acceptance table): "correct direction/counters; Windows parity corpus" is not met for Windows UDP/counters/ETW cost; Windows parity remains blocked by G8a/G8b/G8d/G8e live-agent evidence.
- **Sensori resolver log rotation (reconciled on `feat/network-flow`)**: Sensori commits `37b33e8` (`fix(flow): bind resolver log reads to the opened inode`) and `8f0746c` (push-active resolver polling) on `feat/sensors` were used as reference and adapted into `aegis-agent/internal/flow/resolverlog.go` and `agent/flow_resolver.go` (section 5, 2026-12-27). `feat/sensors` remains untouched and unpushed; `flow-capture.md` on that branch still describes this lane's hardening as unmerged and must be synchronized by the integration owner at integration time.
- **Windows ETW/UDP/counters owner (authorized ETW wiring done)**: wave 2 wired helper (`aegis-ebpf/aegis_etw.c`), guard (`internal/guard/etw/etw.go`), agent (`agent.go`, `flow.go`, `flow_windows.go`) and flow (`flow/etw.go`) with interactive-box approval. Remaining to close G8a/G8b/G8e live: elevated Windows host run of the real `aegis-agent.exe` with `profile=unified`, ETW enabled, helper signed/pinned as configured, verifying one flow per tuple through Brain for UDPv4/v6 and TCPv4/v6, PID, loopback unknown, absent counters/owner-name/close, idle expiry, malformed counting and helper-stop proc fallback; measure ETW producer CPU/RSS/event rate. G8d counters remain BLOCKED (no aggregation rule for per-event `size`, EStats not enabled). Windows sensor/router profile stays proc TCP-only; endpoint profile has no flow producer. Do not treat helper live capture alone as an active Windows agent pass.
- **Observability mapping (WS-G/Brain)**: heartbeat now includes `flow_source_dropped` (`ENOBUFS` from conntrack/AF_PACKET receive loops, counted separately from invalid/queue/evicted drops) and `flow_etw_lines/mapped/rejected` when an ETW consumer exists; these join `flow_*` counters. Residual gaps: Brain has no `aegis_flow_*` mapping in this worktree; `Table.Stats().Dropped` (same as `BadRecord`) is not sent separately; channel-full `flow_dropped` and post-queue send failures need explicit contract/counter split (send failures still log-only); conntrack `recvErrors` has no separate heartbeat counter; G12 UI proc rows turning absent counters into `0 / 0` remain a Frontend/Brain integration parity item (`c757a65` on integration branch only). Wave 2 unthrottled probe measured `source_dropped=38` and 5,596 missing events (2.65%) with health `ok`; this is why source-loss accounting stays explicit and never hidden.
- **Integration rerun**: wave 2 G12 PASS-live on HEAD `ce986d4` covered Linux conntrack agent -> Brain API -> Frontend Playwright on a disposable stack (section 10); this does not replace the merged-tree integration rerun or Windows ETW E2E. The feature branch still lacks the frontend `isZeroTraffic` fix; rerun isolated agent -> Brain -> Frontend on the merged tree, including Windows ETW when wired, before declaring integrated parity. Historical local event-boundary test (`test_network_flow_persists_flow_record_not_telemetry` PASS) remains a component check only.

## 8. Files changed in this lane

- `aegis-agent/internal/flow/conntrack.go`: corrected ctnetlink parser (IDs, nesting flags, status bits, protoinfo TCP state, IPv6, orig+reply counters, delete/dump closeOnly); `e0d06a5` rejects malformed/truncated attributes and short counters, sets `SynSeen`, and rejects negative/overflowing counters.
- `aegis-agent/internal/flow/flow.go`: `0fd904f` record validation at boundary, SYN state promotion only on established update, PID/name owner consistency, TCP-only positive-PID enrichment, conntrack reopen after close; `e0d06a5` DNS qname guard before queueing.
- `aegis-agent/internal/flow/dns.go`, `proc.go`, `proc_source.go`, `tcptable.go`, `localips.go`, `etw.go`, `source_linux.go`: `e0d06a5` RFC 1035 DNS name/query/resolver validation, `/proc` partial snapshot + counter/state/listener fixes, Windows TCP/IPv6 count/PID/state/listener bounds, ETW uint32 bounds, Linux startup proc fallback status.
- `aegis-agent/internal/flow/flow.go`: direction, FIN both-way/RST/suppression, DNS gating/caps/ambiguity/sampling, sampling metadata, periodic/timestamp semantics, closeOnly, stats/source status, intrusive O(1) LRU eviction, both-leg enrichment, ICMP mapping; `ca796db` sampler power-of-two halving/64 cap/backward reset, sampled-out DNS consumption, canonical single-key post-close map, exact snapshot close boundary, unique-match enrichment only.
- `aegis-agent/internal/flow/localips.go` (new): local IP discovery/canonicalization/direction helpers.
- `aegis-agent/internal/flow/packet.go`: SYN/FIN/RST flags.
- `aegis-agent/internal/flow/proc.go`, `proc_source.go`: nf_conntrack both legs/state skip, IPv4+IPv6 `/proc/net` parsing, dead-state skip, listener orientation.
- `aegis-agent/internal/flow/source_linux.go`: conntrack binding/groups/buffer/refresh dump, handshake/liveness monitor, `/proc` bounded fallback with options, accounting detection/status, AF_PACKET all interfaces, loopback outgoing skip, buffer; `6af3683` 500 ms receive timeout, `WaitGroup` single-owner fd close after workers stop, context/stop checks on `EINTR`/`ENOBUFS`, degraded/fallback transition after worker stop; source order.
- `aegis-agent/internal/flow/source_other.go`: `StartSourcesWithOptions` degraded status on unsupported platform.
- `aegis-agent/internal/flow/source_windows.go`, `tcptable.go`: IPv4+IPv6 TCP owner table parsing, orientation/state skip, Windows PID->basename resolution; explicit comment that the UDP owner table has only local endpoints and is not a flow source; `925e97d` clamps untrusted row count to buffer capacity before allocation.
- `aegis-agent/internal/flow/etw.go` (new; wave 2 wired): parser/mapper for Kernel-Network data events 10/11/26/27/42/43/58/59 (`NETWORK_DATA` JSONL, canonical IPv4/IPv6, TCP recv 11/27 swap, direction, PID, absent counters/owner-name/close), `ETWLineConsumer` atomic line consumer with `Lines/Mapped/Rejected`, and standalone `ConsumeETWNetworkDataStream` (malformed-line counting, send/recv merge, reader error propagation, idle expiry); tests `etw_test.go`, `etw_consumer_test.go`, `etw_live_test.go`.
- `aegis-agent/internal/flow/resolverlog.go` (new): inode-bound resolver-log tailer with `ResolverLogState`/`TailResolverLog`, complete-line wait, 64 KiB oversized skip, truncate reset, missing-file cursor preservation, 4096 queries/poll cap, and queries returned with read error.
- `aegis-agent/internal/flow/resolverlog_test.go` (new): 7 deterministic tailer tests (oversized, partial lines, rotation/truncate, missing/recreated file, query bound, guards).
- `aegis-agent/internal/agent/flow_resolver.go` (new): shared `pollFlows` and `pollResolverLog`; resolver poll independent of push source, query adoption before error return, debug oversized/error logs, nil guards.
- `aegis-agent/internal/agent/flow_resolver_test.go` (new): 4 agent resolver tests with explicit local-IP direction setup (rotation/oversized/push-active, missing file, ambiguous DNS drop, empty path).
- `aegis-agent/internal/agent/agent.go`, `flow.go`, `flow_linux.go`, `flow_other.go`, `flow_windows.go`, `flow_linux_test.go`: replace offset-only resolver scanner with `flowDNSState` + `pollFlows`; `resolverLogPath` is Linux `/var/log/dnsmasq.log` and empty on Windows/other; live resolver test uses a temp path.
- `aegis-agent/internal/agent/agent.go`: heartbeat fields for DNS correlation/ambiguity, source health/reason/fallback and counters; existing profile queue/local-IP/transit/resolver polling wiring.
- `aegis-agent/internal/flow/fuzz_test.go` (new, `be3195f`): bounded fuzz targets for conntrack parsing, TCP tables, DNS/resolver parsing and flow-record validation with benign valid and malformed seeds; 3 s per target at `-parallel=2` on the closure HEAD, no failure corpus.
- Tests: `flow_test.go`, `flow_quality_test.go`, `flow_load_test.go`, `flow_limits_test.go` (new: sampler rate/rollover/64/backward/concurrency, sampled-out DNS, limits/duplicates/invalid/expiry/LRU, snapshot boundary, post-close canonical cap/prune, unique enrichment, concurrent sampling+invalid+Tick), `tcptable_limits_test.go` (new: huge/truncated count bounds), `source_linux_test.go` (new `TestLinuxSourceStopReleasesWorkers` for AF_PACKET/conntrack stop/restart, marker and fd checks), `source_linux_cost_test.go` (opt-in Linux live low-load cost probe: real proc poll, AF_PACKET capture, conntrack events/updates/5 s refresh/closes, acct=0/1, health/drop/sampling/flow counts), `source_windows_test.go` (live UDP owner-table probe and live TCP table poll benchmark), `etw_test.go` (non-privileged tests for all 8 data event IDs, loopback, 21 invalid cases, table merge/expiry/no counters, malformed stream lines, EOF/pipe error, short-socket timeout), `internal/agent/flow_linux_test.go` (primary DNS live test).
- GA continuation 2026-12-27: `aegis-agent/internal/flow/flow.go` bounded `sampledOut` cache (cap 10000, TTL `TCPIdleTimeout`) so sampled-out tuples cannot re-enter the sampler; `flow_limits_test.go` regression `TestSampledOutTupleDoesNotReenterSampler`; `source_linux_test.go` `TIMING` logging only for `TestLinuxSourceStopReleasesWorkers` (threshold unchanged); `aegis-agent/internal/agent/flow_heartbeat_test.go` (`TestSensorStateReportsFlowSourceAndCounters`); `aegis-agent/internal/flow/source_linux_load_test.go` opt-in isolated load probe (`TestLinuxFlowLoadProbe`).
- Wave 2 2026-12-27 commits `0c16788`, `0d1a0dc`, `ce986d4`: `flow/{flow.go,conntrack.go,packet.go,source_linux.go,source_windows.go}` (comparable `flowKey`, O(1) `dnsTotal`, `netip` parsing, sampledOut TTL, `canCarryDNSQname` outbound+transit, classic BPF AF_PACKET filter, `ENOBUFS` `SourceDropped`, accounting mode probe, updated Windows source comment); `flow/etw.go` (`ETWLineConsumer`, wired comments); `guard/etw/etw.go` (raw `NETWORK_DATA` callback, malformed marker forwarding, no event.Event); `agent/{agent.go,flow.go,flow_windows.go}` (atomic ETW consumer, callback hook, heartbeat `flow_source_dropped`/`flow_etw_*`, Windows ETW precedence and degraded proc fallback); `aegis-ebpf/aegis_etw.c` (keyword `0x30`, 8 data IDs, address conversion, `NETWORK_DATA` JSONL). Tests: `flow/{flow_optimization_test.go,router_surrogate_test.go,source_linux_optimization_test.go,etw_consumer_test.go,etw_live_test.go}`, `guard/etw/network_data_test.go`, `agent/{flow_etw_test.go,flow_windows_test.go}`; modified `flow_load_test.go` LRU format and `source_linux_load_test.go` source-drop delta log. `docs/benchmarks/5.0/flow-capture.md` untouched (handoff with line-level discrepancies in section 7); no Brain/Frontend/schema/`feat/sensors`/live-stack edits.
- This lane document only; no shared docs (`flow-capture.md` untouched), Brain, Frontend, schema, `feat/sensors` edits. Wave 2 ETW wiring edits in `aegis-ebpf/`, `guard/etw/`, `agent/agent.go` were authorized in the interactive box; all disposable resources removed.

## 9. GA continuation evidence (2026-12-27)

> Historical wave 1 GA continuation (pre-wave 2). Wave 2 code HEAD is `ce986d4`; current evidence and gate verdicts are in sections 5 and 10.

Start state: branch `feat/network-flow`, worktree `.tmp/network-flow-wt`, HEAD/upstream/origin all `16cfc0ff2a8ca8999ee7e588a216f443db3cb97e`; working tree clean. Ownership limits unchanged (no merge, no `feat/sensors`/Frontend/Brain/Kraken/Packaging/`dev`/`main` edits, live stack `http://127.0.0.1:13000/` untouched).

### 9.1 G8d/Linux counters clarification and tests

- In this lane document G8d is **Windows counters** (line 28); Linux counter gates are G3 (acct=1 closed lifecycle) and G4 (acct=0 honest absence). Revalidated on the start HEAD in a disposable privileged container (`aegis-w3-aegis-brain:latest`, fresh `unshare -n`, `lo` up, conntrack hook, kernel `6.6.87.2-microsoft-standard-WSL2`): `TestLinuxConntrackLiveLoopback` PASS 8.74s, `TestLinuxConntrackLiveShortFlowBeforeRefresh` PASS 0.27s (acct=1), `TestLinuxConntrackLiveNoAccounting` PASS 0.49s (acct=0). No missing Linux counter test was found; absent counters stay omitted and `flow_counters=unknown`.
- Added `TestSensorStateReportsFlowSourceAndCounters` in `aegis-agent/internal/agent/flow_heartbeat_test.go`: verifies heartbeat exposes flow sensor/source health/counters; targeted run `go test -count=1 ./internal/agent -run TestSensorStateReportsFlowSourceAndCounters` PASS 0.922s (earlier standalone run PASS 1.145s).
- Windows counters remain BLOCKED (section 9.3): owner table has no counters; live ETW observed per-event `size` only, no aggregation rule, no EStats; `flow_bytes`/`flow_packets` stay absent.

### 9.2 Flaky `TestLinuxSourceStopReleasesWorkers`

- Threshold was not changed (1500 ms). Added `TIMING` log lines only in `aegis-agent/internal/flow/source_linux_test.go`.
- Controlled repetitions: 30/30 isolated runs PASS; AF_PACKET stop 0.52-0.58s (mean 0.552s), conntrack stop 0.51-0.54s. Under 4 CPU burner processes in a 2-CPU cgroup: 20/20 PASS; AF_PACKET stop max 0.671s, conntrack max 0.594s. Combined with AF_PACKET live test: 10/10 PASS.
- Disposition: no reproducible test or production-code defect; prior combined container failure (3.37s) was shared-host timing under load. No threshold weakening.

### 9.3 Windows VM/ETW/UDP probe

- Host: Windows 11 Home, version 10.0.26300, build 26300, 64-bit; non-elevated and elevated checks (`elevated=False/True`). VirtualBox 7.2.4 shows 4 `<inaccessible>` VMs; elevated `showvminfo`/`LockMachine` fails with `E_ACCESSDENIED (0x80070005)`. WSL distros (Ubuntu/docker-desktop/kali) and active Hyper-V services were present, but no usable Windows VM was available; no VM or host configuration was changed. No OpenWrt device/image/VM was found locally (Docker image search and filesystem check empty).
- UAC was requested in the interactive box and approved; the temporary probe ran elevated via `Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','<winpath>')`. Probe scripts are temporary under ignored `.tmp/etw-probe/` and are deleted before commit; no persistent host changes.
- Probe build: MinGW `x86_64-w64-mingw32-gcc ... -ladvapi32 -ltdh -lws2_32`; helper uses TDH to read `Microsoft-Windows-Kernel-Network` events. Final run session `AegisNetProbe-36156`, duration 6000 ms: `probe: events=537 prc=0`; event IDs `{10:265,11:264,26:2,27:2,42:1,43:1,58:1,59:1}` all 8 live IDs captured. Earlier keyword `0x10` run captured only IPv4 (`{10:278,11:380,42:7,43:29}`, no IPv6); keyword `0x30` (`KERNEL_NETWORK_KEYWORD_IPV4 0x10` + `KERNEL_NETWORK_KEYWORD_IPV6 0x20`) includes IPv4+IPv6. Existing helper `aegis_etw.c` uses only `0x10`; no helper/guard/transport changes in this lane.
- Tuple evidence (server PID 39288 ports TCP4 27430/TCP6 27431/UDP4 52583/UDP6 52584; client PID 27428 ports TCP4 27432/TCP6 27433/UDP4 52585/UDP6 52586): TCP send 10/26 = local sender -> remote peer; TCP recv 11/27 = local receiver `saddr:sport` -> remote sender `daddr:dport` (socket-local order, mapper must swap); UDP send 42/58 = local sender -> remote; UDP recv 43/59 = remote sender -> local receiver (no swap). Observed per-event payload sizes TCP4 128, TCP6 96, UDP4 64, UDP6 48; `seqnum=0`, `connid=0`; IPv4 needs `ntohl`/`ntohs`, IPv6 is 16-byte binary. Each run cleaned with `logman query -ets` empty (no residual ETW session).
- Mapper fix: `MapETWNetworkData` swaps Src/Dst addresses and ports for TCP recv IDs 11/27 only; UDP recv unchanged. `TestParseETWNetworkDataLineTCPRecvSwapsLiveSocketOrder` PASS (`go test -count=1 ./internal/flow -run 'TestParseETWNetworkData|TestConsumeETWNetworkData|TestETWNetworkData|TestParseETWNetworkDataLineTCPRecvSwapsLiveSocketOrder'` -> flow PASS 0.857s; agent heartbeat PASS 0.922s). G8a/G8b/G8d/G8e remain BLOCKED for active producer/UDP/counters because WS-S helper extension/session and WS-G transport wiring are not present; the probe proves provider schema/order only, not an agent producer, UDP source, or counters.

### 9.4 Isolated high-rate load benchmark

Test: `TestLinuxFlowLoadProbe` (opt-in `AEGIS_FLOW_LOAD_PROBE=1`, root, active conntrack hook, `nf_conntrack_acct=1`) in a fresh disposable container `aegis-w3-aegis-brain:latest` with `--privileged --cpus 2 --memory 1g`, `unshare -n`, `lo` up, iptables conntrack hook, kernel `6.6.87.2-microsoft-standard-WSL2`, GOMAXPROCS=2, table cap 10,000, queue cap 8,192, 16 generator workers, 64-byte loopback TCP RST payload, 6 s per phase. Generator runs in a separate child process so `/proc/self/stat` measures only the listener/table.

| Phase | Offered/completed | Achieved flows/s | Latency p50/p95/p99/max (ms) | Listener phase CPU | RSS/HWM | Sampled / factor | Table/queue drops | Missing events | Idle drain |
|---|---:|---:|---|---:|---|---:|---:|---:|---:|
| `r6_1x` (2,000/s) | 2,000/s, 11,990, 0 errors | 1,998 | 0.287 / 0.561 / 0.788 / 6.009 | 540 ms / 6,040.8 ms = 8.94% | 11.62 / 11.62 MB | 10 / 2 | 0 / 0 | 0 | 0.004 ms |
| `r6_2x` (4,000/s) | 4,000/s, 23,980, 0 errors | 3,996 | 0.427 / 0.751 / 1.026 / 2.260 | 830 ms / 6,030.7 ms = 13.76% | 12.11 / 12.14 MB | 7,987 / 4 | 0 / 0 | -1 | 0.002 ms |
| `unthrottled` (0) | 157,709, 0 errors | 26,202 | 0.450 / 0.935 / 1.940 / 31.789 | 3,140 ms / 6,070.2 ms = 51.73% (+170 ms drain; total 3,310 ms / 8,014.1 ms = 41.30%) | 12.14 / 12.86 MB | 126,928 / 16 | 0 / 0 | 8,404 (5.3%) | 1.9436 s |

Raw phase output (excerpt):

```
PROBE load_config: kernel=6.6.87.2-microsoft-standard-WSL2 acct=1 gomaxprocs=2 numcpu=14 table_cap=10000 rate_ceiling=2000 queue_cap=8192 workers=16 payload_len=64 traffic=loopback_tcp_rst
PROBE load phase=r6_1x ... completed=11990 errors=0 achieved_flows_s=1998 ... listener_phase_cpu_ms=540.000 listener_phase_cpu_pct=8.94 ... rss_bytes=11616256 hwm_bytes=11616256 ... emitted_delta=11980 closed_events=11980 sampled_delta=10 sample_factor=2 ... missing_events=0 source_health=ok counters=conntrack_dump_refresh
PROBE load phase=r6_2x ... completed=23980 errors=0 achieved_flows_s=3996 ... listener_phase_cpu_ms=830.000 listener_phase_cpu_pct=13.76 ... rss_bytes=12107776 hwm_bytes=12140544 ... emitted_delta=15994 closed_events=15994 sampled_delta=7987 sample_factor=4 ... missing_events=-1 source_health=ok counters=conntrack_dump_refresh
PROBE load phase=unthrottled ... completed=157709 errors=0 achieved_flows_s=26202 ... listener_phase_cpu_ms=3140.000 listener_phase_cpu_pct=51.73 ... listener_drain_cpu_ms=170.000 ... rss_bytes=12144640 hwm_bytes=12857344 ... emitted_delta=22377 closed_events=22377 sampled_delta=126928 sample_factor=16 ... missing_events=8404 source_health=ok counters=conntrack_dump_refresh
PROBE load_final: emitted=50351 sampled=134925 evicted=0 table_dropped=0 bad=0 queue_dropped=0 sample_factor=16 rss_bytes=12144640 hwm_bytes=12857344
--- PASS: TestLinuxFlowLoadProbe (20.37s)
```

Limits/interpretation: single WSL2 run on a shared host; 2-CPU cgroup quota is saturated at unthrottled (generator 148% + listener 52% of one core), so listener throughput/latency and the 1.94 s backlog drain reflect contention; loopback only, tiny TCP RST flows, no NIC/NAT/offload/mixed protocols/long soak; memory is VmRSS/VmHWM of the test process, not a production soak. R6's <=5% CPU target is not met on this container (8.94% at 1x, 13.76% at 2x); R6's "dropped non-zero at 2x" is not met because the queue cap absorbed the burst (only sampled non-zero; table/queue drops zero); unthrottled saturation produced 5.3% missing events attributable to source/backlog loss (not table/queue drops), consistent with unexposed conntrack/ENOBUFS drops (source health stayed `ok`); `sampled_out_pending=15` at unthrottled. Production-like/NIC load and ETW producer cost remain BLOCKED; no production CPU/memory budget claimed. The sampler `sampledOut` cache fix keeps sampled-out tuples from re-entering the sampler (full flow suite PASS; regression test included).

### 9.5 OpenWrt surrogate (real gate still BLOCKED)

No OpenWrt image/device/VM exists locally (`docker images | grep -iE 'openwrt|lede'` -> none; no local `.img`/`.qcow2`). Safe surrogate checks run: `GOOS=linux GOARCH=arm64|arm|mipsle CGO_ENABLED=0 go build ./cmd/aegis-agent` + `go vet ./internal/flow ./internal/agent` -> PASS for all three targets; host `go test -count=1 ./internal/flow -run 'Test.*(Router|Transit|Resolver|LocalIP|Quality)'` -> PASS (transit/local-IP direction and 7 resolver tailer tests). These do not prove router runtime, firewall integration, or real transit traffic. Real proof requires: OpenWrt device or image/VM (record model/arch/OpenWrt version), root access, conntrack/nftables available, readable dnsmasq query log, real LAN/WAN transit traffic, and verification of `direction=transit`, resolver log polling, and no host/router misconfiguration.

### 9.6 G12 local isolated component check

Ran on this branch without starting the live stack or any database: `cd aegis-brain && env -u AEGIS_ENROLL_TOKEN_FILE -u AEGIS_IDENTITY_DIR -u AEGIS_BRAIN_URL -u AEGIS_AGENT_MODE -u AEGIS_AGENT_PROFILE -u AEGIS_CA_BUNDLE python -m pytest tests/test_event_pipeline.py::test_network_flow_persists_flow_record_not_telemetry -q` -> `1 passed, 21 warnings in 10.46s` (Python 3.15.2; fake DB; no live DB/Redis/server touched). Combined with Go event JSON tests and `python aegis-ebpf/check-contract.py`, this verifies the `NETWORK_FLOW` event boundary into a flow record with no invented telemetry/alerts. It is NOT full agent -> Brain -> Frontend integration or Aegis/Kraken integration; the full isolated E2E rerun remains BLOCKED for this HEAD and belongs to the next coordinated integration phase.

### 9.7 Host checks and cleanup

- Host verification: `gofmt -l` changed Go files empty; `go test -count=1 ./internal/flow ./internal/agent ./internal/event` PASS 7.098s/1.313s/0.319s; `GOOS=windows GOARCH=amd64 go vet ./internal/flow ./internal/agent` PASS; `python aegis-ebpf/check-contract.py` ALL PASS; `git diff --check` exit 0.
- Isolated container commands installed `iptables`/`iproute2` only inside the ephemeral container (with `--user 0:0`) and used fresh names; all ephemeral containers and `/tmp/flow-load.test` binaries were removed in cleanup traps. No live containers, volumes, host settings, or ETW sessions remain from this work. `.tmp/etw-probe/` temporary probe files were removed before commit; no persistent host changes were made.

## 10. Network GA closure wave 2 (2026-12-27)

### 10.1 Scope and commit state

- Base `964491d`; worktree `.tmp/network-flow-wt`; branch `feat/network-flow`; upstream `origin/feat/network-flow`.
- Commits on code HEAD: `0c16788 perf(flow): reduce flow table allocations and DNS accounting cost`; `0d1a0dc perf(flow): filter AF_PACKET traffic in kernel and count source drops`; `ce986d4 feat(etw): wire Kernel-Network data events into flow producer`; this lane document is the report commit on top.
- Authorized cross-lane edits: interactive-box approval for `aegis-ebpf/aegis_etw.c`, `aegis-agent/internal/guard/etw/**`, and ETW-related parts of `aegis-agent/internal/agent/**` plus the elevated UAC live probe. No shared event schema/API change, no migration, no dependency addition, no workflow change, no `flow-capture.md` edit, no merge/cherry-pick/rebase/tag/deploy, no `dev`/`main` or other lane edits. Live stack `127.0.0.1:13000/` untouched.

### 10.2 Windows ETW boundary and what is/is not proven

| Layer | Implementation | Evidence / limit |
|---|---|---|
| Provider | `Microsoft-Windows-Kernel-Network` keyword `0x30` (IPv4 `0x10` + IPv6 `0x20`); data events 10/11 TCPv4, 26/27 TCPv6, 42/43 UDPv4, 58/59 UDPv6 | Elevated live helper capture on Windows 11 build 26300; all 8 IDs present, loopback IPv4 97 / IPv6 64, IPv4/IPv6 and TCP/UDP send/recv include loopback; no counters aggregation proof (`seqnum=0`/`connid=0`, per-event `size` only) |
| Elevated helper | `aegis-ebpf/aegis_etw.c`: keyword `0x30`, TDH raw decode, `ntohl`/`inet_ntop`, emits JSONL `NETWORK_DATA` with original `etw_id`, `pid`, addresses/ports, `size`/`seqnum`/`connid`; keeps ID 12 `CONNECTION_ESTABLISHED`; exits when not elevated | MinGW 16.2.0 compile `-O2 -Wall -Wextra` exit 0; live capture session `AegisNF11571410684` 357 lines (331 `NETWORK_DATA`, 18 process, 8 connect attempts), cleaned; no persistent host change |
| Guard transport | `internal/guard/etw/etw.go` `consumeStream`: raw `NETWORK_DATA` lines (including malformed marker lines) go to `Source.NetworkData` callback and never become `event.Event`; process/connect lines keep existing `ParseLine`/`emit` | Unit tests `TestConsumeStreamRoutesNetworkDataAndKeepsEvents`, `TestConsumeStreamWithoutNetworkHandlerDropsNetworkDataOnly`; helper process lifecycle/supervisor unchanged; stream line limit 1 MiB; scanner errors not separately counted in flow heartbeat |
| Event mapping / table | `flow.ParseETWNetworkDataLine`/`MapETWNetworkData` -> `ETWLineConsumer.Line` -> `Table.Observe`: 4-tuple+proto, TCP recv 11/27 swapped, UDP order kept, loopback direction unknown, PID copied, `flow_sensor=etw`; no counters/owner_process/close; expiry on TCP/UDP idle timeout emits `expired` | Unit all IDs/21 invalid cases/merge/expiry/no counters; live helper file `TestETWLiveHelperFileMapping` PASS `lines=357 mapped=331 rejected=26 active_before_tick=45 expired=45` |
| Agent wiring | `bootstrapGuard` sets `etwSource.NetworkData = handleETWNetworkData`; `startFlowProducer` stores atomic `ETWLineConsumer` if `guardETW != nil`; `flow_windows.go` chooses ETW when supervisor running, skips TCP poll, degrades to proc TCP poll with `etw_*` reason if stopped; heartbeat exposes `flow_source_dropped`, `flow_etw_lines/mapped/rejected` | Unit `TestHandleETWNetworkDataFeedsFlowTable`, `TestFlowETWConsumerNotExposedWhenAbsent`, `TestHandleETWNetworkDataIgnoresBeforeTable`, `TestApplyWindowsFlowSourceStatus`; `go test -race` PASS. Live Windows agent process E2E NOT run (BLOCKED) |
| Profile/startup boundary | Active ETW flow source requires both `EndpointEnabled()` (guard ETW) and `SensorEnabled()` (flow producer): `profile=unified` mode `full`/default, `ETWEnabled=true`, elevated helper. `profile=sensor`/`router` on Windows never starts guard ETW -> proc TCP owner poll only. `profile=endpoint` does not call `startFlowProducer` (no `NETWORK_FLOW` producer). | Code inspection `agent.go` `bootstrapSensors`/`bootstrapSensorStreams` and `config.go` `SensorEnabled`/`EndpointEnabled`; agent unit tests cover status selection, not full startup matrix live. This is a pre-existing profile boundary, not changed in wave 2; live Windows unified ETW agent run is required before G8e/G8a/G8b live PASS |
| Counters / metadata | `size` decoded but not mapped (no aggregation/retransmit/offload proof); `owner_process` absent (PID only); state/close absent; ID 12 enrichment remains separate path | Live file mapping asserts counters/owner/close absent on expiry; G8d stays BLOCKED; existing ID 12 enrichment concurrent live test NOT RUN |

### 10.3 Linux wave 2 implementation and verification

- Flow table: `flowKey` comparable struct replaces formatted map keys; reverse/pair keys compare structs; `flowPairKeyOf` symmetric; `recentClose`/`sampledOut` keyed by `flowKey`; `sampledOut` TTL enforced on lookup; `dnsTotal` tracks pending names in O(1) across cap, expiry, ambiguous drop, and takeover; `canCarryDNSQname` allows `outbound` and router `transit`; DNS correlation remains heuristic and ambiguous/multi-query names are dropped/counted.
- Parsers: conntrack `dotted4` uses `netip.AddrFrom4`; conntrack protocol switch avoids `fmt.Sprint`; packet/proc IPv4 formatting avoids `fmt`; malformed/negative/overflow behavior unchanged.
- Linux source: `conntrackAccountingMode(path)` returns `conntrack_dump_refresh` for `1`, `unavailable_acct_off` for `0`/other/empty, `unknown` if unreadable/missing; AF_PACKET attaches classic BPF filter for IPv4 TCP/UDP/ICMP with/without single 802.1Q (best-effort; refusal keeps old behavior); `ENOBUFS` increments `SourceDropped` in both conntrack and AF_PACKET receive loops (separate from `BadRecord`/`Dropped`/agent `flow_dropped`), heartbeat exposes `flow_source_dropped`.
- Router surrogate: `TestRouterProfileTransitAndResolverLogSurrogate` verifies LAN->WAN `transit`, router-originated `outbound` without qname, resolver tailer, transit qname correlation, ambiguous LAN queries dropped; real OpenWrt remains BLOCKED (G10).
- Host/Linux/Windows/386 vet passed for flow/agent/event/guard/etw; five cross-builds passed; contract ALL PASS; helper compile clean; `git diff --check` exit 0 (observed LF->CRLF notices only). Disposable containers and networks `nf-wave-20261227-*` removed after runs; `/tmp/nf-g12` credentials env files deleted; only ignored `.tmp` evidence kept.

### 10.4 G12 disposable agent -> Brain -> API -> UI (2026-12-27)

- Collision check: names `nf-wave-20261227-net`, `-pg`, `-redis`, `-brain`, `-frontend`, `-agent`, `-load`, `-main`; published host ports `127.0.0.1:39300` (Brain) and `39301` (Frontend) verified unused; all created resources were new and were removed at end (`docker ps -a` / `docker network ls` showed no `nf-wave-20261227*` leftover).
- Host port forwarding note: Windows Docker published `127.0.0.1:39300` connection stayed in `SYN_SENT` while Brain container logs showed uvicorn ready; per the brief's fallback for broken Windows port forwarding, API/agent/Playwright checks ran on the disposable container network using service names (`nf-wave-20261227-brain`, `nf-wave-20261227-frontend`, alias `aegis-brain`). This is a host-environment limitation, not a validated host-port path.
- Stack: Postgres `postgres:16-alpine` tmpfs, Redis `redis:7-alpine` tmpfs no persistence, Brain `aegis-w3-aegis-brain:latest` with alembic migration and admin bootstrap `nf-admin@nf.local`, Frontend `aegis-w3-aegis-frontend:latest` nginx proxy `/api/` -> `aegis-brain:8000`. Admin bootstrap exit 0; `/health/ready` ready (`database healthy`, `redis healthy`, `pipeline healthy`; `ollama degraded` expected lab config).
- Agent: `/tmp/aegis-agent-nf` built from HEAD (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64`, 13,059,374 B, sha256 `dfb81a58124b5fe64c5b11b3b17cb1ae3231e0f96891e3437decf43876669e88`), run in disposable privileged container as root (`--entrypoint /bin/sh`, `--privileged`, `--network nf-wave-20261227-net`, tmpfs `/state`), `iptables` conntrack NEW hook and `nf_conntrack_acct=1` set only inside container, `--profile sensor`, `AEGIS_DEVICE_NAME=nf-g12-host-nf`, static enrollment key from disposable env file. Enrollment `device_id=3fb89c1f-c2f0-4fe3-ab13-925ce47c1d7f`, `status=enrolled`; flow producer `flow_sensor=conntrack push_source=true cap=7`. Traffic script: loopback TCP client/server, 7 s hold across conntrack refresh, then RST close.
- API artifact `.tmp/nf-g12/api_check.out`: login 200 admin; `GET /api/v1/flows?hours=1&limit=100`; matched flow `flow_id=5ca9e25a4daa861a`, `agent_hostname=nf-g12-host-nf`, `agent_id=3fb89c1f-c2f0-4fe3-ab13-925ce47c1d7f`, `flow_sensor=conntrack`, `flow_proto=tcp`, `flow_state=closed`, `direction=unknown`, `src_ip=127.0.0.1`, `src_port=55778`, `dst_ip=127.0.0.1`, `dst_port=41699`, `flow_bytes=455`, `flow_packets=7`, `flow_truncated=false`, `owner_process=null`, `dns_qname=null`, `exporter=null`; checks all true; `G12_API_PASS` exit 0. At API check time `TOTAL 4` (matched 1); UI later displayed additional flows including resolver UDP, agent->Brain telemetry TCP, and two earlier proc rows from a first agent container launched without root (`nf-g12-host`, `flow_sensor=proc`, rendered `0 / 0`); only the target conntrack flow was asserted for G12.
- UI artifact `.tmp/nf-g12/ui_run.out` + `.tmp/nf-g12/ui-flows.png` + `.tmp/nf-g12/ui-flows.txt`: Playwright module 1.63.0 (host `frontend/node_modules` mounted read-only), Chromium 156.0.8078.159 installed in ephemeral container (`nodejs` + `chromium`, Debian 13), logged in via `login-email`/`login-password`, opened Fleet & policies (`#area-fleet`) -> Firewall (`#nav-firewall`), waited for `[data-testid="policy-flows-table"]`; row text `nf-g12-host-nf / conntrack · unknown / 127.0.0.1:55778 → 127.0.0.1:41699 / tcp · closed / 455 / 7 / unknown process`; `UI_CONSOLE_ERRORS_AFTER_LOGIN []`; `G12_UI_PASS` exit 0. Screenshot shows Firewall page layout; due inner scroll container full-page capture did not include the lower table in the PNG, while `ui-flows.txt` and Playwright row assertion contain the actual table text.
- Artifacts saved: `.tmp/nf-g12/{api_check.out,api_check.py,traffic.py,start_stack.sh,run_agent.sh,run_ui.sh,ui_check.cjs,ui_run.out,ui-flows.txt,ui-flows.png,agent.log,brain.log,frontend.log,runtime.txt}` (ignored `.tmp`, not committed; credentials env files deleted). Cleanup verified no `nf-wave-20261227*` containers or network remain.
- Verdict scope: PASS-live for Linux conntrack agent -> Brain -> API -> UI on this branch HEAD; Windows ETW full agent E2E and Windows proc UI rerun remain BLOCKED. The two earlier proc rows rendered `0 / 0` because the frontend on this branch lacks the `c757a65` `isZeroTraffic` fix and Brain does not preserve counter absence — handled as integration handoff, not claimed fixed here. Flow DNS qname null on conntrack (no resolver log/dnsmasq in container); no owner claimed; loopback direction unknown.

### 10.5 Final gate disposition and remaining blockers

- PASS: G0 ownership/hygiene; G1 event contract; G2 semantics/concurrency/checks; G3 Linux conntrack counters/lifecycle; G4 acct=0 honest absence; G5 liveness/fallback/accounting; G6 Linux proc/AF_PACKET/DNS/lifecycle; G7 Windows TCP owner table live; G9 Linux resolver DNS (plus wave 2 inline/DNS tests); G12 PASS-live disposable Linux conntrack E2E.
- PASS-live helper capture + PASS-unit wiring, still BLOCKED live agent E2E: G8a Windows UDP IPv4, G8b Windows UDP IPv6, G8e Windows ETW tuple producer (helper keyword `0x30` + live capture + mapper/guard/agent unit PASS; elevated Windows agent end-to-end to Brain NOT run; active source requires unified profile + ETW enabled).
- BLOCKED: G8c UDP flow owner and ETW owner_process live (TCP owner-table portion remains PASS-live in G7); G8d Windows counters (no aggregation rule/EStats disabled); G10 real OpenWrt hardware/runtime; G11 production-like/NIC/soak and ETW producer cost, with R6 <=5% CPU budget NOT met on 2-CPU disposable container; G12 Windows ETW E2E and merged-tree integration rerun.
- GA status: `NETWORK_FLOW` is NOT GA. No mandatory blocked/failed gate is promoted; no parity between Windows/Linux is claimed beyond tested fields; absent counters/owner/DNS are never fabricated or coerced to zero on the producer wire, with Brain/UI provenance parity tracked in handoff.
